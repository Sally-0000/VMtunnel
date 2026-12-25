package guest

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
	"unicode/utf8"

	"vmtunnel/internal/api"
)

const (
	commandSessionLimit     = 32
	commandOutputLimit      = 4 << 20
	commandResultLimit      = 80 << 10
	commandIdleTimeout      = 2 * time.Minute
	commandSessionRetention = 10 * time.Minute
	commandWriteTimeout     = 2 * time.Second
)

type commandPrivilege string

const (
	commandPrivilegeSystem   commandPrivilege = "system"
	commandPrivilegeStandard commandPrivilege = "standard"
)

type commandIdentity struct {
	Privilege   string
	User        string
	UserSID     string
	Integrity   string
	TokenSource string
	Elevated    bool
}

type commandStartRequest struct {
	Command   string
	Workdir   string
	Privilege commandPrivilege
	OnOutput  func(string)
}

type commandProcess interface {
	WriteStdin([]byte) error
	CloseStdin() error
	Wait() (int, error)
	Terminate() error
	Close()
}

type commandLauncher interface {
	startCommand(commandStartRequest) (commandProcess, commandIdentity, error)
}

type commandManager struct {
	mu       sync.Mutex
	launcher commandLauncher
	sessions map[string]*commandSession
}

type commandSession struct {
	// Guarded by commandManager.mu. Only client activity renews a running session.
	deadline    time.Time
	timer       *time.Timer
	id          string
	privilege   string
	identity    commandIdentity
	started     time.Time
	completedAt time.Time
	proc        commandProcess

	mu          sync.Mutex
	output      []byte
	nextOffset  int64
	everDropped bool
	done        bool
	exitCode    *int
	failure     string
	notify      chan struct{}
}

func newCommandManager(launcher commandLauncher) *commandManager {
	return &commandManager{launcher: launcher, sessions: make(map[string]*commandSession)}
}

func (a *Agent) commandManager() (*commandManager, error) {
	a.commandMu.Lock()
	defer a.commandMu.Unlock()
	if a.commands != nil {
		return a.commands, nil
	}
	launcher, ok := a.OS.(commandLauncher)
	if !ok {
		return nil, errors.New("command session runner unavailable")
	}
	a.commands = newCommandManager(launcher)
	return a.commands, nil
}

func (a *Agent) execCommand(req api.Request, privilege commandPrivilege) (json.RawMessage, error) {
	manager, err := a.commandManager()
	if err != nil {
		return nil, err
	}
	workdir, _ := req.Args["workdir"].(string)
	return manager.start(commandStartRequest{
		Command:   req.Args["cmd"].(string),
		Workdir:   workdir,
		Privilege: privilege,
	}, req.Int("yield_time_ms", api.DefaultExecYieldMS), req.Int("max_output_tokens", api.DefaultCommandOutputTokens))
}

func (a *Agent) writeStdin(req api.Request) (json.RawMessage, error) {
	manager, err := a.commandManager()
	if err != nil {
		return nil, err
	}
	chars, _ := req.Args["chars"].(string)
	yield := api.DefaultWriteStdinYieldMS
	if chars == "" {
		yield = api.DefaultPollYieldMS
	}
	if req.Args["yield_time_ms"] != nil {
		yield = req.Int("yield_time_ms", yield)
	}
	return manager.write(req.Args["session_id"].(string), chars, yield, req.Int("max_output_tokens", api.DefaultCommandOutputTokens))
}

func (m *commandManager) start(req commandStartRequest, yieldMS, maxTokens int) (json.RawMessage, error) {
	waitStarted := time.Now()

	id, err := newCommandSessionID()
	if err != nil {
		return nil, err
	}
	session := &commandSession{
		id:        id,
		privilege: string(req.Privilege),
		started:   waitStarted,
		notify:    make(chan struct{}),
	}
	if err := m.insert(session); err != nil {
		return nil, err
	}

	req.OnOutput = session.appendOutput
	proc, identity, err := m.launcher.startCommand(req)
	if err != nil {
		m.remove(id)
		return nil, err
	}
	session.mu.Lock()
	session.proc = proc
	session.identity = identity
	session.privilege = identity.Privilege
	session.mu.Unlock()

	m.mu.Lock()
	m.armLocked(session, commandIdleTimeout)
	m.mu.Unlock()
	go func() {
		code, waitErr := proc.Wait()
		m.mu.Lock()
		session.finish(code, waitErr)
		if m.sessions[id] == session {
			m.armLocked(session, commandSessionRetention)
		}
		m.mu.Unlock()
	}()
	session.waitUntil(waitStarted.Add(time.Duration(yieldMS) * time.Millisecond))
	return m.respond(session, maxTokens, waitStarted)
}

func (m *commandManager) write(id, chars string, yieldMS, maxTokens int) (json.RawMessage, error) {
	m.mu.Lock()
	session := m.sessions[id]
	if session != nil && !session.deadline.IsZero() {
		if !time.Now().Before(session.deadline) {
			m.mu.Unlock()
			m.expire(session)
			return nil, errors.New("expired command session_id")
		}
		if !session.isDone() {
			m.armLocked(session, commandIdleTimeout)
		}
	}
	m.mu.Unlock()
	if session == nil {
		return nil, errors.New("unknown command session_id")
	}
	waitStarted := time.Now()
	if chars != "" && !session.isDone() {
		if err := session.writeInput([]byte(chars)); err != nil && !session.isDone() && !errors.Is(err, io.ErrClosedPipe) {
			return nil, err
		}
	}
	session.waitUntil(waitStarted.Add(time.Duration(yieldMS) * time.Millisecond))
	return m.respond(session, maxTokens, waitStarted)
}

func (m *commandManager) insert(session *commandSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.sessions) >= commandSessionLimit {
		var oldest *commandSession
		for _, current := range m.sessions {
			if !current.isDone() {
				continue
			}
			if oldest == nil || current.completedBefore(oldest) {
				oldest = current
			}
		}
		if oldest == nil {
			return fmt.Errorf("too many running command sessions (limit %d)", commandSessionLimit)
		}
		m.detachLocked(oldest)
		go oldest.close()
	}
	m.sessions[session.id] = session
	return nil
}

func (m *commandManager) respond(session *commandSession, maxTokens int, waitStarted time.Time) (json.RawMessage, error) {
	raw, keep, err := session.result(maxTokens, waitStarted)
	if err != nil {
		return nil, err
	}
	if !keep {
		m.remove(session.id)
	}
	return raw, nil
}

func (m *commandManager) remove(id string) {
	m.mu.Lock()
	session := m.sessions[id]
	if session != nil {
		m.detachLocked(session)
	}
	m.mu.Unlock()
	if session != nil {
		session.close()
	}
}

func (m *commandManager) detachLocked(s *commandSession) {
	delete(m.sessions, s.id)
	if s.timer != nil {
		s.timer.Stop()
	}
}

func (m *commandManager) armLocked(s *commandSession, ttl time.Duration) {
	s.deadline = time.Now().Add(ttl)
	if s.timer == nil {
		s.timer = time.AfterFunc(ttl, func() { m.expire(s) })
	} else {
		s.timer.Reset(ttl)
	}
}

func (m *commandManager) expire(s *commandSession) {
	m.mu.Lock()
	// Reset may race a queued callback. Check ownership and the current deadline.
	if m.sessions[s.id] != s || time.Now().Before(s.deadline) {
		m.mu.Unlock()
		return
	}
	m.detachLocked(s)
	m.mu.Unlock()
	s.mu.Lock()
	proc, running := s.proc, !s.done
	s.mu.Unlock()
	if running && proc != nil {
		_ = proc.Terminate()
	}
	s.close()
}

func newCommandSessionID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func (s *commandSession) appendOutput(text string) {
	if text == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	room := commandOutputLimit - len(s.output)
	if room <= 0 {
		s.everDropped = true
		return
	}
	take := min(room, len(text))
	if take < len(text) && !utf8.RuneStart(text[take]) {
		for take > 0 && !utf8.RuneStart(text[take]) {
			take--
		}
	}
	if take == 0 {
		s.everDropped = true
		return
	}
	s.output = append(s.output, text[:take]...)
	if take < len(text) {
		s.everDropped = true
	}
	s.signalLocked()
}

func (s *commandSession) finish(code int, err error) {
	s.mu.Lock()
	s.done = true
	s.completedAt = time.Now()
	s.exitCode = &code
	if err != nil {
		s.failure = err.Error()
	}
	s.signalLocked()
	s.mu.Unlock()
}

func (s *commandSession) waitUntil(deadline time.Time) {
	for {
		s.mu.Lock()
		if s.done {
			s.mu.Unlock()
			return
		}
		notify := s.notify
		s.mu.Unlock()
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return
		}
		timer := time.NewTimer(remaining)
		select {
		case <-notify:
			timer.Stop()
		case <-timer.C:
			return
		}
	}
}

func (s *commandSession) writeInput(data []byte) error {
	s.mu.Lock()
	proc := s.proc
	done := s.done
	s.mu.Unlock()
	if done {
		return nil
	}
	if proc == nil {
		return errors.New("command process is not ready")
	}
	result := make(chan error, 1)
	go func() { result <- proc.WriteStdin(data) }()
	timer := time.NewTimer(commandWriteTimeout)
	defer timer.Stop()
	select {
	case err := <-result:
		return err
	case <-timer.C:
		_ = proc.CloseStdin()
		return errors.New("stdin write timed out")
	}
}

func (s *commandSession) result(maxTokens int, waitStarted time.Time) (json.RawMessage, bool, error) {
	maxBytes := maxTokens * 4
	s.mu.Lock()
	defer s.mu.Unlock()
	done := s.done
	var exitCode *int
	if s.exitCode != nil {
		value := *s.exitCode
		exitCode = &value
	}
	available := len(s.output)
	limit := min(available, maxBytes)
	for limit > 0 && limit < len(s.output) && !utf8.RuneStart(s.output[limit]) {
		limit--
	}
	candidate := string(s.output[:limit])
	droppedBefore := s.everDropped
	identity := s.identity
	privilege := s.privilege
	failure := s.failure
	nextOffset := s.nextOffset

	base := identityResult(privilege, identity)
	base["output"] = ""
	base["wall_time_seconds"] = time.Since(waitStarted).Seconds()
	if exitCode == nil {
		base["exit_code"] = nil
	} else {
		base["exit_code"] = *exitCode
	}
	base["running"] = !done
	base["next_offset"] = nextOffset
	base["truncated"] = droppedBefore || limit < available
	if failure != "" {
		base["failure"] = failure
	}
	// Reserve room for session_id during budgeting even if this is the final read.
	base["session_id"] = s.id
	baseRaw, err := json.Marshal(base)
	if err != nil {
		return nil, false, err
	}
	budget := commandResultLimit - len(baseRaw) - 16
	if budget < 0 {
		return nil, false, errors.New("command result metadata exceeds frame size")
	}
	output, cut := truncateCommandJSONString(candidate, budget)
	if cut {
		base["truncated"] = true
	}
	consumed := len(output)
	if consumed > len(s.output) {
		consumed = len(s.output)
		output = string(s.output)
	}
	if consumed > 0 {
		copy(s.output, s.output[consumed:])
		s.output = s.output[:len(s.output)-consumed]
		if len(s.output) == 0 {
			s.output = nil
		}
		s.nextOffset += int64(consumed)
	}
	nextOffset = s.nextOffset
	keep := !s.done || len(s.output) > 0
	if len(s.output) == 0 {
		s.everDropped = false
	}

	base["output"] = output
	base["next_offset"] = nextOffset
	if !keep {
		delete(base, "session_id")
	}
	raw, err := json.Marshal(base)
	if err != nil {
		return nil, false, err
	}
	if len(raw) > commandResultLimit {
		return nil, false, errors.New("command result exceeds frame size")
	}
	return raw, keep, nil
}

func identityResult(privilege string, identity commandIdentity) api.Object {
	if identity.Privilege != "" {
		privilege = identity.Privilege
	}
	result := api.Object{"privilege": privilege, "elevated": identity.Elevated}
	if identity.User != "" {
		result["user"] = identity.User
	}
	if identity.UserSID != "" {
		result["user_sid"] = identity.UserSID
	}
	if identity.Integrity != "" {
		result["integrity"] = identity.Integrity
	}
	if identity.TokenSource != "" {
		result["token_source"] = identity.TokenSource
	}
	return result
}

func (s *commandSession) signalLocked() {
	close(s.notify)
	s.notify = make(chan struct{})
}

func (s *commandSession) isDone() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.done
}

func (s *commandSession) completedBefore(other *commandSession) bool {
	s.mu.Lock()
	first := s.completedAt
	s.mu.Unlock()
	other.mu.Lock()
	second := other.completedAt
	other.mu.Unlock()
	return first.Before(second)
}

func (s *commandSession) close() {
	s.mu.Lock()
	proc := s.proc
	s.proc = nil
	s.mu.Unlock()
	if proc != nil {
		proc.Close()
	}
}

func truncateCommandJSONString(s string, budget int) (string, bool) {
	if budget <= 0 {
		return "", s != ""
	}
	if commandJSONStringLength(s) <= budget {
		return s, false
	}
	bounds := make([]int, 0, len(s)+1)
	bounds = append(bounds, 0)
	for i := range s {
		if i > 0 {
			bounds = append(bounds, i)
		}
	}
	bounds = append(bounds, len(s))
	lo, hi := 0, len(bounds)-1
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if commandJSONStringLength(s[:bounds[mid]]) <= budget {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	n := bounds[lo]
	return s[:n], n < len(s)
}

func commandJSONStringLength(s string) int {
	raw, err := json.Marshal(s)
	if err != nil || len(raw) < 2 {
		return 0
	}
	return len(raw) - 2
}
