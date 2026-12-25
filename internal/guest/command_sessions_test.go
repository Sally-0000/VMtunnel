package guest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"vmtunnel/internal/api"
)

type fakeCommandLauncher struct {
	Inspector
	mu       sync.Mutex
	requests []commandStartRequest
	proc     *fakeCommandProcess
	identity commandIdentity
	err      error
}

func (f *fakeCommandLauncher) startCommand(req commandStartRequest) (commandProcess, commandIdentity, error) {
	f.mu.Lock()
	f.requests = append(f.requests, req)
	proc, identity, err := f.proc, f.identity, f.err
	f.mu.Unlock()
	if err != nil {
		return nil, commandIdentity{}, err
	}
	if req.OnOutput != nil && proc.writeText != "" {
		req.OnOutput(proc.writeText)
	}
	return proc, identity, nil
}

func (f *fakeCommandLauncher) lastRequest() commandStartRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests[len(f.requests)-1]
}

type fakeCommandProcess struct {
	mu           sync.Mutex
	input        bytes.Buffer
	writeText    string
	onWrite      func([]byte)
	exit         chan int
	finishOnce   sync.Once
	closeOnce    sync.Once
	terminateHit bool
}

func newFakeCommandProcess() *fakeCommandProcess {
	return &fakeCommandProcess{exit: make(chan int, 1)}
}

func (p *fakeCommandProcess) WriteStdin(data []byte) error {
	p.mu.Lock()
	_, _ = p.input.Write(data)
	callback := p.onWrite
	p.mu.Unlock()
	if callback != nil {
		callback(data)
	}
	return nil
}

func (p *fakeCommandProcess) CloseStdin() error { return nil }

func (p *fakeCommandProcess) Wait() (int, error) { return <-p.exit, nil }

func (p *fakeCommandProcess) Terminate() error {
	p.mu.Lock()
	p.terminateHit = true
	p.mu.Unlock()
	p.finish(-1)
	return nil
}

func (p *fakeCommandProcess) Close() { p.closeOnce.Do(func() {}) }

func (p *fakeCommandProcess) finish(code int) {
	p.finishOnce.Do(func() { p.exit <- code })
}

func fakeIdentity(privilege commandPrivilege) commandIdentity {
	if privilege == commandPrivilegeSystem {
		return commandIdentity{Privilege: "system", User: `NT AUTHORITY\SYSTEM`, UserSID: "S-1-5-18", Integrity: "system", Elevated: true, TokenSource: "current_process"}
	}
	return commandIdentity{Privilege: "standard", User: `HOST\user`, UserSID: "S-1-5-21-1", Integrity: "medium", Elevated: false, TokenSource: "linked_limited_token"}
}

func commandCall(t *testing.T, agent *Agent, tool string, args api.Object) (api.Object, string) {
	t.Helper()
	raw, err := json.Marshal(api.Request{Name: tool, Args: args})
	if err != nil {
		t.Fatal(err)
	}
	var reply api.Response
	if err := json.Unmarshal(agent.Handle(raw), &reply); err != nil {
		t.Fatal(err)
	}
	if reply.Error != "" {
		return nil, reply.Error
	}
	var data api.Object
	if err := json.Unmarshal(reply.Data, &data); err != nil {
		t.Fatal(err)
	}
	return data, ""
}

func TestCommandSessionYieldContinueAndStdin(t *testing.T) {
	proc := newFakeCommandProcess()
	proc.writeText = "hello\n"
	launcher := &fakeCommandLauncher{proc: proc, identity: fakeIdentity(commandPrivilegeSystem)}
	agent := &Agent{OS: launcher}
	t.Cleanup(func() { proc.finish(0) })

	first, problem := commandCall(t, agent, "exec_command", api.Object{"cmd": "demo", "yield_time_ms": json.Number("10"), "max_output_tokens": json.Number("100")})
	if problem != "" {
		t.Fatal(problem)
	}
	sessionID, _ := first["session_id"].(string)
	if sessionID == "" || first["running"] != true || first["output"] != "hello\n" || first["exit_code"] != nil || first["next_offset"] != 6.0 || first["truncated"] != false {
		t.Fatalf("unexpected first reply: %v", first)
	}
	if first["privilege"] != "system" || first["elevated"] != true || first["user"] != `NT AUTHORITY\SYSTEM` {
		t.Fatalf("missing identity: %v", first)
	}
	if req := launcher.lastRequest(); req.Privilege != commandPrivilegeSystem || req.Command != "demo" {
		t.Fatalf("unexpected launch: %+v", req)
	}

	proc.onWrite = func([]byte) {
		launcher.lastRequest().OnOutput("pong\n")
		proc.finish(7)
	}
	second, problem := commandCall(t, agent, "write_stdin", api.Object{"session_id": sessionID, "chars": "ping\n", "yield_time_ms": json.Number("20")})
	if problem != "" {
		t.Fatal(problem)
	}
	if second["output"] != "pong\n" || second["running"] != false || second["exit_code"] != 7.0 || second["next_offset"] != 11.0 || second["session_id"] != nil {
		t.Fatalf("unexpected second reply: %v", second)
	}
	proc.mu.Lock()
	input := proc.input.String()
	proc.mu.Unlock()
	if input != "ping\n" {
		t.Fatalf("stdin = %q", input)
	}
	if _, problem := commandCall(t, agent, "write_stdin", api.Object{"session_id": sessionID, "yield_time_ms": json.Number("1")}); !strings.Contains(problem, "unknown command session") {
		t.Fatalf("expected unknown session, got %q", problem)
	}
}

func TestCommandSessionDrainsTruncatedOutput(t *testing.T) {
	proc := newFakeCommandProcess()
	proc.writeText = "abcdefghij"
	launcher := &fakeCommandLauncher{proc: proc, identity: fakeIdentity(commandPrivilegeStandard)}
	agent := &Agent{OS: launcher}
	proc.finish(5)

	first, problem := commandCall(t, agent, "exec_command_standard", api.Object{"cmd": "demo", "yield_time_ms": json.Number("20"), "max_output_tokens": json.Number("1")})
	if problem != "" {
		t.Fatal(problem)
	}
	sessionID, _ := first["session_id"].(string)
	if first["output"] != "abcd" || first["running"] != false || first["exit_code"] != 5.0 || first["truncated"] != true || first["next_offset"] != 4.0 || sessionID == "" {
		t.Fatalf("unexpected first reply: %v", first)
	}
	if first["privilege"] != "standard" || first["elevated"] != false {
		t.Fatalf("unexpected identity: %v", first)
	}
	second, problem := commandCall(t, agent, "write_stdin", api.Object{"session_id": sessionID, "yield_time_ms": json.Number("1"), "max_output_tokens": json.Number("1")})
	if problem != "" {
		t.Fatal(problem)
	}
	if second["output"] != "efgh" || second["session_id"] != sessionID || second["truncated"] != true || second["next_offset"] != 8.0 {
		t.Fatalf("unexpected second reply: %v", second)
	}
	third, problem := commandCall(t, agent, "write_stdin", api.Object{"session_id": sessionID, "yield_time_ms": json.Number("1"), "max_output_tokens": json.Number("1")})
	if problem != "" {
		t.Fatal(problem)
	}
	if third["output"] != "ij" || third["session_id"] != nil || third["exit_code"] != 5.0 || third["next_offset"] != 10.0 {
		t.Fatalf("unexpected third reply: %v", third)
	}
}

func TestCommandSessionUTF8Boundary(t *testing.T) {
	proc := newFakeCommandProcess()
	proc.writeText = "中文ab"
	launcher := &fakeCommandLauncher{proc: proc, identity: fakeIdentity(commandPrivilegeSystem)}
	agent := &Agent{OS: launcher}
	proc.finish(0)

	first, problem := commandCall(t, agent, "exec_command", api.Object{"cmd": "demo", "yield_time_ms": json.Number("10"), "max_output_tokens": json.Number("1")})
	if problem != "" {
		t.Fatal(problem)
	}
	if first["output"] != "中" || first["next_offset"] != 3.0 || first["session_id"] == nil || first["truncated"] != true {
		t.Fatalf("unexpected utf-8 boundary reply: %v", first)
	}
}

func TestCommandSessionJSONBudgetDoesNotLoseBytes(t *testing.T) {
	session := &commandSession{id: "0123456789abcdef0123456789abcdef", notify: make(chan struct{}), output: bytes.Repeat([]byte(`"`), 50000)}
	raw, keep, err := session.result(api.MaxCommandOutputTokens, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !keep || len(raw) > commandResultLimit {
		t.Fatalf("keep=%v len=%d", keep, len(raw))
	}
	var result api.Object
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	output := result["output"].(string)
	if output == "" || len(output) >= 50000 || result["truncated"] != true || result["next_offset"] != float64(len(output)) {
		t.Fatalf("unexpected budget reply len=%d output=%d next=%v", len(raw), len(output), result["next_offset"])
	}
	if len(session.output) != 50000-len(output) {
		t.Fatalf("remaining output = %d", len(session.output))
	}
}

func TestCommandSessionLimitRejectsRunningSessions(t *testing.T) {
	manager := newCommandManager(nil)
	for i := 0; i < commandSessionLimit; i++ {
		id := fmt.Sprintf("%032x", i+1)
		manager.sessions[id] = &commandSession{id: id, notify: make(chan struct{})}
	}
	_, err := manager.start(commandStartRequest{Command: "demo", Privilege: commandPrivilegeSystem}, 1, 100)
	if err == nil || !strings.Contains(err.Error(), "too many running command sessions") {
		t.Fatalf("unexpected session limit error: %v", err)
	}
}

func TestCommandSessionBufferDropMarksTruncated(t *testing.T) {
	session := &commandSession{notify: make(chan struct{}), output: bytes.Repeat([]byte("a"), commandOutputLimit-2)}
	session.appendOutput("bcd")
	if len(session.output) != commandOutputLimit || !session.everDropped {
		t.Fatalf("buffer len=%d dropped=%v", len(session.output), session.everDropped)
	}
	session.output = []byte("ok")
	raw, keep, err := session.result(100, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !keep {
		t.Fatal("running session was removed")
	}
	var result api.Object
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if result["truncated"] != true || result["output"] != "ok" {
		t.Fatalf("unexpected result: %v", result)
	}
}

func TestGuestSessionWatchdog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		proc := newFakeCommandProcess()
		launcher := &fakeCommandLauncher{proc: proc}
		m := newCommandManager(launcher)
		raw, err := m.start(commandStartRequest{}, 1, 100)
		if err != nil {
			t.Fatal(err)
		}
		var result api.Object
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		id := result["session_id"].(string)
		time.Sleep(commandIdleTimeout * 3 / 4)
		if _, err = m.write(id, "", 1, 100); err != nil {
			t.Fatal(err)
		}
		time.Sleep(commandIdleTimeout / 2)
		synctest.Wait()
		if testTerminated(proc) {
			t.Fatal("renewed session expired early")
		}
		launcher.lastRequest().OnOutput("still producing output")
		time.Sleep(commandIdleTimeout / 2)
		synctest.Wait()
		if !testTerminated(proc) || testSessionCount(m) != 0 {
			t.Fatal("idle process was not reaped")
		}
	})
}

func TestFinishedSessionExpiresWithoutRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		proc := newFakeCommandProcess()
		proc.writeText = strings.Repeat("x", 1000)
		proc.finish(0)
		m := newCommandManager(&fakeCommandLauncher{proc: proc})
		if _, err := m.start(commandStartRequest{}, 1, 1); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		time.Sleep(commandIdleTimeout + time.Second)
		synctest.Wait()
		if testSessionCount(m) != 1 {
			t.Fatal("unread output discarded early")
		}
		time.Sleep(commandSessionRetention)
		synctest.Wait()
		if testSessionCount(m) != 0 || testTerminated(proc) {
			t.Fatal("finished session cleanup failed")
		}
	})
}

func testSessionCount(m *commandManager) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}
func testTerminated(p *fakeCommandProcess) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.terminateHit
}
