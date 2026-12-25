package guest

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
	"vmtunnel/internal/api"
)

const (
	commandOutputReadSize = 4 << 10
	commandDrainGrace     = 500 * time.Millisecond
)

var isDBCSLeadByteEx = windows.NewLazySystemDLL("kernel32.dll").NewProc("IsDBCSLeadByteEx")

type windowsCommandProcess struct {
	process windows.Handle
	job     windows.Handle
	jobOK   bool
	stdin   *os.File
	stdout  *os.File
	stderr  *os.File
	done    chan commandExit

	mu          sync.Mutex
	stdinClosed bool
	jobClosed   bool
}

type commandExit struct {
	code int
	err  error
}

func (Windows) startCommand(req commandStartRequest) (commandProcess, commandIdentity, error) {
	if err := validateSessionCommand(req.Command, req.Workdir); err != nil {
		return nil, commandIdentity{}, err
	}
	var (
		token       windows.Token
		identity    commandIdentity
		env         *uint16
		defaultWork string
		err         error
	)
	switch req.Privilege {
	case commandPrivilegeSystem:
		if !hasAdminToken() {
			return nil, commandIdentity{}, errors.New("exec_command requires vmguest to run elevated or as SYSTEM; use vm-exec for UAC elevation or exec_command_standard for a non-elevated session")
		}
		current := windows.GetCurrentProcessToken()
		base, identityErr := tokenIdentity(current)
		if identityErr != nil {
			return nil, commandIdentity{}, fmt.Errorf("inspect current token: %w", identityErr)
		}
		identity = commandIdentity{
			Privilege:   string(commandPrivilegeSystem),
			User:        base.User,
			UserSID:     base.SID,
			Integrity:   base.Integrity,
			Elevated:    current.IsElevated(),
			TokenSource: "current_process",
		}
		exe, exeErr := os.Executable()
		if exeErr != nil {
			return nil, commandIdentity{}, exeErr
		}
		defaultWork = filepath.Dir(exe)
	case commandPrivilegeStandard:
		var direct bool
		token, identity, direct, err = acquireStandardSessionToken()
		if err != nil {
			return nil, commandIdentity{}, err
		}
		if token != 0 {
			defer token.Close()
			for _, privilege := range []string{"SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege"} {
				_ = enableLimitedPrivilege(privilege)
			}
		}
		envToken := token
		if direct {
			envToken = windows.GetCurrentProcessToken()
		}
		env, err = createLimitedEnvironment(envToken)
		if err != nil {
			return nil, commandIdentity{}, err
		}
		defer windows.DestroyEnvironmentBlock(env)
		defaultWork = limitedWorkingDirectory(envToken)
	default:
		return nil, commandIdentity{}, errors.New("invalid command privilege")
	}

	workdir, err := resolveCommandWorkdir(req.Workdir, defaultWork)
	if err != nil {
		return nil, commandIdentity{}, err
	}
	stdinParent, stdinChild, err := createCommandPipe(true)
	if err != nil {
		return nil, commandIdentity{}, fmt.Errorf("create stdin pipe: %w", err)
	}
	stdoutParent, stdoutChild, err := createCommandPipe(false)
	if err != nil {
		closeWindowsHandles(stdinParent, stdinChild)
		return nil, commandIdentity{}, fmt.Errorf("create stdout pipe: %w", err)
	}
	stderrParent, stderrChild, err := createCommandPipe(false)
	if err != nil {
		closeWindowsHandles(stdinParent, stdinChild, stdoutParent, stdoutChild)
		return nil, commandIdentity{}, fmt.Errorf("create stderr pipe: %w", err)
	}
	handles := []windows.Handle{stdinParent, stdinChild, stdoutParent, stdoutChild, stderrParent, stderrChild}
	keepHandles := false
	defer func() {
		if !keepHandles {
			closeWindowsHandles(handles...)
		}
	}()

	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, commandIdentity{}, err
	}
	cmdPath := filepath.Join(systemDir, "cmd.exe")
	app, err := windows.UTF16PtrFromString(cmdPath)
	if err != nil {
		return nil, commandIdentity{}, err
	}
	commandLine := `"` + cmdPath + `" /D /S /C "` + req.Command + `"`
	cmd, err := windows.UTF16PtrFromString(commandLine)
	if err != nil {
		return nil, commandIdentity{}, err
	}
	dir, err := windows.UTF16PtrFromString(workdir)
	if err != nil {
		return nil, commandIdentity{}, err
	}
	desktop, err := windows.UTF16PtrFromString(`winsta0\default`)
	if err != nil {
		return nil, commandIdentity{}, err
	}
	startup := windows.StartupInfo{
		Cb:         uint32(unsafe.Sizeof(windows.StartupInfo{})),
		Desktop:    desktop,
		Flags:      windows.STARTF_USESTDHANDLES | windows.STARTF_USESHOWWINDOW,
		ShowWindow: windows.SW_HIDE,
		StdInput:   stdinChild,
		StdOutput:  stdoutChild,
		StdErr:     stderrChild,
	}
	flags := uint32(windows.CREATE_NO_WINDOW | windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_SUSPENDED)
	var info windows.ProcessInformation
	if token != 0 {
		err = windows.CreateProcessAsUser(token, app, cmd, nil, nil, true, flags, env, dir, &startup, &info)
	} else {
		err = windows.CreateProcess(app, cmd, nil, nil, true, flags, env, dir, &startup, &info)
	}
	runtime.KeepAlive(app)
	runtime.KeepAlive(cmd)
	runtime.KeepAlive(dir)
	runtime.KeepAlive(desktop)
	runtime.KeepAlive(startup)
	runtime.KeepAlive(env)
	if err != nil {
		return nil, commandIdentity{}, fmt.Errorf("create command process: %w", err)
	}
	closeWindowsHandles(stdinChild, stdoutChild, stderrChild)
	handles[1], handles[3], handles[5] = 0, 0, 0

	job, jobOK := newKillOnCloseJob()
	if jobOK && !attachProcessToJob(job, int(info.ProcessId)) {
		_ = windows.CloseHandle(job)
		job, jobOK = 0, false
	}
	if _, err := windows.ResumeThread(info.Thread); err != nil {
		_ = windows.CloseHandle(info.Thread)
		_ = windows.TerminateProcess(info.Process, 1)
		_ = windows.CloseHandle(info.Process)
		if jobOK {
			_ = windows.TerminateJobObject(job, 1)
			_ = windows.CloseHandle(job)
		}
		return nil, commandIdentity{}, fmt.Errorf("resume command process: %w", err)
	}
	_ = windows.CloseHandle(info.Thread)

	stdinFile := os.NewFile(uintptr(stdinParent), "vmtunnel-stdin")
	if stdinFile != nil {
		handles[0] = 0
	}
	stdoutFile := os.NewFile(uintptr(stdoutParent), "vmtunnel-stdout")
	if stdoutFile != nil {
		handles[2] = 0
	}
	stderrFile := os.NewFile(uintptr(stderrParent), "vmtunnel-stderr")
	if stderrFile != nil {
		handles[4] = 0
	}
	if stdinFile == nil || stdoutFile == nil || stderrFile == nil {
		if stdinFile != nil {
			_ = stdinFile.Close()
		}
		if stdoutFile != nil {
			_ = stdoutFile.Close()
		}
		if stderrFile != nil {
			_ = stderrFile.Close()
		}
		_ = windows.TerminateProcess(info.Process, 1)
		_ = windows.CloseHandle(info.Process)
		if jobOK {
			_ = windows.TerminateJobObject(job, 1)
			_ = windows.CloseHandle(job)
		}
		return nil, commandIdentity{}, errors.New("create command pipe files")
	}
	keepHandles = true

	proc := &windowsCommandProcess{
		process: info.Process,
		job:     job,
		jobOK:   jobOK,
		stdin:   stdinFile,
		stdout:  stdoutFile,
		stderr:  stderrFile,
		done:    make(chan commandExit, 1),
	}
	emit := req.OnOutput
	if emit == nil {
		emit = func(string) {}
	}
	stdoutDone := make(chan struct{})
	stderrDone := make(chan struct{})
	go readCommandOutput(stdoutFile, stdoutDone, emit)
	go readCommandOutput(stderrFile, stderrDone, emit)
	go proc.monitor(info.Process, stdoutDone, stderrDone)
	return proc, identity, nil
}

func acquireStandardSessionToken() (windows.Token, commandIdentity, bool, error) {
	token, base, direct, err := acquireLimitedToken()
	if err != nil {
		return 0, commandIdentity{}, false, err
	}
	identity := commandIdentity{
		Privilege:   string(commandPrivilegeStandard),
		User:        base.User,
		UserSID:     base.SID,
		Integrity:   base.Integrity,
		Elevated:    false,
		TokenSource: base.Source,
	}
	return token, identity, direct, nil
}

func validateSessionCommand(command, workdir string) error {
	if command == "" || strings.TrimSpace(command) == "" {
		return errors.New("cmd must not be empty")
	}
	if len(command) > api.CommandLimit {
		return fmt.Errorf("cmd exceeds %d UTF-8 bytes", api.CommandLimit)
	}
	if !utf8.ValidString(command) || strings.ContainsRune(command, 0) {
		return errors.New("invalid cmd")
	}
	if strings.ContainsAny(command, "\r\n") {
		return errors.New("cmd must be one line")
	}
	if len(workdir) > 1024 {
		return errors.New("workdir exceeds 1024 UTF-8 bytes")
	}
	if !utf8.ValidString(workdir) || strings.ContainsRune(workdir, 0) {
		return errors.New("invalid workdir")
	}
	for _, r := range workdir {
		if r < 0x20 || r == 0x7f {
			return errors.New("workdir contains control characters")
		}
	}
	return nil
}

func resolveCommandWorkdir(requested, fallback string) (string, error) {
	workdir := requested
	if workdir == "" {
		workdir = fallback
	}
	if strings.HasPrefix(workdir, `\\`) || strings.HasPrefix(workdir, `//`) {
		return "", errors.New("network or device workdir is not supported")
	}
	if !filepath.IsAbs(workdir) {
		workdir = filepath.Join(fallback, workdir)
	}
	workdir = filepath.Clean(workdir)
	if !filepath.IsAbs(workdir) {
		return "", errors.New("workdir must resolve to an absolute path")
	}
	info, err := os.Stat(workdir)
	if err != nil {
		return "", fmt.Errorf("workdir %q: %w", workdir, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("workdir %q is not a directory", workdir)
	}
	return workdir, nil
}

func createCommandPipe(childReads bool) (parent, child windows.Handle, err error) {
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	var readHandle, writeHandle windows.Handle
	if err := windows.CreatePipe(&readHandle, &writeHandle, &sa, 0); err != nil {
		return 0, 0, err
	}
	if childReads {
		parent, child = writeHandle, readHandle
	} else {
		parent, child = readHandle, writeHandle
	}
	if err := windows.SetHandleInformation(parent, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
		_ = windows.CloseHandle(readHandle)
		_ = windows.CloseHandle(writeHandle)
		return 0, 0, err
	}
	return parent, child, nil
}

func closeWindowsHandles(handles ...windows.Handle) {
	for _, handle := range handles {
		if handle != 0 {
			_ = windows.CloseHandle(handle)
		}
	}
}

func readCommandOutput(file *os.File, done chan<- struct{}, emit func(string)) {
	defer close(done)
	defer file.Close()
	decoder := commandOutputDecoder{}
	buf := make([]byte, commandOutputReadSize)
	for {
		n, err := file.Read(buf)
		if n > 0 {
			if text := decoder.Write(buf[:n]); text != "" {
				emit(text)
			}
		}
		if err != nil {
			break
		}
	}
	if text := decoder.Flush(); text != "" {
		emit(text)
	}
}

func (p *windowsCommandProcess) monitor(process windows.Handle, stdoutDone, stderrDone <-chan struct{}) {
	_, waitErr := windows.WaitForSingleObject(process, windows.INFINITE)
	code := -1
	if waitErr == nil {
		var raw uint32
		waitErr = windows.GetExitCodeProcess(process, &raw)
		if waitErr == nil {
			code = int(raw)
		}
	}
	p.terminateTree()
	drainCommandReaders(stdoutDone, stderrDone, p.stdout, p.stderr)
	p.mu.Lock()
	p.process = 0
	p.mu.Unlock()
	_ = windows.CloseHandle(process)
	_ = p.CloseStdin()
	p.done <- commandExit{code: code, err: waitErr}
	close(p.done)
}

func drainCommandReaders(stdoutDone, stderrDone <-chan struct{}, stdout, stderr *os.File) {
	timer := time.NewTimer(commandDrainGrace)
	defer timer.Stop()
	outCh, errCh := stdoutDone, stderrDone
	for outCh != nil || errCh != nil {
		select {
		case <-outCh:
			outCh = nil
		case <-errCh:
			errCh = nil
		case <-timer.C:
			_ = stdout.Close()
			_ = stderr.Close()
			for outCh != nil || errCh != nil {
				select {
				case <-outCh:
					outCh = nil
				case <-errCh:
					errCh = nil
				}
			}
			return
		}
	}
}

func (p *windowsCommandProcess) WriteStdin(data []byte) error {
	p.mu.Lock()
	file := p.stdin
	closed := p.stdinClosed || file == nil
	p.mu.Unlock()
	if closed {
		return io.ErrClosedPipe
	}
	n, err := file.Write(data)
	if errors.Is(err, windows.ERROR_NO_DATA) || errors.Is(err, windows.ERROR_BROKEN_PIPE) {
		return io.ErrClosedPipe
	}
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

func (p *windowsCommandProcess) CloseStdin() error {
	p.mu.Lock()
	if p.stdinClosed || p.stdin == nil {
		p.stdinClosed = true
		p.mu.Unlock()
		return nil
	}
	p.stdinClosed = true
	file := p.stdin
	p.mu.Unlock()
	return file.Close()
}

func (p *windowsCommandProcess) Wait() (int, error) {
	exit := <-p.done
	return exit.code, exit.err
}

func (p *windowsCommandProcess) Terminate() error {
	p.mu.Lock()
	job, jobOK, process := p.job, p.jobOK, p.process
	defer p.mu.Unlock()
	if jobOK && job != 0 {
		return windows.TerminateJobObject(job, 1)
	}
	if process != 0 {
		return windows.TerminateProcess(process, 1)
	}
	return nil
}

func (p *windowsCommandProcess) terminateTree() {
	p.mu.Lock()
	job, jobOK := p.job, p.jobOK
	defer p.mu.Unlock()
	if jobOK && job != 0 {
		_ = windows.TerminateJobObject(job, 1)
	}
}

func (p *windowsCommandProcess) Close() {
	_ = p.CloseStdin()
	p.mu.Lock()
	job := p.job
	if p.jobClosed {
		job = 0
	} else {
		p.jobClosed = true
		p.job = 0
	}
	stdout, stderr := p.stdout, p.stderr
	p.mu.Unlock()
	if job != 0 {
		_ = windows.CloseHandle(job)
	}
	if stdout != nil {
		_ = stdout.Close()
	}
	if stderr != nil {
		_ = stderr.Close()
	}
}

type commandOutputDecoder struct {
	mode    uint8
	pending []byte
}

const (
	decoderDetect uint8 = iota
	decoderUTF8
	decoderOEM
)

func (d *commandOutputDecoder) Write(chunk []byte) string {
	d.pending = append(d.pending, chunk...)
	return d.decode(false)
}

func (d *commandOutputDecoder) Flush() string {
	return d.decode(true)
}

func (d *commandOutputDecoder) decode(final bool) string {
	if len(d.pending) == 0 {
		return ""
	}
	if d.mode == decoderOEM {
		return d.decodeOEM(final)
	}
	n, incomplete, valid := validUTF8Prefix(d.pending)
	if valid && incomplete && !final {
		text := sanitizeDecodedCommandOutput(string(d.pending[:n]))
		d.pending = append(d.pending[:0], d.pending[n:]...)
		if n > 0 {
			d.mode = decoderUTF8
		}
		return text
	}
	if valid && !incomplete {
		text := sanitizeDecodedCommandOutput(string(d.pending))
		d.pending = d.pending[:0]
		if n > 0 {
			d.mode = decoderUTF8
		}
		return text
	}
	if final && valid && incomplete {
		text := sanitizeDecodedCommandOutput(string(d.pending[:n]))
		d.pending = d.pending[:0]
		return text
	}
	d.mode = decoderOEM
	return d.decodeOEM(final)
}

func (d *commandOutputDecoder) decodeOEM(final bool) string {
	data := d.pending
	readyLen := len(data)
	if !final {
		readyLen = oemDBCSCompletePrefix(data)
	}
	ready := data[:readyLen]
	text := ""
	if len(ready) > 0 {
		text = sanitizeDecodedCommandOutput(decodeOEM(ready))
	}
	if readyLen < len(data) {
		tail := data[readyLen]
		d.pending = append(d.pending[:0], tail)
	} else {
		d.pending = d.pending[:0]
	}
	return text
}

func oemDBCSLeadByte(value byte) bool {
	codePage, _, _ := getOEMCP.Call()
	if codePage == 0 {
		return false
	}
	return dbcsLeadByte(codePage, value)
}

func oemDBCSCompletePrefix(data []byte) int {
	codePage, _, _ := getOEMCP.Call()
	if codePage == 0 {
		return len(data)
	}
	for i := 0; i < len(data); {
		if !dbcsLeadByte(codePage, data[i]) {
			i++
			continue
		}
		if i+1 >= len(data) {
			return i
		}
		i += 2
	}
	return len(data)
}

func dbcsLeadByte(codePage uintptr, value byte) bool {
	ok, _, _ := isDBCSLeadByteEx.Call(codePage, uintptr(value))
	return ok != 0
}

func validUTF8Prefix(data []byte) (int, bool, bool) {
	for i := 0; i < len(data); {
		if data[i] < 0x80 {
			i++
			continue
		}
		if !utf8.FullRune(data[i:]) {
			if incompleteUTF8(data[i:]) {
				return i, true, true
			}
			return i, false, false
		}
		r, size := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && size == 1 {
			return i, false, false
		}
		i += size
	}
	return len(data), false, true
}

func incompleteUTF8(data []byte) bool {
	if len(data) == 0 || len(data) >= 4 {
		return false
	}
	first := data[0]
	need := 0
	switch {
	case first >= 0xC2 && first <= 0xDF:
		need = 2
	case first >= 0xE0 && first <= 0xEF:
		need = 3
	case first >= 0xF0 && first <= 0xF4:
		need = 4
	default:
		return false
	}
	if len(data) >= need {
		return false
	}
	for _, b := range data[1:] {
		if b < 0x80 || b > 0xBF {
			return false
		}
	}
	return true
}

func sanitizeDecodedCommandOutput(text string) string {
	text = strings.ToValidUTF8(text, "�")
	var out strings.Builder
	out.Grow(len(text))
	for _, r := range text {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			out.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			out.WriteByte(' ')
		default:
			out.WriteRune(r)
		}
	}
	return out.String()
}
