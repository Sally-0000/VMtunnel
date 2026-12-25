package guest

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
	"vmtunnel/internal/api"
)

const (
	adminCaptureLimit        = 64 << 10
	adminResultLimit         = 80 << 10
	adminReplyLimit          = adminResultLimit + 128
	adminRequestLimit        = 32 << 10
	adminPipeBufferLimit     = adminReplyLimit + (4 << 10)
	adminHelperGraceSeconds  = 10
	adminPostKillWaitSeconds = 5
	adminPipeMaxWaitMS       = 0xFFFFFFFE
	adminPipePrefix          = `\\.\pipe\VMtunnel-exec-`
)

const (
	seeMaskNoCloseProcess = 0x00000040
	seeMaskFlagNoUI       = 0x00000400
)

var adminNonce = regexp.MustCompile(`^[0-9a-f]{32}$`)
var getOEMCP = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetOEMCP")
var shellExecuteExW = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")
var errAdminPipeTimeout = errors.New("administrator command pipe timed out")

type adminRequest struct {
	Command        string `json:"command"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

type adminResult struct {
	ExitCode        int    `json:"exit_code"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	StdoutTruncated bool   `json:"stdout_truncated"`
	StderrTruncated bool   `json:"stderr_truncated"`
	TimedOut        bool   `json:"timed_out"`
	DurationMS      int64  `json:"duration_ms"`
}

type shellExecuteInfo struct {
	Size          uint32
	Mask          uint32
	Window        windows.Handle
	Verb          *uint16
	File          *uint16
	Parameters    *uint16
	Directory     *uint16
	Show          int32
	_             uint32
	Instance      windows.Handle
	IDList        uintptr
	Class         *uint16
	KeyClass      windows.Handle
	HotKey        uint32
	_             uint32
	IconOrMonitor windows.Handle
	Process       windows.Handle
}

func (w Windows) AdminCommand(command string, timeoutSeconds int) (json.RawMessage, error) {
	if timeoutSeconds == 0 {
		timeoutSeconds = api.DefaultCommandTimeoutSeconds
	}
	req := adminRequest{Command: command, TimeoutSeconds: timeoutSeconds}
	if err := validateAdminRequest(req); err != nil {
		return nil, err
	}
	nonce, err := newAdminNonce()
	if err != nil {
		return nil, err
	}
	rawReq, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return runAdminPipes(nonce, rawReq, time.Duration(timeoutSeconds+adminHelperGraceSeconds)*time.Second,
		func() (adminHelperProcess, error) { return startElevatedHelper(exe, nonce) })
}

type adminHelperProcess interface {
	wait(time.Duration) (int, error)
	kill() error
	close()
}

type directAdminProcess struct {
	cmd     *exec.Cmd
	done    chan struct{}
	waitErr error
}

func (p *directAdminProcess) wait(timeout time.Duration) (int, error) {
	if timeout <= 0 {
		return -1, errors.New("administrator command helper timed out")
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-p.done:
		code := -1
		if p.cmd.ProcessState != nil {
			code = p.cmd.ProcessState.ExitCode()
		}
		if p.waitErr != nil {
			var exitErr *exec.ExitError
			if !errors.As(p.waitErr, &exitErr) {
				return code, p.waitErr
			}
		}
		return code, nil
	case <-timer.C:
		return -1, errors.New("administrator command helper timed out")
	}
}

func (p *directAdminProcess) kill() error {
	if p.cmd.Process == nil {
		return nil
	}
	err := p.cmd.Process.Kill()
	if errors.Is(err, os.ErrProcessDone) {
		return nil
	}
	return err
}

func (p *directAdminProcess) close() {}

type handleAdminProcess struct{ handle windows.Handle }

func (p *handleAdminProcess) wait(timeout time.Duration) (int, error) {
	ms, err := deadlineMillis(time.Now().Add(timeout))
	if err != nil {
		return -1, errors.New("administrator command helper timed out")
	}
	event, err := windows.WaitForSingleObject(p.handle, ms)
	if err != nil {
		return -1, err
	}
	if event == uint32(windows.WAIT_TIMEOUT) {
		return -1, errors.New("administrator command helper timed out")
	}
	if event != windows.WAIT_OBJECT_0 {
		return -1, fmt.Errorf("unexpected helper wait result %d", event)
	}
	var code uint32
	if err := windows.GetExitCodeProcess(p.handle, &code); err != nil {
		return -1, err
	}
	return int(code), nil
}

func (p *handleAdminProcess) kill() error { return windows.TerminateProcess(p.handle, 1) }

func (p *handleAdminProcess) close() { _ = windows.CloseHandle(p.handle) }

func runAdminPipes(nonce string, rawReq []byte, timeout time.Duration, start func() (adminHelperProcess, error)) (json.RawMessage, error) {
	pipes, err := createAdminPipes(nonce)
	if err != nil {
		return nil, err
	}
	defer pipes.close()
	proc, err := start()
	if err != nil {
		return nil, err
	}
	if proc != nil {
		defer proc.close()
	}
	deadline := time.Now().Add(timeout)
	terminate := func() {
		if proc == nil {
			return
		}
		_ = proc.kill()
		_, _ = proc.wait(adminPostKillWaitSeconds * time.Second)
	}
	if err := connectPipeServer(pipes.request, deadline); err != nil {
		terminate()
		return nil, fmt.Errorf("connect administrator command request pipe: %w", err)
	}
	if err := writePipeFrame(pipes.request, rawReq, deadline); err != nil {
		terminate()
		return nil, fmt.Errorf("write administrator command request: %w", err)
	}
	if err := connectPipeServer(pipes.response, deadline); err != nil {
		terminate()
		return nil, fmt.Errorf("connect administrator command response pipe: %w", err)
	}
	pipes.closeRequest()
	rawReply, err := readPipeFrame(pipes.response, adminReplyLimit, deadline)
	if err != nil {
		terminate()
		return nil, fmt.Errorf("read administrator command response: %w", err)
	}
	pipes.closeResponse()
	code := 0
	if proc != nil {
		code, err = proc.wait(adminPostKillWaitSeconds * time.Second)
		if err != nil {
			terminate()
			return nil, err
		}
	}
	var reply api.Response
	if err := api.Decode(rawReply, &reply); err != nil {
		return nil, errors.New("invalid administrator command response")
	}
	if reply.Error != "" {
		return nil, errors.New("administrator command: " + reply.Error)
	}
	if len(reply.Data) == 0 {
		return nil, errors.New("administrator command returned no data")
	}
	if code != 0 {
		return nil, fmt.Errorf("administrator command helper exited with code %d", code)
	}
	return reply.Data, nil
}

// RunElevated is the entry point used by vmguest.exe -elevated-run. The parent
// launches this helper directly when already running as SYSTEM or an elevated
// administrator (otherwise through UAC). Request and response travel over two
// independent unidirectional named pipes, never a duplex pipe or temp files.
func RunElevated(nonce string) error {
	if !adminNonce.MatchString(nonce) {
		return errors.New("invalid elevated run id")
	}
	if !hasAdminToken() {
		return errors.New("elevated command helper is not running as administrator")
	}
	return runElevatedPipes(nonce)
}

func runElevatedPipes(nonce string) error {
	if !adminNonce.MatchString(nonce) {
		return errors.New("invalid elevated run id")
	}
	readDeadline := time.Now().Add(2 * time.Minute)
	request, err := openAdminPipeClient(adminRequestPipeName(nonce), windows.GENERIC_READ, readDeadline)
	if err != nil {
		return fmt.Errorf("open elevated request pipe: %w", err)
	}
	rawReq, readErr := readPipeFrame(request, adminRequestLimit, readDeadline)
	_ = windows.CloseHandle(request)
	if readErr != nil {
		return fmt.Errorf("read elevated request: %w", readErr)
	}
	response, err := openAdminPipeClient(adminResponsePipeName(nonce), windows.GENERIC_WRITE, readDeadline)
	if err != nil {
		return fmt.Errorf("open elevated response pipe: %w", err)
	}
	defer windows.CloseHandle(response)

	var reply api.Response
	var req adminRequest
	if err := api.Decode(rawReq, &req); err != nil {
		reply.Error = "invalid elevated request: " + err.Error()
	} else if err := validateAdminRequest(req); err != nil {
		reply.Error = err.Error()
	} else {
		result, err := executeAdminCommand(req.Command, time.Duration(req.TimeoutSeconds)*time.Second)
		if err != nil {
			reply.Error = err.Error()
		} else if raw, err := fitAdminResult(result); err != nil {
			reply.Error = err.Error()
		} else {
			reply.Data = raw
		}
	}
	rawReply, err := json.Marshal(reply)
	if err != nil {
		return err
	}
	if len(rawReply) > adminReplyLimit {
		return errors.New("elevated reply exceeds frame size")
	}
	if err := writePipeFrame(response, rawReply, time.Now().Add(adminPostKillWaitSeconds*time.Second)); err != nil {
		return fmt.Errorf("write elevated response: %w", err)
	}
	return nil
}

func validateAdminRequest(req adminRequest) error {
	if req.Command == "" || strings.TrimSpace(req.Command) == "" {
		return errors.New("command must not be empty")
	}
	if len(req.Command) > api.CommandLimit {
		return fmt.Errorf("command exceeds %d UTF-8 bytes", api.CommandLimit)
	}
	if !utf8.ValidString(req.Command) || strings.ContainsRune(req.Command, 0) {
		return errors.New("invalid command")
	}
	if strings.ContainsAny(req.Command, "\r\n") {
		return errors.New("command must be one line")
	}
	if req.TimeoutSeconds < 1 || req.TimeoutSeconds > api.MaxCommandTimeoutSeconds {
		return errors.New("invalid command timeout")
	}
	return nil
}

func newAdminNonce() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

type adminPipes struct {
	request  windows.Handle
	response windows.Handle
}

func (p *adminPipes) closeRequest() {
	if p.request != 0 {
		_ = windows.CloseHandle(p.request)
		p.request = 0
	}
}

func (p *adminPipes) closeResponse() {
	if p.response != 0 {
		_ = windows.CloseHandle(p.response)
		p.response = 0
	}
}

func (p *adminPipes) close() {
	p.closeRequest()
	p.closeResponse()
}

func adminRequestPipeName(nonce string) string  { return adminPipePrefix + nonce + "-req" }
func adminResponsePipeName(nonce string) string { return adminPipePrefix + nonce + "-res" }

func createAdminPipes(nonce string) (*adminPipes, error) {
	requestName, err := windows.UTF16PtrFromString(adminRequestPipeName(nonce))
	if err != nil {
		return nil, err
	}
	responseName, err := windows.UTF16PtrFromString(adminResponsePipeName(nonce))
	if err != nil {
		return nil, err
	}
	mode := uint32(windows.PIPE_TYPE_BYTE | windows.PIPE_READMODE_BYTE | windows.PIPE_WAIT | windows.PIPE_REJECT_REMOTE_CLIENTS)
	flags := uint32(windows.FILE_FLAG_FIRST_PIPE_INSTANCE | windows.FILE_FLAG_OVERLAPPED)
	request, err := windows.CreateNamedPipe(requestName, windows.PIPE_ACCESS_OUTBOUND|flags, mode, 1, uint32(adminRequestLimit+(4<<10)), 0, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("create request pipe: %w", err)
	}
	response, err := windows.CreateNamedPipe(responseName, windows.PIPE_ACCESS_INBOUND|flags, mode, 1, 0, uint32(adminPipeBufferLimit), 0, nil)
	if err != nil {
		_ = windows.CloseHandle(request)
		return nil, fmt.Errorf("create response pipe: %w", err)
	}
	return &adminPipes{request: request, response: response}, nil
}

func openAdminPipeClient(name string, access uint32, deadline time.Time) (windows.Handle, error) {
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	for {
		handle, err := windows.CreateFile(path, access, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
		if err == nil {
			return handle, nil
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return 0, err
		}
		if _, timeoutErr := deadlineMillis(deadline); timeoutErr != nil {
			return 0, timeoutErr
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func deadlineMillis(deadline time.Time) (uint32, error) {
	if !time.Now().Before(deadline) {
		return 0, errAdminPipeTimeout
	}
	ms := time.Until(deadline).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	if ms > adminPipeMaxWaitMS {
		ms = adminPipeMaxWaitMS
	}
	return uint32(ms), nil
}

func pipeIOError(err error) error {
	if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_NO_DATA) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
		return io.EOF
	}
	return err
}

func waitPipeOperation(handle windows.Handle, overlapped *windows.Overlapped, event windows.Handle, deadline time.Time) (uint32, error) {
	ms, err := deadlineMillis(deadline)
	if err != nil {
		_ = windows.CancelIoEx(handle, overlapped)
		var canceled uint32
		_ = windows.GetOverlappedResult(handle, overlapped, &canceled, true)
		return 0, err
	}
	result, err := windows.WaitForSingleObject(event, ms)
	runtime.KeepAlive(overlapped)
	if err != nil {
		return 0, err
	}
	if result == uint32(windows.WAIT_TIMEOUT) {
		_ = windows.CancelIoEx(handle, overlapped)
		var canceled uint32
		_ = windows.GetOverlappedResult(handle, overlapped, &canceled, true)
		return 0, errAdminPipeTimeout
	}
	if result != windows.WAIT_OBJECT_0 {
		return 0, fmt.Errorf("unexpected pipe wait result %d", result)
	}
	var done uint32
	if err := windows.GetOverlappedResult(handle, overlapped, &done, false); err != nil {
		return 0, pipeIOError(err)
	}
	return done, nil
}

func connectPipeServer(handle windows.Handle, deadline time.Time) error {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(event)
	if err := windows.ResetEvent(event); err != nil {
		return err
	}
	overlapped := windows.Overlapped{HEvent: event}
	err = windows.ConnectNamedPipe(handle, &overlapped)
	if err == nil || errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		return nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return pipeIOError(err)
	}
	_, err = waitPipeOperation(handle, &overlapped, event, deadline)
	if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		return nil
	}
	return err
}

func readPipeChunk(handle windows.Handle, data []byte, event windows.Handle, deadline time.Time) (int, error) {
	if err := windows.ResetEvent(event); err != nil {
		return 0, err
	}
	overlapped := windows.Overlapped{HEvent: event}
	var n uint32
	err := windows.ReadFile(handle, data, &n, &overlapped)
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		n, err = waitPipeOperation(handle, &overlapped, event, deadline)
		if err != nil {
			return 0, err
		}
	} else if err != nil {
		return 0, pipeIOError(err)
	}
	return int(n), nil
}

func readPipeExact(handle windows.Handle, data []byte, event windows.Handle, deadline time.Time) error {
	filled := 0
	for filled < len(data) {
		n, err := readPipeChunk(handle, data[filled:], event, deadline)
		if n > 0 {
			filled += n
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if filled == 0 {
					return io.EOF
				}
				return io.ErrUnexpectedEOF
			}
			return err
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
	}
	return nil
}

func readPipeFrame(handle windows.Handle, limit int, deadline time.Time) ([]byte, error) {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(event)
	var header [4]byte
	if err := readPipeExact(handle, header[:], event, deadline); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > uint32(limit) {
		return nil, fmt.Errorf("pipe frame exceeds %d bytes", limit)
	}
	data := make([]byte, int(size))
	if err := readPipeExact(handle, data, event, deadline); err != nil {
		return nil, err
	}
	return data, nil
}

func writePipeAll(handle windows.Handle, data []byte, event windows.Handle, deadline time.Time) error {
	for len(data) > 0 {
		if err := windows.ResetEvent(event); err != nil {
			return err
		}
		overlapped := windows.Overlapped{HEvent: event}
		var n uint32
		err := windows.WriteFile(handle, data, &n, &overlapped)
		if errors.Is(err, windows.ERROR_IO_PENDING) {
			n, err = waitPipeOperation(handle, &overlapped, event, deadline)
			if err != nil {
				return err
			}
		} else if err != nil {
			return pipeIOError(err)
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func writePipeFrame(handle windows.Handle, data []byte, deadline time.Time) error {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(event)
	frame := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(frame, uint32(len(data)))
	copy(frame[4:], data)
	return writePipeAll(handle, frame, event, deadline)
}

func startElevatedHelper(exe, nonce string) (adminHelperProcess, error) {
	if hasAdminToken() {
		cmd := exec.Command(exe, "-elevated-run", nonce)
		cmd.Dir = filepath.Dir(exe)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		if err := cmd.Start(); err != nil {
			return nil, fmt.Errorf("start elevated helper: %w", err)
		}
		proc := &directAdminProcess{cmd: cmd, done: make(chan struct{})}
		go func() {
			proc.waitErr = cmd.Wait()
			close(proc.done)
		}()
		return proc, nil
	}
	handle, err := shellExecuteElevated(exe, "-elevated-run "+nonce, filepath.Dir(exe))
	if err != nil {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return nil, errors.New("administrator approval was cancelled or unavailable")
		}
		return nil, err
	}
	return &handleAdminProcess{handle: handle}, nil
}

func hasAdminToken() bool {
	token := windows.GetCurrentProcessToken()
	if token.IsElevated() {
		return true
	}
	user, err := token.GetTokenUser()
	if err != nil {
		return false
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return false
	}
	return user.User.Sid.Equals(system)
}

func shellExecuteElevated(exe, parameters, directory string) (windows.Handle, error) {
	return shellExecute("runas", exe, parameters, directory)
}

func shellExecute(verbName, exe, parameters, directory string) (windows.Handle, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err == nil || errors.Is(err, syscall.Errno(1)) {
		defer windows.CoUninitialize()
	}
	verb, err := windows.UTF16PtrFromString(verbName)
	if err != nil {
		return 0, err
	}
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return 0, err
	}
	params, err := windows.UTF16PtrFromString(parameters)
	if err != nil {
		return 0, err
	}
	dir, err := windows.UTF16PtrFromString(directory)
	if err != nil {
		return 0, err
	}
	info := shellExecuteInfo{
		Size:       uint32(unsafe.Sizeof(shellExecuteInfo{})),
		Mask:       seeMaskNoCloseProcess | seeMaskFlagNoUI,
		Verb:       verb,
		File:       file,
		Parameters: params,
		Directory:  dir,
		Show:       windows.SW_HIDE,
	}
	r1, _, callErr := shellExecuteExW.Call(uintptr(unsafe.Pointer(&info)))
	if r1 == 0 {
		if callErr != nil && !errors.Is(callErr, syscall.Errno(0)) {
			return 0, fmt.Errorf("ShellExecuteEx: %w", callErr)
		}
		if last := windows.GetLastError(); last != nil {
			return 0, fmt.Errorf("ShellExecuteEx: %w", last)
		}
		return 0, errors.New("ShellExecuteEx failed")
	}
	if info.Process == 0 {
		return 0, errors.New("ShellExecuteEx returned no process handle")
	}
	return info.Process, nil
}

func executeAdminCommand(command string, timeout time.Duration) (adminResult, error) {
	started := time.Now()
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		return adminResult{}, err
	}
	cmdPath := filepath.Join(systemDir, "cmd.exe")
	exe, err := os.Executable()
	if err != nil {
		return adminResult{}, err
	}
	stdout := &boundedBuffer{limit: adminCaptureLimit}
	stderr := &boundedBuffer{limit: adminCaptureLimit}
	cmd := exec.Command(cmdPath)
	cmd.Dir = filepath.Dir(exe)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine:       `"` + cmdPath + `" /D /S /C "` + command + `"`,
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	job, jobOK := newKillOnCloseJob()
	if jobOK {
		defer windows.CloseHandle(job)
	}
	if err := cmd.Start(); err != nil {
		return adminResult{}, fmt.Errorf("start cmd.exe: %w", err)
	}
	if jobOK {
		if !attachProcessToJob(job, cmd.Process.Pid) {
			_ = windows.CloseHandle(job)
			job, jobOK = 0, false
		}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timedOut := false
	var waitErr error
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case waitErr = <-done:
	case <-timer.C:
		timedOut = true
		if jobOK {
			_ = windows.TerminateJobObject(job, 1)
		}
		_ = cmd.Process.Kill()
		select {
		case waitErr = <-done:
		case <-time.After(adminPostKillWaitSeconds * time.Second):
			waitErr = errors.New("command did not exit after termination")
		}
	}
	result := adminResult{
		ExitCode:        0,
		Stdout:          commandOutputText(stdout.Bytes()),
		Stderr:          commandOutputText(stderr.Bytes()),
		StdoutTruncated: stdout.truncated,
		StderrTruncated: stderr.truncated,
		TimedOut:        timedOut,
		DurationMS:      time.Since(started).Milliseconds(),
	}
	if timedOut {
		result.ExitCode = -1
		return result, nil
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			result.ExitCode = exitErr.ExitCode()
			return result, nil
		}
		return adminResult{}, fmt.Errorf("wait for cmd.exe: %w", waitErr)
	}
	if cmd.ProcessState != nil {
		result.ExitCode = cmd.ProcessState.ExitCode()
	}
	return result, nil
}

type boundedBuffer struct {
	data      []byte
	limit     int
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	remaining := b.limit - len(b.data)
	if remaining > 0 {
		take := min(remaining, len(p))
		b.data = append(b.data, p[:take]...)
		if take < len(p) {
			b.truncated = true
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

func (b *boundedBuffer) Bytes() []byte { return b.data }

func newKillOnCloseJob() (windows.Handle, bool) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, false
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	if err != nil {
		windows.CloseHandle(job)
		return 0, false
	}
	return job, true
}

func attachProcessToJob(job windows.Handle, pid int) bool {
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(process)
	return windows.AssignProcessToJobObject(job, process) == nil
}

func commandOutputText(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	candidate := raw
	if !utf8.Valid(candidate) {
		for trim := 1; trim <= 3 && trim < len(candidate); trim++ {
			if utf8.Valid(candidate[:len(candidate)-trim]) {
				candidate = candidate[:len(candidate)-trim]
				break
			}
		}
	}
	var text string
	if utf8.Valid(candidate) {
		text = string(candidate)
	} else {
		text = decodeOEM(raw)
	}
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

func decodeOEM(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	codePage, _, _ := getOEMCP.Call()
	if codePage == 0 {
		codePage = 1
	}
	n, err := windows.MultiByteToWideChar(uint32(codePage), 0, &raw[0], int32(len(raw)), nil, 0)
	if err != nil || n <= 0 {
		return strings.ToValidUTF8(string(raw), "�")
	}
	buf := make([]uint16, n)
	n, err = windows.MultiByteToWideChar(uint32(codePage), 0, &raw[0], int32(len(raw)), &buf[0], n)
	if err != nil || n <= 0 {
		return strings.ToValidUTF8(string(raw), "�")
	}
	return windows.UTF16ToString(buf[:n])
}

func fitAdminResult(result adminResult) (json.RawMessage, error) {
	base := result
	base.Stdout, base.Stderr = "", ""
	baseRaw, err := json.Marshal(base)
	if err != nil {
		return nil, err
	}
	budget := adminResultLimit - len(baseRaw) - 16
	if budget < 0 {
		return nil, errors.New("command result metadata exceeds frame size")
	}
	stdoutSize := jsonStringLength(result.Stdout)
	stderrSize := jsonStringLength(result.Stderr)
	if stdoutSize+stderrSize > budget {
		stdoutBudget := budget / 2
		stderrBudget := budget - stdoutBudget
		if stdoutSize <= stdoutBudget {
			stderrBudget = budget - stdoutSize
		} else if stderrSize <= stderrBudget {
			stdoutBudget = budget - stderrSize
		}
		if stdoutSize > stdoutBudget {
			result.Stdout, _ = truncateJSONString(result.Stdout, stdoutBudget)
			result.StdoutTruncated = true
		}
		if stderrSize > stderrBudget {
			result.Stderr, _ = truncateJSONString(result.Stderr, stderrBudget)
			result.StderrTruncated = true
		}
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	if len(raw) > adminResultLimit {
		return nil, errors.New("command result exceeds frame size")
	}
	return raw, nil
}

func jsonStringLength(s string) int {
	raw, err := json.Marshal(s)
	if err != nil || len(raw) < 2 {
		return 0
	}
	return len(raw) - 2
}

func truncateJSONString(s string, budget int) (string, bool) {
	if budget <= 0 {
		return "", s != ""
	}
	if jsonStringLength(s) <= budget {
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
		if jsonStringLength(s[:bounds[mid]]) <= budget {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	n := bounds[lo]
	return s[:n], n < len(s)
}
