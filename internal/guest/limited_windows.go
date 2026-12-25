package guest

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"vmtunnel/internal/api"
)

const (
	createRestrictedDisableMaxPrivilege = 0x00000001
	createRestrictedLuaToken            = 0x00000004

	integrityLowRID    = 0x1000
	integrityMediumRID = 0x2000
	integrityHighRID   = 0x3000
	integritySystemRID = 0x4000
)

const limitedTokenAccess = uint32(windows.TOKEN_ASSIGN_PRIMARY | windows.TOKEN_DUPLICATE |
	windows.TOKEN_QUERY | windows.TOKEN_ADJUST_DEFAULT | windows.TOKEN_ADJUST_SESSIONID)

var (
	limitedModAdvapi32        = windows.NewLazySystemDLL("advapi32.dll")
	procCreateRestrictedToken = limitedModAdvapi32.NewProc("CreateRestrictedToken")
	procAdjustTokenPrivileges = limitedModAdvapi32.NewProc("AdjustTokenPrivileges")
)

type limitedIdentity struct {
	User         string
	SID          string
	Integrity    string
	IntegrityRID uint32
	Source       string
}

type limitedResult struct {
	ExitCode        int    `json:"exit_code"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	StdoutTruncated bool   `json:"stdout_truncated"`
	StderrTruncated bool   `json:"stderr_truncated"`
	TimedOut        bool   `json:"timed_out"`
	DurationMS      int64  `json:"duration_ms"`
	Privilege       string `json:"privilege"`
	Elevated        bool   `json:"elevated"`
	Integrity       string `json:"integrity"`
	User            string `json:"user,omitempty"`
	UserSID         string `json:"user_sid,omitempty"`
	TokenSource     string `json:"token_source"`
}

func (w Windows) LimitedCommand(command string, timeoutSeconds int) (json.RawMessage, error) {
	if timeoutSeconds == 0 {
		timeoutSeconds = api.DefaultCommandTimeoutSeconds
	}
	req := adminRequest{Command: command, TimeoutSeconds: timeoutSeconds}
	if err := validateAdminRequest(req); err != nil {
		return nil, err
	}
	result, err := executeLimitedCommand(command, time.Duration(timeoutSeconds)*time.Second)
	if err != nil {
		return nil, err
	}
	return fitLimitedResult(result)
}

func executeLimitedCommand(command string, timeout time.Duration) (limitedResult, error) {
	started := time.Now()
	token, identity, direct, err := acquireLimitedToken()
	if err != nil {
		return limitedResult{}, err
	}
	if direct {
		base, err := executeAdminCommand(command, timeout)
		if err != nil {
			return limitedResult{}, err
		}
		return limitedResult{
			ExitCode:        base.ExitCode,
			Stdout:          base.Stdout,
			Stderr:          base.Stderr,
			StdoutTruncated: base.StdoutTruncated,
			StderrTruncated: base.StderrTruncated,
			TimedOut:        base.TimedOut,
			DurationMS:      time.Since(started).Milliseconds(),
			Privilege:       "limited",
			Elevated:        false,
			Integrity:       identity.Integrity,
			User:            identity.User,
			UserSID:         identity.SID,
			TokenSource:     identity.Source,
		}, nil
	}
	defer token.Close()
	result, err := executeTokenCommand(token, command, timeout)
	if err != nil {
		return limitedResult{}, err
	}
	result.DurationMS = time.Since(started).Milliseconds()
	result.Privilege = "limited"
	result.Elevated = false
	result.Integrity = identity.Integrity
	result.User = identity.User
	result.UserSID = identity.SID
	result.TokenSource = identity.Source
	return result, nil
}

func acquireLimitedToken() (windows.Token, limitedIdentity, bool, error) {
	current := windows.GetCurrentProcessToken()
	currentID, err := tokenIdentity(current)
	if err != nil {
		return 0, limitedIdentity{}, false, fmt.Errorf("inspect current token: %w", err)
	}
	if !tokenIsService(current) && !current.IsElevated() && currentID.IntegrityRID <= integrityMediumRID {
		currentID.Source = "current_limited_token"
		return 0, currentID, true, nil
	}

	var source windows.Token
	if tokenIsService(current) {
		source, err = interactiveUserToken()
	} else {
		source, err = openCurrentTokenForLimited()
	}
	if err != nil {
		return 0, limitedIdentity{}, false, err
	}
	defer source.Close()
	if tokenIsService(source) {
		return 0, limitedIdentity{}, false, errors.New("refusing to run under a service token")
	}

	sourceID, err := tokenIdentity(source)
	if err != nil {
		return 0, limitedIdentity{}, false, fmt.Errorf("inspect interactive token: %w", err)
	}
	sourceLabel := "interactive_user"
	if !source.IsElevated() && sourceID.IntegrityRID <= integrityMediumRID {
		if token, identity, err := prepareLimitedToken(source, sourceLabel); err == nil {
			return token, identity, false, nil
		}
	}

	if source.IsElevated() {
		if linked, err := source.GetLinkedToken(); err == nil {
			linkedID, inspectErr := tokenIdentity(linked)
			if inspectErr == nil && !tokenIsService(linked) && !linked.IsElevated() && linkedID.IntegrityRID <= integrityMediumRID {
				if token, identity, err := prepareLimitedToken(linked, "linked_limited_token"); err == nil {
					linked.Close()
					return token, identity, false, nil
				}
			}
			linked.Close()
		}
	}

	restricted, err := createRestrictedLimitedToken(source)
	if err != nil {
		return 0, limitedIdentity{}, false, fmt.Errorf("create limited token: %w", err)
	}
	defer restricted.Close()
	token, identity, err := prepareLimitedToken(restricted, "restricted_token")
	if err != nil {
		return 0, limitedIdentity{}, false, err
	}
	return token, identity, false, nil
}

func prepareLimitedToken(source windows.Token, label string) (windows.Token, limitedIdentity, error) {
	token, err := duplicateLaunchToken(source)
	if err != nil {
		return 0, limitedIdentity{}, err
	}
	if tokenIsService(token) {
		token.Close()
		return 0, limitedIdentity{}, errors.New("limited token belongs to a service account")
	}
	if token.IsElevated() {
		token.Close()
		return 0, limitedIdentity{}, errors.New("could not obtain a non-elevated limited token")
	}
	rid, err := tokenIntegrityRID(token)
	if err != nil {
		token.Close()
		return 0, limitedIdentity{}, err
	}
	if rid > integrityMediumRID {
		_ = enableLimitedPrivilege("SeRelabelPrivilege")
		if err := setTokenIntegrityLevel(token, windows.WinMediumLabelSid); err != nil {
			token.Close()
			return 0, limitedIdentity{}, fmt.Errorf("lower token integrity: %w", err)
		}
	}
	identity, err := tokenIdentity(token)
	if err != nil {
		token.Close()
		return 0, limitedIdentity{}, err
	}
	identity.Source = label
	return token, identity, nil
}

func duplicateLaunchToken(source windows.Token) (windows.Token, error) {
	var token windows.Token
	if err := windows.DuplicateTokenEx(source, limitedTokenAccess, nil, windows.SecurityImpersonation, windows.TokenPrimary, &token); err != nil {
		return 0, fmt.Errorf("duplicate limited token for launch: %w", err)
	}
	return token, nil
}

func createRestrictedLimitedToken(source windows.Token) (windows.Token, error) {
	administrators, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return 0, err
	}
	disableSIDs := []windows.SIDAndAttributes{{Sid: administrators}}
	var token windows.Token
	flags := uint32(createRestrictedDisableMaxPrivilege | createRestrictedLuaToken)
	r1, _, callErr := procCreateRestrictedToken.Call(
		uintptr(source),
		uintptr(flags),
		1,
		uintptr(unsafe.Pointer(&disableSIDs[0])),
		0,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&token)),
	)
	runtime.KeepAlive(disableSIDs)
	runtime.KeepAlive(administrators)
	if r1 == 0 {
		if callErr == nil || errors.Is(callErr, syscall.Errno(0)) {
			return 0, errors.New("CreateRestrictedToken failed")
		}
		return 0, fmt.Errorf("CreateRestrictedToken: %w", callErr)
	}
	return token, nil
}

func setTokenIntegrityLevel(token windows.Token, sidType windows.WELL_KNOWN_SID_TYPE) error {
	sid, err := windows.CreateWellKnownSid(sidType)
	if err != nil {
		return err
	}
	labelSize := int(unsafe.Sizeof(windows.Tokenmandatorylabel{}))
	buf := make([]byte, labelSize+sid.Len())
	label := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0]))
	label.Label.Attributes = windows.SE_GROUP_INTEGRITY
	label.Label.Sid = (*windows.SID)(unsafe.Pointer(&buf[labelSize]))
	copy(buf[labelSize:], unsafe.Slice((*byte)(unsafe.Pointer(sid)), sid.Len()))
	if err := windows.SetTokenInformation(token, windows.TokenIntegrityLevel, &buf[0], uint32(len(buf))); err != nil {
		return err
	}
	runtime.KeepAlive(buf)
	return nil
}

func tokenIntegrityRID(token windows.Token) (uint32, error) {
	var needed uint32
	err := windows.GetTokenInformation(token, windows.TokenIntegrityLevel, nil, 0, &needed)
	if err != nil && !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		return 0, err
	}
	if needed == 0 {
		return 0, errors.New("token integrity level unavailable")
	}
	buf := make([]byte, needed)
	if err := windows.GetTokenInformation(token, windows.TokenIntegrityLevel, &buf[0], needed, &needed); err != nil {
		return 0, err
	}
	label := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0]))
	sid := label.Label.Sid
	count := sid.SubAuthorityCount()
	if count == 0 {
		return 0, errors.New("invalid token integrity SID")
	}
	rid := sid.SubAuthority(uint32(count - 1))
	runtime.KeepAlive(buf)
	return rid, nil
}

func tokenIdentity(token windows.Token) (limitedIdentity, error) {
	user, err := token.GetTokenUser()
	if err != nil {
		return limitedIdentity{}, err
	}
	sid := user.User.Sid
	sidText := sid.String()
	userText := sidText
	if account, domain, _, err := sid.LookupAccount(""); err == nil && account != "" {
		if domain != "" {
			userText = domain + `\` + account
		} else {
			userText = account
		}
	}
	rid, err := tokenIntegrityRID(token)
	if err != nil {
		return limitedIdentity{}, err
	}
	return limitedIdentity{User: userText, SID: sidText, Integrity: integrityLabel(rid), IntegrityRID: rid}, nil
}

func integrityLabel(rid uint32) string {
	switch {
	case rid == 0:
		return "untrusted"
	case rid <= integrityLowRID:
		return "low"
	case rid <= integrityMediumRID:
		return "medium"
	case rid <= integrityHighRID:
		return "high"
	case rid <= integritySystemRID:
		return "system"
	default:
		return fmt.Sprintf("0x%x", rid)
	}
}

func tokenIsService(token windows.Token) bool {
	user, err := token.GetTokenUser()
	if err != nil {
		return false
	}
	sid := user.User.Sid
	for _, kind := range []windows.WELL_KNOWN_SID_TYPE{
		windows.WinLocalSystemSid, windows.WinLocalServiceSid, windows.WinNetworkServiceSid,
	} {
		if sid.IsWellKnown(kind) {
			return true
		}
	}
	return strings.HasPrefix(sid.String(), "S-1-5-80-")
}

func openCurrentTokenForLimited() (windows.Token, error) {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), limitedTokenAccess, &token); err != nil {
		if fallbackErr := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &token); fallbackErr != nil {
			return 0, fmt.Errorf("open current token: %w", err)
		}
	}
	return token, nil
}

func interactiveUserToken() (windows.Token, error) {
	session, err := interactiveSessionID()
	if err != nil {
		return 0, err
	}
	_ = enableLimitedPrivilege("SeTcbPrivilege")
	var token windows.Token
	wtsErr := windows.WTSQueryUserToken(session, &token)
	if wtsErr == nil && token != 0 {
		if tokenIsService(token) {
			token.Close()
			return 0, errors.New("WTSQueryUserToken returned a service token")
		}
		return token, nil
	}
	var lastErr error = wtsErr
	for _, pid := range sessionProcessIDs("explorer.exe", session) {
		token, err := tokenFromProcess(pid)
		if err != nil {
			lastErr = err
			continue
		}
		if tokenIsService(token) {
			token.Close()
			continue
		}
		return token, nil
	}
	if lastErr != nil {
		return 0, fmt.Errorf("query interactive user token for session %d: %w", session, lastErr)
	}
	return 0, fmt.Errorf("no interactive user token is available for session %d", session)
}

func tokenFromProcess(pid uint32) (windows.Token, error) {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(process)
	var token windows.Token
	if err := windows.OpenProcessToken(process, limitedTokenAccess, &token); err != nil {
		if fallbackErr := windows.OpenProcessToken(process, windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &token); fallbackErr != nil {
			return 0, err
		}
	}
	return token, nil
}

func interactiveSessionID() (uint32, error) {
	var session uint32
	if err := windows.ProcessIdToSessionId(uint32(os.Getpid()), &session); err == nil && session != 0 {
		return session, nil
	}
	active := windows.WTSGetActiveConsoleSessionId()
	if active != 0xFFFFFFFF && active != 0 {
		return active, nil
	}
	for _, name := range []string{"explorer.exe", "winlogon.exe"} {
		for _, pid := range processIDsByName(name) {
			if err := windows.ProcessIdToSessionId(pid, &session); err == nil && session != 0 {
				return session, nil
			}
		}
	}
	return 0, errors.New("no interactive user session is available")
}

func sessionProcessIDs(name string, session uint32) []uint32 {
	var pids []uint32
	for _, pid := range processIDsByName(name) {
		var current uint32
		if err := windows.ProcessIdToSessionId(pid, &current); err == nil && current == session {
			pids = append(pids, pid)
		}
	}
	return pids
}

func processIDsByName(name string) []uint32 {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snapshot)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	var pids []uint32
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		if strings.EqualFold(windows.UTF16ToString(entry.ExeFile[:]), name) {
			pids = append(pids, entry.ProcessID)
		}
	}
	return pids
}

func enableLimitedPrivilege(name string) error {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_ADJUST_PRIVILEGES, &token); err != nil {
		return err
	}
	defer token.Close()
	privilege, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, privilege, &luid); err != nil {
		return err
	}
	state := windows.Tokenprivileges{PrivilegeCount: 1}
	state.Privileges[0].Luid = luid
	state.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
	r1, _, callErr := procAdjustTokenPrivileges.Call(uintptr(token), 0, uintptr(unsafe.Pointer(&state)), 0, 0, 0)
	runtime.KeepAlive(state)
	runtime.KeepAlive(privilege)
	if r1 == 0 {
		if callErr == nil || errors.Is(callErr, syscall.Errno(0)) {
			return fmt.Errorf("enable %s failed", name)
		}
		return fmt.Errorf("enable %s: %w", name, callErr)
	}
	if errors.Is(callErr, windows.ERROR_NOT_ALL_ASSIGNED) {
		return fmt.Errorf("privilege %s is not held", name)
	}
	return nil
}

func executeTokenCommand(token windows.Token, command string, timeout time.Duration) (limitedResult, error) {
	for _, privilege := range []string{"SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege"} {
		_ = enableLimitedPrivilege(privilege)
	}
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		return limitedResult{}, err
	}
	cmdPath := filepath.Join(systemDir, "cmd.exe")
	env, err := createLimitedEnvironment(token)
	if err != nil {
		return limitedResult{}, err
	}
	defer windows.DestroyEnvironmentBlock(env)
	workDir := limitedWorkingDirectory(token)

	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	var stdin, stdoutRead, stdoutWrite, stderrRead, stderrWrite windows.Handle
	closeHandle := func(handle *windows.Handle) {
		if *handle != 0 {
			_ = windows.CloseHandle(*handle)
			*handle = 0
		}
	}
	defer func() {
		closeHandle(&stdin)
		closeHandle(&stdoutRead)
		closeHandle(&stdoutWrite)
		closeHandle(&stderrRead)
		closeHandle(&stderrWrite)
	}()
	createPipe := func() (read, write windows.Handle, err error) {
		if err := windows.CreatePipe(&read, &write, &sa, 0); err != nil {
			return 0, 0, err
		}
		if err := windows.SetHandleInformation(read, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
			_ = windows.CloseHandle(read)
			_ = windows.CloseHandle(write)
			return 0, 0, err
		}
		return read, write, nil
	}
	if stdoutRead, stdoutWrite, err = createPipe(); err != nil {
		return limitedResult{}, fmt.Errorf("create stdout pipe: %w", err)
	}
	if stderrRead, stderrWrite, err = createPipe(); err != nil {
		return limitedResult{}, fmt.Errorf("create stderr pipe: %w", err)
	}
	nulName, err := windows.UTF16PtrFromString("NUL")
	if err != nil {
		return limitedResult{}, err
	}
	stdin, err = windows.CreateFile(nulName, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		&sa, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return limitedResult{}, fmt.Errorf("open NUL for stdin: %w", err)
	}

	app, err := windows.UTF16PtrFromString(cmdPath)
	if err != nil {
		return limitedResult{}, err
	}
	commandLine := `"` + cmdPath + `" /D /S /C "` + command + `"`
	cmd, err := windows.UTF16PtrFromString(commandLine)
	if err != nil {
		return limitedResult{}, err
	}
	dir, err := windows.UTF16PtrFromString(workDir)
	if err != nil {
		return limitedResult{}, err
	}
	desktop, err := windows.UTF16PtrFromString(`winsta0\default`)
	if err != nil {
		return limitedResult{}, err
	}
	startup := windows.StartupInfo{
		Cb:         uint32(unsafe.Sizeof(windows.StartupInfo{})),
		Desktop:    desktop,
		Flags:      windows.STARTF_USESTDHANDLES | windows.STARTF_USESHOWWINDOW,
		ShowWindow: windows.SW_HIDE,
		StdInput:   stdin,
		StdOutput:  stdoutWrite,
		StdErr:     stderrWrite,
	}
	flags := uint32(windows.CREATE_NO_WINDOW | windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_SUSPENDED)
	var info windows.ProcessInformation
	err = windows.CreateProcessAsUser(token, app, cmd, nil, nil, true, flags, env, dir, &startup, &info)
	runtime.KeepAlive(app)
	runtime.KeepAlive(cmd)
	runtime.KeepAlive(dir)
	runtime.KeepAlive(desktop)
	runtime.KeepAlive(startup)
	if err != nil {
		return limitedResult{}, fmt.Errorf("CreateProcessAsUserW: %w", err)
	}
	closeHandle(&stdin)
	closeHandle(&stdoutWrite)
	closeHandle(&stderrWrite)
	defer windows.CloseHandle(info.Process)

	job, jobOK := newKillOnCloseJob()
	if jobOK {
		if !attachProcessToJob(job, int(info.ProcessId)) {
			_ = windows.CloseHandle(job)
			job, jobOK = 0, false
		} else {
			defer windows.CloseHandle(job)
		}
	}
	if _, err := windows.ResumeThread(info.Thread); err != nil {
		if jobOK {
			_ = windows.TerminateJobObject(job, 1)
		}
		_ = windows.TerminateProcess(info.Process, 1)
		_ = windows.CloseHandle(info.Thread)
		return limitedResult{}, fmt.Errorf("resume limited process: %w", err)
	}
	_ = windows.CloseHandle(info.Thread)

	stdoutFile := os.NewFile(uintptr(stdoutRead), "limited-stdout")
	stdoutRead = 0
	stderrFile := os.NewFile(uintptr(stderrRead), "limited-stderr")
	stderrRead = 0
	if stdoutFile == nil || stderrFile == nil {
		if stdoutFile != nil {
			stdoutFile.Close()
		}
		if stderrFile != nil {
			stderrFile.Close()
		}
		if jobOK {
			_ = windows.TerminateJobObject(job, 1)
		}
		_ = windows.TerminateProcess(info.Process, 1)
		return limitedResult{}, errors.New("create output readers")
	}
	defer stdoutFile.Close()
	defer stderrFile.Close()

	stdout := &boundedBuffer{limit: adminCaptureLimit}
	stderr := &boundedBuffer{limit: adminCaptureLimit}
	stdoutDone := make(chan struct{})
	stderrDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(stdout, stdoutFile)
		close(stdoutDone)
	}()
	go func() {
		_, _ = io.Copy(stderr, stderrFile)
		close(stderrDone)
	}()

	waitResult, waitErr := windows.WaitForSingleObject(info.Process, uint32(timeout/time.Millisecond))
	if waitErr != nil {
		if jobOK {
			_ = windows.TerminateJobObject(job, 1)
		}
		_ = windows.TerminateProcess(info.Process, 1)
		drainLimitedOutput(stdoutFile, stderrFile, stdoutDone, stderrDone)
		return limitedResult{}, fmt.Errorf("wait for limited process: %w", waitErr)
	}
	timedOut := false
	switch waitResult {
	case windows.WAIT_OBJECT_0:
	case uint32(windows.WAIT_TIMEOUT):
		timedOut = true
		if jobOK {
			_ = windows.TerminateJobObject(job, 1)
		}
		_ = windows.TerminateProcess(info.Process, 1)
		_, _ = windows.WaitForSingleObject(info.Process, adminPostKillWaitSeconds*1000)
	default:
		if jobOK {
			_ = windows.TerminateJobObject(job, 1)
		}
		_ = windows.TerminateProcess(info.Process, 1)
		drainLimitedOutput(stdoutFile, stderrFile, stdoutDone, stderrDone)
		return limitedResult{}, fmt.Errorf("unexpected limited process wait result %d", waitResult)
	}

	drainLimitedOutput(stdoutFile, stderrFile, stdoutDone, stderrDone)
	exitCode := -1
	if !timedOut {
		var code uint32
		if err := windows.GetExitCodeProcess(info.Process, &code); err != nil {
			return limitedResult{}, fmt.Errorf("read limited process exit code: %w", err)
		}
		exitCode = int(code)
	}
	return limitedResult{
		ExitCode:        exitCode,
		Stdout:          commandOutputText(stdout.Bytes()),
		Stderr:          commandOutputText(stderr.Bytes()),
		StdoutTruncated: stdout.truncated,
		StderrTruncated: stderr.truncated,
		TimedOut:        timedOut,
	}, nil
}

func createLimitedEnvironment(token windows.Token) (*uint16, error) {
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, token, false); err != nil {
		return nil, fmt.Errorf("create limited environment block: %w", err)
	}
	return env, nil
}

func limitedWorkingDirectory(token windows.Token) string {
	if dir, err := token.GetUserProfileDirectory(); err == nil && dir != "" {
		if info, statErr := os.Stat(dir); statErr == nil && info.IsDir() {
			return dir
		}
	}
	if exe, err := os.Executable(); err == nil {
		return filepath.Dir(exe)
	}
	return `C:\`
}

func drainLimitedOutput(stdoutFile, stderrFile *os.File, stdoutDone, stderrDone <-chan struct{}) {
	timer := time.NewTimer(500 * time.Millisecond)
	defer timer.Stop()
	outCh, errCh := stdoutDone, stderrDone
	for outCh != nil || errCh != nil {
		select {
		case <-outCh:
			outCh = nil
		case <-errCh:
			errCh = nil
		case <-timer.C:
			_ = stdoutFile.Close()
			_ = stderrFile.Close()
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

func fitLimitedResult(result limitedResult) (json.RawMessage, error) {
	base := result
	base.Stdout, base.Stderr = "", ""
	baseRaw, err := json.Marshal(base)
	if err != nil {
		return nil, err
	}
	budget := adminResultLimit - len(baseRaw) - 16
	if budget < 0 {
		return nil, errors.New("limited command result metadata exceeds frame size")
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
		return nil, errors.New("limited command result exceeds frame size")
	}
	return raw, nil
}
