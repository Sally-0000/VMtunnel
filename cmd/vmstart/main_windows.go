package main

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"vmtunnel/internal/idapython"
)

const (
	seeMaskNoCloseProcess = 0x00000040
	seeMaskFlagNoUI       = 0x00000400
	infinite              = 0xFFFFFFFF
	vmStartTaskName       = "VMtunnel"
	vmStartTaskTimeoutMS  = 30000
)

var (
	modAdvapi32                = windows.NewLazySystemDLL("advapi32.dll")
	modShell32                 = windows.NewLazySystemDLL("shell32.dll")
	procCreateProcessWithToken = modAdvapi32.NewProc("CreateProcessWithTokenW")
	procShellExecuteExW        = modShell32.NewProc("ShellExecuteExW")
	procAdjustTokenPrivileges  = modAdvapi32.NewProc("AdjustTokenPrivileges")
	logPath                    string
)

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

type process struct {
	pid  uint32
	name string
}

func main() {
	elevated := flag.Bool("elevated", false, "internal: already elevated")
	systemStage := flag.Bool("system-stage", false, "internal: SYSTEM session stage")
	session := flag.Uint("session", 0, "internal: target session id")
	autostart := flag.Bool("autostart", false, "internal: launched by the logon task")
	configureIDA := flag.Bool("configure-ida", false, "select the guest IDAPython executable and save ida.json")
	port := flag.String("port", "COM1", "VMware virtual COM port")
	flag.Parse()
	*port = strings.ToUpper(*port)

	exe, err := os.Executable()
	if err != nil {
		os.Exit(1)
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		os.Exit(1)
	}
	// Do not write logs, configure IDA or request elevation from a legacy copy.
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
	expected := filepath.Join(programFiles, "VMtunnel")
	info, statErr := os.Lstat(expected)
	if err != nil || statErr != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 ||
		!strings.EqualFold(filepath.Dir(exe), expected) {
		showError("VMtunnel", "Start only from the protected Program Files installation.")
		os.Exit(1)
	}
	logPath = filepath.Join(filepath.Dir(exe), "vmstart.log")
	if info, statErr := os.Stat(logPath); statErr == nil && info.Size() > 128<<10 {
		_ = os.Remove(logPath)
	}
	if *configureIDA {
		cfg, err := idapython.ConfigureWithDialog(filepath.Dir(exe))
		if errors.Is(err, idapython.ErrCancelled) {
			logf("IDAPython configuration cancelled")
			return
		}
		if err != nil {
			logf("configure IDAPython: %v", err)
			showError("VMtunnel IDAPython", "Could not configure IDAPython:\n\n"+err.Error()+"\n\nSelect IDA's python311\\python.exe or idat.exe.")
			os.Exit(1)
		}
		logf("configured IDAPython mode=%s path=%s", cfg.Mode, cfg.Path)
		return
	}
	if !validPort(*port) {
		logf("invalid serial port %q", *port)
		os.Exit(2)
	}

	switch {
	case *systemStage:
		err = runSystemStage(uint32(*session), *port)
	case !*elevated && !isElevated():
		err = reexecElevated(*autostart, *port)
	default:
		if !isElevated() {
			err = errors.New("launcher did not receive administrator privileges")
		} else {
			err = runElevated(*autostart, *port)
		}
	}
	if err != nil {
		logf("failed: %v", err)
		os.Exit(1)
	}
}

func showError(title, message string) {
	title16, err := windows.UTF16PtrFromString(title)
	if err != nil {
		return
	}
	message16, err := windows.UTF16PtrFromString(message)
	if err != nil {
		return
	}
	_, _ = windows.MessageBox(0, message16, title16, windows.MB_OK|windows.MB_ICONERROR)
	runtime.KeepAlive(title16)
	runtime.KeepAlive(message16)
}

func logf(format string, args ...any) {
	if logPath == "" {
		return
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s [%d] %s\n", time.Now().UTC().Format(time.RFC3339), os.Getpid(), fmt.Sprintf(format, args...))
}

func reexecElevated(autostart bool, port string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		return err
	}
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	args := "--elevated --port " + port
	if autostart {
		args += " --autostart"
	}
	params, err := windows.UTF16PtrFromString(args)
	if err != nil {
		return err
	}
	dir, err := windows.UTF16PtrFromString(filepath.Dir(exe))
	if err != nil {
		return err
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
	r1, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&info)))
	runtime.KeepAlive(info)
	runtime.KeepAlive(verb)
	runtime.KeepAlive(file)
	runtime.KeepAlive(params)
	runtime.KeepAlive(dir)
	if r1 == 0 {
		if errors.Is(callErr, windows.ERROR_CANCELLED) {
			return errors.New("administrator approval was cancelled")
		}
		return fmt.Errorf("ShellExecuteEx runas: %w", callErr)
	}
	if info.Process == 0 {
		return errors.New("elevation returned no process handle")
	}
	defer windows.CloseHandle(info.Process)
	event, err := windows.WaitForSingleObject(info.Process, infinite)
	if err != nil {
		return err
	}
	if event != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("unexpected elevation wait result %d", event)
	}
	var code uint32
	if err := windows.GetExitCodeProcess(info.Process, &code); err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("elevated launcher exited with code %d; see vmstart.log", code)
	}
	return nil
}

func isElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func isSystemToken(token windows.Token) bool {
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

func enablePrivilege(name string, required bool) error {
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
		return fmt.Errorf("enable %s: %w", name, callErr)
	}
	if callErr == windows.ERROR_NOT_ALL_ASSIGNED {
		if required {
			return fmt.Errorf("privilege %s is not held", name)
		}
		logf("privilege %s is not held", name)
	}
	return nil
}

func runElevated(autostart bool, port string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		return err
	}
	workDir := filepath.Dir(exe)
	if err := enablePrivilege("SeDebugPrivilege", true); err != nil {
		return err
	}
	_ = enablePrivilege("SeImpersonatePrivilege", false)
	_ = enablePrivilege("SeAssignPrimaryTokenPrivilege", false)
	_ = enablePrivilege("SeIncreaseQuotaPrivilege", false)

	removeLegacyRunEntry()
	if !autostart {
		if err := ensureLogonTask(exe, workDir, port); err != nil {
			logf("register logon task: %v", err)
			if runErr := writeFallbackRunEntry(exe, port); runErr != nil {
				logf("write fallback run entry: %v", runErr)
			} else {
				logf("wrote fallback HKCU Run entry for port %s", port)
			}
		} else {
			logf("registered logon task for port %s", port)
		}
	}

	targetSession, err := currentSession()
	if err != nil {
		return err
	}
	logf("target interactive session is %d", targetSession)

	healthy := map[string]bool{}
	for _, name := range []string{"SystemInformer.exe", "vmguest.exe"} {
		procs := processByName(name)
		keepPID := uint32(0)
		terminated := false
		for _, p := range procs {
			if keepPID == 0 {
				if ok, why := processMatches(p.pid, targetSession); ok {
					keepPID = p.pid
					healthy[name] = true
					logf("%s pid %d is already SYSTEM in session %d", name, p.pid, targetSession)
					continue
				} else {
					logf("%s pid %d is not the expected SYSTEM stack: %s", name, p.pid, why)
				}
			} else {
				logf("%s pid %d is a duplicate SYSTEM instance", name, p.pid)
			}
			logf("terminating %s pid %d", name, p.pid)
			if err := terminateProcess(p.pid); err != nil {
				logf("terminate %s pid %d: %v", name, p.pid, err)
			}
			terminated = true
		}
		if terminated {
			waitExcept(name, keepPID, 5*time.Second)
		}
	}
	if healthy["SystemInformer.exe"] && healthy["vmguest.exe"] {
		logf("SYSTEM stack already running")
		return nil
	}
	if simcp := processByName("simcp.exe"); len(simcp) > 0 {
		for _, p := range simcp {
			logf("terminating simcp.exe pid %d before restarting the stack", p.pid)
			if err := terminateProcess(p.pid); err != nil {
				logf("terminate simcp.exe pid %d: %v", p.pid, err)
			}
		}
		waitProcessGone("simcp.exe", 5*time.Second)
	}

	token, source, err := acquireSystemToken(targetSession)
	if err != nil {
		return err
	}
	defer token.Close()
	logf("using SYSTEM token from %s", source)

	stageCommand := quote(exe) + " --system-stage --session " + strconv.Itoa(int(targetSession)) + " --port " + port
	info, err := createProcessWithToken(token, exe, stageCommand, workDir, nil, true)
	if err != nil {
		return fmt.Errorf("start SYSTEM stage: %w", err)
	}
	defer windows.CloseHandle(info.Thread)
	defer windows.CloseHandle(info.Process)
	event, err := windows.WaitForSingleObject(info.Process, vmStartTaskTimeoutMS)
	if err != nil {
		return err
	}
	if event != windows.WAIT_OBJECT_0 {
		_ = windows.TerminateProcess(info.Process, 1)
		return errors.New("SYSTEM stage timed out")
	}
	var code uint32
	if err := windows.GetExitCodeProcess(info.Process, &code); err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("SYSTEM stage exited with code %d; see vmstart.log", code)
	}
	logf("SYSTEM stack launched in session %d", targetSession)
	return nil
}

func runSystemStage(session uint32, port string) error {
	if session == 0 || session > 0xFFFF {
		return fmt.Errorf("invalid session id %d", session)
	}
	if !isSystemToken(windows.GetCurrentProcessToken()) {
		return errors.New("SYSTEM stage is not running as SYSTEM")
	}
	for _, privilege := range []string{"SeTcbPrivilege", "SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege"} {
		if err := enablePrivilege(privilege, true); err != nil {
			return err
		}
	}
	_ = enablePrivilege("SeDebugPrivilege", false)

	var self windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ALL_ACCESS, &self); err != nil {
		return err
	}
	defer self.Close()
	var token windows.Token
	if err := windows.DuplicateTokenEx(self, windows.TOKEN_ALL_ACCESS, nil, windows.SecurityImpersonation, windows.TokenPrimary, &token); err != nil {
		if fallbackErr := windows.DuplicateTokenEx(self, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &token); fallbackErr != nil {
			return fmt.Errorf("duplicate SYSTEM token: %w", err)
		}
	}
	defer token.Close()
	sessionID := session
	if err := windows.SetTokenInformation(token, windows.TokenSessionId, (*byte)(unsafe.Pointer(&sessionID)), uint32(unsafe.Sizeof(sessionID))); err != nil {
		return fmt.Errorf("set token session: %w", err)
	}

	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, token, false); err != nil {
		logf("CreateEnvironmentBlock: %v", err)
		env = nil
	} else {
		defer windows.DestroyEnvironmentBlock(env)
	}

	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir := filepath.Dir(exe)
	if !processExists("SystemInformer.exe") {
		siPath := filepath.Join(dir, "SI", "SystemInformer.exe")
		if !regularFile(siPath) {
			return fmt.Errorf("missing %s", siPath)
		}
		if err := launchAsSystem(token, siPath, quote(siPath), filepath.Dir(siPath), env, windows.SW_SHOWMINNOACTIVE, false); err != nil {
			return fmt.Errorf("start SystemInformer: %w", err)
		}
		logf("started SystemInformer as SYSTEM in session %d", session)
	} else {
		logf("SystemInformer is already running")
	}
	if !processExists("vmguest.exe") {
		guestPath := filepath.Join(dir, "vmguest.exe")
		if !regularFile(guestPath) {
			return fmt.Errorf("missing %s", guestPath)
		}
		if err := launchAsSystem(token, guestPath, quote(guestPath)+" -port "+port, dir, env, windows.SW_HIDE, true); err != nil {
			return fmt.Errorf("start vmguest: %w", err)
		}
		logf("started vmguest as SYSTEM in session %d", session)
	} else {
		logf("vmguest is already running")
	}
	return nil
}

func launchAsSystem(token windows.Token, app, command, dir string, env *uint16, show uint16, noWindow bool) error {
	app16, err := windows.UTF16PtrFromString(app)
	if err != nil {
		return err
	}
	cmd16, err := windows.UTF16PtrFromString(command)
	if err != nil {
		return err
	}
	dir16, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	desktop16, err := windows.UTF16PtrFromString(`winsta0\default`)
	if err != nil {
		return err
	}
	startup := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	startup.Desktop = desktop16
	startup.Flags = windows.STARTF_USESHOWWINDOW
	startup.ShowWindow = show
	flags := uint32(0)
	if env != nil {
		flags |= windows.CREATE_UNICODE_ENVIRONMENT
	}
	if noWindow {
		flags |= windows.CREATE_NO_WINDOW
	}
	var info windows.ProcessInformation
	err = windows.CreateProcessAsUser(token, app16, cmd16, nil, nil, false, flags, env, dir16, &startup, &info)
	runtime.KeepAlive(app16)
	runtime.KeepAlive(cmd16)
	runtime.KeepAlive(dir16)
	runtime.KeepAlive(desktop16)
	runtime.KeepAlive(startup)
	if err != nil {
		return err
	}
	windows.CloseHandle(info.Thread)
	windows.CloseHandle(info.Process)
	return nil
}

func createProcessWithToken(token windows.Token, app, command, dir string, env *uint16, hidden bool) (*windows.ProcessInformation, error) {
	makeParams := func() (app16, cmd16, dir16 *uint16, err error) {
		if app16, err = windows.UTF16PtrFromString(app); err != nil {
			return
		}
		if cmd16, err = windows.UTF16PtrFromString(command); err != nil {
			return
		}
		dir16, err = windows.UTF16PtrFromString(dir)
		return
	}
	app16, cmd16, dir16, err := makeParams()
	if err != nil {
		return nil, err
	}
	desktop16, err := windows.UTF16PtrFromString(`winsta0\default`)
	if err != nil {
		return nil, err
	}
	startup := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	startup.Desktop = desktop16
	startup.Flags = windows.STARTF_USESHOWWINDOW
	if hidden {
		startup.ShowWindow = windows.SW_HIDE
	} else {
		startup.ShowWindow = windows.SW_SHOWMINNOACTIVE
	}
	flags := uint32(0)
	if hidden {
		flags |= windows.CREATE_NO_WINDOW
	}
	if env != nil {
		flags |= windows.CREATE_UNICODE_ENVIRONMENT
	}
	var info windows.ProcessInformation
	r1, _, callErr := procCreateProcessWithToken.Call(
		uintptr(token), 0,
		uintptr(unsafe.Pointer(app16)), uintptr(unsafe.Pointer(cmd16)),
		uintptr(flags), uintptr(unsafe.Pointer(env)), uintptr(unsafe.Pointer(dir16)),
		uintptr(unsafe.Pointer(&startup)), uintptr(unsafe.Pointer(&info)),
	)
	runtime.KeepAlive(app16)
	runtime.KeepAlive(cmd16)
	runtime.KeepAlive(dir16)
	runtime.KeepAlive(desktop16)
	runtime.KeepAlive(startup)
	if r1 != 0 {
		return &info, nil
	}
	app16, cmd16, dir16, err = makeParams()
	if err != nil {
		return nil, err
	}
	asUserErr := windows.CreateProcessAsUser(token, app16, cmd16, nil, nil, false, flags, env, dir16, &startup, &info)
	runtime.KeepAlive(app16)
	runtime.KeepAlive(cmd16)
	runtime.KeepAlive(dir16)
	runtime.KeepAlive(desktop16)
	runtime.KeepAlive(startup)
	if asUserErr == nil {
		return &info, nil
	}
	return nil, fmt.Errorf("CreateProcessWithTokenW: %w; CreateProcessAsUserW: %v", callErr, asUserErr)
}

func acquireSystemToken(targetSession uint32) (windows.Token, string, error) {
	type candidate struct {
		name          string
		sessionFilter bool
	}
	for _, cand := range []candidate{
		{name: "lsass.exe"},
		{name: "winlogon.exe", sessionFilter: true},
		{name: "services.exe"},
		{name: "wininit.exe"},
	} {
		for _, p := range processByName(cand.name) {
			if cand.sessionFilter {
				sid, err := sessionOf(p.pid)
				if err != nil || sid != targetSession {
					continue
				}
			}
			token, err := systemTokenFromProcess(p.pid)
			if err != nil {
				logf("token from %s pid %d failed: %v", cand.name, p.pid, err)
				continue
			}
			return token, fmt.Sprintf("%s(%d)", cand.name, p.pid), nil
		}
	}
	return 0, "", errors.New("no accessible SYSTEM token found (tried lsass, winlogon, services, wininit)")
}

func systemTokenFromProcess(pid uint32) (windows.Token, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(h)
	var source windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &source); err != nil {
		return 0, err
	}
	defer source.Close()
	const access = uint32(windows.TOKEN_ASSIGN_PRIMARY | windows.TOKEN_DUPLICATE | windows.TOKEN_QUERY | windows.TOKEN_ADJUST_DEFAULT | windows.TOKEN_ADJUST_SESSIONID)
	var duplicate windows.Token
	if err := windows.DuplicateTokenEx(source, access, nil, windows.SecurityImpersonation, windows.TokenPrimary, &duplicate); err != nil {
		if fallbackErr := windows.DuplicateTokenEx(source, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &duplicate); fallbackErr != nil {
			return 0, err
		}
	}
	if !isSystemToken(duplicate) {
		duplicate.Close()
		return 0, errors.New("duplicated token is not SYSTEM")
	}
	return duplicate, nil
}

func currentSession() (uint32, error) {
	var session uint32
	if err := windows.ProcessIdToSessionId(uint32(os.Getpid()), &session); err == nil && session != 0 {
		return session, nil
	}
	active := windows.WTSGetActiveConsoleSessionId()
	if active != 0xFFFFFFFF && active != 0 {
		return active, nil
	}
	for _, name := range []string{"explorer.exe", "winlogon.exe"} {
		for _, p := range processByName(name) {
			if sid, err := sessionOf(p.pid); err == nil && sid != 0 {
				return sid, nil
			}
		}
	}
	return 0, errors.New("no interactive session is available")
}

func processMatches(pid, targetSession uint32) (bool, string) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false, fmt.Sprintf("open: %v", err)
	}
	defer windows.CloseHandle(h)
	var token windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token); err != nil {
		return false, fmt.Sprintf("token query: %v", err)
	}
	defer token.Close()
	if !isSystemToken(token) {
		return false, "not SYSTEM"
	}
	session, err := sessionOf(pid)
	if err != nil {
		return false, fmt.Sprintf("session query: %v", err)
	}
	if session != targetSession {
		return false, fmt.Sprintf("session %d", session)
	}
	return true, ""
}

func sessionOf(pid uint32) (uint32, error) {
	var session uint32
	if err := windows.ProcessIdToSessionId(pid, &session); err != nil {
		return 0, err
	}
	return session, nil
}

func processByName(name string) []process {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snapshot)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	var rows []process
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		exe := windows.UTF16ToString(entry.ExeFile[:])
		if strings.EqualFold(exe, name) {
			rows = append(rows, process{pid: entry.ProcessID, name: exe})
		}
	}
	return rows
}

func processExists(name string) bool {
	return len(processByName(name)) > 0
}

func terminateProcess(pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.TerminateProcess(h, 1)
}

func waitProcessGone(name string, timeout time.Duration) {
	waitExcept(name, 0, timeout)
}

func waitExcept(name string, keepPID uint32, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		remaining := false
		for _, p := range processByName(name) {
			if p.pid != keepPID {
				remaining = true
				break
			}
		}
		if !remaining {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func regularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func quote(path string) string {
	return `"` + path + `"`
}

func validPort(port string) bool {
	if len(port) < 4 || len(port) > 6 || !strings.HasPrefix(port, "COM") || port[3] == '0' {
		return false
	}
	for _, r := range port[3:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	number, err := strconv.Atoi(port[3:])
	return err == nil && number >= 1 && number <= 999
}

func xmlEscape(text string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(text))
	return buf.String()
}

func currentUserID() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	account, domain, _, err := user.User.Sid.LookupAccount("")
	if err != nil {
		return "", err
	}
	if domain != "" {
		return domain + `\` + account, nil
	}
	return account, nil
}

func ensureLogonTask(exe, workDir, port string) error {
	userID, err := currentUserID()
	if err != nil {
		return err
	}
	taskXML := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>VMtunnel SYSTEM guest launcher</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>%s</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>%s</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT2M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%s</Command>
      <Arguments>--autostart --port %s</Arguments>
      <WorkingDirectory>%s</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
`, xmlEscape(userID), xmlEscape(userID), xmlEscape(exe), xmlEscape(port), xmlEscape(workDir))
	tmp, err := os.CreateTemp("", "vmtunnel-task-*.xml")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write([]byte{0xFF, 0xFE}); err != nil {
		tmp.Close()
		return err
	}
	codeUnits := utf16.Encode([]rune(taskXML))
	buf := make([]byte, len(codeUnits)*2)
	for i, unit := range codeUnits {
		binary.LittleEndian.PutUint16(buf[i*2:], unit)
	}
	if _, err := tmp.Write(buf); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	cmd := exec.Command(filepath.Join(systemDir, "schtasks.exe"), "/Create", "/TN", vmStartTaskName, "/XML", tmpName, "/F")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("schtasks: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func removeLegacyRunEntry() {
	key, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer key.Close()
	_ = key.DeleteValue("VMtunnel")
}

func writeFallbackRunEntry(exe, port string) error {
	key, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	return key.SetStringValue("VMtunnel", quote(exe)+" --autostart --port "+port)
}
