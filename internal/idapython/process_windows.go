//go:build windows

package idapython

import (
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func startProcess(cmd *exec.Cmd) (terminate func(), cleanup func(), err error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	var job windows.Handle
	if created, jobErr := windows.CreateJobObject(nil, nil); jobErr == nil {
		var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
		info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
		if _, setErr := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); setErr == nil {
			job = created
		} else {
			windows.CloseHandle(created)
		}
	}
	if err := cmd.Start(); err != nil {
		if job != 0 {
			windows.CloseHandle(job)
		}
		return nil, nil, err
	}
	if job != 0 {
		if process, openErr := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid)); openErr == nil {
			_ = windows.AssignProcessToJobObject(job, process)
			windows.CloseHandle(process)
		}
	}
	terminate = func() {
		if job != 0 {
			_ = windows.TerminateJobObject(job, 1)
		}
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}
	cleanup = func() {
		if job != 0 {
			windows.CloseHandle(job)
			job = 0
		}
	}
	return terminate, cleanup, nil
}
