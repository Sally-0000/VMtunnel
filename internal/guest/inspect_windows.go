package guest

import (
	"errors"
	"fmt"
	"runtime"
	"sort"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"vmtunnel/internal/api"
)

type Windows struct{}

var globalMemoryStatusEx = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")

func (Windows) SystemInfo() (api.Object, error) {
	v := windows.RtlGetVersion()
	var memory struct {
		Length, Load                 uint32
		TotalPhys, AvailPhys         uint64
		TotalPageFile, AvailPageFile uint64
		TotalVirtual, AvailVirtual   uint64
		AvailExtendedVirtual         uint64
	}
	memory.Length = uint32(unsafe.Sizeof(memory))
	ok, _, err := globalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&memory)))
	if ok == 0 {
		return nil, fmt.Errorf("read memory status: %w", err)
	}
	architecture := runtime.GOARCH
	var processMachine, nativeMachine uint16
	if windows.IsWow64Process2(windows.CurrentProcess(), &processMachine, &nativeMachine) == nil {
		switch nativeMachine {
		case 0x8664:
			architecture = "amd64"
		case 0xaa64:
			architecture = "arm64"
		}
	}
	now := time.Now()
	zone, offset := now.Zone()
	return api.Object{
		"os": "Windows", "version": fmt.Sprintf("%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber),
		"build": v.BuildNumber, "architecture": architecture, "agent_arch": runtime.GOARCH,
		"logical_cpus":       windows.GetActiveProcessorCount(0xffff),
		"memory_total_bytes": memory.TotalPhys, "memory_available_bytes": memory.AvailPhys,
		"uptime_seconds": int64(windows.DurationSinceBoot() / time.Second),
		"time_utc":       now.UTC(), "timezone": zone, "utc_offset_seconds": offset,
	}, nil
}

// Take a single kernel-provided snapshot. Do not stitch together pages
// of a process list that can change between provider refreshes.
func (Windows) Processes() ([]Process, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var item windows.ProcessEntry32
	item.Size = uint32(unsafe.Sizeof(item))
	rows := []Process{}
	err = windows.Process32First(snap, &item)
	for err == nil {
		rows = append(rows, Process{PID: item.ProcessID, PPID: item.ParentProcessID, Threads: item.Threads, Name: windows.UTF16ToString(item.ExeFile[:])})
		err = windows.Process32Next(snap, &item)
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, err
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].PID < rows[j].PID })
	return rows, nil
}
