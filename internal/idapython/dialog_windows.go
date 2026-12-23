//go:build windows

package idapython

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ofnHideReadOnly  = 0x00000004
	ofnNoChangeDir   = 0x00000008
	ofnPathMustExist = 0x00000800
	ofnFileMustExist = 0x00001000
	ofnExplorer      = 0x00080000
)

var (
	modComdlg32              = windows.NewLazySystemDLL("comdlg32.dll")
	procGetOpenFileNameW     = modComdlg32.NewProc("GetOpenFileNameW")
	procCommDlgExtendedError = modComdlg32.NewProc("CommDlgExtendedError")
)

type openFileNameW struct {
	StructSize    uint32
	Owner         uintptr
	Instance      uintptr
	Filter        *uint16
	CustomFilter  *uint16
	MaxCustFilter uint32
	FilterIndex   uint32
	File          *uint16
	MaxFile       uint32
	FileTitle     *uint16
	MaxFileTitle  uint32
	InitialDir    *uint16
	Title         *uint16
	Flags         uint32
	FileOffset    uint16
	FileExtension uint16
	DefaultExt    *uint16
	CustomData    uintptr
	Hook          uintptr
	TemplateName  *uint16
	Reserved      uintptr
	ReservedDWORD uint32
	FlagsEx       uint32
}

func ConfigureWithDialog(home string) (Config, error) {
	return ConfigureInteractive(home, func() (string, error) {
		return selectExecutable(home)
	})
}

func selectExecutable(home string) (string, error) {
	filter, err := makeFilter("IDA executable (*.exe)", "*.exe", "All files (*.*)", "*.*")
	if err != nil {
		return "", err
	}
	title, err := windows.UTF16PtrFromString("Select IDA python311\\python.exe or idat.exe for VMtunnel")
	if err != nil {
		return "", err
	}
	defaultExt, err := windows.UTF16PtrFromString("exe")
	if err != nil {
		return "", err
	}
	var initialDir *uint16
	if dir := dialogInitialDir(home); dir != "" {
		initialDir, err = windows.UTF16PtrFromString(dir)
		if err != nil {
			return "", err
		}
	}
	file := make([]uint16, 32768)
	dialog := openFileNameW{
		StructSize:  uint32(unsafe.Sizeof(openFileNameW{})),
		Filter:      &filter[0],
		FilterIndex: 1,
		File:        &file[0],
		MaxFile:     uint32(len(file)),
		InitialDir:  initialDir,
		Title:       title,
		Flags:       ofnExplorer | ofnFileMustExist | ofnPathMustExist | ofnNoChangeDir | ofnHideReadOnly,
		DefaultExt:  defaultExt,
	}
	r1, _, _ := procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&dialog)))
	runtime.KeepAlive(dialog)
	runtime.KeepAlive(filter)
	runtime.KeepAlive(title)
	runtime.KeepAlive(defaultExt)
	runtime.KeepAlive(initialDir)
	runtime.KeepAlive(file)
	if r1 == 0 {
		code, _, _ := procCommDlgExtendedError.Call()
		if code == 0 {
			return "", ErrCancelled
		}
		return "", fmt.Errorf("file dialog failed with code 0x%x", uint32(code))
	}
	end := 0
	for end < len(file) && file[end] != 0 {
		end++
	}
	if end == 0 {
		return "", errors.New("no IDA executable selected")
	}
	return windows.UTF16ToString(file[:end]), nil
}

func makeFilter(parts ...string) ([]uint16, error) {
	var filter []uint16
	for _, part := range parts {
		units, err := windows.UTF16FromString(part)
		if err != nil {
			return nil, err
		}
		filter = append(filter, units...)
	}
	return append(filter, 0), nil
}

func dialogInitialDir(home string) string {
	if cfg, err := LoadConfig(ConfigPath(home)); err == nil {
		return cfg.IDADir
	}
	profile := os.Getenv("USERPROFILE")
	if profile == "" {
		return ""
	}
	candidate := filepath.Join(profile, "Desktop", "tools", "IDA_9.0")
	if localDir(candidate) {
		return candidate
	}
	return profile
}
