package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"vmtunnel/internal/idareview"
)

func main() {
	err := run()
	if err != nil {
		fmt.Println("Review issue.", err)
	}
	fmt.Println("Press Enter to close.")
	fmt.Scanln()
	if err != nil {
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) < 2 {
		return errors.New("drag PE files onto ida-review.exe inside the guest")
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("use a standard, non-elevated guest session")
	}
	home, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
	if err != nil {
		return err
	}
	home = filepath.Join(home, "VMtunnel")
	if info, err := os.Lstat(filepath.Join(home, "Notes")); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("the VMtunnel guest installation was not found")
	}
	if len(os.Args) == 2 && os.Args[1] == "--cleanup" {
		result, err := idareview.Cleanup(home)
		if err != nil {
			return err
		}
		fmt.Printf("Retained %d indexed jobs. Removed %d work folders and %d status notes (%d bytes).\n",
			result.KeptJobs, result.RemovedJobs, result.RemovedNotes, result.RemovedBytes)
		return nil
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	// Only use the trusted local IDA installation. Never search beside the input
	// sample, in the process working directory or on PATH.
	idat := filepath.Join(filepath.Dir(self), "idat.exe")
	if !idareview.Regular(idat) {
		desktop, err := windows.KnownFolderPath(windows.FOLDERID_Desktop, 0)
		if err != nil {
			return err
		}
		idat = filepath.Join(desktop, "tools", "IDA_9.0", "idat.exe")
	}
	if !idareview.Regular(idat) || len(filepath.VolumeName(idat)) != 2 || !idareview.Regular(filepath.Join(filepath.Dir(idat), "idc", "idc.idc")) {
		return errors.New("place ida-review.exe beside idat.exe in your trusted IDA 9 installation")
	}
	launch := func(dir string) (<-chan error, error) {
		cmd := exec.Command(idat, "-A", "-Lida.log", "-oreview.i64", "-Sreview.idc", "input.bin")
		cmd.Dir = dir
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		return done, nil
	}
	var failures []error
	seen := make(map[string]bool)
	for i, arg := range os.Args[1:] {
		fmt.Printf("\nFile %d of %d\n", i+1, len(os.Args)-1)
		input, err := filepath.Abs(arg)
		if err != nil || !filepath.IsLocal(filepath.Base(input)) || len(filepath.VolumeName(input)) != 2 {
			err = errors.New("select a local file")
		} else if seen[strings.ToLower(input)] {
			fmt.Println("Duplicate path skipped.")
			continue
		} else {
			seen[strings.ToLower(input)] = true
			err = idareview.Start(input, home, launch)
		}
		if err != nil {
			fmt.Println("File skipped or failed.", err)
			failures = append(failures, fmt.Errorf("file %d: %w", i+1, err))
		}
	}
	return errors.Join(failures...)
}
