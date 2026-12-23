//go:build !windows

package idapython

import "os/exec"

func startProcess(cmd *exec.Cmd) (terminate func(), cleanup func(), err error) {
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	terminate = func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}
	return terminate, func() {}, nil
}
