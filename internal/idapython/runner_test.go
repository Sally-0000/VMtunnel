//go:build !windows

package idapython

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunnerEndToEnd(t *testing.T) {
	python3, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is unavailable")
	}
	idaDir, pythonPath, _ := fakeIDA(t)
	fakeScript := filepath.Join(idaDir, "fake_runner.py")
	writeTestFile(t, fakeScript, `import json, os, sys, time

with open(os.environ["VMTUNNEL_IDA_REQUEST"], "r", encoding="utf-8") as stream:
    request = json.load(stream)
code = request["code"]
if "SLEEP" in code:
    time.sleep(10)
if "FAIL" in code:
    result = {"exit_code": 2, "stdout": "partial", "stderr": "boom", "stdout_truncated": False, "stderr_truncated": False}
else:
    payload = {"code": code, "database": request["database"], "save": request["save"], "script": sys.argv[1]}
    result = {"exit_code": 0, "stdout": json.dumps(payload), "stderr": "", "stdout_truncated": False, "stderr_truncated": False}
with open(request["result"], "w", encoding="utf-8") as stream:
    json.dump(result, stream)
`)
	launcher := fmt.Sprintf("#!/bin/sh\nexec %q %q \"$@\"\n", python3, fakeScript)
	if err := os.WriteFile(pythonPath, []byte(launcher), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pythonPath, 0700); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	writeTestFile(t, filepath.Join(home, "Notes", "case.i64"), "database")
	if _, err := ConfigureFromPath(home, pythonPath); err != nil {
		t.Fatal(err)
	}
	runner := &Runner{Home: home}

	raw, err := runner.Run("Notes/case.i64", "print('hello')", 5*time.Second, true)
	if err != nil {
		t.Fatal(err)
	}
	var result Result
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(result.Stdout), &payload); err != nil {
		t.Fatalf("stdout %q: %v", result.Stdout, err)
	}
	if result.ExitCode != 0 || payload["code"] != "print('hello')" || payload["save"] != true ||
		payload["database"] != filepath.Join(home, "Notes", "case.i64") || !strings.HasSuffix(payload["script"].(string), "runner.py") || filepath.Dir(filepath.Dir(payload["script"].(string))) != home {
		t.Fatalf("unexpected result: %+v payload=%v", result, payload)
	}
	matches, err := filepath.Glob(filepath.Join(home, ".idapython-*"))
	if err != nil || len(matches) != 0 {
		t.Fatalf("work directory was not removed: %v %v", matches, err)
	}

	raw, err = runner.Run("Notes/case.i64", "FAIL", 5*time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 2 || result.Stderr != "boom" || result.Stdout != "partial" {
		t.Fatalf("unexpected failure result: %+v", result)
	}

	started := time.Now()
	raw, err = runner.Run("Notes/case.i64", "SLEEP", 150*time.Millisecond, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if !result.TimedOut || result.ExitCode != -1 || time.Since(started) > 4*time.Second {
		t.Fatalf("unexpected timeout result: %+v elapsed=%s", result, time.Since(started))
	}
	if _, err := (&Runner{Home: t.TempDir()}).Run("Notes/case.i64", "print(1)", time.Second, false); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("expected unconfigured error, got %v", err)
	}
}
