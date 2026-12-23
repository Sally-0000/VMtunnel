package guest

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/windows"
	"vmtunnel/internal/api"
)

func TestBoundedBuffer(t *testing.T) {
	buf := &boundedBuffer{limit: 5}
	n, err := buf.Write([]byte("abcdefgh"))
	if err != nil || n != 8 || !buf.truncated || string(buf.Bytes()) != "abcde" {
		t.Fatalf("write: %d %v %v %q", n, err, buf.truncated, buf.Bytes())
	}
}

func TestAdminRequestEnvelopeLimit(t *testing.T) {
	raw, err := json.Marshal(adminRequest{
		Command:        strings.Repeat("<", api.CommandLimit),
		TimeoutSeconds: api.MaxCommandTimeoutSeconds,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > adminRequestLimit {
		t.Fatalf("max command escapes beyond request limit: %d > %d", len(raw), adminRequestLimit)
	}
}

func TestFitAdminResult(t *testing.T) {
	result := adminResult{
		ExitCode:   3,
		Stdout:     strings.Repeat(`<&"中文`, 12000),
		Stderr:     strings.Repeat("x><&", 30000),
		TimedOut:   true,
		DurationMS: 1234,
	}
	raw, err := fitAdminResult(result)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > adminResultLimit || !json.Valid(raw) {
		t.Fatalf("invalid fitted result size %d", len(raw))
	}
	var got adminResult
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !got.StdoutTruncated || !got.StderrTruncated || got.ExitCode != 3 || !got.TimedOut {
		t.Fatalf("unexpected flags: %+v", got)
	}
	if !utf8.ValidString(got.Stdout) || !utf8.ValidString(got.Stderr) || got.Stdout == "" || got.Stderr == "" {
		t.Fatal("output was mangled")
	}
	small := adminResult{ExitCode: 0, Stdout: "one", Stderr: "two", DurationMS: 5}
	raw, err = fitAdminResult(small)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.StdoutTruncated || got.StderrTruncated || got.Stdout != "one" || got.Stderr != "two" {
		t.Fatalf("small result changed: %+v", got)
	}
}

func TestExecuteAdminCommand(t *testing.T) {
	result, err := executeAdminCommand(`echo one & echo "quoted & tag" & echo two 1>&2 & exit /b 7`, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 7 || result.TimedOut {
		t.Fatalf("exit=%d timed_out=%v stderr=%q", result.ExitCode, result.TimedOut, result.Stderr)
	}
	if !strings.Contains(result.Stdout, "one") || !strings.Contains(result.Stdout, `"quoted & tag"`) {
		t.Fatalf("unexpected stdout: %q", result.Stdout)
	}
	if !strings.Contains(result.Stderr, "two") {
		t.Fatalf("unexpected stderr: %q", result.Stderr)
	}
}

func TestExecuteAdminCommandTimeout(t *testing.T) {
	started := time.Now()
	result, err := executeAdminCommand(`ping -n 6 127.0.0.1 >nul`, 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if !result.TimedOut || result.ExitCode != -1 {
		t.Fatalf("expected timeout: %+v", result)
	}
	if elapsed := time.Since(started); elapsed > 4*time.Second {
		t.Fatalf("timeout took too long: %s", elapsed)
	}
}

func TestShellExecuteProcess(t *testing.T) {
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	handle, err := shellExecute("open", filepath.Join(systemDir, "cmd.exe"), `/D /S /C "exit /b 3"`, systemDir)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle)
	event, err := windows.WaitForSingleObject(handle, 5000)
	if err != nil || event != windows.WAIT_OBJECT_0 {
		t.Fatalf("wait: %d %v", event, err)
	}
	var code uint32
	if err := windows.GetExitCodeProcess(handle, &code); err != nil || code != 3 {
		t.Fatalf("exit: %d %v", code, err)
	}
}

type testAdminProcess struct {
	done chan struct{}
	once sync.Once
	code int
}

func newTestAdminProcess() *testAdminProcess {
	return &testAdminProcess{done: make(chan struct{})}
}

func (p *testAdminProcess) finish(code int) {
	p.once.Do(func() {
		p.code = code
		close(p.done)
	})
}

func (p *testAdminProcess) kill() error {
	p.finish(-1)
	return nil
}

func (p *testAdminProcess) close() {}

func (p *testAdminProcess) wait(timeout time.Duration) (int, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-p.done:
		return p.code, nil
	case <-timer.C:
		return -1, errAdminPipeTimeout
	}
}

func TestAdminPipeRoundTrip(t *testing.T) {
	nonce := strings.Repeat("a", 32)
	request, err := json.Marshal(adminRequest{Command: `echo pipe-output & exit /b 4`, TimeoutSeconds: 5})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := runAdminPipes(nonce, request, 10*time.Second, func() (adminHelperProcess, error) {
		proc := newTestAdminProcess()
		go func() {
			if err := runElevatedPipes(nonce); err != nil {
				proc.finish(1)
				return
			}
			proc.finish(0)
		}()
		return proc, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var result adminResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 4 || !strings.Contains(result.Stdout, "pipe-output") {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestAdminPipeRejectsInvalidRequest(t *testing.T) {
	nonce := strings.Repeat("b", 32)
	pipes, err := createAdminPipes(nonce)
	if err != nil {
		t.Fatal(err)
	}
	defer pipes.close()
	deadline := time.Now().Add(5 * time.Second)
	clientErr := make(chan error, 1)
	go func() { clientErr <- runElevatedPipes(nonce) }()
	if err := connectPipeServer(pipes.request, deadline); err != nil {
		t.Fatal(err)
	}
	if err := writePipeFrame(pipes.request, []byte(`{"command":"whoami","timeout_seconds":5,"extra":true}`), deadline); err != nil {
		t.Fatal(err)
	}
	if err := connectPipeServer(pipes.response, deadline); err != nil {
		t.Fatal(err)
	}
	pipes.closeRequest()
	raw, err := readPipeFrame(pipes.response, adminReplyLimit, deadline)
	if err != nil {
		t.Fatal(err)
	}
	pipes.closeResponse()
	if err := <-clientErr; err != nil {
		t.Fatal(err)
	}
	var reply api.Response
	if err := api.Decode(raw, &reply); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(reply.Error, "invalid elevated request") {
		t.Fatalf("unexpected reply: %+v", reply)
	}
	if err := runElevatedPipes("not-a-nonce"); err == nil {
		t.Fatal("accepted invalid nonce")
	}
}

func TestAdminPipeTimeout(t *testing.T) {
	proc := newTestAdminProcess()
	started := time.Now()
	_, err := runAdminPipes(strings.Repeat("c", 32), []byte(`{"command":"whoami","timeout_seconds":5}`), 150*time.Millisecond,
		func() (adminHelperProcess, error) { return proc, nil })
	if !errors.Is(err, errAdminPipeTimeout) {
		t.Fatalf("expected pipe timeout, got %v", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("timeout took too long: %s", elapsed)
	}
}
