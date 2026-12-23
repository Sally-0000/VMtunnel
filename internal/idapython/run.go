package idapython

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	captureLimit  = 64 << 10
	resultLimit   = 80 << 10
	resultFileMax = 512 << 10
	codeLimit     = 32 << 10
)

//go:embed runner_idalib.py
var idalibScript []byte

//go:embed runner_idat.py
var idatScript []byte

type Runner struct {
	Home string
	mu   sync.Mutex
}

type scriptResult struct {
	ExitCode        int    `json:"exit_code"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	StdoutTruncated bool   `json:"stdout_truncated"`
	StderrTruncated bool   `json:"stderr_truncated"`
}

type Result struct {
	Mode            string `json:"mode"`
	Database        string `json:"database"`
	ExitCode        int    `json:"exit_code"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	StdoutTruncated bool   `json:"stdout_truncated"`
	StderrTruncated bool   `json:"stderr_truncated"`
	TimedOut        bool   `json:"timed_out"`
	DurationMS      int64  `json:"duration_ms"`
}

func (r *Runner) Configured() bool {
	if r == nil || r.Home == "" {
		return false
	}
	_, err := LoadConfig(ConfigPath(r.Home))
	return err == nil
}

func (r *Runner) Run(database, code string, timeout time.Duration, save bool) (json.RawMessage, error) {
	if r == nil || r.Home == "" {
		return nil, errors.New("IDAPython home is not configured")
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	cfg, err := LoadConfig(ConfigPath(r.Home))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("IDAPython path is not configured; run Start.cmd or vmstart.exe --configure-ida in the guest")
		}
		return nil, fmt.Errorf("IDAPython configuration is invalid: %w", err)
	}
	dbAbs, dbRel, err := ResolveDatabase(r.Home, database)
	if err != nil {
		return nil, err
	}
	if err := ValidateCode(code); err != nil {
		return nil, err
	}
	if timeout <= 0 || timeout > 60*time.Second {
		return nil, errors.New("invalid IDAPython timeout")
	}

	reviews := filepath.Join(r.Home, "IdaReviews")
	if err := os.Mkdir(reviews, 0700); err != nil && !os.IsExist(err) {
		return nil, err
	}
	info, err := os.Lstat(reviews)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("IdaReviews must be a local directory")
	}
	work, err := os.MkdirTemp(reviews, ".idapython-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)

	requestPath := filepath.Join(work, "request.json")
	resultPath := filepath.Join(work, "result.json")
	scriptPath := filepath.Join(work, "runner.py")
	logPath := filepath.Join(work, "ida.log")
	request := struct {
		Database string `json:"database"`
		Code     string `json:"code"`
		Result   string `json:"result"`
		Save     bool   `json:"save"`
	}{Database: dbAbs, Code: code, Result: resultPath, Save: save}
	rawRequest, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(requestPath, rawRequest, 0600); err != nil {
		return nil, err
	}
	script := idatScript
	if cfg.Mode == ModeIDALib {
		script = idalibScript
	}
	if err := os.WriteFile(scriptPath, script, 0600); err != nil {
		return nil, err
	}

	started := time.Now()
	var cmd *exec.Cmd
	switch cfg.Mode {
	case ModeIDALib:
		tempDir := filepath.Join(work, "tmp")
		if err := os.MkdirAll(tempDir, 0700); err != nil {
			return nil, err
		}
		env := withoutEnv(os.Environ(), "PYTHONHOME", "PYTHONSTARTUP", "PYTHONPATH")
		env = withEnv(env, map[string]string{
			"IDADIR":               cfg.IDADir,
			"TEMP":                 tempDir,
			"TMP":                  tempDir,
			"PYTHONIOENCODING":     "utf-8",
			"PYTHONUTF8":           "1",
			"VMTUNNEL_IDA_REQUEST": requestPath,
		})
		if !idalibInstalled(cfg.Path) {
			env = withEnv(env, map[string]string{
				"PYTHONPATH": prependPath(filepath.Join(cfg.IDADir, "idalib", "python"), envValue(env, "PYTHONPATH")),
			})
		}
		cmd = exec.Command(cfg.Path, scriptPath)
		cmd.Dir = work
		cmd.Env = env
	case ModeIDAT:
		env := withEnv(os.Environ(), map[string]string{
			"IDADIR":               cfg.IDADir,
			"PYTHONIOENCODING":     "utf-8",
			"PYTHONUTF8":           "1",
			"VMTUNNEL_IDA_REQUEST": requestPath,
		})
		cmd = exec.Command(cfg.Path, "-A", "-L"+logPath, "-S"+scriptPath, dbAbs)
		cmd.Dir = work
		cmd.Env = env
	default:
		return nil, errors.New("unsupported IDAPython mode")
	}

	stdout := &boundedBuffer{limit: captureLimit}
	stderr := &boundedBuffer{limit: captureLimit}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	terminate, cleanup, err := startProcess(cmd)
	if err != nil {
		return nil, fmt.Errorf("start IDAPython: %w", err)
	}
	if cleanup != nil {
		defer cleanup()
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var waitErr error
	timedOut := false
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case waitErr = <-done:
	case <-timer.C:
		timedOut = true
		if terminate != nil {
			terminate()
		}
		select {
		case waitErr = <-done:
		case <-time.After(5 * time.Second):
			waitErr = errors.New("IDAPython did not exit after termination")
		}
	}

	result := Result{
		Mode:       string(cfg.Mode),
		Database:   dbRel,
		DurationMS: time.Since(started).Milliseconds(),
		TimedOut:   timedOut,
	}
	processCode := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			processCode = exitErr.ExitCode()
		} else {
			processCode = -1
		}
	}
	if parsed, ok := readScriptResult(resultPath); ok {
		result.ExitCode = parsed.ExitCode
		result.Stdout = parsed.Stdout
		result.Stderr = parsed.Stderr
		result.StdoutTruncated = parsed.StdoutTruncated
		result.StderrTruncated = parsed.StderrTruncated
		if processCode != 0 && result.ExitCode == 0 {
			result.ExitCode = processCode
		}
	} else {
		result.ExitCode = processCode
		result.Stdout = sanitizeOutput(stdout.Bytes())
		result.Stderr = sanitizeOutput(stderr.Bytes())
		result.StdoutTruncated = stdout.truncated
		result.StderrTruncated = stderr.truncated
		if logText, logTruncated := readBoundedRegular(logPath, captureLimit); logText != "" {
			if result.Stderr != "" {
				result.Stderr += "\n"
			}
			result.Stderr += logText
			result.StderrTruncated = result.StderrTruncated || logTruncated
		}
		if !timedOut && result.ExitCode == 0 {
			result.ExitCode = 1
			appendStderr(&result, "IDAPython exited without writing a result. Do not call qexit or os._exit from the snippet.")
		}
	}
	if timedOut {
		result.ExitCode = -1
		appendStderr(&result, "IDAPython timed out; the database may be locked or partially modified.")
	} else if result.Stderr == "" && waitErr != nil && processCode != 0 {
		result.Stderr = sanitizeOutput(stderr.Bytes())
	}
	return fitResult(result)
}

func ValidateCode(code string) error {
	if strings.TrimSpace(code) == "" {
		return errors.New("code must not be empty")
	}
	if len(code) > codeLimit {
		return fmt.Errorf("code exceeds %d UTF-8 bytes", codeLimit)
	}
	if !utf8.ValidString(code) {
		return errors.New("code is not valid UTF-8")
	}
	for _, r := range code {
		if r < 0x20 && r != '\n' && r != '\r' && r != '\t' {
			return errors.New("code contains control characters")
		}
	}
	return nil
}

func readScriptResult(path string) (scriptResult, bool) {
	var result scriptResult
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > resultFileMax {
		return result, false
	}
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &result) != nil {
		return scriptResult{}, false
	}
	return result, true
}

func sanitizeOutput(raw []byte) string {
	return strings.ToValidUTF8(string(raw), "�")
}

func readBoundedRegular(path string, limit int) (string, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 {
		return "", false
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, int64(limit+1)))
	if err != nil {
		return "", false
	}
	truncated := len(buf) > limit || info.Size() > int64(limit)
	if len(buf) > limit {
		buf = buf[:limit]
	}
	return sanitizeOutput(buf), truncated
}

func appendStderr(result *Result, message string) {
	if result.Stderr != "" {
		result.Stderr += "\n"
	}
	result.Stderr += message
}

func fitResult(result Result) (json.RawMessage, error) {
	base := result
	base.Stdout, base.Stderr = "", ""
	baseRaw, err := json.Marshal(base)
	if err != nil {
		return nil, err
	}
	budget := resultLimit - len(baseRaw) - 16
	if budget < 0 {
		return nil, errors.New("IDAPython result metadata exceeds frame size")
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
	if len(raw) > resultLimit {
		return nil, errors.New("IDAPython result exceeds frame size")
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

func idalibInstalled(pythonPath string) bool {
	pythonDir := filepath.Dir(pythonPath)
	for _, candidate := range []string{
		filepath.Join(pythonDir, "Lib", "site-packages", "idapro"),
		filepath.Join(pythonDir, "lib", "site-packages", "idapro"),
	} {
		if regular(filepath.Join(candidate, "__init__.py")) {
			return true
		}
	}
	return false
}

func prependPath(prefix, existing string) string {
	if existing == "" {
		return prefix
	}
	return prefix + string(os.PathListSeparator) + existing
}

func withoutEnv(base []string, names ...string) []string {
	drop := make(map[string]bool, len(names))
	for _, name := range names {
		drop[normalizeEnv(name)] = true
	}
	env := make([]string, 0, len(base))
	for _, item := range base {
		key, _, ok := strings.Cut(item, "=")
		if ok && drop[normalizeEnv(key)] {
			continue
		}
		env = append(env, item)
	}
	return env
}

func withEnv(base []string, values map[string]string) []string {
	replace := make(map[string]bool, len(values))
	for key := range values {
		replace[normalizeEnv(key)] = true
	}
	env := make([]string, 0, len(base)+len(values))
	for _, item := range base {
		key, _, ok := strings.Cut(item, "=")
		if ok && replace[normalizeEnv(key)] {
			continue
		}
		env = append(env, item)
	}
	for key, value := range values {
		env = append(env, key+"="+value)
	}
	return env
}

func envValue(env []string, name string) string {
	want := normalizeEnv(name)
	for _, item := range env {
		key, value, ok := strings.Cut(item, "=")
		if ok && normalizeEnv(key) == want {
			return value
		}
	}
	return ""
}

func normalizeEnv(name string) string {
	if runtime.GOOS == "windows" {
		return strings.ToUpper(name)
	}
	return name
}
