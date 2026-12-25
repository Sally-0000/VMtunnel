package guest

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vmtunnel/internal/api"
)

func TestCommandOutputDecoderUTF8AndSanitize(t *testing.T) {
	var decoder commandOutputDecoder
	encoded := []byte("中文 ok")
	if got := decoder.Write(encoded[:2]); got != "" {
		t.Fatalf("partial rune decoded early: %q", got)
	}
	if got := decoder.Write(encoded[2:3]); got != "中" {
		t.Fatalf("first decoded chunk = %q", got)
	}
	if got := decoder.Write(append(encoded[3:], '\x1b')); got != "文 ok " {
		t.Fatalf("second decoded chunk = %q", got)
	}
	if got := decoder.Flush(); got != "" {
		t.Fatalf("unexpected flushed chunk = %q", got)
	}
}

func TestCommandOutputDecoderOEMDBCS(t *testing.T) {
	if !oemDBCSLeadByte(0xD6) {
		t.Skip("OEM code page is not DBCS")
	}
	decoder := commandOutputDecoder{mode: decoderOEM}
	if got := decoder.Write([]byte{'A', 'B', 0xD6}); got != "AB" {
		t.Fatalf("decoded DBCS prefix = %q", got)
	}
	if !bytes.Equal(decoder.pending, []byte{0xD6}) {
		t.Fatalf("pending DBCS lead byte = %x", decoder.pending)
	}
	want := sanitizeDecodedCommandOutput(decodeOEM([]byte{0xD6, 0xD0}))
	if got := decoder.Write([]byte{0xD0}); got != want || len(decoder.pending) != 0 {
		t.Fatalf("decoded DBCS pair = %q pending=%x want=%q", got, decoder.pending, want)
	}
}

func TestResolveCommandWorkdir(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveCommandWorkdir("sub", root); err != nil || got != filepath.Join(root, "sub") {
		t.Fatalf("relative workdir = %q, %v", got, err)
	}
	if got, err := resolveCommandWorkdir(root, `C:\`); err != nil || got != root {
		t.Fatalf("absolute workdir = %q, %v", got, err)
	}
	if _, err := resolveCommandWorkdir(`\\server\share`, root); err == nil {
		t.Fatal("accepted UNC workdir")
	}
}

func TestValidateSessionCommand(t *testing.T) {
	if err := validateSessionCommand("echo ok", `C:\Workspace`); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{"", ""}, {"echo a\r\necho b", ""}, {"echo ok", "C:\\bad\x07dir"}} {
		if err := validateSessionCommand(pair[0], pair[1]); err == nil {
			t.Fatalf("accepted %q %q", pair[0], pair[1])
		}
	}
}

func TestWindowsCommandSession(t *testing.T) {
	agent := Agent{OS: Windows{}}
	call := func(tool string, args api.Object) (api.Object, string) {
		t.Helper()
		raw, err := json.Marshal(api.Request{Name: tool, Args: args})
		if err != nil {
			t.Fatal(err)
		}
		var reply api.Response
		if err := json.Unmarshal(agent.Handle(raw), &reply); err != nil {
			t.Fatal(err)
		}
		if reply.Error != "" {
			return nil, reply.Error
		}
		var out api.Object
		if err := json.Unmarshal(reply.Data, &out); err != nil {
			t.Fatal(err)
		}
		return out, ""
	}
	if hasAdminToken() {
		out, problem := call("exec_command", api.Object{"cmd": "echo system-session-ok & exit /b 3", "yield_time_ms": json.Number("5000"), "max_output_tokens": json.Number("100")})
		if problem != "" {
			t.Fatal(problem)
		}
		if out["exit_code"] != 3.0 || out["running"] != false || !strings.Contains(out["output"].(string), "system-session-ok") {
			t.Fatalf("system session reply: %v", out)
		}
	} else if _, problem := call("exec_command", api.Object{"cmd": "whoami"}); !strings.Contains(problem, "requires vmguest to run elevated or as SYSTEM") {
		t.Fatalf("unexpected non-elevated exec_command error: %q", problem)
	}
	out, problem := call("exec_command_standard", api.Object{"cmd": "echo standard-session-ok & exit /b 4", "yield_time_ms": json.Number("5000"), "max_output_tokens": json.Number("100")})
	if problem != "" {
		if strings.Contains(strings.ToLower(problem), "interactive user") || strings.Contains(strings.ToLower(problem), "service token") {
			t.Skip(problem)
		}
		t.Fatal(problem)
	}
	if out["exit_code"] != 4.0 || out["running"] != false || out["privilege"] != "standard" || out["elevated"] != false || !strings.Contains(out["output"].(string), "standard-session-ok") {
		t.Fatalf("standard session reply: %v", out)
	}
}

func TestWindowsCommandSessionContinues(t *testing.T) {
	agent := &Agent{OS: Windows{}}
	first, problem := commandCall(t, agent, "exec_command_standard", api.Object{
		"cmd": "ping -n 2 127.0.0.1 >nul & echo standard-continued", "yield_time_ms": json.Number("20"), "max_output_tokens": json.Number("100"),
	})
	if problem != "" {
		if strings.Contains(strings.ToLower(problem), "interactive user") || strings.Contains(strings.ToLower(problem), "service token") {
			t.Skip(problem)
		}
		t.Fatal(problem)
	}
	sessionID, _ := first["session_id"].(string)
	if sessionID == "" || first["running"] != true || first["exit_code"] != nil {
		t.Fatalf("command did not remain running: %v", first)
	}
	second, problem := commandCall(t, agent, "write_stdin", api.Object{
		"session_id": sessionID, "yield_time_ms": json.Number("5000"), "max_output_tokens": json.Number("100"),
	})
	if problem != "" {
		t.Fatal(problem)
	}
	if second["running"] != false || second["exit_code"] != 0.0 || second["session_id"] != nil || !strings.Contains(second["output"].(string), "standard-continued") {
		t.Fatalf("unexpected continuation reply: %v", second)
	}
}
