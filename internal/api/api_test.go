package api

import (
	"strings"
	"testing"
)

func TestCommandToolInputs(t *testing.T) {
	for _, raw := range []string{
		`{"name":"exec_command","arguments":{"cmd":"whoami /groups"}}`,
		`{"name":"exec_command","arguments":{"cmd":"dir","workdir":"C:\\Workspace","yield_time_ms":1000,"max_output_tokens":4000}}`,
		`{"name":"exec_command_standard","arguments":{"cmd":"echo ok","yield_time_ms":250,"max_output_tokens":16384}}`,
		`{"name":"write_stdin","arguments":{"session_id":"0123456789abcdef0123456789abcdef"}}`,
		`{"name":"write_stdin","arguments":{"session_id":"0123456789abcdef0123456789abcdef","chars":"echo ok\r\n","yield_time_ms":5000,"max_output_tokens":4000}}`,
	} {
		if _, _, err := Parse([]byte(raw)); err != nil {
			t.Fatalf("rejected %s: %v", raw, err)
		}
	}
	tooLong := strings.Repeat("x", MaxStdinBytes+1)
	for _, raw := range []string{
		`{"name":"exec_command","arguments":{}}`,
		`{"name":"exec_command","arguments":{"cmd":""}}`,
		`{"name":"exec_command","arguments":{"cmd":"echo a\r\necho b"}}`,
		`{"name":"exec_command","arguments":{"cmd":"echo ok","workdir":""}}`,
		`{"name":"exec_command","arguments":{"cmd":"echo ok","workdir":"C:\\bad\u0007dir"}}`,
		`{"name":"exec_command","arguments":{"cmd":"echo ok","yield_time_ms":0}}`,
		`{"name":"exec_command","arguments":{"cmd":"echo ok","yield_time_ms":30001}}`,
		`{"name":"exec_command","arguments":{"cmd":"echo ok","max_output_tokens":0}}`,
		`{"name":"exec_command","arguments":{"cmd":"echo ok","max_output_tokens":16385}}`,
		`{"name":"exec_command","arguments":{"cmd":"echo ok","extra":true}}`,
		`{"name":"exec_command_standard","arguments":{"cmd":"echo ok","yield_time_ms":"1000"}}`,
		`{"name":"write_stdin","arguments":{}}`,
		`{"name":"write_stdin","arguments":{"session_id":"short"}}`,
		`{"name":"write_stdin","arguments":{"session_id":"0123456789ABCDEF0123456789ABCDEF"}}`,
		`{"name":"write_stdin","arguments":{"session_id":"0123456789abcdef0123456789abcdef","chars":"` + tooLong + `"}}`,
	} {
		if _, _, err := Parse([]byte(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	_, tool, err := Parse([]byte(`{"name":"exec_command","arguments":{"cmd":"whoami"}}`))
	if err != nil {
		t.Fatal(err)
	}
	annotations := tool.Schema()["annotations"].(Object)
	if annotations["readOnlyHint"] != false || annotations["destructiveHint"] != true {
		t.Fatal(annotations)
	}
	_, tool, err = Parse([]byte(`{"name":"write_stdin","arguments":{"session_id":"0123456789abcdef0123456789abcdef"}}`))
	if err != nil {
		t.Fatal(err)
	}
	annotations = tool.Schema()["annotations"].(Object)
	if annotations["readOnlyHint"] != false || annotations["destructiveHint"] != true {
		t.Fatal(annotations)
	}
}
