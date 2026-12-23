package guest

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"vmtunnel/internal/api"
)

type fakeIDAPython struct {
	configured bool
	calls      int
	database   string
	code       string
	timeout    time.Duration
	save       bool
	result     json.RawMessage
	err        error
}

func (f *fakeIDAPython) Configured() bool { return f.configured }

func (f *fakeIDAPython) Run(database, code string, timeout time.Duration, save bool) (json.RawMessage, error) {
	f.calls++
	f.database, f.code, f.timeout, f.save = database, code, timeout, save
	return f.result, f.err
}

func TestNotes(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	a := Agent{Notes: root}
	call := func(tool string, args api.Object, ok bool) string {
		t.Helper()
		raw, _ := json.Marshal(api.Request{Name: tool, Args: args})
		var r api.Response
		if err := json.Unmarshal(a.Handle(raw), &r); err != nil || (r.Error == "") != ok {
			t.Fatalf("%s %s %v", tool, r.Error, err)
		}
		return string(r.Data)
	}
	args := api.Object{"name": "check.txt", "text": "离线测试 🧪"}
	call("guest_write_file", args, true)
	args["text"] = "cannot replace"
	call("guest_write_file", args, false)
	got := call("guest_read_file", api.Object{"name": "check.txt"}, true)
	if !strings.Contains(got, "离线测试 🧪") {
		t.Fatal(got)
	}
	for _, name := range []string{"../a.txt", "foo.cmd", "NUL.txt", `C:\bad.md`, "a:b.txt", "a.exe.md", "foo.txt.", "invalid.json", "Lpt1.md"} {
		args["name"] = name
		call("guest_write_file", args, false)
	}
	call("guest_write_file", api.Object{"name": "big.txt", "text": strings.Repeat("x", api.TextLimit+1)}, false)
	call("guest_write_file", api.Object{"name": "bad.txt", "text": nil}, false)
	call("guest_read_file", api.Object{"name": "check.txt", "path": "foo"}, false)
	call("unknown", nil, false)
	if err := root.Symlink("check.txt", "link.txt"); err == nil {
		call("guest_read_file", api.Object{"name": "link.txt"}, false)
	}
}

func TestSICatalogInputs(t *testing.T) {
	for _, s := range []string{
		`{"name":"si_catalog","arguments":{}}`,
		`{"name":"si_catalog","arguments":{"kind":"tools","query":"process","limit":50,"offset":0}}`,
		`{"name":"si_catalog","arguments":{"kind":"resources","item":"si://processes/tree"}}`,
		`{"name":"si_catalog","arguments":{"kind":"prompts","query":"triage"}}`,
		`{"name":"si_call","arguments":{"target":"list_processes"}}`,
		`{"name":"si_call","arguments":{"kind":"tool","target":"list_processes","arguments":{"limit":10}}}`,
		`{"name":"si_call","arguments":{"kind":"resource","target":"si://processes/tree"}}`,
		`{"name":"si_call","arguments":{"kind":"prompt","target":"triage_process","arguments":{"target":"1234"}}}`,
	} {
		if _, _, err := api.Parse([]byte(s)); err != nil {
			t.Fatalf("rejected %s: %v", s, err)
		}
	}
	huge := strings.Repeat("a", api.SIArgumentsLimit)
	for _, s := range []string{
		`{"name":"si_catalog","arguments":{"kind":"tool"}}`,
		`{"name":"si_catalog","arguments":{"limit":0}}`,
		`{"name":"si_catalog","arguments":{"limit":51}}`,
		`{"name":"si_catalog","arguments":{"limit":"10"}}`,
		`{"name":"si_catalog","arguments":{"offset":-1}}`,
		`{"name":"si_catalog","arguments":{"query":7}}`,
		`{"name":"si_catalog","arguments":{"extra":true}}`,
		`{"name":"si_call","arguments":{}}`,
		`{"name":"si_call","arguments":{"target":""}}`,
		`{"name":"si_call","arguments":{"target":"list processes"}}`,
		`{"name":"si_call","arguments":{"kind":"function","target":"list_processes"}}`,
		`{"name":"si_call","arguments":{"target":"list_processes","arguments":[]}}`,
		`{"name":"si_call","arguments":{"target":"list_processes","extra":1}}`,
		`{"name":"si_call","arguments":{"target":"list_processes","arguments":{"x":"` + huge + `"}}}`,
		`{"name":"si_status","arguments":{},"tool":"a"}`,
	} {
		if _, _, err := api.Parse([]byte(s)); err == nil {
			t.Fatalf("accepted %s", s)
		}
	}
	_, catalog, err := api.Parse([]byte(`{"name":"si_catalog","arguments":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	annotations := catalog.Schema()["annotations"].(api.Object)
	if annotations["readOnlyHint"] != true || annotations["destructiveHint"] != false || annotations["openWorldHint"] != false {
		t.Fatal(annotations)
	}
	_, call, err := api.Parse([]byte(`{"name":"si_call","arguments":{"target":"list_processes"}}`))
	if err != nil {
		t.Fatal(err)
	}
	annotations = call.Schema()["annotations"].(api.Object)
	if annotations["readOnlyHint"] != false || annotations["destructiveHint"] != true || annotations["openWorldHint"] != true {
		t.Fatal(annotations)
	}
}

func TestVMExecInputs(t *testing.T) {
	for _, name := range []string{"vm-exec", "vm-exec-limited"} {
		for _, args := range []string{
			`{"command":"whoami /groups"}`,
			`{"command":"echo \"quoted & tag\"","timeout_seconds":60}`,
		} {
			if _, _, err := api.Parse([]byte(`{"name":"` + name + `","arguments":` + args + "}")); err != nil {
				t.Fatalf("rejected %s %s: %v", name, args, err)
			}
		}
		tooLong := strings.Repeat("x", api.CommandLimit+1)
		for _, args := range []string{
			`{}`,
			`{"command":""}`,
			`{"command":"   "}`,
			`{"command":"whoami\nwhoami"}`,
			`{"command":"whoami\u0000"}`,
			`{"command":"whoami","timeout_seconds":0}`,
			`{"command":"whoami","timeout_seconds":61}`,
			`{"command":"whoami","timeout_seconds":"30"}`,
			`{"command":"whoami","extra":true}`,
			`{"command":"` + tooLong + `"}`,
		} {
			if _, _, err := api.Parse([]byte(`{"name":"` + name + `","arguments":` + args + "}")); err == nil {
				t.Fatal(name, "accepted", args)
			}
		}
		_, tool, err := api.Parse([]byte(`{"name":"` + name + `","arguments":{"command":"whoami"}}`))
		if err != nil {
			t.Fatal(err)
		}
		annotations := tool.Schema()["annotations"].(api.Object)
		if annotations["readOnlyHint"] != false || annotations["destructiveHint"] != true {
			t.Fatal(name, annotations)
		}
		if !strings.Contains(strings.ToLower(tool.Description), "malware") {
			t.Fatalf("%s description does not state the malware launch restriction", name)
		}
	}
}

type fakeCommandInspector struct {
	Inspector
	adminCalls   int
	limitedCalls int
	command      string
	timeout      int
}

func (f *fakeCommandInspector) AdminCommand(command string, timeout int) (json.RawMessage, error) {
	f.adminCalls++
	f.command, f.timeout = command, timeout
	return json.RawMessage(`{"mode":"admin"}`), nil
}

func (f *fakeCommandInspector) LimitedCommand(command string, timeout int) (json.RawMessage, error) {
	f.limitedCalls++
	f.command, f.timeout = command, timeout
	return json.RawMessage(`{"mode":"limited"}`), nil
}

func TestLimitedCommandAgent(t *testing.T) {
	fake := &fakeCommandInspector{}
	agent := Agent{OS: fake}
	call := func(tool string, args api.Object) api.Response {
		t.Helper()
		raw, _ := json.Marshal(api.Request{Name: tool, Args: args})
		var response api.Response
		if err := json.Unmarshal(agent.Handle(raw), &response); err != nil {
			t.Fatal(err)
		}
		return response
	}
	response := call("vm-exec-limited", api.Object{"command": "whoami /groups", "timeout_seconds": json.Number("12")})
	if response.Error != "" || string(response.Data) != `{"mode":"limited"}` {
		t.Fatalf("response=%+v", response)
	}
	if fake.limitedCalls != 1 || fake.adminCalls != 0 || fake.command != "whoami /groups" || fake.timeout != 12 {
		t.Fatalf("unexpected dispatch: %+v", fake)
	}
	response = call("vm-exec", api.Object{"command": "whoami"})
	if response.Error != "" || string(response.Data) != `{"mode":"admin"}` {
		t.Fatalf("response=%+v", response)
	}
	if fake.adminCalls != 1 || fake.limitedCalls != 1 {
		t.Fatalf("unexpected dispatch: %+v", fake)
	}
	raw := (&Agent{}).Handle([]byte(`{"name":"vm-exec-limited","arguments":{"command":"whoami"}}`))
	if !strings.Contains(string(raw), "limited-token command runner unavailable") {
		t.Fatalf("unexpected unavailable reply: %s", raw)
	}
}

func TestIDAPython(t *testing.T) {
	for _, s := range []string{
		`{"name":"ida_python","arguments":{"database":"ida-0123456789ab","code":"print(1)"}}`,
		`{"name":"ida_python","arguments":{"database":"Notes/case.i64","code":"a=1\nb=2\t# x","timeout_seconds":60,"save":true}}`,
		`{"name":"ida_python","arguments":{"database":"IdaReviews/sub/case.idb","code":"print('ok')"}}`,
	} {
		if _, _, err := api.Parse([]byte(s)); err != nil {
			t.Fatalf("rejected %s: %v", s, err)
		}
	}
	tooLong := strings.Repeat("x", api.IDACodeLimit+1)
	for _, args := range []string{
		`{}`,
		`{"database":"Notes/case.i64"}`,
		`{"code":"print(1)"}`,
		`{"database":"","code":"print(1)"}`,
		`{"database":"Notes/case.i64","code":""}`,
		`{"database":"Notes/case.i64","code":"   "}`,
		`{"database":"Notes/case.i64","code":"print(1)\u0007"}`,
		`{"database":"Notes/case.i64","code":"print(1)\u0000"}`,
		`{"database":"Samples/case.i64","code":"print(1)"}`,
		`{"database":"Notes/case.txt","code":"print(1)"}`,
		`{"database":"Notes/../case.i64","code":"print(1)"}`,
		`{"database":"Notes/CON.i64","code":"print(1)"}`,
		`{"database":"Notes/case.i64:ads","code":"print(1)"}`,
		`{"database":"ida-0123456789AB","code":"print(1)"}`,
		`{"database":"Notes/case.i64","code":"print(1)","timeout_seconds":0}`,
		`{"database":"Notes/case.i64","code":"print(1)","timeout_seconds":61}`,
		`{"database":"Notes/case.i64","code":"print(1)","timeout_seconds":"30"}`,
		`{"database":"Notes/case.i64","code":"print(1)","save":"true"}`,
		`{"database":"Notes/case.i64","code":"print(1)","extra":true}`,
		`{"database":"Notes/case.i64","code":"` + tooLong + `"}`,
	} {
		if _, _, err := api.Parse([]byte(`{"name":"ida_python","arguments":` + args + "}")); err == nil {
			t.Fatal("accepted", args)
		}
	}
	_, tool, err := api.Parse([]byte(`{"name":"ida_python","arguments":{"database":"Notes/case.i64","code":"print(1)"}}`))
	if err != nil {
		t.Fatal(err)
	}
	annotations := tool.Schema()["annotations"].(api.Object)
	if annotations["readOnlyHint"] != false || annotations["destructiveHint"] != true {
		t.Fatal(annotations)
	}
}

func TestIDAPythonAgent(t *testing.T) {
	call := func(agent *Agent, args api.Object) (api.Object, string) {
		t.Helper()
		raw, _ := json.Marshal(api.Request{Name: "ida_python", Args: args})
		var response api.Response
		if err := json.Unmarshal(agent.Handle(raw), &response); err != nil {
			t.Fatal(err)
		}
		if response.Error != "" {
			return nil, response.Error
		}
		var data api.Object
		if err := json.Unmarshal(response.Data, &data); err != nil {
			t.Fatal(err)
		}
		return data, ""
	}
	if _, got := call(&Agent{}, api.Object{"database": "Notes/case.i64", "code": "print(1)"}); !strings.Contains(got, "unavailable") {
		t.Fatalf("unexpected unavailable error: %q", got)
	}
	fake := &fakeIDAPython{configured: true, result: json.RawMessage(`{"exit_code":0,"stdout":"ok"}`)}
	agent := Agent{IDA: fake}
	data, got := call(&agent, api.Object{"database": "Notes/case.i64", "code": "print(1)"})
	if got != "" || data["exit_code"].(float64) != 0 {
		t.Fatalf("data=%v err=%q", data, got)
	}
	if fake.calls != 1 || fake.database != "Notes/case.i64" || fake.code != "print(1)" || fake.timeout != 30*time.Second || fake.save {
		t.Fatalf("unexpected call: %+v", fake)
	}
	_, got = call(&agent, api.Object{"database": "Notes/case.i64", "code": "print(2)", "timeout_seconds": json.Number("60"), "save": true})
	if got != "" || fake.timeout != 60*time.Second || !fake.save {
		t.Fatalf("err=%q fake=%+v", got, fake)
	}
	fake.err = errors.New("IDA license unavailable")
	if _, got := call(&agent, api.Object{"database": "Notes/case.i64", "code": "print(3)"}); !strings.Contains(got, "license") {
		t.Fatalf("unexpected error: %q", got)
	}

	statusRaw, _ := json.Marshal(api.Request{Name: "vm_status", Args: api.Object{}})
	var status api.Response
	if err := json.Unmarshal(agent.Handle(statusRaw), &status); err != nil || status.Error != "" {
		t.Fatalf("status: %+v %v", status, err)
	}
	var statusData api.Object
	if err := json.Unmarshal(status.Data, &statusData); err != nil || statusData["ida_python_configured"] != true {
		t.Fatalf("unexpected status: %v %v", statusData, err)
	}
}
