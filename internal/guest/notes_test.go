package guest

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"vmtunnel/internal/api"
)

func TestNoteTools(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	agent := Agent{Notes: root}
	call := func(tool string, args api.Object, ok bool) api.Object {
		t.Helper()
		b, err := json.Marshal(api.Request{Name: tool, Args: args})
		if err != nil {
			t.Fatal(err)
		}
		var r api.Response
		if err := json.Unmarshal(agent.Handle(b), &r); err != nil || (r.Error == "") != ok {
			t.Fatalf("%s: %v %s", tool, err, r.Error)
		}
		var out api.Object
		if ok {
			if err := json.Unmarshal(r.Data, &out); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	for name, body := range map[string]string{"a.md": "一\r\n二\r\n一\n", "b.txt": strings.Repeat("长", 10000) + "结束", "skip.exe": "x"} {
		if err := root.WriteFile(name, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	page := call("guest_list_dir", api.Object{"limit": 1}, true)
	if page["next_offset"] != 1.0 || page["names"].([]any)[0] != "a.md" {
		t.Fatal(page)
	}
	page = call("guest_list_dir", api.Object{"offset": 1}, true)
	if len(page["names"].([]any)) != 1 || page["names"].([]any)[0] != "b.txt" {
		t.Fatal(page)
	}
	page = call("guest_read_file", api.Object{"name": "a.md", "start_line": 2, "limit": 1}, true)
	if page["next_line"] != 3.0 || page["lines"].([]any)[0].(api.Object)["text"] != "二" {
		t.Fatal(page)
	}
	call("guest_read_file", api.Object{"name": "a.md", "start_line": 2, "byte_offset": 0}, false)
	page = call("guest_search_files", api.Object{"name": "a.md", "pattern": "一", "limit": 1}, true)
	if page["next_line"] != 3.0 {
		t.Fatal(page)
	}
	page = call("guest_search_files", api.Object{"name": "b.txt", "pattern": "结束"}, true)
	match := page["lines"].([]any)[0].(api.Object)
	if match["truncated"] != true || !strings.HasSuffix(match["text"].(string), "结束") {
		t.Fatal(page)
	}
	call("guest_search_files", api.Object{"name": "../a.md", "pattern": "x"}, false)
	args := api.Object{"name": "a.md", "old_text": "一", "new_text": "三", "output": "c.md"}
	call("guest_apply_patch", args, false)
	args["old_text"] = "二"
	call("guest_apply_patch", args, true)
	call("guest_apply_patch", args, false)
	if data, err := root.ReadFile("c.md"); err != nil || string(data) != "一\r\n三\r\n一\n" {
		t.Fatal(err, string(data))
	}
	args["output"] = "bad.json"
	call("guest_apply_patch", args, false)
	args["output"] = "../escape.md"
	call("guest_apply_patch", args, false)
}
