package guest

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"unicode/utf8"

	"vmtunnel/internal/api"
)

func diagnosticCall(t *testing.T, a *Agent, tool string, args api.Object, ok bool) api.Object {
	t.Helper()
	raw, err := json.Marshal(api.Request{Name: tool, Args: args})
	if err != nil {
		t.Fatal(err)
	}
	var reply api.Response
	if err := json.Unmarshal(a.Handle(raw), &reply); err != nil || (reply.Error == "") != ok {
		t.Fatalf("%s: %v %s", tool, err, reply.Error)
	}
	if !ok {
		return nil
	}
	var out api.Object
	if err := json.Unmarshal(reply.Data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestBinaryHash(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	a := Agent{Samples: root}
	if err := root.Mkdir("中文", 0700); err != nil {
		t.Fatal(err)
	}
	buf := bytes.Repeat([]byte{0, 0xff, 0x81, 2, 1}, 100000)
	if err := root.WriteFile("中文/sample.bin", buf, 0600); err != nil {
		t.Fatal(err)
	}
	out := diagnosticCall(t, &a, "guest_file_hash", api.Object{"path": "Samples/中文/sample.bin"}, true)
	if out["sha256"] != fmt.Sprintf("%x", sha256.Sum256(buf)) || out["bytes"] != float64(len(buf)) || out["text"] != nil {
		t.Fatal(out)
	}
	for _, s := range []string{"Samples/../guest.json", "Samples/中文", "Notes/../Samples/a", "Samples/CON", "Samples/file:ads", "Samples//server", `Samples/..\foo`, "Samples/./file", "C:/test.bin", "Samples/."} {
		diagnosticCall(t, &a, "guest_file_hash", api.Object{"path": s}, false)
	}
	if err := root.Symlink("中文", "alias"); err == nil {
		diagnosticCall(t, &a, "guest_file_hash", api.Object{"path": "Samples/alias/sample.bin"}, false)
	}
}

type fakeInspector struct{ Inspector }

func (fakeInspector) Processes() ([]Process, error) {
	rows := make([]Process, 800)
	for i := range rows {
		rows[i] = Process{Name: "记事本.exe", PID: uint32(i)}
	}
	return rows, nil
}

func TestPagedSnapshot(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	a := Agent{Notes: root, OS: fakeInspector{}}
	meta := diagnosticCall(t, &a, "guest_process_snapshot", api.Object{}, true)
	name := meta["name"].(string)
	diagnosticCall(t, &a, "guest_process_snapshot", api.Object{"name": name}, false)
	diagnosticCall(t, &a, "guest_process_snapshot", api.Object{"name": "file.txt"}, false)
	offset := 0
	var all strings.Builder
	for {
		chunk := diagnosticCall(t, &a, "guest_read_file", api.Object{"name": name, "byte_offset": offset}, true)
		if chunk["sha256"] != meta["sha256"] {
			t.Fatal("snapshot changed")
		}
		all.WriteString(chunk["text"].(string))
		if chunk["has_more"] == false {
			break
		}
		offset = int(chunk["next_byte_offset"].(float64))
		if offset != all.Len() || offset > api.ReadLimit {
			t.Fatal("invalid continuation")
		}
	}
	if offset == 0 || !json.Valid([]byte(all.String())) || fmt.Sprintf("%x", sha256.Sum256([]byte(all.String()))) != meta["sha256"] {
		t.Fatal("snapshot readback")
	}
	if err := root.WriteFile("edge.txt", []byte(strings.Repeat("X", api.TextLimit-1)+"中文"), 0600); err != nil {
		t.Fatal(err)
	}
	part := diagnosticCall(t, &a, "guest_read_file", api.Object{"name": "edge.txt"}, true)
	if part["next_byte_offset"] != float64(api.TextLimit-1) {
		t.Fatal("split UTF-8 rune")
	}
	diagnosticCall(t, &a, "guest_read_file", api.Object{"name": "edge.txt", "byte_offset": api.TextLimit}, false)
}

func TestReadNoteCacheInvalidation(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	a := Agent{Notes: root}
	first := strings.Repeat("A", api.TextLimit-1) + "中文" + strings.Repeat("B", api.TextLimit)
	if err := root.WriteFile("cache.txt", []byte(first), 0600); err != nil {
		t.Fatal(err)
	}
	page1 := diagnosticCall(t, &a, "guest_read_file", api.Object{"name": "cache.txt"}, true)
	if page1["next_byte_offset"] != float64(api.TextLimit-1) {
		t.Fatal("first page split UTF-8 rune")
	}
	a.noteMu.Lock()
	entry, cached := a.noteCache["cache.txt"]
	a.noteMu.Unlock()
	if !cached || entry.sha256 != sha256.Sum256([]byte(first)) {
		t.Fatal("digest was not cached")
	}
	page2 := diagnosticCall(t, &a, "guest_read_file", api.Object{"name": "cache.txt", "byte_offset": api.TextLimit - 1}, true)
	if page2["sha256"] != page1["sha256"] || !strings.HasPrefix(page2["text"].(string), "中文") {
		t.Fatal("cached page mismatch")
	}
	diagnosticCall(t, &a, "guest_read_file", api.Object{"name": "cache.txt", "byte_offset": api.TextLimit}, false)

	if err := root.Remove("cache.txt"); err != nil {
		t.Fatal(err)
	}
	second := "replaced-content-替换"
	if err := root.WriteFile("cache.txt", []byte(second), 0600); err != nil {
		t.Fatal(err)
	}
	changed := diagnosticCall(t, &a, "guest_read_file", api.Object{"name": "cache.txt"}, true)
	if changed["sha256"] != fmt.Sprintf("%x", sha256.Sum256([]byte(second))) || changed["text"] != second {
		t.Fatal("stale cache returned after file replacement")
	}
}

func TestLogFilters(t *testing.T) {
	req, _, err := api.Parse([]byte(`{"name":"guest_event_log","arguments":{"channel":"System","event_id":1000,"level":0,"before_record_id":16,"include_data":true}}`))
	if err != nil || eventFilter(req) != "*[System[Level=0 and EventID=1000 and EventRecordID<16]]" {
		t.Fatal(err, eventFilter(req))
	}
	for _, args := range []string{`{"channel":"Security"}`, `{"query":"*"}`, `{"event_id":-1}`, `{"level":8}`, `{"include_data":"yes"}`, `{"before_record_id":0}`, `{"limit":51}`} {
		if _, _, err := api.Parse([]byte(`{"name":"guest_event_log","arguments":` + args + "}")); err == nil {
			t.Fatal("accepted", args)
		}
	}
	raw := `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Application Error"/><EventID>1000</EventID><EventRecordID>66</EventRecordID><Level>2</Level><TimeCreated SystemTime="2026-12-01T01:02:03Z"/></System><EventData><Data Name="AppName">demo.exe</Data><Data>` + strings.Repeat("样", 600) + `</Data></EventData></Event>`
	meta, err := parseEvent(raw, false)
	if err != nil || meta.Time == "" || meta.ID != 1000 || len(meta.Values) != 0 {
		t.Fatal(err, meta)
	}
	detail, err := parseEvent(raw, true)
	if err != nil || len(detail.Values) != 2 || detail.Values[0].Value != "demo.exe" || !detail.Truncated || !utf8.ValidString(detail.Values[1].Value) {
		t.Fatal(err, detail)
	}
}
