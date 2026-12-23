package vmware

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"vmtunnel/internal/api"
	"vmtunnel/internal/guest"
	"vmtunnel/internal/link"
	"vmtunnel/internal/mcp"
)

var broker = flag.Bool("broker", false, "test the real simcp.exe next to the test exe when SI is closed")

// The pipe server stands in for Workstation and passes bytes to the real
// guest dispatcher. No Windows COM hardware or running VM is needed.
func TestWindowsPipe(t *testing.T) {
	name := fmt.Sprintf("vmtunnel-test-%d", os.Getpid())
	path, _ := windows.UTF16PtrFromString(`\\.\pipe\` + name)
	h, err := windows.CreateNamedPipe(path, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE, windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 65536, 65536, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := &uart{h: h, name: addr(name)}
	defer srv.Close()
	c, err := Pipe(name)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = windows.ConnectNamedPipe(h, nil); err != nil && err != windows.ERROR_PIPE_CONNECTED {
		t.Fatal(err)
	}

	host, g, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	gc, _ := g.Config()
	hc, _ := host.Config()
	bridge := Bridge{PipeName: name, Config: hc, conn: c}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	exe, _ := os.Executable()
	a := guest.Agent{OS: guest.Windows{}, Notes: root, SI: &guest.Broker{Path: filepath.Join(filepath.Dir(exe), "simcp.exe")}}
	defer a.SI.Close()
	calls := []api.Request{
		{Name: "vm_status", Args: api.Object{}},
		{Name: "guest_write_file", Args: api.Object{"name": "local.txt", "text": "来宾测试"}},
		{Name: "guest_read_file", Args: api.Object{"name": "local.txt"}},
		{Name: "guest_write_file", Args: api.Object{"name": "local.txt", "text": "do not replace"}},
	}
	calls = append(calls,
		api.Request{Name: "guest_file_hash", Args: api.Object{"path": "Notes/local.txt"}},
		api.Request{Name: "guest_system_info", Args: api.Object{}},
		api.Request{Name: "guest_process_snapshot", Args: api.Object{"name": "state.json"}},
		api.Request{Name: "guest_event_log", Args: api.Object{"channel": "Application", "limit": 2}},
		api.Request{Name: "guest_event_log", Args: api.Object{"channel": "System", "level": 2, "before_record_id": 1}},
	)
	if *broker {
		calls = append(calls, api.Request{Name: "si_status", Args: api.Object{}})
	}
	done := make(chan error, 1)
	go func() {
		for range calls {
			if err := link.ServeOne(srv, gc, a.Handle); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	var input, output bytes.Buffer
	for i, req := range calls {
		json.NewEncoder(&input).Encode(api.Object{"id": i + 1, "jsonrpc": "2.0", "method": "tools/call", "params": req})
	}
	if err := mcp.Serve(&input, &output, bridge.Call); err != nil {
		t.Fatal(err)
	}
	// Do not print actual process names or event contents from the test machine.
	dec := json.NewDecoder(&output)
	for i, call := range calls {
		var response struct {
			ID     int
			Result struct {
				IsError bool
				Content []struct{ Text string }
			}
		}
		if err := dec.Decode(&response); err != nil || response.ID != i+1 || len(response.Result.Content) != 1 {
			t.Fatalf("%s malformed result: %v", call.Name, err)
		}
		message := response.Result.Content[0].Text
		if response.Result.IsError != (i == 3) {
			t.Fatalf("call %d (%s) unexpected status: %s", i, call.Name, message)
		}
		if i == 3 {
			continue
		}
		var data api.Object
		if err := json.Unmarshal([]byte(message), &data); err != nil {
			t.Fatal(err)
		}
		switch call.Name {
		case "guest_file_hash":
			if data["sha256"] != fmt.Sprintf("%x", sha256.Sum256([]byte("来宾测试"))) {
				t.Fatal("wrong note hash")
			}
		case "guest_read_file":
			if data["text"] != "来宾测试" {
				t.Fatal("wrong note text")
			}
		case "guest_system_info":
			if data["os"] != "Windows" || data["build"].(float64) <= 0 || data["memory_total_bytes"].(float64) <= 0 {
				t.Fatal("system info missing")
			}
		case "guest_process_snapshot":
			content, err := root.ReadFile("state.json")
			if err != nil || data["sha256"] != fmt.Sprintf("%x", sha256.Sum256(content)) {
				t.Fatal("snapshot integrity")
			}
			var snap struct{ Processes []guest.Process }
			if err := json.Unmarshal(content, &snap); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, row := range snap.Processes {
				if row.PID == uint32(os.Getpid()) {
					found = true
				}
			}
			if !found || len(snap.Processes) != int(data["process_count"].(float64)) {
				t.Fatal("snapshot count or test PID missing")
			}
		case "guest_event_log":
			rows := data["events"].([]any)
			if data["channel"] != call.Args["channel"] || len(rows) > 2 || (call.Args["channel"] == "System" && len(rows) != 0) {
				t.Fatal("unexpected event result")
			}
			for _, item := range rows {
				row := item.(map[string]any)
				if row["record_id"] == nil || row["provider"] == nil || row["data"] != nil {
					t.Fatal("event projection")
				}
			}
			t.Logf("Windows %s metadata rows: %d", data["channel"], len(rows))
		case "si_status":
			if data["running"] != false {
				t.Fatal("expected actual cold status")
			}
		}
		t.Log("verified", call.Name)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := c.SetReadDeadline(time.Now().Add(time.Millisecond * 100)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("missing deadline")
	}
}
