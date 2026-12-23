package vmware

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSnapshotIndex(t *testing.T) {
	raw := []byte(".encoding = \"GBK\"\r\nsnapshot0.displayName = \"\xbf\xec\xd5\xd5 4\"\r\n" + `
snapshot0.uid = "4"
snapshot.numSnapshots = "2"
snapshot1.uid = "11"
snapshot1.displayName = "another |22snapshot|22"
snapshot1.parent = "4"
snapshot.current = "11"
snapshot1.description = "untrusted content not returned"
`)
	items, current, err := parseSnapshots(raw)
	if err != nil || current != "11" || items[0].Name != "快照 4" || items[1].Parent != "4" || items[1].Name != `another "snapshot"` {
		t.Fatalf("%+v %s %v", items, current, err)
	}
	for _, bad := range []string{"", `snapshot.numSnapshots = "1"`, `snapshot.numSnapshots = "-1"`, `snapshot.numSnapshots = "0"
snapshot.current = "11"`} {
		if _, _, err := parseSnapshots([]byte(bad)); err == nil {
			t.Fatal("accepted malformed snapshot index")
		}
	}
	base := filepath.Join(t.TempDir(), "local")
	if err := os.WriteFile(base+".vmx", nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base+".vmsd", raw, 0600); err != nil {
		t.Fatal(err)
	}
	b := Bridge{VMX: base + ".vmx"}
	response, err := b.Call([]byte(`{"name":"vm_snapshot_list","arguments":{"offset":1,"limit":1}}`))
	if err != nil || b.conn != nil {
		t.Fatalf("offline snapshot query: %v", err)
	}
	var result struct{ Snapshots []snapshot }
	if json.Unmarshal(response.Data, &result) != nil || len(result.Snapshots) != 1 || result.Snapshots[0].UID != "11" {
		t.Fatal("wrong page")
	}
	if _, err := b.Call([]byte(`{"name":"vm_snapshot_list","arguments":{"vmx":"other.vmx"}}`)); err == nil {
		t.Fatal("MCP selected VM")
	}
}
