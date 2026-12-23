//go:build windows

package idapython

import (
	"testing"
	"unsafe"
)

func TestOpenFileNameLayout(t *testing.T) {
	if size := unsafe.Sizeof(openFileNameW{}); size != 152 {
		t.Fatalf("OPENFILENAMEW size = %d, want 152", size)
	}
	filter, err := makeFilter("IDA executable (*.exe)", "*.exe", "All files (*.*)", "*.*")
	if err != nil {
		t.Fatal(err)
	}
	if len(filter) < 2 || filter[len(filter)-1] != 0 || filter[len(filter)-2] != 0 {
		t.Fatalf("filter is not double-NUL terminated: %v", filter)
	}
}
