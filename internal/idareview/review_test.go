package idareview

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vmtunnel/internal/api"
	"vmtunnel/internal/guest"
)

func put(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func readStatus(t *testing.T, dir, id string) status {
	t.Helper()
	root, err := os.OpenRoot(filepath.Join(dir, "Notes"))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	agent := guest.Agent{Notes: root}
	req, _ := json.Marshal(api.Request{Name: "guest_read_file", Args: api.Object{"name": id + ".json"}})
	var res api.Response
	if json.Unmarshal(agent.Handle(req), &res) != nil || res.Error != "" {
		t.Fatalf("read failed %v", res.Error)
	}
	var rec struct {
		Text string
		More bool `json:"has_more"`
	}
	if json.Unmarshal(res.Data, &rec) != nil || rec.More {
		t.Fatal("expected single page")
	}
	var s status
	if json.Unmarshal([]byte(rec.Text), &s) != nil || s.ID != id {
		t.Fatal("invalid status")
	}
	return s
}

// Scripted time and synthetic files only. No IDA, VM, remote tools or PE code.
func TestLongReview(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "Notes"), 0700); err != nil {
		t.Fatal(err)
	}
	header := make([]byte, 96)
	copy(header, "MZ")
	header[60] = 64
	copy(header[64:], "PE\x00\x00\x64\x86")
	header[88], header[89] = 0x0b, 2
	path := filepath.Join(home, "two spaces 样本.bin")
	put(t, path, string(header))
	synctest.Test(t, func(t *testing.T) {
		var folder, id string
		var at75 status
		err := Start(path, home, func(dir string) (<-chan error, error) {
			folder, id = dir, filepath.Base(dir)
			if initial := readStatus(t, home, id); initial.Phase != "opening" || initial.SHA256 != fmt.Sprintf("%x", sha256.Sum256(header)) {
				t.Fatal("wrong initial identity")
			}
			base := filepath.Join(dir, database)
			put(t, base+".entry", "image_base=400000 entry_va=401000\nEND\n")
			done := make(chan error, 1)
			go func() {
				time.Sleep(76 * time.Second)
				at75 = readStatus(t, home, id)
				time.Sleep(64 * time.Second)
				put(t, base, "synthetic database")
				put(t, base+".summary", "image_base=400000 entry_va=401000\nfunction_count=37\nEND\n")
				done <- nil
			}()
			return done, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if at75.Duration != 75 || at75.Phase != "analyzing" || at75.Report == "" || at75.Database != "" {
			t.Fatalf("bad checkpoint %+v", at75)
		}
		s := readStatus(t, home, id)
		if s.DatabaseSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte("synthetic database"))) || s.DatabaseSize != 18 || s.Arch != "x64" {
			t.Fatalf("wrong database identity %+v", s)
		}
		if s.Duration != 140 || s.Phase != "complete" || s.Database == "" || !strings.Contains(s.Report, "function_count=37") || s.SHA256 != at75.SHA256 {
			t.Fatalf("bad terminal record %+v", s)
		}
		if _, err := os.Stat(filepath.Join(folder, "input.bin")); !os.IsNotExist(err) {
			t.Fatal("working copy left behind")
		}
		if !Regular(path) {
			t.Fatal("source removed")
		}
	})
}

func TestPartialAndFailure(t *testing.T) {
	d := t.TempDir()
	base := filepath.Join(d, database)
	put(t, base+".entry", "image_base=1\nunfinished")
	put(t, base+".summary", "image_base=1\nfunction_count=3\nEND\n")
	s := status{Started: time.Now()}
	s.refresh(d, time.Now(), true, nil)
	if s.Phase != "failed" || s.Report != "" || s.Database != "" {
		t.Fatal("missing database was accepted")
	}
	put(t, base, "data")
	put(t, base+".entry", "image_base=1\nEND\n")
	s = status{Started: time.Now()}
	s.refresh(d, time.Now(), true, errors.New("IDA stopped"))
	if s.Phase != "failed" || s.Report == "" || s.Database != "" {
		t.Fatal("exit failure lost or overclaimed")
	}
	put(t, base+".summary", "image_base=1\nfunction_count=3\n")
	s = status{Started: time.Now()}
	s.refresh(d, time.Now(), true, nil)
	if s.Phase != "failed" {
		t.Fatal("incomplete summary accepted")
	}
}

func TestBoundedStatusAndCollision(t *testing.T) {
	home := t.TempDir()
	notes := filepath.Join(home, "Notes")
	if err := os.Mkdir(notes, 0700); err != nil {
		t.Fatal(err)
	}
	s := status{ID: "ida-abc123", Phase: "complete", Report: strings.Repeat("<&汉", 1500)}
	if err := publish(notes, s, true); err != nil {
		t.Fatal(err)
	}
	if err := publish(notes, s, true); err == nil {
		t.Fatal("preexisting note adopted")
	}
	if got := readStatus(t, home, s.ID); !got.Clipped || got.Phase != "complete" || !strings.HasPrefix(s.Report, got.Report) {
		t.Fatal("lost status while limiting excerpt")
	}
}

func TestNonPE(t *testing.T) {
	d := t.TempDir()
	input := filepath.Join(d, "test.dat")
	put(t, input, "text")
	if _, err := prepare(input, d); err == nil {
		t.Fatal("accepted text")
	}
}

func TestSummaryCount(t *testing.T) {
	for _, bad := range []string{"", "xx", "-1", "0X8", "2 records"} {
		if hasCount("image_base=1\nfunction_count=" + bad + "\n") {
			t.Fatalf("invalid count accepted %q", bad)
		}
	}
	if !hasCount("image_base=1\nfunction_count=0\n") {
		t.Fatal("zero functions can be a valid IDA result")
	}
}

func TestIndex(t *testing.T) {
	home := t.TempDir()
	for _, d := range []string{"Notes", "IdaReviews"} {
		if err := os.Mkdir(filepath.Join(home, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(home, "Notes", indexName)
	for i := 0; i < 22; i++ {
		s := status{ID: fmt.Sprintf("ida-%012x", i), SHA256: fmt.Sprintf("%064x", i), Started: time.Now()}
		if err := addToIndex(home, s); err != nil {
			t.Fatal(err)
		}
	}
	idx, first, err := readIndex(path)
	if err != nil || first || len(idx.Jobs) != 20 || idx.Jobs[0].ID != "ida-000000000015" || idx.Jobs[19].ID != "ida-000000000002" {
		t.Fatalf("bad recent list %v %v", idx, err)
	}
	put(t, path, "user note")
	if err := addToIndex(home, status{}); err == nil {
		t.Fatal("index overwrote an existing note")
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "user note" {
		t.Fatal("original note changed")
	}
}

func TestParallelRegistration(t *testing.T) {
	home := t.TempDir()
	for _, d := range []string{"Notes", "IdaReviews"} {
		if err := os.Mkdir(filepath.Join(home, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 3)
	for i := range 3 {
		go func() {
			done <- addToIndex(home, status{ID: fmt.Sprintf("ida-%012x", i), SHA256: fmt.Sprintf("%064x", i), Started: time.Now()})
		}()
	}
	for range 3 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	idx, _, err := readIndex(filepath.Join(home, "Notes", indexName))
	if err != nil || len(idx.Jobs) != 3 {
		t.Fatalf("missing job from index %v", err)
	}
}

func TestCleanup(t *testing.T) {
	home := t.TempDir()
	notes := filepath.Join(home, "Notes")
	reviews := filepath.Join(home, "IdaReviews")
	for _, dir := range []string{notes, reviews} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	for i := 0; i < 22; i++ {
		id := fmt.Sprintf("ida-%012x", i)
		dir := filepath.Join(reviews, id)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(dir, "review.i64"), "database-"+id)
		put(t, filepath.Join(dir, "ida.log"), "log-"+id)
		s := status{ID: id, SHA256: fmt.Sprintf("%064x", i), Started: now, Phase: "complete"}
		if err := publish(notes, s, true); err != nil {
			t.Fatal(err)
		}
		if err := addToIndex(home, s); err != nil {
			t.Fatal(err)
		}
	}
	orphan := status{ID: "ida-eeeeeeeeeeee", SHA256: strings.Repeat("e", 64), Started: now, Phase: "complete"}
	if err := publish(notes, orphan, true); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(reviews, "user-keep"), 0700); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(reviews, "user-keep", "keep.txt"), "keep")
	put(t, filepath.Join(notes, "keep.txt"), "keep")
	put(t, filepath.Join(notes, "ida-ffffffffffff.json"), "not a tool status")

	result, err := Cleanup(home)
	if err != nil {
		t.Fatal(err)
	}
	if result.KeptJobs != 20 || result.RemovedJobs != 2 || result.RemovedNotes != 3 || result.RemovedBytes <= 0 {
		t.Fatalf("unexpected cleanup result: %+v", result)
	}
	for i := 0; i < 22; i++ {
		id := fmt.Sprintf("ida-%012x", i)
		_, err := os.Stat(filepath.Join(reviews, id))
		keep := i >= 2
		if keep != (err == nil) {
			t.Fatalf("job %s kept=%v err=%v", id, keep, err)
		}
		_, noteErr := os.Stat(filepath.Join(notes, id+".json"))
		if keep != (noteErr == nil) {
			t.Fatalf("status %s kept=%v err=%v", id, keep, noteErr)
		}
	}
	for _, path := range []string{
		filepath.Join(reviews, "user-keep", "keep.txt"),
		filepath.Join(notes, "keep.txt"),
		filepath.Join(notes, "ida-ffffffffffff.json"),
		filepath.Join(notes, indexName),
	} {
		if !Regular(path) {
			t.Fatalf("cleanup removed %s", path)
		}
	}
	for _, path := range []string{
		filepath.Join(reviews, "ida-000000000000"),
		filepath.Join(reviews, "ida-000000000001"),
		filepath.Join(notes, "ida-000000000000.json"),
		filepath.Join(notes, orphan.ID+".json"),
	} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("cleanup left %s: %v", path, err)
		}
	}
}

func TestCleanupRequiresValidIndex(t *testing.T) {
	home := t.TempDir()
	notes := filepath.Join(home, "Notes")
	reviews := filepath.Join(home, "IdaReviews")
	for _, dir := range []string{notes, reviews, filepath.Join(reviews, "ida-000000000001")} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Cleanup(home); err == nil {
		t.Fatal("cleanup ran without an index")
	}
	put(t, filepath.Join(notes, indexName), "not json")
	if _, err := Cleanup(home); err == nil {
		t.Fatal("cleanup ran with an invalid index")
	}
	if _, err := os.Stat(filepath.Join(reviews, "ida-000000000001")); err != nil {
		t.Fatalf("cleanup modified work folders despite invalid index: %v", err)
	}
}
