package idareview

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

const indexName = "ida-index.json"
const indexFormat = "vmtunnel.ida-index.v1"
const indexLimit = 20

type reference struct {
	ID      string    `json:"id"`
	SHA256  string    `json:"sample_sha256"`
	Started time.Time `json:"started_utc"`
}

type index struct {
	Format string      `json:"format"`
	Jobs   []reference `json:"jobs"`
}

var validID = regexp.MustCompile(`^ida-[0-9a-f]{12}$`)
var validSHA = regexp.MustCompile(`^[0-9a-f]{64}$`)

func readIndex(path string) (index, bool, error) {
	var v index
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return index{Format: indexFormat}, true, nil
	}
	collision := fmt.Errorf("preserved unrelated or invalid %s", indexName)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 16384 {
		return v, false, collision
	}
	f, err := os.Open(path)
	if err != nil {
		return v, false, err
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 16385))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF || v.Format != indexFormat || len(v.Jobs) > indexLimit || len(v.Jobs) == 0 {
		return v, false, collision
	}
	for _, r := range v.Jobs {
		if !validID.MatchString(r.ID) || !validSHA.MatchString(r.SHA256) || r.Started.IsZero() {
			return v, false, collision
		}
	}
	return v, false, nil
}

// The index contains only immutable references, never a cached phase. Readers
// verify id and digest against the direct note. No remote job control is needed.
func addToIndex(home string, s status) error {
	lock := filepath.Join(home, "IdaReviews", ".updating-index")
	for attempt := 0; ; attempt++ {
		err := os.Mkdir(lock, 0700)
		if err == nil {
			break
		}
		if !os.IsExist(err) || attempt == 8 {
			return fmt.Errorf("index busy: %w", err)
		}
		time.Sleep(time.Duration(attempt+1) * 15 * time.Millisecond)
	}
	defer os.Remove(lock)
	notes := filepath.Join(home, "Notes")
	v, first, err := readIndex(filepath.Join(notes, indexName))
	if err != nil {
		return err
	}
	v.Jobs = append([]reference{{s.ID, s.SHA256, s.Started}}, v.Jobs...)
	if len(v.Jobs) > indexLimit {
		v.Jobs = v.Jobs[:indexLimit]
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return publishJSON(notes, indexName, data, first)
}
