package idareview

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type CleanupResult struct {
	KeptJobs     int
	RemovedJobs  int
	RemovedNotes int
	RemovedBytes int64
}

// Cleanup removes tool-generated review folders and status notes that are no
// longer referenced by the current ida-index.json. It never runs implicitly
// and refuses to delete anything when the index is missing or invalid.
func Cleanup(home string) (CleanupResult, error) {
	var result CleanupResult
	notes := filepath.Join(home, "Notes")
	reviews := filepath.Join(home, "IdaReviews")
	if err := requireLocalDir(notes, true); err != nil {
		return result, err
	}
	if err := requireLocalDir(reviews, false); err != nil {
		return result, err
	}
	idx, first, err := readIndex(filepath.Join(notes, indexName))
	if err != nil {
		return result, err
	}
	if first {
		return result, errors.New("missing ida-index.json; refusing cleanup without a valid index")
	}
	keep := make(map[string]bool, len(idx.Jobs))
	for _, ref := range idx.Jobs {
		keep[ref.ID] = true
	}
	result.KeptJobs = len(keep)

	entries, err := os.ReadDir(reviews)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return result, err
	}
	for _, entry := range entries {
		id := entry.Name()
		if !validID.MatchString(id) || keep[id] {
			continue
		}
		path := filepath.Join(reviews, id)
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		bytes, err := treeBytes(path)
		if err != nil {
			return result, err
		}
		if err := os.RemoveAll(path); err != nil {
			return result, err
		}
		result.RemovedJobs++
		result.RemovedBytes += bytes
	}

	noteEntries, err := os.ReadDir(notes)
	if err != nil {
		return result, err
	}
	for _, entry := range noteEntries {
		id, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok || !validID.MatchString(id) || keep[id] {
			continue
		}
		path := filepath.Join(notes, entry.Name())
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || !isToolStatus(path, id) {
			continue
		}
		if err := os.Remove(path); err != nil {
			return result, err
		}
		result.RemovedNotes++
		result.RemovedBytes += info.Size()
	}
	return result, nil
}

func requireLocalDir(path string, required bool) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) && !required {
		return nil
	}
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("expected a local %s directory", filepath.Base(path))
	}
	return nil
}

func isToolStatus(path, id string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || len(raw) > 16384 {
		return false
	}
	var s status
	if json.Unmarshal(raw, &s) != nil {
		return false
	}
	return s.ID == id && validSHA.MatchString(s.SHA256) && !s.Started.IsZero()
}

func treeBytes(root string) (int64, error) {
	var total int64
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 || entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	return total, err
}
