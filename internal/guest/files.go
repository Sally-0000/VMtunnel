package guest

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"vmtunnel/internal/api"
)

type noteCacheEntry struct {
	info   os.FileInfo
	sha256 [sha256.Size]byte
}

func openRegular(root *os.Root, path string) (*os.File, os.FileInfo, error) {
	if root == nil {
		return nil, nil, errors.New("directory not configured")
	}
	// Require regular files, including when a guest application placed a
	// link in one of the intermediate directories. Root enforces containment.
	for i, c := range path {
		if c != '/' {
			continue
		}
		parent, err := root.Lstat(path[:i])
		if err != nil {
			return nil, nil, err
		}
		if !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 {
			return nil, nil, errors.New("invalid directory")
		}
	}
	before, err := root.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, nil, errors.New("expected a regular file")
	}
	f, err := root.Open(path)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) {
		f.Close()
		return nil, nil, errors.New("file unavailable or changed on open")
	}
	return f, info, nil
}

func (a *Agent) fileHash(path string) (json.RawMessage, error) {
	base, relative, _ := strings.Cut(path, "/")
	root := a.Notes
	if base == "Samples" {
		root = a.Samples
	}
	f, info, err := openRegular(root, relative)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	until := time.Now().Add(60 * time.Second)
	remaining := info.Size()
	buf := make([]byte, 256<<10)
	for remaining > 0 {
		if time.Now().After(until) {
			return nil, errors.New("hashing exceeded 60 seconds")
		}
		n, err := io.ReadFull(f, buf[:min(int64(len(buf)), remaining)])
		if err != nil {
			return nil, err
		}
		h.Write(buf[:n])
		remaining -= int64(n)
	}
	after, err := f.Stat()
	if err != nil || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
		return nil, errors.New("file changed during hashing")
	}
	return json.Marshal(api.Object{"path": path, "bytes": info.Size(), "sha256": fmt.Sprintf("%x", h.Sum(nil)), "modified_utc": info.ModTime().UTC()})
}

func (a *Agent) save(name string, data []byte) (api.Object, error) {
	f, err := a.Notes.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return nil, fmt.Errorf("write failed, check for partial file %q: %w", name, err)
	}
	return api.Object{"name": name, "bytes": len(data), "sha256": fmt.Sprintf("%x", sha256.Sum256(data))}, nil
}

func (a *Agent) readNote(name string, offset int) (json.RawMessage, error) {
	f, info, err := openRegular(a.Notes, name)
	if err != nil {
		a.dropNoteCache(name)
		return nil, err
	}
	defer f.Close()
	if info.Size() > api.ReadLimit {
		a.dropNoteCache(name)
		return nil, errors.New("note exceeds 8 MiB or is not UTF-8")
	}
	if entry, ok := a.lookupNoteCache(name, info); ok {
		return a.readCachedNotePage(f, name, entry, info, offset)
	}
	data, err := io.ReadAll(io.LimitReader(f, api.ReadLimit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > api.ReadLimit || !utf8.Valid(data) {
		a.dropNoteCache(name)
		return nil, errors.New("note exceeds 8 MiB or is not UTF-8")
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(info, after) || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
		a.dropNoteCache(name)
		return nil, errors.New("note changed while reading")
	}
	if offset > len(data) || (offset < len(data) && !utf8.RuneStart(data[offset])) {
		return nil, errors.New("invalid UTF-8 byte offset")
	}
	sum := sha256.Sum256(data)
	a.storeNoteCache(name, info, sum)
	return notePage(name, sum, len(data), offset, data[offset:])
}

func (a *Agent) lookupNoteCache(name string, info os.FileInfo) (noteCacheEntry, bool) {
	a.noteMu.Lock()
	defer a.noteMu.Unlock()
	entry, ok := a.noteCache[name]
	if !ok {
		return noteCacheEntry{}, false
	}
	if !os.SameFile(entry.info, info) || entry.info.Size() != info.Size() || !entry.info.ModTime().Equal(info.ModTime()) {
		delete(a.noteCache, name)
		return noteCacheEntry{}, false
	}
	return entry, true
}

func (a *Agent) storeNoteCache(name string, info os.FileInfo, sum [sha256.Size]byte) {
	a.noteMu.Lock()
	defer a.noteMu.Unlock()
	if a.noteCache == nil {
		a.noteCache = make(map[string]noteCacheEntry)
	}
	a.noteCache[name] = noteCacheEntry{info: info, sha256: sum}
}

func (a *Agent) dropNoteCache(name string) {
	a.noteMu.Lock()
	delete(a.noteCache, name)
	a.noteMu.Unlock()
}

func (a *Agent) readCachedNotePage(f *os.File, name string, entry noteCacheEntry, info os.FileInfo, offset int) (json.RawMessage, error) {
	size := int(info.Size())
	if offset > size {
		return nil, errors.New("invalid UTF-8 byte offset")
	}
	if offset == size {
		return notePage(name, entry.sha256, size, offset, nil)
	}
	windowSize := min(api.TextLimit+utf8.UTFMax, size-offset)
	window := make([]byte, windowSize)
	if _, err := io.ReadFull(io.NewSectionReader(f, int64(offset), int64(windowSize)), window); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			a.dropNoteCache(name)
			return nil, errors.New("note changed while reading")
		}
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(info, after) || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
		a.dropNoteCache(name)
		return nil, errors.New("note changed while reading")
	}
	if !utf8.RuneStart(window[0]) {
		return nil, errors.New("invalid UTF-8 byte offset")
	}
	return notePage(name, entry.sha256, size, offset, window)
}

func notePage(name string, sum [sha256.Size]byte, size, offset int, window []byte) (json.RawMessage, error) {
	end := min(api.TextLimit, size-offset)
	if offset+end < size {
		for end > 0 && !utf8.RuneStart(window[end]) {
			end--
		}
		if end == 0 {
			return nil, errors.New("cannot split UTF-8 rune")
		}
	}
	result := api.Object{"name": name, "bytes": size, "sha256": fmt.Sprintf("%x", sum),
		"byte_offset": offset, "text": string(window[:end]), "has_more": offset+end < size}
	if offset+end < size {
		result["next_byte_offset"] = offset + end
	}
	return json.Marshal(result)
}

type Process struct {
	PID     uint32 `json:"pid"`
	PPID    uint32 `json:"parent_pid"`
	Threads uint32 `json:"thread_count"`
	Name    string `json:"name"`
}

func (a *Agent) saveProcesses(req api.Request) (json.RawMessage, error) {
	captured := time.Now().UTC()
	rows, err := a.OS.Processes()
	if err != nil {
		return nil, err
	}
	name, _ := req.Args["name"].(string)
	if name == "" {
		name = fmt.Sprintf("processes-%s-%09d.json", captured.Format("20060102T150405Z"), captured.Nanosecond())
	}
	snapshot := api.Object{"source": "Windows Toolhelp", "captured_utc": captured, "process_count": len(rows), "processes": rows}
	data, err := json.Marshal(snapshot)
	if err != nil {
		return nil, err
	}
	if len(data) > api.ReadLimit {
		return nil, errors.New("snapshot exceeds 8 MiB")
	}
	result, err := a.save(name, data)
	if err != nil {
		return nil, err
	}
	result["captured_utc"] = captured
	result["process_count"] = len(rows)
	return json.Marshal(result)
}
