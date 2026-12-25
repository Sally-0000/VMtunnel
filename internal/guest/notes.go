package guest

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"unicode/utf8"

	"vmtunnel/internal/api"
)

func (a *Agent) listNotes(req api.Request) (json.RawMessage, error) {
	if a.Notes == nil {
		return nil, errors.New("Notes unavailable")
	}
	entries, err := fs.ReadDir(a.Notes.FS(), ".")
	if err != nil {
		return nil, err
	}
	names := []string{}
	offset, limit := req.Int("offset", 0), req.Int("limit", 25)
	result := api.Object{"next_offset": nil}
	seen := 0
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !api.ValidNoteName(entry.Name()) {
			continue
		}
		seen++
		if seen <= offset {
			continue
		}
		if len(names) == limit {
			result["next_offset"] = offset + limit
			break
		}
		names = append(names, entry.Name())
	}
	result["names"] = names
	return json.Marshal(result)
}

func (a *Agent) noteOperation(req api.Request) (json.RawMessage, error) {
	name := req.Args["name"].(string)
	f, info, err := openRegular(a.Notes, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, api.ReadLimit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > api.ReadLimit || !utf8.Valid(data) {
		return nil, errors.New("expected UTF-8 note up to 8 MiB")
	}
	after, err := f.Stat()
	if err != nil || int64(len(data)) != info.Size() || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
		return nil, errors.New("note changed while reading")
	}
	text := string(data)
	if req.Name == "guest_apply_patch" {
		old := req.Args["old_text"].(string)
		i := strings.Index(text, old)
		if i < 0 || i != strings.LastIndex(text, old) {
			return nil, errors.New("old_text must match exactly once")
		}
		output := req.Args["output"].(string)
		updated := []byte(strings.Replace(text, old, req.Args["new_text"].(string), 1))
		if len(updated) > api.TextLimit {
			return nil, errors.New("result exceeds 16384 bytes")
		}
		if strings.HasSuffix(output, ".json") && !json.Valid(updated) {
			return nil, errors.New("invalid JSON note")
		}
		saved, err := a.save(output, updated)
		if err != nil {
			return nil, err
		}
		return json.Marshal(saved)
	}
	pattern, _ := req.Args["pattern"].(string)
	start, limit := req.Int("start_line", 1), req.Int("limit", 25)
	lines := []api.Object{}
	result := api.Object{"name": name, "sha256": fmt.Sprintf("%x", sha256.Sum256(data)), "next_line": nil}
	number, budget := 0, api.TextLimit
	for line := range strings.Lines(text) {
		number++
		if number < start {
			continue
		}
		line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		pos := strings.Index(line, pattern)
		if pos < 0 {
			continue
		}
		// Keep the match visible even in single-line JSON snapshots.
		lo := max(0, pos-128)
		for lo > 0 && !utf8.RuneStart(line[lo]) {
			lo--
		}
		hi := min(len(line), lo+budget)
		for hi < len(line) && !utf8.RuneStart(line[hi]) {
			hi--
		}
		if len(lines) == limit || (len(lines) > 0 && hi < len(line)) {
			result["next_line"] = number
			break
		}
		lines = append(lines, api.Object{"line": number, "text": line[lo:hi], "byte_column": lo + 1, "truncated": lo > 0 || hi < len(line)})
		budget -= hi - lo
	}
	result["lines"] = lines
	return json.Marshal(result)
}
