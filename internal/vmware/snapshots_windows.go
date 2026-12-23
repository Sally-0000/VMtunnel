package vmware

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/windows"
	"vmtunnel/internal/api"
)

// Only the host operator selects the VM. Never follow paths found inside
// the snapshot dictionary or accept a VM path from a tool request.
const DefaultVMXEnv = "VMTUNNEL_VMX"

type snapshot struct {
	UID    string `json:"uid"`
	Name   string `json:"name"`
	Parent string `json:"parent_uid,omitempty"`
}

var snapshotKey = regexp.MustCompile(`(?i)^(?:snapshot\.numSnapshots|snapshot\.current|snapshot[0-9]+\.(?:displayName|parent|uid))$`)
var encodingLine = regexp.MustCompile(`(?mi)^[ \t]*\.encoding\s*=\s*"([^"]+)"`)
var escapedByte = regexp.MustCompile(`\|[0-9a-fA-F]{2}`)

func snapshotText(raw []byte) (string, error) {
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	enc := "UTF-8"
	if m := encodingLine.FindSubmatch(raw); m != nil {
		enc = strings.ToUpper(string(m[1]))
	}
	switch enc {
	case "UTF-8", "UTF8":
		if !utf8.Valid(raw) {
			return "", errors.New("invalid UTF-8 snapshot index")
		}
		return string(raw), nil
	case "GBK", "CP936", "WINDOWS-936", "GB2312":
		dst := make([]uint16, len(raw))
		const invalidCharsAreErrors = 0x8
		n, err := windows.MultiByteToWideChar(936, invalidCharsAreErrors, &raw[0], int32(len(raw)), &dst[0], int32(len(dst)))
		if err != nil {
			return "", err
		}
		return windows.UTF16ToString(dst[:n]), nil
	default:
		return "", fmt.Errorf("unsupported snapshot index encoding %q", enc)
	}
}

func parseSnapshots(raw []byte) ([]snapshot, string, error) {
	text, err := snapshotText(raw)
	if err != nil {
		return nil, "", err
	}
	fields := map[string]string{}
	for line := range strings.SplitSeq(text, "\n") {
		k, v, ok := strings.Cut(line, "=")
		k = strings.ToLower(strings.TrimSpace(k))
		if !ok || !snapshotKey.MatchString(k) {
			continue
		}
		v = strings.TrimSpace(v)
		if _, duplicate := fields[k]; duplicate || len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
			return nil, "", errors.New("inconsistent VMware snapshot index")
		}
		fields[k] = v[1 : len(v)-1]
	}
	count, err := strconv.Atoi(fields["snapshot.numsnapshots"])
	if err != nil || count < 0 || count > 10000 {
		return nil, "", errors.New("snapshot count unavailable in VMware index")
	}
	rows := make([]snapshot, 0, count)
	seen := map[string]bool{}
	for i := 0; i < count; i++ {
		prefix := fmt.Sprintf("snapshot%d.", i)
		uid := fields[prefix+"uid"]
		name, present := fields[prefix+"displayname"]
		if _, err := strconv.ParseUint(uid, 10, 32); err != nil || seen[uid] || !present {
			return nil, "", errors.New("incomplete VMware snapshot index")
		}
		seen[uid] = true
		name = escapedByte.ReplaceAllStringFunc(name, func(s string) string {
			val, _ := strconv.ParseUint(s[1:], 16, 8)
			return string([]byte{byte(val)})
		})
		if len(name) > 1024 || !utf8.ValidString(name) {
			return nil, "", errors.New("invalid snapshot name")
		}
		rows = append(rows, snapshot{uid, name, fields[prefix+"parent"]})
	}
	for _, row := range rows {
		if row.Parent != "" && row.Parent != "0" && (!seen[row.Parent] || row.Parent == row.UID) {
			return nil, "", errors.New("inconsistent snapshot parent in index")
		}
	}
	current := fields["snapshot.current"]
	if current != "" && current != "0" && !seen[current] {
		return nil, "", errors.New("current snapshot missing in index")
	}
	return rows, current, nil
}

func listSnapshots(vmx string, req api.Request) (json.RawMessage, error) {
	ext := filepath.Ext(vmx)
	if !filepath.IsAbs(vmx) || !strings.EqualFold(ext, ".vmx") || strings.HasPrefix(vmx, `\\`) {
		return nil, errors.New("configure a local absolute .vmx path with -vmx or VMTUNNEL_VMX")
	}
	if _, err := os.Stat(vmx); err != nil {
		return nil, err
	}
	f, err := os.Open(strings.TrimSuffix(vmx, ext) + ".vmsd")
	if err != nil {
		return nil, fmt.Errorf("VMware snapshot index unavailable: %w", err)
	}
	defer f.Close()
	const max = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > max {
		return nil, errors.New("snapshot index exceeds 4 MiB")
	}
	rows, current, err := parseSnapshots(raw)
	if err != nil {
		return nil, err
	}
	start := min(req.Int("offset", 0), len(rows))
	end := min(start+req.Int("limit", 50), len(rows))
	return json.Marshal(api.Object{"source": "vmsd", "vm": filepath.Base(vmx), "current_uid": current, "total_count": len(rows),
		"offset": start, "has_more": end < len(rows), "snapshots": rows[start:end]})
}
