// Package idareview records a local, analyst-started IDA task. Only its small status
// document crosses the existing read-only Notes interface.
package idareview

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

//go:embed review.idc
var script []byte

const database = "review.i64"
const maxSample = 512 << 20
const heartbeat = 15 * time.Second

type status struct {
	ID             string    `json:"id"`
	SHA256         string    `json:"sample_sha256"`
	Size           int64     `json:"sample_bytes"`
	Arch           string    `json:"architecture"`
	Phase          string    `json:"phase"`
	Started        time.Time `json:"started_utc"`
	Updated        time.Time `json:"updated_utc"`
	Duration       int64     `json:"elapsed_seconds"`
	Database       string    `json:"database,omitempty"`
	DatabaseSHA256 string    `json:"database_sha256,omitempty"`
	DatabaseSize   int64     `json:"database_bytes,omitempty"`
	Report         string    `json:"ida_excerpt,omitempty"`
	Clipped        bool      `json:"excerpt_truncated,omitempty"`
	Failure        string    `json:"error,omitempty"`
}

// Regular checks that the local artifact is a nonempty regular file.
func Regular(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.Mode().IsRegular() && st.Size() > 0
}

// The input is always data. Never forward its filename as an IDA argument.
// The SHA-256 covers exactly the bounded copy passed to the loader.
func prepare(input, dir string) (status, error) {
	var s status
	if !Regular(input) {
		return s, errors.New("select one regular PE file")
	}
	src, err := os.Open(input)
	if err != nil {
		return s, err
	}
	defer src.Close()
	before, err := src.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() > maxSample {
		return s, errors.New("expected a local PE up to 512 MiB")
	}
	dst, err := os.OpenFile(filepath.Join(dir, "input.bin"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return s, err
	}
	defer dst.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(src, maxSample+1))
	if err != nil {
		return s, err
	}
	after, err := src.Stat()
	if err != nil || n != before.Size() || n != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return s, errors.New("source changed during capture")
	}
	var dos [64]byte
	var pe [26]byte
	if _, err = dst.ReadAt(dos[:], 0); err != nil || string(dos[:2]) != "MZ" {
		return s, errors.New("invalid DOS header")
	}
	offset := int64(binary.LittleEndian.Uint32(dos[60:]))
	if _, err = dst.ReadAt(pe[:], offset); err != nil || offset < 64 || string(pe[:4]) != "PE\x00\x00" {
		return s, errors.New("invalid PE header")
	}
	machine, magic := binary.LittleEndian.Uint16(pe[4:]), binary.LittleEndian.Uint16(pe[24:])
	switch {
	case machine == 0x14c && magic == 0x10b:
		s.Arch = "x86"
	case machine == 0x8664 && magic == 0x20b:
		s.Arch = "x64"
	default:
		return s, errors.New("expected an x86 or x64 PE")
	}
	s.SHA256, s.Size = hex.EncodeToString(h.Sum(nil)), n
	s.ID = filepath.Base(dir)
	return s, os.WriteFile(filepath.Join(dir, "review.idc"), script, 0600)
}

// Never publish an unfinished IDC file, including while IDA is closing it.
func excerpt(path string) string {
	if !Regular(path) {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(data) > 8192 || !bytes.HasPrefix(data, []byte("image_base=")) || !bytes.HasSuffix(data, []byte("\nEND\n")) {
		return ""
	}
	return strings.Map(func(r rune) rune {
		if r != '\n' && (!unicode.IsPrint(r) || r == utf8.RuneError) {
			return ' '
		}
		return r
	}, string(data[:len(data)-4]))
}

func (s *status) refresh(dir string, now time.Time, finished bool, runErr error) {
	s.Updated = now.UTC()
	s.Duration = int64(now.Sub(s.Started) / time.Second)
	base := filepath.Join(dir, database)
	if s.Report == "" {
		s.Report = excerpt(base + ".entry")
	}
	s.Phase = "opening"
	if s.Report != "" {
		s.Phase = "analyzing"
	}
	if !finished {
		return
	}
	summary := excerpt(base + ".summary")
	switch {
	case runErr != nil:
		s.Failure = "IDA failed. Check the local ida.log and license. No automatic retry."
	case !Regular(base) || !hasCount(summary):
		s.Failure = "Incomplete output. Check the local database and ida.log."
	default:
		s.Phase = "verifying"
		s.Report = summary
		return
	}
	s.Phase = "failed"
}

func hasCount(summary string) bool {
	_, tail, ok := strings.Cut(summary, "\n")
	if !ok {
		return false
	}
	row, _, _ := strings.Cut(tail, "\n")
	n, ok := strings.CutPrefix(row, "function_count=")
	_, err := strconv.ParseUint(n, 10, 64)
	return ok && err == nil
}

// Hash only the closed database. Keep the job observable even if reading a
// large database takes several heartbeat intervals.
func (s *status) verifyDatabase(dir string, notify func()) error {
	path := filepath.Join(dir, database)
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() == 0 {
		return errors.New("expected a nonempty database")
	}
	h := sha256.New()
	buf := make([]byte, 256<<10)
	last := time.Now()
	var n int64
	for n < before.Size() {
		count, err := io.ReadFull(f, buf[:min(int64(len(buf)), before.Size()-n)])
		if err != nil {
			return err
		}
		h.Write(buf[:count])
		n += int64(count)
		if time.Since(last) >= heartbeat {
			notify()
			last = time.Now()
		}
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) || n != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return errors.New("database changed while it was being verified")
	}
	s.Database = filepath.Join("IdaReviews", s.ID, database)
	s.DatabaseSize = n
	s.DatabaseSHA256 = hex.EncodeToString(h.Sum(nil))
	return nil
}

// A random job reserves its own name. Existing notes are never adopted.
// Publish a whole UTF-8 JSON document via a same-directory rename.
func publish(notes string, s status, first bool) error {
	// JSON escaping can expand printable IDA text. Never lose the final
	// status because the excerpt is too long for one guest_read_file page.
	var data []byte
	for {
		var err error
		if data, err = json.Marshal(s); err != nil {
			return err
		}
		if len(data) <= 16384 {
			break
		}
		if s.Report == "" {
			return errors.New("status exceeds one Notes page")
		}
		s.Report = strings.ToValidUTF8(s.Report[:len(s.Report)/2], "")
		s.Clipped = true
	}
	return publishJSON(notes, s.ID+".json", data, first)
}

func publishJSON(notes, name string, data []byte, first bool) error {
	target := filepath.Join(notes, name)
	temp, err := os.CreateTemp(notes, ".ida-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	_, err = temp.Write(data)
	closeErr := temp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if first {
		// An exclusive link publishes the first record without replacing anything.
		return os.Link(temp.Name(), target)
	}
	return os.Rename(temp.Name(), target)
}

// Start records snapshots while the local IDA process runs. It has no RPC
// listener and the remote reader cannot supply arguments or start jobs.
func Start(input, home string, launch func(string) (<-chan error, error)) error {
	for _, name := range []string{"Notes", "IdaReviews"} {
		path := filepath.Join(home, name)
		if name == "IdaReviews" {
			if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
				return err
			}
		}
		st, err := os.Lstat(path)
		if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("expected a local %s directory", name)
		}
	}
	var uid [6]byte
	if _, err := rand.Read(uid[:]); err != nil {
		return err
	}
	dir := filepath.Join(home, "IdaReviews", "ida-"+hex.EncodeToString(uid[:]))
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	defer func() {
		if err := os.Remove(filepath.Join(dir, "input.bin")); err != nil && !errors.Is(err, os.ErrNotExist) {
			fmt.Println("Review copy retained in", dir, err)
		}
	}()
	s, err := prepare(input, dir)
	if err != nil {
		return err
	}
	notes := filepath.Join(home, "Notes")
	s.Started = time.Now().UTC()
	s.refresh(dir, s.Started, false, nil)
	if err = publish(notes, s, true); err != nil {
		return err
	}
	if err := addToIndex(home, s); err != nil {
		// A collision or a busy index must not lose an individual job.
		fmt.Println("Index not updated. Keep the Notes filename.", err)
	}
	fmt.Printf("Notes file  %s.json\nSHA-256     %s\nWork folder %s\nKeep this window open.\n", s.ID, s.SHA256, dir)
	done, runErr := launch(dir)
	if runErr == nil {
		timer := time.NewTicker(heartbeat)
		defer timer.Stop()
	wait:
		for {
			select {
			case runErr = <-done:
				break wait
			case now := <-timer.C:
				s.refresh(dir, now, false, nil)
				if err := publish(notes, s, false); err != nil {
					fmt.Println("Status update failed", err)
				}
				fmt.Printf("%s  %d s\n", s.Phase, s.Duration)
			}
		}
	}
	s.refresh(dir, time.Now(), true, runErr)
	if s.Phase == "verifying" {
		update := func() {
			s.Updated = time.Now().UTC()
			s.Duration = int64(s.Updated.Sub(s.Started) / time.Second)
			if err := publish(notes, s, false); err != nil {
				fmt.Println("Status update failed", err)
			}
		}
		update()
		if runErr = s.verifyDatabase(dir, update); runErr != nil {
			s.Phase = "failed"
			s.Failure = "Could not verify a stable IDA database. Inspect the local work folder."
		} else {
			s.Phase = "complete"
		}
		s.Updated = time.Now().UTC()
		s.Duration = int64(s.Updated.Sub(s.Started) / time.Second)
	}
	// A reader may briefly have the previous record open on Windows.
	for attempt := 0; attempt < 4; attempt++ {
		if err = publish(notes, s, false); err == nil {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("final status could not be published, inspect %s: %w", dir, err)
	}
	if runErr != nil {
		return runErr
	}
	if s.Phase != "complete" {
		return errors.New(s.Failure)
	}
	fmt.Println("IDA autoanalysis complete.", s.Database)
	fmt.Println("Database SHA-256", s.DatabaseSHA256)
	return nil
}
