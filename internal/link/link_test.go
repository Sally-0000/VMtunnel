package link

import (
	"bufio"
	"bytes"
	"net"
	"testing"
)

func TestSessions(t *testing.T) {
	h, g, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	client, _ := h.Config()
	server, _ := g.Config()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	done := make(chan error, 1)
	go func() {
		for range 3 {
			if err := ServeOne(b, server, func(p []byte) []byte { return p }); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	if _, err := a.Write([]byte("stale VMT1-X\n")); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, MaxResponse, 27} {
		data := bytes.Repeat([]byte("x"), n)
		got, err := Call(a, client, data)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("n=%d %d %v", n, len(got), err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// The TLS server flight and client's rejection alert may overlap.
// Drain the full flight from the otherwise unbuffered net.Pipe.
type buffered struct {
	net.Conn
	reader *bufio.Reader
}

func (b buffered) Read(p []byte) (int, error) { return b.reader.Read(p) }

func TestWrongPair(t *testing.T) {
	h, _, _ := Pair()
	_, g, _ := Pair()
	c, _ := h.Config()
	s, _ := g.Config()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	done := make(chan error, 1)
	go func() { done <- ServeOne(b, s, func([]byte) []byte { t.Error("unpaired call accepted"); return nil }) }()
	if _, err := Call(buffered{a, bufio.NewReader(a)}, c, []byte("request")); err == nil {
		t.Fatal("unpaired call")
	}
	if err := <-done; err == nil {
		t.Fatal("unpaired guest")
	}
}

func TestBadFrame(t *testing.T) {
	for _, s := range []string{"\x00\x00\x00\x00", "\xff\xff\xff\xff", "\x00\x00\x00\x05one"} {
		if _, err := receive(bytes.NewBufferString(s), MaxRequest); err == nil {
			t.Fatal("accepted invalid frame")
		}
	}
}
