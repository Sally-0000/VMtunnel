package link

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// A new stdio process may connect while the UART still contains stale bytes.
// The markers synchronize the stream only. Both peers must authenticate via TLS.
const (
	hello       = "VMT1-REQUEST\n"
	ready       = "VMT1-READY\n"
	MaxRequest  = 104 << 10
	MaxResponse = 104 << 10
	callTimeout = 95 * time.Second
)

func syncTo(c io.Reader, marker string, maxBytes int) error {
	var b [1]byte
	matched := 0
	for i := 0; maxBytes == 0 || i < maxBytes; i++ {
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return err
		}
		if b[0] != marker[matched] {
			matched = 0
		}
		if b[0] == marker[matched] {
			matched++
		}
		if matched == len(marker) {
			return nil
		}
	}
	return errors.New("serial synchronization lost")
}

func frame(c io.Writer, data []byte, limit int) error {
	if len(data) == 0 || len(data) > limit {
		return errors.New("invalid outgoing frame size")
	}
	buf := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(buf, uint32(len(data)))
	copy(buf[4:], data)
	n, err := c.Write(buf)
	if err == nil && n != len(buf) {
		return io.ErrShortWrite
	}
	return err
}

func receive(c io.Reader, limit int) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n == 0 || n > uint32(limit) {
		return nil, errors.New("invalid incoming frame size")
	}
	data := make([]byte, n)
	_, err := io.ReadFull(c, data)
	return data, err
}

// Call never repeats a request. A disconnect after Write leaves the outcome unknown.
func Call(c net.Conn, cfg *tls.Config, request []byte) ([]byte, error) {
	if err := c.SetDeadline(time.Now().Add(6 * time.Second)); err != nil {
		return nil, err
	}
	if _, err := io.WriteString(c, hello); err != nil {
		return nil, err
	}
	if err := syncTo(c, ready, MaxResponse*2); err != nil {
		return nil, fmt.Errorf("guest not ready, check COM port and vmguest: %w", err)
	}
	if err := c.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
		return nil, err
	}
	session := tls.Client(c, cfg)
	if err := session.Handshake(); err != nil {
		return nil, fmt.Errorf("guest TLS: %w", err)
	}
	if err := c.SetDeadline(time.Now().Add(callTimeout)); err != nil {
		return nil, err
	}
	if err := frame(session, request, MaxRequest); err != nil {
		return nil, err
	}
	response, err := receive(session, MaxResponse)
	if err != nil {
		return nil, fmt.Errorf("no authenticated reply, outcome unknown: %w", err)
	}
	return response, nil
}

// ServeOne leaves the underlying serial device open for the next request.
// Length-prefixed authenticated records delimit the exchange, without relying on EOF.
func ServeOne(c net.Conn, cfg *tls.Config, handle func([]byte) []byte) error {
	if err := c.SetDeadline(time.Time{}); err != nil {
		return err
	}
	if err := syncTo(c, hello, 0); err != nil {
		return err
	}
	if err := c.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
		return err
	}
	if _, err := io.WriteString(c, ready); err != nil {
		return err
	}
	session := tls.Server(c, cfg)
	if err := session.Handshake(); err != nil {
		return err
	}
	if err := c.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		return err
	}
	req, err := receive(session, MaxRequest)
	if err != nil {
		return err
	}
	reply := handle(req)
	if err := c.SetDeadline(time.Now().Add(16 * time.Second)); err != nil {
		return err
	}
	return frame(session, reply, MaxResponse)
}
