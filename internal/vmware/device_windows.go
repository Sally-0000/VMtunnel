// Package vmware adapts Workstation's virtual serial device to a local stream.
// Neither endpoint opens a network socket.
package vmware

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type addr string

func (a addr) Network() string { return "vmware-serial" }
func (a addr) String() string  { return string(a) }

type device struct{ *os.File }

func (d device) LocalAddr() net.Addr  { return addr(d.Name()) }
func (d device) RemoteAddr() net.Addr { return addr("serial-peer") }

func open(name string, flags uint32) (windows.Handle, error) {
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
		windows.OPEN_EXISTING, flags, 0)
}

// Pipe is always local. Only the host operator can select its name.
func Pipe(name string) (net.Conn, error) {
	if !regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`).MatchString(name) {
		return nil, errors.New("invalid local pipe name")
	}
	path := `\\.\pipe\` + name
	h, err := open(path, windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_ANONYMOUS)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w (check VM power, serial server and other clients)", path, err)
	}
	return device{os.NewFile(uintptr(h), path)}, nil
}

// Driver support for file deadlines varies. Use synchronous COM I/O with
// bounded Win32 timeouts and check the session deadline between reads.
// Only one goroutine owns the port, with no concurrent calls.
type uart struct {
	h               windows.Handle
	name            addr
	readBy, writeBy time.Time
}

func (u *uart) LocalAddr() net.Addr                { return u.name }
func (u *uart) RemoteAddr() net.Addr               { return addr("vmware") }
func (u *uart) Close() error                       { return windows.CloseHandle(u.h) }
func (u *uart) SetDeadline(t time.Time) error      { u.readBy, u.writeBy = t, t; return nil }
func (u *uart) SetReadDeadline(t time.Time) error  { u.readBy = t; return nil }
func (u *uart) SetWriteDeadline(t time.Time) error { u.writeBy = t; return nil }
func (u *uart) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if !u.readBy.IsZero() && time.Now().After(u.readBy) {
			return 0, os.ErrDeadlineExceeded
		}
		var n uint32
		err := windows.ReadFile(u.h, p, &n, nil)
		if n > 0 || err != nil {
			return int(n), err
		}
	}
}
func (u *uart) Write(p []byte) (int, error) {
	if !u.writeBy.IsZero() && time.Now().After(u.writeBy) {
		return 0, os.ErrDeadlineExceeded
	}
	var n uint32
	err := windows.WriteFile(u.h, p, &n, nil)
	if err == nil && int(n) != len(p) {
		err = io.ErrShortWrite
	}
	return int(n), err
}

func Serial(name string) (net.Conn, error) {
	if !regexp.MustCompile(`^COM[1-9][0-9]{0,2}$`).MatchString(name) {
		return nil, errors.New("expected COM1..COM999")
	}
	h, err := open(`\\.\`+name, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	if err = configure(h); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return &uart{h: h, name: addr(name)}, nil
}
func configure(h windows.Handle) error {
	if err := windows.SetupComm(h, 128<<10, 128<<10); err != nil {
		return err
	}
	var d windows.DCB
	d.DCBlength = uint32(unsafe.Sizeof(d))
	if err := windows.GetCommState(h, &d); err != nil {
		return err
	}
	d.BaudRate, d.ByteSize, d.Parity, d.StopBits = 115200, 8, 0, 0
	d.Flags = 1 | 1<<4 | 1<<12 // binary mode, DTR and RTS enabled, no flow control
	if err := windows.SetCommState(h, &d); err != nil {
		return err
	}
	// Complete after the first byte or return everything already queued.
	return windows.SetCommTimeouts(h, &windows.CommTimeouts{
		ReadIntervalTimeout: ^uint32(0), ReadTotalTimeoutMultiplier: ^uint32(0),
		ReadTotalTimeoutConstant: 500, WriteTotalTimeoutConstant: 15000,
	})
}
