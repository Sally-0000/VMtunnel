package vmware

import (
	"crypto/tls"
	"errors"
	"net"

	"vmtunnel/internal/api"
	"vmtunnel/internal/link"
)

// Bridge owns one local Workstation pipe. The MCP server invokes it serially.
type Bridge struct {
	PipeName string
	VMX      string
	Config   *tls.Config
	conn     net.Conn
}

func (b *Bridge) Close() {
	if b.conn != nil {
		b.conn.Close()
		b.conn = nil
	}
}
func (b *Bridge) Call(raw []byte) (api.Response, error) {
	var reply api.Response
	req, _, err := api.Parse(raw)
	if err != nil {
		return reply, err
	}
	if req.Name == "vm_snapshot_list" {
		reply.Data, err = listSnapshots(b.VMX, req)
		return reply, err
	}
	if b.conn == nil {
		c, err := Pipe(b.PipeName)
		if err != nil {
			return reply, err
		}
		b.conn = c
	}
	body, err := link.Call(b.conn, b.Config, raw)
	if err != nil {
		b.Close()
		return reply, err
	}
	if err := api.Decode(body, &reply); err != nil || (reply.Error == "") == (len(reply.Data) == 0) {
		b.Close()
		return api.Response{}, errors.New("invalid guest response")
	}
	return reply, nil
}
