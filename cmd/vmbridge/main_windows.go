package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"vmtunnel/internal/api"
	"vmtunnel/internal/link"
	"vmtunnel/internal/mcp"
	"vmtunnel/internal/vmware"
)

func main() {
	exe, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	vmx := flag.String("vmx", os.Getenv(vmware.DefaultVMXEnv), "configured Workstation VM for snapshot metadata (or set VMTUNNEL_VMX)")
	pipe := flag.String("pipe", "VMtunnel-W11", "local VMware pipe name without prefix")
	pair := flag.String("pair", filepath.Join(filepath.Dir(exe), "host.json"), "host pairing file")
	flag.Parse()
	cfg, err := link.Load(*pair, "host")
	if err != nil {
		log.Fatal(err)
	}
	bridge := &vmware.Bridge{PipeName: *pipe, VMX: *vmx, Config: cfg}
	defer bridge.Close()
	if flag.NArg() == 0 {
		if err := mcp.Serve(os.Stdin, os.Stdout, bridge.Call); err != nil {
			log.Fatal(err)
		}
		return
	}
	if flag.NArg() > 2 {
		log.Fatal("usage: vmbridge [options] [TOOL [JSON]]")
	}
	arg := flag.Arg(1)
	if arg == "" {
		arg = "{}"
	}
	raw, err := json.Marshal(api.Object{"name": flag.Arg(0), "arguments": json.RawMessage(arg)})
	if err != nil {
		log.Fatal(err)
	}
	reply, err := bridge.Call(raw)
	if err != nil {
		log.Fatal(err)
	}
	if reply.Error != "" {
		log.Fatal(reply.Error)
	}
	fmt.Println(string(reply.Data))
}
