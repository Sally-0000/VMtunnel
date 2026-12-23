package main

import (
	"flag"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vmtunnel/internal/guest"
	"vmtunnel/internal/idapython"
	"vmtunnel/internal/link"
	"vmtunnel/internal/vmware"
)

func openDir(path string) *os.Root {
	if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
		log.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		log.Fatalf("%s must be a local directory", path)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		log.Fatal(err)
	}
	return root
}

func main() {
	port := flag.String("port", "COM1", "VMware virtual COM port")
	elevatedRun := flag.String("elevated-run", "", "internal: execute one elevated command over pipes")
	flag.Parse()
	if *elevatedRun != "" {
		if err := guest.RunElevated(*elevatedRun); err != nil {
			log.Fatal(err)
		}
		return
	}
	exe, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	dir := filepath.Dir(exe)
	cfg, err := link.Load(filepath.Join(dir, "guest.json"), "guest")
	if err != nil {
		log.Fatal(err)
	}
	path := filepath.Join(dir, "Notes")
	root := openDir(path)
	defer root.Close()
	samples := openDir(filepath.Join(dir, "Samples"))
	defer samples.Close()
	agent := guest.Agent{OS: guest.Windows{}, Samples: samples, Notes: root, SI: &guest.Broker{Path: filepath.Join(dir, "SI", "simcp.exe")}, IDA: &idapython.Runner{Home: dir}}
	defer agent.SI.Close()
	serial, err := vmware.Serial(strings.ToUpper(*port))
	if err != nil {
		log.Fatal(err)
	}
	defer serial.Close()
	log.Printf("VMtunnel ready on %s. Keep this console open. Notes: %s", *port, path)
	for {
		if err := link.ServeOne(serial, cfg, agent.Handle); err != nil {
			log.Printf("serial session ended: %v", err)
			time.Sleep(300 * time.Millisecond)
		}
	}
}
