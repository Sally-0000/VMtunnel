package main

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"

	"vmtunnel/internal/link"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("pair NEW_DIRECTORY")
	}
	host, guest, err := link.Pair()
	if err != nil {
		log.Fatal(err)
	}
	if err := os.Mkdir(os.Args[1], 0700); err != nil {
		log.Fatal(err)
	}
	for _, id := range []link.Identity{host, guest} {
		data, err := json.Marshal(id)
		if err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(os.Args[1], id.Role+".json"), data, 0600); err != nil {
			log.Fatal(err)
		}
	}
}
