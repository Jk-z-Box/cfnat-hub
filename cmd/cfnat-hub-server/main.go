package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/Jk-z-Box/cfnat-hub/internal/server"
)

var version = "dev"

func main() {
	showVersion := flag.Bool("version", false, "Print version and exit")
	hashPass := flag.Bool("hash-password", false, "Read password from stdin and print PBKDF2 salt/hash JSON")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}
	if *hashPass {
		reader := bufio.NewReader(os.Stdin)
		line, _ := reader.ReadString('\n')
		pw := strings.TrimRight(line, "\r\n")
		if pw == "" {
			fmt.Fprintln(os.Stderr, "password cannot be empty")
			os.Exit(1)
		}
		salt, hash, err := server.HashPassword(pw, "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "hash error: %v\n", err)
			os.Exit(1)
		}
		_ = json.NewEncoder(os.Stdout).Encode(map[string]string{
			"panel_password_salt": salt,
			"panel_password_hash": hash,
		})
		return
	}

	dataDir := os.Getenv("SHODAN_PANEL_DATA_DIR")
	if dataDir == "" {
		dataDir = server.DefaultDataDir
	}
	bind := os.Getenv("SHODAN_PANEL_BIND")
	if bind == "" {
		bind = server.DefaultBind
	}
	port := server.DefaultPort
	if raw := os.Getenv("SHODAN_PANEL_PORT"); raw != "" {
		if p, err := strconv.Atoi(raw); err == nil && p >= 1 && p <= 65535 {
			port = p
		}
	}
	srv, err := server.New(server.Options{
		DataDir:     dataDir,
		Bind:        bind,
		Port:        port,
		ServiceFile: os.Getenv("SHODAN_PANEL_SERVICE_FILE"),
		TLSCertFile: os.Getenv("SHODAN_PANEL_TLS_CERT"),
		TLSKeyFile:  os.Getenv("SHODAN_PANEL_TLS_KEY"),
		Version:     version,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to initialize cfnat-hub server: %v\n", err)
		os.Exit(1)
	}
	defer srv.Close()
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "server exited with error: %v\n", err)
		os.Exit(1)
	}
}
