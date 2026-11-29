package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"ghostrecon/agent"
	"ghostrecon/db"
	"ghostrecon/server"
)

func absolute(value string) string {
	if value == "" {
		return ""
	}
	path, err := filepath.Abs(value)
	if err != nil {
		log.Fatal(err)
	}
	return path
}

func main() {
	root := flag.String("root", "..", "GhostRecon repository root")
	// Debian and Kali ship only python3; a bare "python" makes every dashboard call fail.
	defaultPython := "python3"
	if runtime.GOOS == "windows" {
		defaultPython = "python"
	}
	python := flag.String("python", defaultPython, "Python interpreter")
	state := flag.String("state-dir", "", "alternate state directory")
	scope := flag.String("scope", "", "alternate scope file")
	cases := flag.String("cases-dir", "", "alternate case catalog directory")
	port := flag.String("port", "8787", "loopback port")
	flag.Parse()

	if _, err := exec.LookPath(*python); err != nil {
		log.Fatalf("Python interpreter %q not found; pass -python with the path to Python 3", *python)
	}
	bridge := agent.Bridge{Python: *python, Root: absolute(*root), State: absolute(*state), Scope: absolute(*scope), Cases: absolute(*cases)}
	if _, err := os.Stat(filepath.Join(bridge.Root, "ghostrecon.py")); err != nil {
		log.Fatal("Set -root to the GhostRecon repository")
	}
	indexDir := bridge.State
	if indexDir == "" {
		indexDir = filepath.Join(bridge.Root, "state")
	}
	if err := os.MkdirAll(indexDir, 0700); err != nil {
		log.Fatal(err)
	}
	index, err := db.Open(filepath.Join(indexDir, "case_index.sqlite"))
	if err != nil {
		log.Fatal(err)
	}
	defer index.Close()
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", *port))
	if err != nil {
		log.Fatal(err)
	}
	host := listener.Addr().String()
	dashboard := &http.Server{Handler: server.NewWithCases(bridge, host, index), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: agent.RunTimeout + 10*time.Second, IdleTimeout: 30 * time.Second}
	log.Printf("GhostRecon dashboard at http://%s", host)
	log.Fatal(dashboard.Serve(listener))
}
