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

// catalogDir mirrors ghostrecon.py: the default state directory keeps cases beside it in the
// repository; any other state directory keeps them in its own cases/ subdirectory.
func catalogDir(bridge agent.Bridge, stateDir string) string {
	if bridge.Cases != "" {
		return bridge.Cases
	}
	if filepath.Clean(stateDir) == filepath.Join(bridge.Root, "state") {
		return filepath.Join(bridge.Root, "cases")
	}
	return filepath.Join(stateDir, "cases")
}

func defaultRoot() string {
	if _, err := os.Stat("ghostrecon.py"); err == nil {
		return "."
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		if _, err := os.Stat(filepath.Join(dir, "ghostrecon.py")); err == nil {
			return dir
		}
	}
	return ".."
}

func main() {
	root := flag.String("root", defaultRoot(), "GhostRecon repository root")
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
	options := server.Options{StateDir: indexDir, CasesDir: catalogDir(bridge, indexDir),
		Sweeps: &agent.Sweeper{Bridge: bridge, LogDir: indexDir},
		Watches: &agent.Watcher{Bridge: bridge, LogDir: indexDir}}
	dashboard := &http.Server{Handler: server.NewDashboard(bridge, host, index, options), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: agent.AskTimeout + 10*time.Second, IdleTimeout: 30 * time.Second}
	log.Printf("GhostRecon dashboard at http://%s", host)
	log.Fatal(dashboard.Serve(listener))
}
