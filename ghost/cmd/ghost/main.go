// Command ghost runs the GHOST backend: the dual-graph Postgres store, and (next
// milestones) the event-driven engine and the observation dashboard. Authorized
// web2 bug-bounty testing only; binds localhost. Never auto-submits.
// See knowledge/artex-review/04-ghost-go-design.md.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"ghost/agent"
	"ghost/db"
	"ghost/dedup"
	"ghost/server"
)

var version = "dev"

const banner = `
   ____ _   _  ___  ____ _____
  / ___| | | |/ _ \/ ___|_   _|
 | |  _| |_| | | | \___ \ | |
 | |_| |  _  | |_| |___) || |
  \____|_| |_|\___/|____/ |_|
`

func main() { os.Exit(run()) }

func run() int {
	addr := flag.String("addr", "127.0.0.1:8787", "HTTP listen address (localhost only)")
	dsn := flag.String("dsn", db.DefaultDSN(), "Postgres DSN")
	dedupOn := flag.Bool("dedup", false, "Run the Phase B duplicate-check consumer (observation only; needs a local Ollama with nomic-embed-text:v1.5). Off until B1 is accepted.")
	ollamaURL := flag.String("ollama", dedup.DefaultOllamaURL, "Local Ollama URL for duplicate-check embeddings")
	dedupRate := flag.Int("dedup-rate", 30, "Maximum duplicate-check embeddings per minute, including the burst after Ollama returns")
	live := flag.Bool("live", false, "LIVE mode: the worker makes real, gated (in-scope + anti-SSRF + rate-limited) HTTP GET requests. Default off = reasoning-only.")
	def := agent.DefaultFetchLimits
	hostRPS := flag.Float64("live-host-rps", def.HostRPS, fmt.Sprintf("Live mode: requests per second per host (max %g)", agent.MaxHostRPS))
	globalRPS := flag.Float64("live-global-rps", def.GlobalRPS, fmt.Sprintf("Live mode: requests per second across all hosts (max %g)", agent.MaxGlobalRPS))
	jitter := flag.Duration("live-jitter", def.Jitter, fmt.Sprintf("Live mode: random extra delay per host request, 0..value (max %s)", agent.MaxFetchJitter))
	maxBody := flag.Int("live-max-body", def.MaxBody, fmt.Sprintf("Live mode: response body bytes read per request (%d..%d)", agent.MinBodyCap, agent.MaxBodyCap))
	calibration := flag.String("calibration-file", "dedup/testdata/calibration_pairs.json", "Dedup calibration pairs file the labeling view reads and writes")
	flag.Parse()
	agent.LiveFetch = *live
	if err := agent.SetFetchLimits(agent.FetchLimits{HostRPS: *hostRPS, GlobalRPS: *globalRPS, Jitter: *jitter, MaxBody: *maxBody}); err != nil {
		log.Printf("[fetch] refusing to start: %v", err)
		return 2
	}

	fmt.Print(banner)
	mode := "reasoning-only"
	if *live {
		mode = "LIVE (gated in-scope HTTP)"
	}
	fmt.Printf("  GHOST %s  ·  authorized bug-bounty orchestrator  ·  %s  ·  worker: %s\n\n", version, *addr, mode)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store, err := db.Open(ctx, *dsn)
	if err != nil {
		log.Printf("[db] %v", err)
		return 1
	}
	defer store.Close()
	log.Printf("[db] connected; dual-graph schema applied; migration 001_finding_review verified")
	if *dedupOn {
		cfg := dedup.DefaultConfig()
		cfg.RatePerMinute = *dedupRate
		dedup.Start(ctx, store, dedup.NewOllama(*ollamaURL, cfg.OllamaModel()), cfg, 5*time.Second)
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           server.New(store).WithCalibrationFile(*calibration).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Printf("[http] observation dashboard on http://%s", *addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[http] %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("shutting down…")
	sc, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(sc)
	return 0
}
