package server

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"

	"ghostrecon/intake"
)

//go:embed ui/*
var assets embed.FS

type Backend interface {
	Snapshot(context.Context) (json.RawMessage, error)
	Run(context.Context, intake.Run) (json.RawMessage, error)
	Triage(context.Context, string, string, bool) (json.RawMessage, error)
}

// SettingsBackend is optionally implemented by backends that expose live CLI/API capabilities and UI configuration.
type SettingsBackend interface {
	Capabilities(context.Context) (json.RawMessage, error)
	Configure(context.Context, []byte) (json.RawMessage, error)
	TestEngine(context.Context, string, string) (json.RawMessage, error)
}

func New(backend Backend, host string) http.Handler {
	return newHandler(backend, host, nil)
}

func newHandler(backend Backend, host string, cases *caseRoutes) http.Handler {
	mux := http.NewServeMux()
	ui, err := fs.Sub(assets, "ui")
	if err != nil {
		panic(err)
	}
	static := http.FileServerFS(ui)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		body, err := ui.Open("dashboard.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer body.Close()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.Copy(w, body)
	})
	mux.Handle("GET /ui/", http.StripPrefix("/ui/", static))
	if cases != nil {
		cases.register(mux, host)
	}
	mux.HandleFunc("GET /api/capabilities", func(w http.ResponseWriter, r *http.Request) {
		sb, ok := backend.(SettingsBackend)
		if !ok {
			http.Error(w, "Engine capabilities are unavailable.", http.StatusNotFound)
			return
		}
		result, err := sb.Capabilities(r.Context())
		reply(w, result, err)
	})
	mux.HandleFunc("POST /api/settings", func(w http.ResponseWriter, r *http.Request) {
		sb, ok := backend.(SettingsBackend)
		if !ok {
			http.Error(w, "Engine settings are unavailable.", http.StatusNotFound)
			return
		}
		var body map[string]any
		if !decode(w, r, &body, host) {
			return
		}
		raw, err := json.Marshal(body)
		if err != nil {
			reply(w, nil, intake.ErrInvalid)
			return
		}
		result, err := sb.Configure(r.Context(), raw)
		reply(w, result, err)
	})
	mux.HandleFunc("POST /api/engine/test", func(w http.ResponseWriter, r *http.Request) {
		sb, ok := backend.(SettingsBackend)
		if !ok {
			http.Error(w, "Engine test is unavailable.", http.StatusNotFound)
			return
		}
		var input struct {
			Engine string `json:"engine"`
			Model  string `json:"model"`
		}
		if !decode(w, r, &input, host) {
			return
		}
		result, err := sb.TestEngine(r.Context(), input.Engine, input.Model)
		reply(w, result, err)
	})
	mux.HandleFunc("GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		if cases != nil {
			result, err := cases.backend.SnapshotCase(r.Context(), r.URL.Query().Get("case"))
			reply(w, result, err)
			return
		}
		result, err := backend.Snapshot(r.Context())
		reply(w, result, err)
	})
	registerRuns(mux, host, backend, cases)
	mux.HandleFunc("POST /api/run", func(w http.ResponseWriter, r *http.Request) {
		var request intake.Run
		if !decode(w, r, &request, host) {
			return
		}
		if _, err := request.Args(); err != nil {
			reply(w, nil, err)
			return
		}
		if cases != nil {
			result, err := cases.backend.RunCase(r.Context(), r.URL.Query().Get("case"), request)
			reply(w, result, err)
			return
		}
		result, err := backend.Run(r.Context(), request)
		reply(w, result, err)
	})
	mux.HandleFunc("POST /api/triage", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Finding  string
			Status   string
			Escalate bool
		}
		if !decode(w, r, &request, host) {
			return
		}
		if cases != nil {
			result, err := cases.backend.TriageCase(r.Context(), r.URL.Query().Get("case"), request.Finding, request.Status, request.Escalate)
			reply(w, result, err)
			return
		}
		result, err := backend.Triage(r.Context(), request.Finding, request.Status, request.Escalate)
		reply(w, result, err)
	})
	// Reveal returns a retained credential value in the clear. It is POST so decode() enforces the same-origin,
	// JSON-only check (the server is already loopback-bound), and it exists only for cases.
	mux.HandleFunc("POST /api/reveal", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Hash string
		}
		if !decode(w, r, &request, host) {
			return
		}
		if cases == nil {
			http.Error(w, "Reveal is available only for cases.", http.StatusNotFound)
			return
		}
		result, err := cases.backend.RevealCase(r.Context(), r.URL.Query().Get("case"), request.Hash)
		reply(w, result, err)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		if !allowedHost(host, r.Host) {
			http.Error(w, "Unexpected dashboard host. Open http://"+host+"/ instead.", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// allowedHost accepts the bound loopback address and its "localhost" alias on the same port.
// Any other Host value (for example a rebinding attacker's domain) is still rejected.
func allowedHost(host, requested string) bool {
	if requested == host {
		return true
	}
	ip, port, err := net.SplitHostPort(host)
	return err == nil && net.ParseIP(ip).IsLoopback() && requested == net.JoinHostPort("localhost", port)
}

func decode(w http.ResponseWriter, r *http.Request, value any, host string) bool {
	content, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if !allowedHost(host, r.Host) || r.Header.Get("Origin") != "http://"+r.Host || content != "application/json" {
		http.Error(w, "Expected same-origin JSON", http.StatusForbidden)
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return false
	}
	return true
}

func reply(w http.ResponseWriter, result json.RawMessage, err error) {
	if err != nil {
		code := http.StatusUnprocessableEntity
		if errors.Is(err, intake.ErrInvalid) {
			code = http.StatusBadRequest
		}
		http.Error(w, publicError(err), code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(result)
}

func publicError(err error) string {
	var message intake.Message
	if errors.As(err, &message) {
		return message.Error()
	}
	if errors.Is(err, intake.ErrInvalid) {
		return "Invalid request. Check the selected options and input."
	}
	return "GhostRecon could not complete the operation. Check the case configuration and input."
}
