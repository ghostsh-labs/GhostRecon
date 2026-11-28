package dedup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Dimensions is the nomic-embed-text v1.5 output size; finding_fingerprints is vector(768).
const Dimensions = 768

// DefaultOllamaURL is Ollama's default local listener. GHOST only ever talks to it over
// HTTP; it never shells out to the ollama CLI.
const DefaultOllamaURL = "http://127.0.0.1:11434"

// ErrUnavailable marks an environment failure: Ollama unreachable, timed out, the model
// not installed, or the service busy. It never counts against a finding's attempts.
var ErrUnavailable = errors.New("embedding service unavailable")

// CheckError is a failure specific to one request while the service is up (bad status,
// malformed or empty response, wrong dimension). It counts toward the 5-attempt limit.
type CheckError struct{ Reason string }

func (e *CheckError) Error() string { return "duplicate check error: " + e.Reason }

// Embedder is what the consumer needs from the model service.
type Embedder interface {
	Embed(ctx context.Context, text string) ([]float32, error)
	// Digest returns the installed model's digest, or ErrUnavailable. It doubles as
	// the health check.
	Digest(ctx context.Context) (string, error)
}

// Ollama is the HTTP client for a local Ollama.
type Ollama struct {
	BaseURL string // DefaultOllamaURL when empty
	Model   string // e.g. "nomic-embed-text:v1.5"
	HTTP    *http.Client
}

// NewOllama returns a client with request timeouts suited to a local service.
func NewOllama(baseURL, model string) *Ollama {
	if baseURL == "" {
		baseURL = DefaultOllamaURL
	}
	return &Ollama{BaseURL: strings.TrimRight(baseURL, "/"), Model: model,
		HTTP: &http.Client{Timeout: 60 * time.Second}}
}

func (o *Ollama) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, o.BaseURL+path, rd)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := o.HTTP.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %v", ErrUnavailable, err) // refused, reset, timeout
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return 0, nil, fmt.Errorf("%w: reading response: %v", ErrUnavailable, err)
	}
	return resp.StatusCode, b, nil
}

// Embed posts to /api/embed and returns one 768-dimension vector.
func (o *Ollama) Embed(ctx context.Context, text string) ([]float32, error) {
	status, b, err := o.do(ctx, http.MethodPost, "/api/embed", map[string]any{"model": o.Model, "input": text})
	if err != nil {
		return nil, err
	}
	switch {
	case status == http.StatusNotFound || status == http.StatusServiceUnavailable:
		return nil, fmt.Errorf("%w: HTTP %d: %s", ErrUnavailable, status, short(b))
	case status != http.StatusOK:
		return nil, &CheckError{Reason: fmt.Sprintf("HTTP %d: %s", status, short(b))}
	}
	var out struct {
		Embeddings [][]float32 `json:"embeddings"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, &CheckError{Reason: "malformed embed response: " + err.Error()}
	}
	if len(out.Embeddings) != 1 || len(out.Embeddings[0]) == 0 {
		return nil, &CheckError{Reason: fmt.Sprintf("empty embedding (%d vectors returned)", len(out.Embeddings))}
	}
	if n := len(out.Embeddings[0]); n != Dimensions {
		return nil, &CheckError{Reason: fmt.Sprintf("embedding has %d dimensions, want %d", n, Dimensions)}
	}
	return out.Embeddings[0], nil
}

// Digest reads /api/tags and returns the digest Ollama reports for the configured
// model. A missing model is ErrUnavailable: the operator must install it.
func (o *Ollama) Digest(ctx context.Context) (string, error) {
	status, b, err := o.do(ctx, http.MethodGet, "/api/tags", nil)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("%w: /api/tags HTTP %d", ErrUnavailable, status)
	}
	var tags struct {
		Models []struct {
			Name   string `json:"name"`
			Model  string `json:"model"`
			Digest string `json:"digest"`
		} `json:"models"`
	}
	if err := json.Unmarshal(b, &tags); err != nil {
		return "", fmt.Errorf("%w: malformed /api/tags: %v", ErrUnavailable, err)
	}
	for _, m := range tags.Models {
		if (m.Name == o.Model || m.Model == o.Model) && m.Digest != "" {
			return m.Digest, nil
		}
	}
	return "", fmt.Errorf("%w: model %q is not installed in Ollama (install it with: ollama pull %s)", ErrUnavailable, o.Model, o.Model)
}

func short(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}
