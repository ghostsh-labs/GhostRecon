package intake

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// ErrWatchRunning reports a second start for a case whose continuous watcher is already active.
var ErrWatchRunning = errors.New("a continuous watcher is already running in this case")

const (
	MinWatchInterval = 15
	MaxWatchInterval = 3600
)

// Watch is a dashboard request to start a background continuous leak watcher for one case.
type Watch struct {
	Domain     string `json:"domain"`
	Org        string `json:"org"`
	Mode       string `json:"mode"`
	AutoSweep  bool   `json:"auto_sweep"`
	Interval   int    `json:"interval"`
	WebhookURL string `json:"webhook_url"`
}

func validWatchTarget(value string) bool {
	return value != "" && len(value) <= 253 && !strings.HasPrefix(value, "-") && !strings.ContainsAny(value, " \t\r\n/\\")
}

// Args returns the ghostrecon.py "watch" CLI arguments for a validated request.
func (w Watch) Args() ([]string, error) {
	domain := strings.TrimSpace(w.Domain)
	org := strings.TrimSpace(w.Org)
	if domain == "" && org == "" {
		return nil, ErrInvalid
	}
	if domain != "" && !validWatchTarget(domain) {
		return nil, ErrInvalid
	}
	if org != "" && !validWatchTarget(org) {
		return nil, ErrInvalid
	}
	mode := w.Mode
	if mode == "" {
		mode = "passive"
	}
	if mode != "passive" && mode != "active" {
		return nil, ErrInvalid
	}
	interval := w.Interval
	if interval == 0 {
		interval = 60
	}
	if interval < MinWatchInterval || interval > MaxWatchInterval {
		return nil, ErrInvalid
	}
	args := []string{"watch", "--mode=" + mode, "--interval=" + strconv.Itoa(interval), "--max-cycles=0", "--quiet"}
	if domain != "" {
		args = append(args, "--domain="+domain)
	}
	if org != "" {
		args = append(args, "--org="+org)
	}
	if w.AutoSweep {
		args = append(args, "--auto-sweep")
	}
	if webhook := strings.TrimSpace(w.WebhookURL); webhook != "" {
		if len(webhook) > 500 || strings.HasPrefix(webhook, "-") {
			return nil, ErrInvalid
		}
		parsed, err := url.Parse(webhook)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
			return nil, ErrInvalid
		}
		args = append(args, "--webhook-url="+webhook)
	}
	return args, nil
}
