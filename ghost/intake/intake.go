package intake

import (
	"errors"
	"slices"
	"strings"
)

type Run struct {
	Mode   string
	Source string
	Kind   string
	Seed   string
	Record string
}

var ErrInvalid = errors.New("invalid investigation request")

func (r Run) Args() ([]string, error) {
	mode := r.Mode
	if mode == "" {
		mode = "passive"
	}
	if len(r.Seed) > 254 || strings.TrimSpace(r.Seed) == "" || strings.HasPrefix(r.Seed, "-") {
		return nil, ErrInvalid
	}
	switch mode {
	case "passive":
		compatible := map[string]string{"ct": "domain", "archive": "domain", "bgp": "asn", "routing": "ip", "github-org": "organization"}
		if compatible[r.Source] == "" || compatible[r.Source] != r.Kind {
			return nil, ErrInvalid
		}
	case "active":
		if !slices.Contains([]string{"dns", "tls", "headers", "robots", "sitemap", "security", "well-known"}, r.Source) ||
			(r.Kind != "domain" && r.Kind != "ip") || (r.Source == "dns" && r.Kind != "domain") {
			return nil, ErrInvalid
		}
	default:
		return nil, ErrInvalid
	}
	args := []string{"run", "--mode=" + mode, "--source=" + r.Source, "--kind=" + r.Kind, "--seed=" + r.Seed}
	if r.Record != "" {
		if r.Source != "dns" || !slices.Contains([]string{"A", "AAAA", "CNAME", "MX", "TXT", "NS"}, r.Record) {
			return nil, ErrInvalid
		}
		args = append(args, "--record="+r.Record)
	}
	return args, nil
}

// Message carries a diagnostic safe to display in the dashboard.
type Message string

func (m Message) Error() string { return string(m) }
