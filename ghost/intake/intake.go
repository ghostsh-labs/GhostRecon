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
		switch r.Source {
		case "urlscan":
			if r.Kind != "domain" {
				return nil, ErrInvalid
			}
			return []string{"urlscan", "--target=" + r.Seed}, nil
		case "dns-records":
			if r.Kind != "domain" {
				return nil, ErrInvalid
			}
			return []string{"dns-records", "--target=" + r.Seed}, nil
		case "takeover":
			if r.Kind != "domain" {
				return nil, ErrInvalid
			}
			return []string{"takeover", "--target=" + r.Seed}, nil
		case "cloud-recon":
			if r.Kind != "domain" {
				return nil, ErrInvalid
			}
			return []string{"cloud-recon", "--target=" + r.Seed}, nil
		case "github-events":
			if r.Kind != "organization" {
				return nil, ErrInvalid
			}
			return []string{"github-events", "--org=" + r.Seed}, nil
		case "github-actions":
			if r.Kind != "organization" {
				return nil, ErrInvalid
			}
			return []string{"github-actions", "--org=" + r.Seed}, nil
		case "github-search":
			if r.Kind != "domain" {
				return nil, ErrInvalid
			}
			return []string{"github-search", "--domain=" + r.Seed}, nil
		case "huggingface":
			if r.Kind != "organization" {
				return nil, ErrInvalid
			}
			return []string{"huggingface", "--org=" + r.Seed}, nil
		case "packages":
			if r.Kind != "domain" {
				return nil, ErrInvalid
			}
			return []string{"packages", "--root=" + r.Seed}, nil
		case "vulns":
			if r.Kind != "domain" {
				return nil, ErrInvalid
			}
			return []string{"vulns", "--root=" + r.Seed}, nil
		}
		compatible := map[string]string{"ct": "domain", "archive": "domain", "bgp": "asn", "routing": "ip", "github-org": "organization", "dns": "domain"}
		if compatible[r.Source] == "" || compatible[r.Source] != r.Kind {
			return nil, ErrInvalid
		}
	case "active":
		if r.Source == "probe" || r.Source == "exposures" {
			if r.Kind != "domain" && r.Kind != "ip" {
				return nil, ErrInvalid
			}
			return []string{r.Source, "--mode=active", "--target=" + r.Seed}, nil
		}
		if !slices.Contains([]string{"tls", "headers", "robots", "sitemap", "security", "well-known"}, r.Source) ||
			(r.Kind != "domain" && r.Kind != "ip") {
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
