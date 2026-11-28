package dedup

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"testing"
)

// Calibration diagnostics over testdata/calibration_pairs.json. Opt-in and assertion-
// free: they report numbers for the operator and never apply thresholds.
//
//	GHOST_CALIBRATION_MEASURE=1  redaction survival per field (no model calls)
//	GHOST_CALIBRATION_SWEEP=1    real cosine per pair via the local Ollama
//	                             (also needs GHOST_OLLAMA_TESTS=1)

type calSide struct{ Title, Summary, Component, IssueClass, Host string }

type calPair struct {
	ID            string
	A, B          map[string]string
	ProposedLabel string  `json:"proposed_label"`
	OperatorLabel *string `json:"operator_label"`
}

func loadCalibration(t *testing.T) []calPair {
	t.Helper()
	raw, err := os.ReadFile("testdata/calibration_pairs.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Pairs []calPair }
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f.Pairs
}

func calPayload(s map[string]string) map[string]any {
	return map[string]any{"summary": s["title"], "rationale": s["summary"], "dedup_component": s["component"]}
}

func TestCalibrationRedactionSurvival(t *testing.T) {
	if os.Getenv("GHOST_CALIBRATION_MEASURE") != "1" {
		t.Skip("set GHOST_CALIBRATION_MEASURE=1")
	}
	t.Logf("redaction %s, vocabulary %d terms", RedactionVersion, len(approvedTerms))
	seen := map[string]bool{}
	type tally struct{ intact, trimmed, missing int }
	var tt, ts, tc tally
	n, anyMissing := 0, 0
	var missingList []string
	dropped := map[string]int{}
	bucket := func(src, out string, tl *tally) {
		if out == "" {
			tl.missing++
			return
		}
		if len(strings.Fields(out)) == sourceWordCount(src) {
			tl.intact++
		} else {
			tl.trimmed++
		}
	}
	for _, p := range loadCalibration(t) {
		for tag, s := range map[string]map[string]string{"a": p.A, "b": p.B} {
			k := s["title"] + "|" + s["summary"] + "|" + s["component"]
			if seen[k] {
				continue
			}
			seen[k] = true
			n++
			f, missing := Build(calPayload(s))
			bucket(s["title"], f.Title, &tt)
			bucket(s["summary"], f.Summary, &ts)
			bucket(s["component"], f.Component, &tc)
			if len(missing) > 0 {
				anyMissing++
				missingList = append(missingList, p.ID+tag+"("+strings.Join(missing, ",")+")")
			}
			for _, src := range []string{s["title"], s["summary"], s["component"]} {
				for _, w := range droppedWords(src) {
					dropped[w]++
				}
			}
		}
	}
	t.Logf("%d unique findings", n)
	t.Logf("title:     intact %d, trimmed %d, sanitized-needed %d", tt.intact, tt.trimmed, tt.missing)
	t.Logf("summary:   intact %d, trimmed %d, sanitized-needed %d", ts.intact, ts.trimmed, ts.missing)
	t.Logf("component: intact %d, trimmed %d, sanitized-needed %d", tc.intact, tc.trimmed, tc.missing)
	t.Logf("findings with any field sanitized-needed: %d/%d = %.1f%% %v", anyMissing, n, 100*float64(anyMissing)/float64(n), missingList)
	var words []string
	for w := range dropped {
		words = append(words, w)
	}
	sort.Slice(words, func(i, j int) bool {
		return dropped[words[i]] > dropped[words[j]] || (dropped[words[i]] == dropped[words[j]] && words[i] < words[j])
	})
	t.Logf("still dropped (%d distinct): %s", len(words), strings.Join(words, " "))
}

// sourceWordCount counts words the way the builder sees them, after the same
// pre-normalization, so "intact" means no source word was lost.
func sourceWordCount(src string) int {
	n := 0
	for _, tok := range reToken.FindAllString(normalizeSource(src), -1) {
		if reCWE.MatchString(tok) || hasDigit(tok) {
			n++ // one word: a CWE id is kept whole, other digit tokens are dropped whole
			continue
		}
		n += len(reWord.FindAllString(tok, -1)) // punctuation-only tokens are not words
	}
	return n
}

func droppedWords(src string) []string {
	var out []string
	for _, tok := range reToken.FindAllString(normalizeSource(src), -1) {
		if hasDigit(tok) {
			if !reCWE.MatchString(tok) {
				out = append(out, tok)
			}
			continue
		}
		for _, w := range reWord.FindAllString(tok, -1) {
			if !isApproved(w) {
				out = append(out, w)
			}
		}
	}
	return out
}

func TestCalibrationRealSweep(t *testing.T) {
	if os.Getenv("GHOST_CALIBRATION_SWEEP") != "1" || os.Getenv("GHOST_OLLAMA_TESTS") != "1" {
		t.Skip("set GHOST_CALIBRATION_SWEEP=1 and GHOST_OLLAMA_TESTS=1")
	}
	ctx := context.Background()
	cfg := DefaultConfig()
	client := NewOllama(DefaultOllamaURL, cfg.OllamaModel())
	digest, err := client.Digest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cache := map[string][]float32{}
	embed := func(text string) []float32 {
		if v, ok := cache[text]; ok {
			return v
		}
		v, err := client.Embed(ctx, text)
		if err != nil {
			t.Fatal(err)
		}
		cache[text] = v
		return v
	}
	// Unredacted reference: the same labeled layout, synthetic text passed through as is.
	rawText := func(s map[string]string) string {
		return TaskPrefix + "title: " + s["title"] + "\nsummary: " + s["summary"] + "\ncomponent: " + s["component"]
	}
	type row struct {
		id, label  string
		raw, red   float64
		redMissing bool
	}
	var rows []row
	for _, p := range loadCalibration(t) {
		r := row{id: p.ID, label: p.ProposedLabel}
		if p.OperatorLabel != nil {
			r.label = *p.OperatorLabel + " (operator)"
		}
		r.raw = cosine(embed(rawText(p.A)), embed(rawText(p.B)))
		fa, ma := Build(calPayload(p.A))
		fb, mb := Build(calPayload(p.B))
		if len(ma)+len(mb) > 0 {
			r.redMissing = true
		} else {
			r.red = cosine(embed(fa.Text()), embed(fb.Text()))
		}
		rows = append(rows, r)
	}
	t.Logf("model %s digest %s, redaction %s, vocabulary %d terms", cfg.OllamaModel(), digest, RedactionVersion, len(approvedTerms))
	t.Logf("%-7s %-26s %9s %9s", "pair", "label (proposed)", "redacted", "raw")
	for _, r := range rows {
		red := fmt.Sprintf("%.4f", r.red)
		if r.redMissing {
			red = "sanitized"
		}
		t.Logf("%-7s %-26s %9s %9.4f", r.id, r.label, red, r.raw)
	}
	for _, which := range []string{"redacted", "raw"} {
		hist := map[int][]string{}
		byLabel := map[string][]float64{}
		for _, r := range rows {
			v := r.raw
			if which == "redacted" {
				if r.redMissing {
					continue
				}
				v = r.red
			}
			hist[int(math.Floor(v*20))] = append(hist[int(math.Floor(v*20))], r.id+"["+string(r.label[0])+"]")
			byLabel[r.label] = append(byLabel[r.label], v)
		}
		t.Logf("histogram (%s), 0.05 bins; [d]=duplicate [n]=not_duplicate [b]=borderline:", which)
		for b := 10; b < 20; b++ {
			if len(hist[b]) > 0 || (b >= 12 && b <= 19) {
				t.Logf("  %.2f–%.2f  %2d  %s", float64(b)/20, float64(b+1)/20, len(hist[b]), strings.Join(hist[b], " "))
			}
		}
		var labels []string
		for l := range byLabel {
			labels = append(labels, l)
		}
		sort.Strings(labels)
		for _, l := range labels {
			v := byLabel[l]
			sort.Float64s(v)
			t.Logf("  %-14s n=%2d min %.4f median %.4f max %.4f", l, len(v), v[0], v[len(v)/2], v[len(v)-1])
		}
	}
}

func cosine(a, b []float32) float64 {
	var dot, na, nb float64
	for i := range a {
		dot += float64(a[i]) * float64(b[i])
		na += float64(a[i]) * float64(a[i])
		nb += float64(b[i]) * float64(b[i])
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}

// Component ablation: the same r2 redacted text with and without the component line.
// Reports the per-pair change; draws no conclusion and applies no threshold.
func TestCalibrationComponentAblation(t *testing.T) {
	if os.Getenv("GHOST_CALIBRATION_SWEEP") != "1" || os.Getenv("GHOST_OLLAMA_TESTS") != "1" {
		t.Skip("set GHOST_CALIBRATION_SWEEP=1 and GHOST_OLLAMA_TESTS=1")
	}
	ctx := context.Background()
	client := NewOllama(DefaultOllamaURL, DefaultConfig().OllamaModel())
	embed := func(text string) []float32 {
		v, err := client.Embed(ctx, text)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	without := func(f Fields) string { return TaskPrefix + "title: " + f.Title + "\nsummary: " + f.Summary }
	deltas := map[string][]float64{}
	t.Logf("redaction %s; delta = without - with", RedactionVersion)
	t.Logf("%-7s %-14s %8s %8s %8s", "pair", "label", "with", "without", "delta")
	for _, p := range loadCalibration(t) {
		fa, ma := Build(calPayload(p.A))
		fb, mb := Build(calPayload(p.B))
		if len(ma)+len(mb) > 0 {
			t.Logf("%-7s %-14s sanitized-needed, skipped", p.ID, p.ProposedLabel)
			continue
		}
		with := cosine(embed(fa.Text()), embed(fb.Text()))
		wo := cosine(embed(without(fa)), embed(without(fb)))
		deltas[p.ProposedLabel] = append(deltas[p.ProposedLabel], wo-with)
		t.Logf("%-7s %-14s %8.4f %8.4f %+8.4f   components: %q | %q", p.ID, p.ProposedLabel, with, wo, wo-with, fa.Component, fb.Component)
	}
	for _, l := range []string{"duplicate", "borderline", "not_duplicate"} {
		d := append([]float64(nil), deltas[l]...)
		sort.Float64s(d)
		if len(d) == 0 {
			continue
		}
		med := d[len(d)/2]
		if len(d)%2 == 0 {
			med = (d[len(d)/2-1] + d[len(d)/2]) / 2
		}
		t.Logf("%-14s n=%d median delta %+.4f  min %+.4f  max %+.4f", l, len(d), med, d[0], d[len(d)-1])
	}
}
