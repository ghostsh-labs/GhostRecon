package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// copyCalibration copies the real pairs file into a temp dir so tests never edit it.
func copyCalibration(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "dedup", "testdata", "calibration_pairs.json"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "calibration_pairs.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The labeling endpoints: read, save one pair in place (rest of the file byte-identical),
// clear, validation, unknown pair, CSRF guard, refusal of unknown fields, export.
func TestCalibrationLabeling(t *testing.T) {
	path := copyCalibration(t)
	orig, _ := os.ReadFile(path)
	h := New(nil).WithCalibrationFile(path).Handler()
	get := func(url string, want int) []byte {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", url, nil))
		if rec.Code != want {
			t.Fatalf("GET %s = %d, want %d: %s", url, rec.Code, want, rec.Body)
		}
		return rec.Body.Bytes()
	}
	post := func(id, body string, want int, crossSite bool) []byte {
		t.Helper()
		r := httptest.NewRequest("POST", "/api/calibration/pairs/"+id+"/label", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if crossSite {
			r.Header.Set("Origin", "https://evil.example")
			r.Header.Set("Sec-Fetch-Site", "cross-site")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != want {
			t.Fatalf("POST %s %s = %d, want %d: %s", id, body, rec.Code, want, rec.Body)
		}
		return rec.Body.Bytes()
	}
	var list struct {
		Labels   []string          `json:"labels"`
		Pairs    []calibrationPair `json:"pairs"`
		Labelled int               `json:"labelled"`
		Total    int               `json:"total"`
	}
	if err := json.Unmarshal(get("/api/calibration", 200), &list); err != nil {
		t.Fatal(err)
	}
	if list.Total != 30 || len(list.Pairs) != 30 || list.Labelled != 0 || strings.Join(list.Labels, ",") != "duplicate,not_duplicate,borderline" {
		t.Fatalf("listing: total %d labelled %d labels %v", list.Total, list.Labelled, list.Labels)
	}

	post("cal-02", `{"label":"not_duplicate","note":"different objects"}`, 200, false)
	after, _ := os.ReadFile(path)
	var doc calibrationDoc
	if err := json.Unmarshal(after, &doc); err != nil {
		t.Fatal(err)
	}
	p := doc.Pairs[1]
	if p.ID != "cal-02" || p.OperatorLabel == nil || *p.OperatorLabel != "not_duplicate" || p.OperatorNote == nil || *p.OperatorNote != "different objects" || p.ReviewedAt == nil {
		t.Fatalf("saved pair: %+v", p)
	}
	// Only that pair's operator line changed: every other line is byte-identical.
	ol, al := strings.Split(string(orig), "\n"), strings.Split(string(after), "\n")
	if len(ol) != len(al) {
		t.Fatalf("line count changed %d -> %d", len(ol), len(al))
	}
	changed := 0
	for i := range ol {
		if ol[i] != al[i] {
			changed++
			if !strings.Contains(al[i], `"operator_label": "not_duplicate"`) {
				t.Errorf("unexpected change on line %d: %q", i+1, al[i])
			}
		}
	}
	if changed != 1 {
		t.Errorf("%d lines changed, want 1", changed)
	}

	post("cal-02", `{"label":null}`, 200, false)
	cleared, _ := os.ReadFile(path)
	if !bytes.Equal(cleared, orig) {
		t.Error("clearing the label did not restore the original file")
	}

	post("cal-03", `{"label":"maybe"}`, 400, false)
	post("cal-99", `{"label":"duplicate"}`, 404, false)
	post("cal-03", `{"label":"duplicate","note":"`+strings.Repeat("x", 2001)+`"}`, 400, false)
	post("cal-03", `{"label":"duplicate"}`, 403, true)
	if now, _ := os.ReadFile(path); !bytes.Equal(now, orig) {
		t.Error("a refused request changed the file")
	}

	if dl := get("/api/calibration?download=1", 200); !bytes.Equal(dl, orig) {
		t.Error("export is not the file")
	}

	// A file with fields this version does not know is never rewritten.
	odd := bytes.Replace(orig, []byte(`"schema_version": 1,`), []byte(`"schema_version": 1, "extra_field": true,`), 1)
	_ = os.WriteFile(path, odd, 0o600)
	get("/api/calibration", 500)
	post("cal-01", `{"label":"duplicate"}`, 500, false)
	if now, _ := os.ReadFile(path); !bytes.Equal(now, odd) {
		t.Error("file with unknown fields was rewritten")
	}

	missing := New(nil).WithCalibrationFile(filepath.Join(t.TempDir(), "none.json")).Handler()
	rec := httptest.NewRecorder()
	missing.ServeHTTP(rec, httptest.NewRequest("GET", "/api/calibration", nil))
	if rec.Code != 404 {
		t.Errorf("missing file = %d, want 404", rec.Code)
	}
}

// TestCalibrationBrowser drives the labeling view on a temp copy of the pairs file.
func TestCalibrationBrowser(t *testing.T) {
	if os.Getenv("GHOST_UI_TESTS") != "1" {
		t.Skip("set GHOST_UI_TESTS=1 with Python Playwright and Edge installed")
	}
	d, _ := reviewFixture(t)
	path := copyCalibration(t)
	hs := httptest.NewServer(New(d).WithCalibrationFile(path).Handler())
	defer hs.Close()
	out, err := exec.Command("python", "testdata/calibration_browser.py", hs.URL, path).CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("calibration browser fixture: %v", fmt.Sprint(err))
	}
}
