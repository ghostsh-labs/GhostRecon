package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Dedup calibration labeling (unblocks Phase B2). The operator reviews the synthetic
// pairs in dedup/testdata/calibration_pairs.json (path set by -calibration-file) and sets
// operator_label / operator_note / reviewed_at. Only operator labels count; the proposed
// label is Claude's suggestion. Nothing here computes or enforces a threshold.
//
// The file is version-controlled and hand-formatted, so a save edits only the target
// pair's operator fields in place, re-parses the result, checks that nothing else
// changed, and replaces the file atomically (temp file + rename).

type calibrationDoc struct {
	SchemaVersion int               `json:"schema_version"`
	Purpose       string            `json:"purpose"`
	Labels        []string          `json:"labels"`
	GeneratedBy   string            `json:"generated_by"`
	GeneratedAt   string            `json:"generated_at"`
	RedactionNote string            `json:"redaction_note"`
	Pairs         []calibrationPair `json:"pairs"`
}

type calibrationPair struct {
	ID            string          `json:"id"`
	A             json.RawMessage `json:"a"`
	B             json.RawMessage `json:"b"`
	ProposedLabel string          `json:"proposed_label"`
	Rationale     string          `json:"rationale"`
	OperatorLabel *string         `json:"operator_label"`
	OperatorNote  *string         `json:"operator_note"`
	ReviewedAt    *string         `json:"reviewed_at"`
}

const maxCalibrationNote = 2000

var errCalibrationUnavailable = errors.New("calibration file not configured or not found")

// readCalibration loads and strictly decodes the file: unknown fields are refused so a
// later save can never silently drop data this version does not understand.
func (s *Server) readCalibration() ([]byte, calibrationDoc, error) {
	var doc calibrationDoc
	if s.calibrationFile == "" {
		return nil, doc, errCalibrationUnavailable
	}
	raw, err := os.ReadFile(s.calibrationFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, doc, errCalibrationUnavailable
	}
	if err != nil {
		return nil, doc, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, doc, fmt.Errorf("calibration file is not in the expected format: %w", err)
	}
	return raw, doc, nil
}

func (s *Server) handleCalibration(w http.ResponseWriter, r *http.Request) {
	s.calibrationMu.Lock()
	raw, doc, err := s.readCalibration()
	s.calibrationMu.Unlock()
	switch {
	case errors.Is(err, errCalibrationUnavailable):
		writeJSON(w, 404, map[string]string{"error": err.Error()})
		return
	case err != nil:
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="calibration_pairs.json"`)
		_, _ = w.Write(raw)
		return
	}
	labelled := 0
	for _, p := range doc.Pairs {
		if p.OperatorLabel != nil {
			labelled++
		}
	}
	writeJSON(w, 200, map[string]any{"file": filepath.Base(s.calibrationFile), "purpose": doc.Purpose,
		"labels": doc.Labels, "pairs": doc.Pairs, "labelled": labelled, "total": len(doc.Pairs)})
}

// handleCalibrationLabel: POST /api/calibration/pairs/{id}/label
// {"label": "duplicate" | "not_duplicate" | "borderline" | null, "note": "..."}.
// A null label clears the pair (label, note and reviewed_at back to null).
func (s *Server) handleCalibrationLabel(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Label *string `json:"label"`
		Note  string  `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad json: " + err.Error()})
		return
	}
	note := strings.TrimSpace(body.Note)
	if !utf8.ValidString(note) || utf8.RuneCountInString(note) > maxCalibrationNote {
		writeJSON(w, 400, map[string]string{"error": fmt.Sprintf("note must be valid text of at most %d characters", maxCalibrationNote)})
		return
	}
	id := r.PathValue("id")
	s.calibrationMu.Lock()
	defer s.calibrationMu.Unlock()
	raw, doc, err := s.readCalibration()
	switch {
	case errors.Is(err, errCalibrationUnavailable):
		writeJSON(w, 404, map[string]string{"error": err.Error()})
		return
	case err != nil:
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	idx := -1
	for i, p := range doc.Pairs {
		if p.ID == id {
			idx = i
		}
	}
	if idx < 0 {
		writeJSON(w, 404, map[string]string{"error": "no calibration pair " + id})
		return
	}
	want := doc.Pairs[idx]
	if body.Label == nil {
		want.OperatorLabel, want.OperatorNote, want.ReviewedAt = nil, nil, nil
	} else {
		ok := false
		for _, l := range doc.Labels {
			ok = ok || l == *body.Label
		}
		if !ok {
			writeJSON(w, 400, map[string]string{"error": "label must be one of " + strings.Join(doc.Labels, ", ")})
			return
		}
		label, at := *body.Label, time.Now().UTC().Format(time.RFC3339)
		want.OperatorLabel, want.ReviewedAt = &label, &at
		want.OperatorNote = nil
		if note != "" {
			want.OperatorNote = &note
		}
	}
	updated, err := setOperatorFields(raw, id, want)
	if err == nil {
		err = sameExceptPair(updated, doc, idx, want)
	}
	if err == nil {
		err = writeFileAtomic(s.calibrationFile, updated)
	}
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "label not saved: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"pair": want})
}

var reOperatorFields = regexp.MustCompile(`"operator_label":\s*(?:null|"(?:[^"\\]|\\.)*")\s*,\s*"operator_note":\s*(?:null|"(?:[^"\\]|\\.)*")\s*,\s*"reviewed_at":\s*(?:null|"(?:[^"\\]|\\.)*")`)

// setOperatorFields rewrites one pair's operator fields in place, keeping the file's
// own formatting everywhere else.
func setOperatorFields(raw []byte, id string, p calibrationPair) ([]byte, error) {
	idKey, _ := json.Marshal(id)
	reID := regexp.MustCompile(`"id":\s*` + regexp.QuoteMeta(string(idKey)))
	loc := reID.FindIndex(raw)
	if loc == nil {
		return nil, fmt.Errorf("pair %s not found in the file text", id)
	}
	end := len(raw)
	if next := regexp.MustCompile(`"id":\s*"`).FindIndex(raw[loc[1]:]); next != nil {
		end = loc[1] + next[0]
	}
	region := raw[loc[1]:end]
	if n := len(reOperatorFields.FindAllIndex(region, -1)); n != 1 {
		return nil, fmt.Errorf("pair %s: expected one operator-fields line, found %d", id, n)
	}
	enc := func(v *string) string {
		if v == nil {
			return "null"
		}
		b, _ := json.Marshal(*v)
		return string(b)
	}
	repl := fmt.Sprintf(`"operator_label": %s, "operator_note": %s, "reviewed_at": %s`,
		enc(p.OperatorLabel), enc(p.OperatorNote), enc(p.ReviewedAt))
	newRegion := reOperatorFields.ReplaceAllLiteral(region, []byte(repl))
	out := append(append(append([]byte{}, raw[:loc[1]]...), newRegion...), raw[end:]...)
	return out, nil
}

// sameExceptPair re-parses the edited text and checks it equals the original document
// with exactly one pair replaced.
func sameExceptPair(updated []byte, doc calibrationDoc, idx int, want calibrationPair) error {
	var got calibrationDoc
	dec := json.NewDecoder(bytes.NewReader(updated))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		return fmt.Errorf("edited file does not parse: %w", err)
	}
	expect := doc
	expect.Pairs = append([]calibrationPair{}, doc.Pairs...)
	expect.Pairs[idx] = want
	norm := func(d calibrationDoc) []byte { b, _ := json.Marshal(d); return compactJSON(b) }
	if !reflect.DeepEqual(norm(got), norm(expect)) {
		return errors.New("edited file differs from the intended change; nothing written")
	}
	return nil
}

func compactJSON(b []byte) []byte {
	var buf bytes.Buffer
	if json.Compact(&buf, b) != nil {
		return b
	}
	return buf.Bytes()
}

// writeFileAtomic writes data next to path and renames it over path.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".calibration-*.json")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
