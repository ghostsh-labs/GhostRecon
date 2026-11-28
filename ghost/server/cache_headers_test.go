package server

import (
	"net/http/httptest"
	"testing"
)

// The dashboard page and every embedded UI asset must carry no-cache headers, so a
// normal refresh after a deploy loads the new UI (no Ctrl+Shift+R).
func TestUIAssetsNotCached(t *testing.T) {
	h := New(nil).Handler()
	const want = "no-cache, no-store, must-revalidate"
	for _, path := range append([]string{"/"}, func() []string {
		var p []string
		for _, n := range uiAssetNames {
			p = append(p, "/"+n)
		}
		return p
	}()...) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != 200 {
			t.Fatalf("GET %s = %d", path, rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != want {
			t.Errorf("GET %s Cache-Control = %q, want %q", path, got, want)
		}
	}
}
