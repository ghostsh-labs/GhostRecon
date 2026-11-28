package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"ghost/db"
)

func TestFactStateRule(t *testing.T) {
	cases := []struct{ conf, src, want string }{
		{"observed", "target_response", "confirmed"},
		{"observed", "tool_output", "confirmed"},
		{"observed", "inference", "inferred"}, // contradictory: no evidence named
		{"observed", "third_party_intel", "inferred"},
		{"observed", "operator_input", "inferred"},
		{"inferred", "target_response", "inferred"},
		{"inferred", "inference", "inferred"},
		{"", "", "inferred"},
	}
	for _, c := range cases {
		if got := factState(c.conf, c.src); got != c.want {
			t.Errorf("factState(%q,%q) = %q, want %q", c.conf, c.src, got, c.want)
		}
	}
}

func TestSituationBlockShowsFactLabel(t *testing.T) {
	out := situationBlock([]db.NodeRow{
		{Kind: "begin", State: "open", Summary: "skip me"},
		{Kind: "fact", State: "inferred", Summary: "login may accept weak JWTs"},
		{Kind: "fact", State: "confirmed", Summary: "server header is nginx/1.18"},
		{Kind: "intent", State: "open", Summary: "probe /debug"},
	})
	for _, want := range []string{
		"- [fact/inferred] login may accept weak JWTs\n",
		"- [fact/confirmed] server header is nginx/1.18\n",
		"- [intent/open] probe /debug\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("situation block missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "skip me") {
		t.Error("begin node leaked into the situation block")
	}
}

// The planner receives the legend and the labelled facts exactly as stored.
func TestPlannerInputLabelsInference(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if _, err := h.d.AddNode(ctx, h.expID, "fact", factState("inferred", "inference"),
		map[string]any{"summary": "admin panel likely at /admin", "confidence": "inferred", "source": "inference"}); err != nil {
		t.Fatal(err)
	}
	var plannerPrompt string
	runEngine = func(_ context.Context, _ Engine, system, prompt string, _ time.Duration) (string, error) {
		if system == plannerSystem {
			plannerPrompt = prompt
		}
		return `[]`, nil
	}
	nodes, err := h.d.Nodes(ctx, h.expID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Plan(ctx, h.d, Claude, h.expID, 0, "test goal", h.sc, nil, nodes); err != nil {
		t.Fatalf("plan: %v", err)
	}
	if !strings.Contains(plannerPrompt, "- [fact/inferred] admin panel likely at /admin") {
		t.Errorf("planner input lacks the inferred label:\n%s", plannerPrompt)
	}
	if strings.Contains(plannerPrompt, "[fact/confirmed] admin panel") {
		t.Error("planner input presents a guess as confirmed")
	}
	if !strings.Contains(plannerPrompt, situationLegend) {
		t.Error("planner input lacks the label legend")
	}
}

// Reasoning-only facts save as inferred.
func TestReasoningFactSavesInferred(t *testing.T) {
	h := newHarness(t)
	runEngine = func(_ context.Context, _ Engine, system, _ string, _ time.Duration) (string, error) {
		return `{"fact":{"summary":"the API probably lacks object-level checks","detail":"d","confidence":"inferred","source":"inference"}}`, nil
	}
	if err := workReasoning(context.Background(), h.d, Claude, h.expID, h.intentID, "test intent", "goal", h.sc, nil); err != nil {
		t.Fatal(err)
	}
	facts := h.nodes("fact")
	if len(facts) != 1 || facts[0].State != "inferred" {
		t.Fatalf("reasoning-only facts = %+v, want one inferred", facts)
	}
}

// Live path: an observed fact attributed to the fetched response saves as confirmed;
// an inferred fact, an observed-but-inference fact and an unverified claim save as
// inferred.
func TestLiveFactStates(t *testing.T) {
	h := newHarness(t)
	h.stubEngine([]string{okProbe}, func() (string, error) {
		return `{"facts":[
		  {"summary":"server is nginx/1.18","detail":"Server header","confidence":"observed","source":"target_response","endpoint":"https://app.example.com/debug","excerpt":"Server: nginx/1.18"},
		  {"summary":"probably runs Spring","detail":"guess","confidence":"inferred","source":"inference"},
		  {"summary":"self-contradicting","detail":"x","confidence":"observed","source":"inference"}],
		 "findings":[{"title":"Admin takeover","severity":"critical","endpoint":"https://admin.other-company.com/","excerpt":"nope","evidence":"e","rationale":"r"}]}`, nil
	})
	if err := h.work(); err != nil {
		t.Fatalf("work: %v", err)
	}
	got := map[string]string{}
	for _, f := range h.nodes("fact") {
		got[f.Summary] = f.State
	}
	want := map[string]string{
		"server is nginx/1.18": "confirmed",
		"probably runs Spring": "inferred",
		"self-contradicting":   "inferred",
	}
	for sum, st := range want {
		if got[sum] != st {
			t.Errorf("fact %q state = %q, want %q (all: %v)", sum, got[sum], st, got)
		}
	}
	claims := 0
	for sum, st := range got {
		if strings.HasPrefix(sum, "UNVERIFIED claim") {
			claims++
			if st != "inferred" {
				t.Errorf("unverified claim saved as %q", st)
			}
		}
	}
	if claims != 1 {
		t.Errorf("unverified claims = %d, want 1", claims)
	}
}
