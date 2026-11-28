package intake_test

import (
	"context"
	"testing"

	"ghost/agent"
	"ghost/db"
	"ghost/intake"
)

// End to end: intake saves the task target, the Phase 1 fetch gate reads it back.
// Exact failing input from the code review: program *.nip.io, goal naming
// 10.20.30.40.nip.io. Before the fix the target was saved as kind "ip" and every
// probe was refused as "host outside saved task targets".
func TestEmbeddedIPv4HostnameKeepsLiveAccess(t *testing.T) {
	ctx := context.Background()
	d, err := db.Open(ctx, db.DefaultDSN())
	if err != nil {
		t.Skipf("no Postgres reachable: %v", err)
	}
	defer d.Close()
	const host = "10.20.30.40.nip.io"
	res, err := intake.CreateTask(ctx, d, intake.Program{
		Name:    "embedded-ipv4-fixture",
		InScope: []string{"*.nip.io"},
		Goal:    "Test https://" + host + "/ for broken access control between two accounts and record reproducible evidence.",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteCompany(ctx, res.CompanyID)

	in, _ := d.InScopePatterns(ctx, res.CompanyID)
	out, _ := d.OutScopePatterns(ctx, res.CompanyID)
	targets, err := d.TaskTargets(ctx, res.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	sc := agent.Scope{In: in, Out: out, TaskTargets: targets}
	if _, err := agent.CheckURL("https://"+host+"/", sc); err != nil {
		t.Fatalf("saved targets %+v: in-scope host refused: %v", targets, err)
	}
	// The gate itself is unchanged: a sibling host is still outside the task target.
	if _, err := agent.CheckURL("https://10.20.30.41.nip.io/", sc); err == nil {
		t.Fatal("sibling host was allowed; task target must stay exact")
	}
}
