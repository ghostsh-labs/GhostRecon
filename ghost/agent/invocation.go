package agent

import (
	"context"
	"log"
	"strings"
	"time"
	"unicode/utf8"

	"ghost/db"
)

// Invocation transcripts (Phase 6). The server puts an iteration scope and a recorder
// on the iteration's context before it calls engine.RunOnce; the role functions tag
// each engine call with its role; Run records the call. engine.RunOnce, the role
// prompts and the control flow are unchanged: the recorder only observes. Nothing
// recorded here is ever read back by the planner or the worker.

// InvocationRecorder stores one invocation row (*db.DB implements it).
type InvocationRecorder interface {
	RecordInvocation(ctx context.Context, v db.Invocation) (int64, error)
}

// Roles stored in invocation_records.role.
const (
	RolePlanner  = "planner"
	RoleWorker   = "worker"
	RoleAnalyzer = "analyzer"
)

type recorderKey struct{}
type roleKey struct{}

// WithIteration returns ctx carrying the iteration scope (also used by db to link new
// nodes to the iteration) and the recorder for engine calls made under it.
func WithIteration(ctx context.Context, rec InvocationRecorder, scope db.IterationScope) context.Context {
	return context.WithValue(db.WithIteration(ctx, scope), recorderKey{}, rec)
}

func withRole(ctx context.Context, role string) context.Context {
	return context.WithValue(ctx, roleKey{}, role)
}

const recordTimeout = 15 * time.Second

// recordInvocation stores the call when ctx carries a scope, a recorder and a role.
// It uses its own short deadline detached from the call's context, so a call that
// timed out or was cancelled is still recorded. A failed write is logged; it never
// changes what Run returns.
func recordInvocation(ctx context.Context, eng Engine, call cliCall, callErr error, started, finished time.Time) {
	scope, ok := db.IterationFrom(ctx)
	if !ok {
		return
	}
	rec, _ := ctx.Value(recorderKey{}).(InvocationRecorder)
	if rec == nil {
		return
	}
	role, _ := ctx.Value(roleKey{}).(string)
	if role == "" {
		log.Printf("[transcript] iteration %d: engine call without a role was not recorded", scope.IterationID)
		return
	}
	v := db.Invocation{
		TaskID: scope.TaskID, ExplorationID: scope.ExplorationID, IterationID: scope.IterationID,
		Role: role, PromptText: call.sent, ModelName: modelName(eng, call.model),
		StartedAt: started, FinishedAt: finished,
	}
	if callErr == nil {
		v.ResponseText = call.stdout
	} else {
		v.ErrorText = callErr.Error()
		if call.stderr != "" {
			v.ErrorText += "\n\n[stderr]\n" + call.stderr
		}
		if call.stdout != "" {
			v.ErrorText += "\n\n[stdout]\n" + call.stdout
		}
	}
	if hs, ok := rec.(headerSource); ok {
		if headers, err := hs.ExplorationHeaders(context.WithoutCancel(ctx), scope.ExplorationID); err == nil {
			v.PromptText, v.ResponseText, v.ErrorText = maskHeaders(v.PromptText, headers), maskHeaders(v.ResponseText, headers), maskHeaders(v.ErrorText, headers)
		}
	}
	v.PromptText, v.ResponseText, v.ErrorText = storable(v.PromptText), storable(v.ResponseText), storable(v.ErrorText)
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	if _, err := rec.RecordInvocation(wctx, v); err != nil {
		log.Printf("[transcript] iteration %d %s call not recorded: %v", scope.IterationID, role, err)
	}
}

// headerSource is implemented by *db.DB: the program's researcher headers for an
// exploration, so their values can be masked before a transcript is stored.
type headerSource interface {
	ExplorationHeaders(ctx context.Context, expID int64) ([]db.Header, error)
}

// maskHeaders replaces every researcher header value (4+ characters, to avoid masking
// common short strings) with ResearcherMask. GHOST never puts these headers into a
// prompt, but a target could echo one back in a response the analyzer sees; the stored
// transcript then differs from what the CLI received only by the mask.
func maskHeaders(s string, headers []db.Header) string {
	for _, h := range headers {
		if len(h.Value) >= 4 {
			s = strings.ReplaceAll(s, h.Value, ResearcherMask)
		}
	}
	return s
}

// storableNote prefixes a transcript field that had to be altered to be stored.
const storableNote = "[GHOST: this text contained bytes Postgres cannot store (invalid UTF-8 or NUL); they are shown as \uFFFD here. The CLI received the original bytes.]\n"

// storable returns s unchanged when Postgres can store it as text. Otherwise invalid
// UTF-8 and NUL bytes are replaced with U+FFFD and the field is labelled, so the call
// is still recorded instead of the row being rejected and lost.
func storable(s string) string {
	if utf8.ValidString(s) && !strings.ContainsRune(s, 0) {
		return s
	}
	return storableNote + strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", "\uFFFD"), "\uFFFD")
}

// modelName is the model the CLI reported, or an honest note that it did not report
// one (GHOST does not pass --model; the CLI uses its configured default).
func modelName(eng Engine, reported string) string {
	if reported != "" {
		return reported
	}
	return string(eng) + " CLI default (model not reported)"
}
