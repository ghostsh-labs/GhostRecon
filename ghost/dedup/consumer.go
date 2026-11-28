package dedup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"ghost/db"
)

// Provisional thresholds (HANDOFF.md). Phase B records them; it enforces nothing.
const (
	ThresholdsVersion = "provisional-2026-11-24"
	AdvisoryThreshold = 0.80
	StrongThreshold   = 0.92
	// StoreFloor: comparisons at or above it are cached, so calibration can lower the
	// notice threshold later without recomputing embeddings.
	StoreFloor = 0.70
	// MaxAttempts check errors mark a check failed. Service outages never count.
	MaxAttempts = 5
)

// Backoff is the retry schedule, for both per-finding check errors and health checks
// while the service is down. The last entry repeats.
var Backoff = []time.Duration{30 * time.Second, 2 * time.Minute, 10 * time.Minute, 30 * time.Minute, time.Hour}

func backoff(failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	if failures > len(Backoff) {
		return Backoff[len(Backoff)-1]
	}
	return Backoff[failures-1]
}

// Config controls the consumer.
type Config struct {
	ModelName        string // "nomic-embed-text"
	ModelVersion     string // "v1.5"
	RedactionVersion string // RedactionVersion unless a test overrides it
	RatePerMinute    int    // embedding calls per minute; also caps the burst after Ollama returns
	BatchSize        int
	ClaimLease       time.Duration // how long a claimed row is hidden from other consumers
	Now              func() time.Time
	Logf             func(format string, args ...any)
}

// DefaultConfig is the production configuration for nomic-embed-text v1.5.
func DefaultConfig() Config {
	return Config{ModelName: "nomic-embed-text", ModelVersion: "v1.5", RedactionVersion: RedactionVersion,
		RatePerMinute: 30, BatchSize: 10, ClaimLease: 10 * time.Minute}
}

// OllamaModel is the Ollama tag for a config: name:version.
func (c Config) OllamaModel() string { return c.ModelName + ":" + c.ModelVersion }

// Consumer drains finding_check_queue. Several consumers may run against one database:
// claims use SKIP LOCKED and storage serializes per program.
type Consumer struct {
	d   *db.DB
	e   Embedder
	cfg Config

	mu            sync.Mutex
	digest        string // known-good digest; "" until the first successful health check
	digestChecked bool
	down          bool
	healthFails   int
	nextHealth    time.Time
	tokens        float64
	lastRefill    time.Time
}

// NewConsumer fills unset config fields with defaults.
func NewConsumer(d *db.DB, e Embedder, cfg Config) *Consumer {
	def := DefaultConfig()
	if cfg.ModelName == "" {
		cfg.ModelName, cfg.ModelVersion = def.ModelName, def.ModelVersion
	}
	if cfg.RedactionVersion == "" {
		cfg.RedactionVersion = RedactionVersion
	}
	if cfg.RatePerMinute <= 0 {
		cfg.RatePerMinute = def.RatePerMinute
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = def.BatchSize
	}
	if cfg.ClaimLease <= 0 {
		cfg.ClaimLease = def.ClaimLease
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	c := &Consumer{d: d, e: e, cfg: cfg}
	c.tokens = float64(cfg.RatePerMinute)
	c.lastRefill = cfg.Now()
	return c
}

// Pass reports what one RunOnce did.
type Pass struct {
	Stored, SanitizedNeeded, CheckErrors, Failed int
	ServiceDown                                  bool
}

var errLeftQueued = errors.New("left queued")

// RunOnce performs one consumer cycle.
func (c *Consumer) RunOnce(ctx context.Context) (Pass, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var p Pass
	now := c.cfg.Now()

	if c.down || c.digest == "" {
		if c.down && now.Before(c.nextHealth) {
			p.ServiceDown = true
			return p, nil
		}
		digest, err := c.e.Digest(ctx)
		if err != nil {
			p.ServiceDown = true
			return p, c.markDown(ctx, now, err)
		}
		if c.down {
			c.cfg.Logf("[dedup] embedding service available again; resuming at most %d checks per minute", c.cfg.RatePerMinute)
			if _, err := c.d.Pool.Exec(ctx, `UPDATE finding_check_queue SET state='queued', next_attempt_at=$1,
				service_unavailable_since=NULL WHERE state='waiting_service'`, now); err != nil {
				return p, err
			}
		}
		c.down, c.healthFails, c.digest = false, 0, digest
		if !c.digestChecked {
			c.verifyDigest(ctx, digest)
			c.digestChecked = true
		}
	}

	// Token bucket: RatePerMinute per minute, burst capped at RatePerMinute.
	rate := float64(c.cfg.RatePerMinute)
	c.tokens = math.Min(rate, c.tokens+now.Sub(c.lastRefill).Minutes()*rate)
	c.lastRefill = now
	n := min(c.cfg.BatchSize, int(c.tokens))
	if n <= 0 {
		return p, nil
	}
	rows, err := c.claim(ctx, now, n)
	if err != nil {
		return p, err
	}
	for i, r := range rows {
		err := c.process(ctx, now, r, &p)
		if errors.Is(err, ErrUnavailable) {
			p.ServiceDown = true
			c.release(ctx, now, rows[i:])
			return p, c.markDown(ctx, now, err)
		}
		if err != nil && !errors.Is(err, errLeftQueued) {
			return p, err
		}
	}
	return p, nil
}

type claimed struct {
	findingID, programID int64
	attempts             int
}

func (c *Consumer) claim(ctx context.Context, now time.Time, n int) ([]claimed, error) {
	rows, err := c.d.Pool.Query(ctx, `UPDATE finding_check_queue q SET next_attempt_at=$2
		WHERE q.finding_id IN (SELECT finding_id FROM finding_check_queue
			WHERE state='queued' AND next_attempt_at <= $1
			ORDER BY next_attempt_at, finding_id LIMIT $3 FOR UPDATE SKIP LOCKED)
		RETURNING q.finding_id, q.program_id, q.attempts`, now, now.Add(c.cfg.ClaimLease), n)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (claimed, error) {
		var x claimed
		return x, r.Scan(&x.findingID, &x.programID, &x.attempts)
	})
	// Stable processing order regardless of RETURNING order.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].findingID < out[j-1].findingID; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out, err
}

// release makes claimed-but-unprocessed rows due again (their lease is cancelled).
func (c *Consumer) release(ctx context.Context, now time.Time, rows []claimed) {
	ids := make([]int64, len(rows))
	for i, r := range rows {
		ids[i] = r.findingID
	}
	_, _ = c.d.Pool.Exec(ctx, `UPDATE finding_check_queue SET next_attempt_at=$1 WHERE finding_id = ANY($2)`, now, ids)
}

// markDown records an outage: no finding is charged, every queued check shows as
// waiting for the service, and health checks back off on the shared schedule.
func (c *Consumer) markDown(ctx context.Context, now time.Time, cause error) error {
	c.healthFails++
	c.nextHealth = now.Add(backoff(c.healthFails))
	if !c.down {
		c.cfg.Logf("[dedup] WARN %v; duplicate checks stay queued and are not charged a retry", cause)
	}
	c.down = true
	_, err := c.d.Pool.Exec(ctx, `UPDATE finding_check_queue SET state='waiting_service',
		service_unavailable_since=coalesce(service_unavailable_since,$1) WHERE state='queued'`, now)
	return err
}

func (c *Consumer) verifyDigest(ctx context.Context, digest string) {
	rows, err := c.d.Pool.Query(ctx, `SELECT model_digest, count(*) FROM finding_fingerprints
		WHERE model_name=$1 AND model_version=$2 AND model_digest<>$3 GROUP BY model_digest`,
		c.cfg.ModelName, c.cfg.ModelVersion, digest)
	if err != nil {
		c.cfg.Logf("[dedup] WARN could not compare model digest: %v", err)
		return
	}
	defer rows.Close()
	mismatch := false
	for rows.Next() {
		var other string
		var n int64
		if rows.Scan(&other, &n) == nil {
			mismatch = true
			c.cfg.Logf("[dedup] WARN Ollama reports digest %s for %s, but %d stored fingerprint(s) used digest %s; scores across digests may not be comparable",
				digest, c.cfg.OllamaModel(), n, other)
		}
	}
	if !mismatch {
		c.cfg.Logf("[dedup] model %s digest %s verified", c.cfg.OllamaModel(), digest)
	}
}

func (c *Consumer) process(ctx context.Context, now time.Time, r claimed, p *Pass) error {
	var raw []byte
	var program *int64
	err := c.d.Pool.QueryRow(ctx, `SELECT n.payload, c.program_id FROM exploration_nodes n
		JOIN explorations e ON e.id=n.exploration_id JOIN tasks t ON t.id=e.task_id
		LEFT JOIN companies c ON c.id=t.company_id WHERE n.id=$1 AND n.kind='finding'`, r.findingID).Scan(&raw, &program)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && program == nil) {
		// The finding is gone or no longer in a verified program: nothing to compare.
		_, err = c.d.Pool.Exec(ctx, `DELETE FROM finding_check_queue WHERE finding_id=$1`, r.findingID)
		return err
	}
	if err != nil {
		return err
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		return c.fail(ctx, now, r, &CheckError{Reason: "unreadable finding payload"}, p)
	}
	fields, missing := Build(payload)
	if len(missing) > 0 {
		p.SanitizedNeeded++
		_, err := c.d.Pool.Exec(ctx, `UPDATE finding_check_queue SET state='sanitized_needed', missing_fields=$2,
			last_error=NULL WHERE finding_id=$1`, r.findingID, missing)
		return err
	}
	c.tokens--
	vec, err := c.e.Embed(ctx, fields.Text())
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			return err
		}
		return c.fail(ctx, now, r, err, p)
	}
	if err := c.store(ctx, now, r.findingID, *program, fields, vec); err != nil {
		if errors.Is(err, errLeftQueued) {
			return err
		}
		return c.fail(ctx, now, r, &CheckError{Reason: "storing result: " + err.Error()}, p)
	}
	p.Stored++
	return nil
}

func (c *Consumer) fail(ctx context.Context, now time.Time, r claimed, cause error, p *Pass) error {
	attempts := r.attempts + 1
	p.CheckErrors++
	if attempts >= MaxAttempts {
		p.Failed++
		_, err := c.d.Pool.Exec(ctx, `UPDATE finding_check_queue SET state='failed', attempts=$2, last_error=$3,
			next_attempt_at=$4 WHERE finding_id=$1`, r.findingID, attempts, cause.Error(), now)
		return err
	}
	_, err := c.d.Pool.Exec(ctx, `UPDATE finding_check_queue SET state='queued', attempts=$2, last_error=$3,
		next_attempt_at=$4 WHERE finding_id=$1`, r.findingID, attempts, cause.Error(), now.Add(backoff(attempts)))
	return err
}

// store writes the fingerprint, comparisons and result, and deletes the queue row, in
// one transaction holding the program row lock. The lock serializes findings of one
// program, so of two concurrent checks the later always sees the earlier fingerprint
// and records the pair.
func (c *Consumer) store(ctx context.Context, now time.Time, findingID, program int64, f Fields, vec []float32) error {
	mv, rv := c.cfg.ModelVersion, c.cfg.RedactionVersion
	return pgx.BeginFunc(ctx, c.d.Pool, func(tx pgx.Tx) error {
		var revision int64
		if err := tx.QueryRow(ctx, `SELECT membership_revision FROM program_registry WHERE id=$1 FOR UPDATE`, program).
			Scan(&revision); err != nil {
			return err
		}
		var queued int64
		err := tx.QueryRow(ctx, `SELECT program_id FROM finding_check_queue WHERE finding_id=$1 FOR UPDATE`, findingID).Scan(&queued)
		if errors.Is(err, pgx.ErrNoRows) {
			return errLeftQueued // another consumer finished it
		}
		if err != nil {
			return err
		}
		var member bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM verified_program_findings WHERE finding_id=$1 AND program_id=$2)`,
			findingID, program).Scan(&member); err != nil {
			return err
		}
		if !member || queued != program {
			// Relinked while the embedding was computed: let it be claimed again.
			if _, err := tx.Exec(ctx, `UPDATE finding_check_queue SET next_attempt_at=$2 WHERE finding_id=$1`, findingID, now); err != nil {
				return err
			}
			return errLeftQueued
		}
		vtext := vectorLiteral(vec)
		if _, err := tx.Exec(ctx, `INSERT INTO finding_fingerprints(finding_id,program_id,embedding,model_name,model_version,
			model_digest,redaction_version,input_digest,computed_at) VALUES($1,$2,$3::vector,$4,$5,$6,$7,$8,$9)
			ON CONFLICT (finding_id) DO UPDATE SET program_id=excluded.program_id, embedding=excluded.embedding,
			model_name=excluded.model_name, model_version=excluded.model_version, model_digest=excluded.model_digest,
			redaction_version=excluded.redaction_version, input_digest=excluded.input_digest, computed_at=excluded.computed_at`,
			findingID, program, vtext, c.cfg.ModelName, mv, c.digest, rv, f.InputDigest(), now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM finding_comparisons WHERE (subject_finding_id=$1 OR candidate_finding_id=$1)
			AND model_version=$2 AND redaction_version=$3`, findingID, mv, rv); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT f.finding_id, 1 - (f.embedding <=> $1::vector)
			FROM finding_fingerprints f JOIN verified_program_findings v ON v.finding_id=f.finding_id AND v.program_id=$2
			WHERE f.program_id=$2 AND f.model_version=$3 AND f.redaction_version=$4 AND f.finding_id<>$5
			ORDER BY f.finding_id`, vtext, program, mv, rv, findingID)
		if err != nil {
			return err
		}
		type cand struct {
			id    int64
			score float64
		}
		cands, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (cand, error) {
			var x cand
			return x, r.Scan(&x.id, &x.score)
		})
		if err != nil {
			return err
		}
		var kept []int64
		maxScore := math.Inf(-1)
		for _, x := range cands {
			if x.score < StoreFloor {
				continue
			}
			kept = append(kept, x.id)
			maxScore = math.Max(maxScore, x.score)
			for _, pair := range [][2]int64{{findingID, x.id}, {x.id, findingID}} {
				if _, err := tx.Exec(ctx, `INSERT INTO finding_comparisons(subject_finding_id,candidate_finding_id,program_id,
					cosine_score,model_version,redaction_version,program_revision_at_compute,computed_at)
					VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, pair[0], pair[1], program, x.score, mv, rv, revision, now); err != nil {
					return err
				}
			}
		}
		var stored *float64
		if len(kept) > 0 {
			stored = &maxScore
		}
		if _, err := tx.Exec(ctx, `INSERT INTO finding_check_results(finding_id,program_id,model_version,redaction_version,
			program_revision_at_compute,candidates_compared,max_score,thresholds_version,would_advise,would_hold,completed_at)
			VALUES($1,$2,$3,$4,$5,$6,$7::float8,$8,coalesce($7::float8 >= $9::float8,false),coalesce($7::float8 >= $10::float8,false),$11)
			ON CONFLICT (finding_id,model_version,redaction_version) DO UPDATE SET program_id=excluded.program_id,
			program_revision_at_compute=excluded.program_revision_at_compute, candidates_compared=excluded.candidates_compared,
			max_score=excluded.max_score, thresholds_version=excluded.thresholds_version,
			would_advise=excluded.would_advise, would_hold=excluded.would_hold, completed_at=excluded.completed_at`,
			findingID, program, mv, rv, revision, len(cands), stored, ThresholdsVersion,
			AdvisoryThreshold, StrongThreshold, now); err != nil {
			return err
		}
		// Earlier findings now have one more compared candidate and maybe a higher score.
		// Their revision stamp is left alone, so a membership change still shows as stale.
		if len(cands) > 0 {
			ids := make([]int64, len(cands))
			for i, x := range cands {
				ids[i] = x.id
			}
			if _, err := tx.Exec(ctx, `UPDATE finding_check_results r SET candidates_compared=(SELECT count(*)
					FROM finding_fingerprints f JOIN verified_program_findings v ON v.finding_id=f.finding_id AND v.program_id=r.program_id
					WHERE f.program_id=r.program_id AND f.model_version=$2 AND f.redaction_version=$3 AND f.finding_id<>r.finding_id),
				(max_score, would_advise, would_hold) = (SELECT m, coalesce(m >= $4::float8, false), coalesce(m >= $5::float8, false)
					FROM (SELECT max(cosine_score) AS m FROM finding_comparisons c WHERE c.subject_finding_id=r.finding_id
					AND c.model_version=$2 AND c.redaction_version=$3) x)
				WHERE r.finding_id = ANY($1) AND r.model_version=$2 AND r.redaction_version=$3`,
				ids, mv, rv, AdvisoryThreshold, StrongThreshold); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `DELETE FROM finding_check_queue WHERE finding_id=$1`, findingID)
		return err
	})
}

func vectorLiteral(v []float32) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, x := range v {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatFloat(float64(x), 'g', -1, 32))
	}
	b.WriteByte(']')
	return b.String()
}

// Backlog enumerates verified-program findings with no fingerprint under the given
// model and redaction versions, ordered by program then finding. B1 only lists them;
// B2 will feed them through the queue.
func Backlog(ctx context.Context, d *db.DB, modelVersion, redactionVersion string) ([]int64, error) {
	rows, err := d.Pool.Query(ctx, `SELECT v.finding_id FROM verified_program_findings v
		LEFT JOIN finding_fingerprints f ON f.finding_id=v.finding_id
			AND f.model_version=$1 AND f.redaction_version=$2
		WHERE f.finding_id IS NULL ORDER BY v.program_id, v.finding_id`, modelVersion, redactionVersion)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}

// Start logs the service state and the backlog, then runs the consumer every interval
// until ctx ends. It never blocks or fails server startup: an unreachable Ollama is a
// warning, and checks stay queued until it returns.
func Start(ctx context.Context, d *db.DB, e Embedder, cfg Config, interval time.Duration) *Consumer {
	c := NewConsumer(d, e, cfg)
	if _, err := e.Digest(ctx); err != nil {
		c.cfg.Logf("[dedup] WARN %v; the server continues, and duplicate checks stay queued until the service is available", err)
	}
	if ids, err := Backlog(ctx, d, c.cfg.ModelVersion, c.cfg.RedactionVersion); err != nil {
		c.cfg.Logf("[dedup] WARN could not enumerate the fingerprint backlog: %v", err)
	} else {
		c.cfg.Logf("[dedup] backlog: %d verified-program finding(s) without a %s/%s fingerprint %s (enumeration only; not processed in B1)",
			len(ids), c.cfg.ModelVersion, c.cfg.RedactionVersion, fmtIDs(ids))
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if _, err := c.RunOnce(ctx); err != nil && ctx.Err() == nil {
					c.cfg.Logf("[dedup] consumer: %v", err)
				}
			}
		}
	}()
	return c
}

func fmtIDs(ids []int64) string {
	if len(ids) == 0 {
		return ""
	}
	n := min(len(ids), 50)
	s := make([]string, n)
	for i := range n {
		s[i] = strconv.FormatInt(ids[i], 10)
	}
	more := ""
	if len(ids) > n {
		more = fmt.Sprintf(" …and %d more", len(ids)-n)
	}
	return "[" + strings.Join(s, ",") + more + "]"
}
