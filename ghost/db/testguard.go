package db

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// ProductionDatabase is the live GHOST database name. Tests never touch it.
const ProductionDatabase = "ghost"

// ErrProductionDSNInTest is returned by Open when a test binary is pointed at the
// live database by any path, including a hard-coded DSN.
var ErrProductionDSNInTest = errors.New("refusing to open the live GHOST database from a test binary")

// testDSN is the DSN rule inside a `go test` binary: GHOST_PG_DSN must be set and must
// name a database other than the live one. There is deliberately no fallback, so a
// forgotten variable fails loudly instead of silently testing against production.
func testDSN() (string, error) {
	v := strings.TrimSpace(os.Getenv("GHOST_PG_DSN"))
	if v == "" {
		return "", errors.New("refusing to run database tests: GHOST_PG_DSN is not set. " +
			"Point it at a disposable fixture database, for example " +
			"postgres://postgres:ghost@127.0.0.1:5432/ghost_fixture?sslmode=disable. " +
			"Tests never fall back to the live \"ghost\" database")
	}
	if isProductionDSN(v) {
		return "", fmt.Errorf("refusing to run database tests: GHOST_PG_DSN names the live database %q. "+
			"Point it at a disposable fixture database instead", ProductionDatabase)
	}
	return v, nil
}

// isProductionDSN reports whether dsn targets the live database. An unparseable DSN
// counts as production, so a typo cannot slip past the guard.
func isProductionDSN(dsn string) bool {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return true
	}
	return strings.EqualFold(cfg.Database, ProductionDatabase)
}

// guardTestDSN is called by Open. Outside tests it does nothing.
func guardTestDSN(dsn string) error {
	if testing.Testing() && isProductionDSN(dsn) {
		return ErrProductionDSNInTest
	}
	return nil
}
