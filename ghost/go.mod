module ghost

go 1.25.0

require github.com/jackc/pgx/v5 v5.10.0

require (
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.2 // indirect
	golang.org/x/sync v0.17.0 // indirect
	golang.org/x/text v0.29.0 // indirect
)

// indirect deps of pgx are added by `go mod tidy` after the toolchain is installed:
//   github.com/jackc/pgpassfile, github.com/jackc/pgservicefile,
//   github.com/jackc/puddle/v2, golang.org/x/crypto, golang.org/x/text, golang.org/x/sync
