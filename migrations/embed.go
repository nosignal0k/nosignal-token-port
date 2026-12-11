package migrations

import "embed"

// FS embeds all numbered SQLite DDL migration scripts.
//
//go:embed *.sql
var FS embed.FS
