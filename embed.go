// Package sello embeds the bench deployment files and the fixtures sources so
// the sello binary can bring the bench up from any directory.
package sello

import "embed"

// Files holds deploy/, go.mod, go.sum and the fixtures sources.
//
//go:embed deploy go.mod go.sum cmd/fixtures internal/fixtures
var Files embed.FS
