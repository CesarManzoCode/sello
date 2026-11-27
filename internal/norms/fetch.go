// Package norms pins the normative texts, extracts their MUST/MUST NOT
// sentences as clauses and resolves the applicability of each clause
// (contract §6).
package norms

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

// Source is one entry of norms/sources.json.
type Source struct {
	ID     string `json:"id"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	File   string `json:"file"`
}

// LoadSources reads norms/sources.json under dir.
func LoadSources(dir string) ([]Source, error) {
	var s []Source
	return s, readJSON(filepath.Join(dir, "sources.json"), &s)
}

// Fetch downloads every source missing from or stale in dir/cache and fails
// if the bytes do not have the pinned sha256.
func Fetch(ctx context.Context, dir string, log io.Writer) error {
	srcs, err := LoadSources(dir)
	if err != nil {
		return err
	}
	cache := filepath.Join(dir, "cache")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return err
	}
	for _, s := range srcs {
		path := filepath.Join(cache, s.File)
		if b, err := os.ReadFile(path); err == nil && sum(b) == s.SHA256 {
			fmt.Fprintf(log, "%s: cached %s\n", s.ID, s.SHA256)
			continue
		}
		b, err := download(ctx, s.URL)
		if err != nil {
			return fmt.Errorf("%s: %w", s.ID, err)
		}
		if got := sum(b); got != s.SHA256 {
			return fmt.Errorf("%s: sha256 %s, want %s", s.ID, got, s.SHA256)
		}
		if err := os.WriteFile(path, b, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(log, "%s: fetched %s\n", s.ID, s.SHA256)
	}
	return nil
}

func download(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return io.ReadAll(resp.Body)
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
