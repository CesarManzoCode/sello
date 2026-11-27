package httprec

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExchangeIsRecorded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen", r.Header.Get("X-Test"))
		w.WriteHeader(http.StatusTeapot)
		w.Write([]byte("pong"))
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "http.jsonl")
	rec, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	url := "http://auth.sello.test" + srv.URL[strings.LastIndex(srv.URL, ":"):] + "/x"
	resp, err := rec.Do(context.Background(), "case.a", http.MethodPost, url, http.Header{"X-Test": {"1"}}, []byte("ping"))
	if err != nil || resp.Status != http.StatusTeapot || string(resp.Body) != "pong" {
		t.Fatalf("do: %v %v", resp, err)
	}
	rec.Close()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 {
		t.Fatalf("%d lines", len(lines))
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"id", "client", "t_start", "t_end", "method", "url", "req_headers", "req_body", "status", "resp_headers", "resp_body", "error"} {
		if _, ok := got[k]; !ok {
			t.Errorf("missing field %q", k)
		}
	}
	if got["id"] != 1.0 || got["client"] != "case.a" || got["method"] != "POST" || got["url"] != url ||
		got["req_body"] != "ping" || got["status"] != 418.0 || got["resp_body"] != "pong" || got["error"] != nil {
		t.Fatalf("record: %v", got)
	}
}
