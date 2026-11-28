package metrics

import (
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// Responses recorded from supabase/auth v2.199.0 in runs/ http.jsonl.
const (
	reuseBody    = `{"code":400,"error_code":"refresh_token_already_used","msg":"Invalid Refresh Token: Already Used"}`
	notFoundBody = `{"code":400,"error_code":"refresh_token_not_found","msg":"Invalid Refresh Token: Refresh Token Not Found"}`
	badJWTBody   = `{"code":403,"error_code":"bad_jwt","msg":"invalid JWT: unable to parse or verify signature, token has invalid claims: token is expired"}`
	okBody       = `{"access_token":"x","token_type":"bearer","refresh_token":"abc123"}`
)

func TestReuseCounterOnlyOnReuseResponse(t *testing.T) {
	m := New()
	m.Observe("refresh", 200, []byte(okBody))
	m.Observe("refresh", 400, []byte(notFoundBody))
	m.Observe("login", 400, []byte(reuseBody))
	m.Observe("logout", 403, []byte(badJWTBody))
	if got := testutil.ToFloat64(m.reuse); got != 0 {
		t.Fatalf("reuse counter = %v before any reuse response, want 0", got)
	}
	m.Observe("refresh", 400, []byte(reuseBody))
	m.Observe("refresh", 400, []byte(reuseBody))
	if got := testutil.ToFloat64(m.reuse); got != 2 {
		t.Fatalf("reuse counter = %v, want 2", got)
	}
	if got := testutil.ToFloat64(m.ops.WithLabelValues("refresh", "rejected")); got != 3 {
		t.Fatalf("rejected refreshes = %v, want 3", got)
	}
	if got := testutil.ToFloat64(m.ops.WithLabelValues("refresh", "ok")); got != 1 {
		t.Fatalf("ok refreshes = %v, want 1", got)
	}
}

func TestExposedText(t *testing.T) {
	m := New()
	for range 3 {
		m.Observe("refresh", 400, []byte(reuseBody))
	}
	want := `# HELP sello_refresh_reuse_detected_total Refreshes the server rejected with refresh_token_already_used.
# TYPE sello_refresh_reuse_detected_total counter
sello_refresh_reuse_detected_total 3
`
	if err := testutil.GatherAndCompare(m.Registry, strings.NewReader(want), "sello_refresh_reuse_detected_total"); err != nil {
		t.Fatal(err)
	}
}
