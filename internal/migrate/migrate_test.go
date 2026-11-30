package migrate

import (
	"testing"
	"time"

	"github.com/CesarManzoCode/sello/internal/history"
)

var t0 = time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)

// rec is op id of client c over [from, from+0.05] seconds after t0.
func rec(id int, c, kind string, from float64, res history.Result, args ...string) history.Record {
	a := map[string]string{}
	for i := 0; i+1 < len(args); i += 2 {
		a[args[i]] = args[i+1]
	}
	at := func(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }
	return history.Record{Op: id, Client: c, Kind: kind, Phase: "antes", Args: a, TInvoke: at(from), TComplete: at(from + 0.05), Result: res}
}

func ok(token, session string) history.Result {
	return history.Result{OK: true, Status: 200, RefreshToken: token, SessionID: session, AAL: "aal1"}
}

func login(id int, c, session, token string, from float64) history.Record {
	return rec(id, c, "login", from, ok(token, session), "email", "victim@migrate.sello.test")
}

func refresh(id int, c string, from float64, token string, res history.Result) history.Record {
	return rec(id, c, "refresh", from, res, "refresh_token", token)
}

// The rows of Program as A would answer them: s1 only logs in, s2 and s3 are
// rotated, and s4 is rotated twice and then reuses its first token 12 s after
// its last operation, which the server rejects.
var before = []history.Record{
	login(1, "s4", "id4", "d0", 0),
	refresh(2, "s4", 0.1, "d0", ok("d1", "id4")),
	refresh(3, "s4", 0.2, "d1", ok("d2", "id4")),
	login(4, "s1", "id1", "a0", 0.3),
	login(5, "s2", "id2", "b0", 0.3),
	login(6, "s3", "id3", "c0", 0.3),
	refresh(7, "s2", 0.4, "b0", ok("b1", "id2")),
	refresh(8, "s3", 0.4, "c0", ok("c1", "id3")),
	refresh(9, "s2", 0.5, "b1", ok("b2", "id2")),
	refresh(10, "s4", 12.6, "d0", history.Result{Status: 400, ErrorCode: "refresh_token_already_used"}),
}

func TestExpectLiveRotatedRevoked(t *testing.T) {
	got, err := Expect(before, "v2.184.0")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"s1": Alive, "s2": Alive, "s3": Alive, "s4": Revoked}
	for s, w := range want {
		if got[s] != w {
			t.Errorf("session %s: expected %q, got %q", s, w, got[s])
		}
	}
	if len(got) != len(want) {
		t.Errorf("sessions %v, want %v", got, want)
	}
}

func TestHeldIsLastIssuedToken(t *testing.T) {
	got := Held(before)
	want := map[string]string{"s1": "a0", "s2": "b2", "s3": "c1", "s4": "d2"}
	for s, w := range want {
		if got[s] != w {
			t.Errorf("session %s holds %q, want %q", s, got[s], w)
		}
	}
}

func TestExpectRejectsHistoryTheModelRejects(t *testing.T) {
	accepted := append(before[:9:9], refresh(10, "s4", 12.6, "d0", ok("d3", "id4")))
	if _, err := Expect(accepted, "v2.184.0"); err == nil {
		t.Fatal("a reuse outside the window accepted on A gave no error")
	}
}

func TestLine(t *testing.T) {
	if got := Line("s4", Revoked, Revoked); got != "PASA s4 revocada revocada" {
		t.Errorf("got %q", got)
	}
	if got := Line("s1", Alive, Revoked); got != "FALLA s1 viva revocada" {
		t.Errorf("got %q", got)
	}
}
