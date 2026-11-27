package dbobs

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/CesarManzoCode/sello/internal/model"
)

const (
	s1    = "11111111-2222-3333-4444-555555555555"
	s2    = "66666666-7777-8888-9999-000000000000"
	noise = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
)

// v2Token encodes a version 0 token with a zero HMAC and checksum, which
// DecodeV2 does not check.
func v2Token(session string, counter uint64) string {
	u, _ := hex.DecodeString(strings.ReplaceAll(session, "-", ""))
	b := append([]byte{0}, u...)
	b = binary.AppendUvarint(b, counter)
	b = append(b, make([]byte, 16+4)...)
	return base64.RawURLEncoding.EncodeToString(b)
}

// v1Case: s1 alive with R0 revoked and R1 active; s2 ended by logout (S5).
func v1Case() (DB, model.State) {
	final := model.State{
		Sessions: map[string]model.Session{
			s1: {User: "u", Alive: true, AAL: model.AAL1},
			s2: {User: "u", EndedBy: "S5", AAL: model.AAL1},
		},
		Tokens: map[string]model.Token{
			"R0": {Session: s1, Seq: 1, Revoked: true},
			"R1": {Session: s1, Seq: 3, Parent: "R0"},
			"Q0": {Session: s2, Seq: 2},
		},
	}
	db := DB{
		Sessions: []Row{
			{"id": s1, "aal": "aal1"},
			{"id": noise, "aal": "aal1"},
		},
		RefreshTokens: []Row{
			{"id": json.Number("1"), "token": "R0", "session_id": s1, "revoked": true},
			{"id": json.Number("2"), "token": "R1", "session_id": s1, "revoked": false},
			{"id": json.Number("3"), "token": "N0", "session_id": noise, "revoked": false},
		},
	}
	return db, final
}

// v2Case: s1 alive whose active token carries counter 2; s2 ended by logout.
func v2Case() (DB, model.State) {
	final := model.State{
		Sessions: map[string]model.Session{
			s1: {User: "u", Alive: true, AAL: model.AAL1},
			s2: {User: "u", EndedBy: "S5", AAL: model.AAL1},
		},
		Tokens: map[string]model.Token{
			v2Token(s1, 1): {Session: s1, Seq: 1, Revoked: true},
			v2Token(s1, 2): {Session: s1, Seq: 3},
			v2Token(s2, 1): {Session: s2, Seq: 2},
		},
	}
	db := DB{
		Sessions: []Row{
			{"id": s1, "aal": "aal1", "refresh_token_counter": json.Number("2")},
			{"id": noise, "aal": "aal1", "refresh_token_counter": json.Number("1")},
		},
		RefreshTokens: []Row{},
	}
	return db, final
}

var skip = map[string]bool{noise: true}

func TestCompareV1(t *testing.T) {
	db, final := v1Case()
	if d := Compare(db, final, 1, skip); len(d) != 0 {
		t.Fatalf("coherent v1: %v", d)
	}
	if Line(nil) != "DB OK" {
		t.Fatalf("Line(nil) = %q", Line(nil))
	}

	db, final = v1Case()
	db.RefreshTokens[0]["revoked"] = false
	d := Compare(db, final, 1, skip)
	if len(d) != 1 || !strings.Contains(d[0], "token R0") || !strings.HasPrefix(Line(d), "DB DIFERENCIA ") {
		t.Fatalf("unrevoked token: %v", d)
	}

	db, final = v1Case()
	db.Sessions = append(db.Sessions, Row{"id": s2, "aal": "aal1"})
	db.RefreshTokens = append(db.RefreshTokens, Row{"id": json.Number("4"), "token": "Q0", "session_id": s2, "revoked": false})
	d = Compare(db, final, 1, skip)
	if len(d) != 2 || !strings.Contains(strings.Join(d, ";"), "sesión "+s2) {
		t.Fatalf("session not deleted: %v", d)
	}
}

func TestCompareV2(t *testing.T) {
	db, final := v2Case()
	if d := Compare(db, final, 2, skip); len(d) != 0 {
		t.Fatalf("coherent v2: %v", d)
	}

	db, final = v2Case()
	db.Sessions[0]["refresh_token_counter"] = json.Number("1")
	d := Compare(db, final, 2, skip)
	if len(d) != 1 || !strings.Contains(d[0], "refresh_token_counter 1") {
		t.Fatalf("counter behind (old token still valid): %v", d)
	}

	db, final = v2Case()
	db.Sessions = append(db.Sessions, Row{"id": s2, "aal": "aal1", "refresh_token_counter": json.Number("1")})
	d = Compare(db, final, 2, skip)
	if len(d) != 1 || !strings.Contains(d[0], "sesión "+s2) {
		t.Fatalf("session not deleted: %v", d)
	}
}

func TestDecodeV2(t *testing.T) {
	session, counter, err := DecodeV2(v2Token(s1, 300))
	if err != nil || session != s1 || counter != 300 {
		t.Fatalf("DecodeV2 = %q, %d, %v", session, counter, err)
	}
}
