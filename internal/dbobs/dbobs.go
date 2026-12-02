// Package dbobs is the second observation of a scenario (contract §8): it
// reads auth.sessions, auth.refresh_tokens and, when the scenario verifies
// MFA, auth.mfa_amr_claims after the run, writes the raw rows to db.json and
// compares them with the final model state of the order found by the checker.
//
// Line references point to supabase/auth v2.199.0 (commit 0725a1d9).
package dbobs

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/CesarManzoCode/sello/internal/model"
	"github.com/CesarManzoCode/sello/internal/stack"
)

// Row is one raw row, keyed by the Postgres column names. Numbers are kept
// as json.Number so bigint values are not rounded.
type Row map[string]any

// DB is the content of db.json.
type DB struct {
	Sessions      []Row `json:"sessions"`
	RefreshTokens []Row `json:"refresh_tokens"`
	MFAAMRClaims  []Row `json:"mfa_amr_claims,omitempty"`
}

// NoOrder is line 2 of verdict.txt when the checker found no valid order:
// the model deduces no final state, so no Postgres state agrees with it.
const NoOrder = "DB DIFERENCIA sin estado final del modelo: el comprobador no encontró orden válido"

// Read reads the rows of the bench Postgres; amr adds auth.mfa_amr_claims.
func Read(ctx context.Context, amr bool) (DB, error) {
	conn, err := pgx.Connect(ctx, stack.DBURL)
	if err != nil {
		return DB{}, fmt.Errorf("postgres: %w", err)
	}
	defer conn.Close(ctx)
	var db DB
	if db.Sessions, err = table(ctx, conn, "sessions", "created_at, id"); err != nil {
		return DB{}, err
	}
	if db.RefreshTokens, err = table(ctx, conn, "refresh_tokens", "id"); err != nil {
		return DB{}, err
	}
	if amr {
		if db.MFAAMRClaims, err = table(ctx, conn, "mfa_amr_claims", "session_id, authentication_method"); err != nil {
			return DB{}, err
		}
	}
	return db, nil
}

// table reads every row of auth.<name> as Postgres renders it with
// row_to_json, so the keys are the column names.
func table(ctx context.Context, conn *pgx.Conn, name, order string) ([]Row, error) {
	rows, err := conn.Query(ctx, "select row_to_json(t)::text from "+pgx.Identifier{"auth", name}.Sanitize()+" t order by "+order)
	if err != nil {
		return nil, fmt.Errorf("postgres auth.%s: %w", name, err)
	}
	texts, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("postgres auth.%s: %w", name, err)
	}
	out := []Row{}
	for _, t := range texts {
		dec := json.NewDecoder(strings.NewReader(t))
		dec.UseNumber()
		var r Row
		if err := dec.Decode(&r); err != nil {
			return nil, fmt.Errorf("postgres auth.%s: %w", name, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// Write writes db.json.
func Write(path string, db DB) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(db); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

// Line is line 2 of verdict.txt for the differences returned by Compare.
func Line(diffs []string) string {
	if len(diffs) == 0 {
		return "DB OK"
	}
	return "DB DIFERENCIA " + strings.Join(diffs, "; ")
}

// Compare returns the differences between db and the final model state, in
// sorted order, for refresh token algorithm rt (1 or 2). Sessions in skip
// (the noise clients', which the model does not follow) and their tokens are
// not compared.
//
// Rows the model expects: a live session keeps its row; in v1 a session ended
// by reuse (S4) also keeps it with every token revoked (service.go:398-407,
// refresh_token.go:90-91); any other ended session is deleted, and its tokens
// with it (sessions.go:359-375, refresh_tokens.session_id on delete cascade).
// In v1 every token of a kept session has a row whose revoked flag is the
// model's. In v2 no token has a row; the counter of a live session
// (sessions.refresh_token_counter) is the one encoded in its active token
// (service.go:486-495, 556-560; api/token.go:417).
func Compare(db DB, final model.State, rt int, skip map[string]bool) []string {
	var diffs []string
	add := func(format string, args ...any) { diffs = append(diffs, fmt.Sprintf(format, args...)) }
	sessRows := map[string]Row{}
	for _, r := range db.Sessions {
		sessRows[str(r["id"])] = r
	}
	kept := func(s model.Session) bool { return s.Alive || (rt == 1 && s.EndedBy == "S4") }

	for id, s := range final.Sessions {
		if skip[id] {
			continue
		}
		row, present := sessRows[id]
		switch {
		case kept(s) && !present && s.Alive:
			add("sesión %s viva en el modelo y ausente en Postgres", id)
		case kept(s) && !present:
			add("sesión %s terminada por reúso (v1) debía conservar su fila y está ausente", id)
		case !kept(s) && present:
			add("sesión %s terminada por %s en el modelo debía estar borrada y sigue en Postgres", id, s.EndedBy)
		}
		if !present || !s.Alive {
			continue
		}
		if want := fmt.Sprintf("aal%d", s.AAL); str(row["aal"]) != want {
			add("sesión %s: aal %q en Postgres, el modelo deduce %s", id, str(row["aal"]), want)
		}
		if s.AAL == model.AAL2 && !hasClaim(db.MFAAMRClaims, id, "totp") {
			add("sesión %s aal2 sin claim totp en auth.mfa_amr_claims", id)
		}
		if rt == 2 {
			compareCounter(row, final, id, add)
		}
	}
	for id := range sessRows {
		if _, ok := final.Sessions[id]; !ok && !skip[id] {
			add("sesión %s en Postgres que el modelo no conoce", id)
		}
	}

	tokRows := map[string]Row{}
	for _, r := range db.RefreshTokens {
		if skip[str(r["session_id"])] {
			continue
		}
		if rt == 2 {
			add("fila %s en auth.refresh_tokens con refresh tokens v2", str(r["id"]))
			continue
		}
		tokRows[str(r["token"])] = r
	}
	if rt == 1 {
		for tok, t := range final.Tokens {
			if skip[t.Session] {
				continue
			}
			row, present := tokRows[tok]
			switch {
			case !kept(final.Sessions[t.Session]):
				if present {
					add("token %s de la sesión borrada %s sigue en Postgres", tok, t.Session)
				}
			case !present:
				add("token %s de la sesión %s ausente en Postgres", tok, t.Session)
			case row["revoked"] != t.Revoked:
				add("token %s de la sesión %s: revoked=%v en Postgres, el modelo deduce %t", tok, t.Session, row["revoked"], t.Revoked)
			case str(row["session_id"]) != t.Session:
				add("token %s: session_id %s en Postgres, el modelo deduce %s", tok, str(row["session_id"]), t.Session)
			}
		}
		for tok := range tokRows {
			if _, ok := final.Tokens[tok]; !ok {
				add("token %s en Postgres que el modelo no conoce", tok)
			}
		}
	}
	sort.Strings(diffs)
	return diffs
}

// compareCounter checks the v2 counter of a live session against its active
// token, the newest non-revoked one of the model.
func compareCounter(row Row, final model.State, id string, add func(string, ...any)) {
	active, seq := "", 0
	for tok, t := range final.Tokens {
		if t.Session == id && !t.Revoked && t.Seq > seq {
			active, seq = tok, t.Seq
		}
	}
	session, counter, err := DecodeV2(active)
	if err != nil {
		add("sesión %s: el token activo no es v2: %v", id, err)
		return
	}
	if session != id {
		add("sesión %s: el token activo lleva la sesión %s", id, session)
	}
	got, ok := row["refresh_token_counter"].(json.Number)
	if !ok {
		add("sesión %s: refresh_token_counter %v en Postgres, el modelo deduce %d", id, row["refresh_token_counter"], counter)
		return
	}
	if got.String() != fmt.Sprint(counter) {
		add("sesión %s: refresh_token_counter %s en Postgres, el modelo deduce %d", id, got, counter)
	}
}

// DecodeV2 reads the session id and counter of a v2 refresh token without the
// HMAC key: base64url(0x00 || session uuid || uvarint counter || 16-byte
// HMAC-SHA256 || 4-byte checksum) (internal/crypto/refresh_tokens.go:59-80).
func DecodeV2(token string) (string, int64, error) {
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return "", 0, err
	}
	const tail = 16 + 4
	if len(b) < 1+16+1+tail || b[0] != 0 {
		return "", 0, fmt.Errorf("token %q is not version 0", token)
	}
	u := b[1:17]
	counter, n := binary.Uvarint(b[17 : len(b)-tail])
	if n <= 0 {
		return "", 0, fmt.Errorf("token %q has no counter", token)
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16]), int64(counter), nil
}

func hasClaim(rows []Row, session, method string) bool {
	for _, r := range rows {
		if str(r["session_id"]) == session && str(r["authentication_method"]) == method {
			return true
		}
	}
	return false
}

func str(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}
