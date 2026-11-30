// Package migrate is sello migrate (criterion C25): it starts supabase/auth A
// on a new Postgres, creates live sessions, stops A, starts B on the same
// Postgres (which applies B's migrations when it starts) and refreshes every
// existing session against the expectation the model deduces from what
// happened on A.
package migrate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/CesarManzoCode/sello/internal/dbobs"
	"github.com/CesarManzoCode/sello/internal/gen"
	"github.com/CesarManzoCode/sello/internal/history"
	"github.com/CesarManzoCode/sello/internal/httprec"
	"github.com/CesarManzoCode/sello/internal/model"
	"github.com/CesarManzoCode/sello/internal/stack"
)

// Session states in report.txt: a live session refreshes, a revoked one is
// rejected.
const (
	Alive   = "viva"
	Revoked = "revocada"
)

const authURL = "http://auth.sello.test:9999"

// Program is what runs on A, all on the victim user: s1 only logs in, s2 is
// rotated twice and s3 once, and s4 is rotated twice and, gen.OutsideWait
// after its last operation, presents its first token again, a reuse outside
// the window that is not the parent of the active token, so the model
// revokes the family (S4). The client name is the session label.
func Program() *gen.Program {
	login := func(op int, c string) gen.Step { return gen.Step{Op: op, Client: c, Kind: "login", Phase: "antes"} }
	refresh := func(op int, c string, t gen.Ref) gen.Step {
		return gen.Step{Op: op, Client: c, Kind: "refresh", Phase: "antes", Token: t}
	}
	reuse := refresh(10, "s4", gen.Ref{Op: 1})
	reuse.Phase = "fuera-ventana"
	return &gen.Program{
		Scenario:    "migrate",
		Victim:      gen.User{Email: "victim@migrate.sello.test", Password: "migrate-victim-Pw7x"},
		Noise:       gen.User{Email: "noise@migrate.sello.test", Password: "migrate-noise-Pw7x"},
		NewPassword: "migrate-new-Pw7x",
		Groups: []gen.Group{
			{Steps: []gen.Step{login(1, "s4")}},
			{Steps: []gen.Step{refresh(2, "s4", gen.Ref{Op: 1})}},
			{Steps: []gen.Step{refresh(3, "s4", gen.Ref{Op: 2, Returned: true})}},
			{Steps: []gen.Step{login(4, "s1"), login(5, "s2"), login(6, "s3")}},
			{Steps: []gen.Step{refresh(7, "s2", gen.Ref{Op: 5}), refresh(8, "s3", gen.Ref{Op: 6})}},
			{Steps: []gen.Step{refresh(9, "s2", gen.Ref{Op: 7, Returned: true})}},
			{Wait: gen.OutsideWait, Steps: []gen.Step{reuse}},
		},
	}
}

// Expect replays recs through the model with the reuse window of the bench at
// version and returns, per session label (the client of its login), Alive if
// the model keeps the session alive and Revoked if it ended it. It fails if
// the model rejects recs.
func Expect(recs []history.Record, version string) (map[string]string, error) {
	window, err := stack.ReuseWindow(version)
	if err != nil {
		return nil, err
	}
	v, err := history.Check(recs, model.BenchParams(window))
	if err != nil {
		return nil, err
	}
	if !v.OK {
		return nil, fmt.Errorf("history before the migration: %s", v.Line())
	}
	out := map[string]string{}
	for _, r := range recs {
		if r.Kind != "login" || !r.Result.OK {
			continue
		}
		id := r.Result.SessionID
		if id == "" {
			id = "rt:" + r.Result.RefreshToken
		}
		out[r.Client] = Revoked
		if v.Final.Sessions[id].Alive {
			out[r.Client] = Alive
		}
	}
	return out, nil
}

// Held returns, per client, the last refresh token it received.
func Held(recs []history.Record) map[string]string {
	out := map[string]string{}
	for _, r := range recs {
		if r.Result.OK && r.Result.RefreshToken != "" {
			out[r.Client] = r.Result.RefreshToken
		}
	}
	return out
}

// Line is one line of report.txt.
func Line(session, want, got string) string {
	verdict := "PASA"
	if want != got {
		verdict = "FALLA"
	}
	return fmt.Sprintf("%s %s %s %s", verdict, session, want, got)
}

// snapshot is db-before.json and db-after.json.
type snapshot struct {
	LastMigration string `json:"last_migration"`
	dbobs.DB
}

// Run does the migration from version A to B and writes history.jsonl,
// http.jsonl, db-before.json, db-after.json and report.txt to dir. It returns
// 0 if every session behaves as expected and 1 otherwise; an error means the
// bench could not be driven.
func Run(ctx context.Context, from, to, dir string, stdout, log io.Writer) (int, error) {
	if err := stack.Down(ctx, log); err != nil {
		return 0, err
	}
	if err := stack.Up(ctx, from, stack.DefaultRTVersion, log); err != nil {
		return 0, err
	}
	rec, err := httprec.New(filepath.Join(dir, "http.jsonl"))
	if err != nil {
		return 0, err
	}
	defer rec.Close()
	recs, err := gen.Run(ctx, Program(), rec)
	if err != nil {
		return 0, err
	}
	want, err := Expect(recs, from)
	if err != nil {
		return 0, err
	}
	if _, err := save(ctx, filepath.Join(dir, "db-before.json")); err != nil {
		return 0, err
	}
	if err := stack.Switch(ctx, to, stack.DefaultRTVersion, log); err != nil {
		return 0, err
	}
	last, err := save(ctx, filepath.Join(dir, "db-after.json"))
	if err != nil {
		return 0, err
	}
	held := Held(recs)
	var lines []string
	pass := 0
	for _, s := range []string{"s1", "s2", "s3", "s4"} {
		r, _, err := present(ctx, rec, authURL, len(recs)+1, s, held[s])
		if err != nil {
			return 0, err
		}
		recs = append(recs, r)
		got := Revoked
		if r.Result.OK {
			got = Alive
		}
		line := Line(s, want[s], got)
		if want[s] == got {
			pass++
		}
		fmt.Fprintln(stdout, line)
		lines = append(lines, line)
	}
	if err := history.Write(filepath.Join(dir, "history.jsonl"), recs); err != nil {
		return 0, err
	}
	lines = append(lines, "MIGRACION "+last, fmt.Sprintf("RESUMEN pasa=%d falla=%d", pass, len(lines)-pass))
	fmt.Fprintln(stdout, strings.Join(lines[len(lines)-2:], "\n"))
	if err := os.WriteFile(filepath.Join(dir, "report.txt"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		return 0, err
	}
	if pass < len(lines)-2 {
		return 1, nil
	}
	return 0, nil
}

// save writes the sessions, refresh tokens and last applied migration of the
// bench Postgres to path and returns the migration.
func save(ctx context.Context, path string) (string, error) {
	db, err := dbobs.Read(ctx, false)
	if err != nil {
		return "", err
	}
	conn, err := pgx.Connect(ctx, stack.DBURL)
	if err != nil {
		return "", fmt.Errorf("postgres: %w", err)
	}
	defer conn.Close(ctx)
	var last string
	if err := conn.QueryRow(ctx, "select max(version) from auth.schema_migrations").Scan(&last); err != nil {
		return "", fmt.Errorf("postgres auth.schema_migrations: %w", err)
	}
	data, err := json.MarshalIndent(snapshot{LastMigration: last, DB: db}, "", "  ")
	if err != nil {
		return "", err
	}
	return last, os.WriteFile(path, append(data, '\n'), 0o644)
}

// present presents token to the auth at url on behalf of session as op and
// returns its record and the response body.
func present(ctx context.Context, rec *httprec.Recorder, url string, op int, session, token string) (history.Record, []byte, error) {
	h := history.Record{Op: op, Client: session, Kind: "refresh", Phase: "despues",
		Args: map[string]string{"refresh_token": token}, TInvoke: time.Now()}
	body, _ := json.Marshal(map[string]string{"refresh_token": token})
	resp, err := rec.Do(ctx, session, http.MethodPost, url+"/token?grant_type=refresh_token",
		http.Header{"Content-Type": {"application/json"}}, body)
	h.TComplete = time.Now()
	if err != nil {
		return h, nil, fmt.Errorf("refresh %s: %w", session, err)
	}
	var out struct {
		Refresh   string `json:"refresh_token"`
		ErrorCode string `json:"error_code"`
	}
	json.Unmarshal(resp.Body, &out)
	h.HTTP = []int{resp.ID}
	h.Result = history.Result{OK: resp.Status >= 200 && resp.Status < 300, Status: resp.Status,
		ErrorCode: out.ErrorCode, RefreshToken: out.Refresh}
	return h, resp.Body, nil
}
