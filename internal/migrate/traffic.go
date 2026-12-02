package migrate

// sello migrate --dbs M [--traffic] (criterion C26): the migration of Run on
// M Postgres of deploy/compose-dbs.yaml at once, with a traffic generator of
// logins, refreshes and logouts active on every base while its auth is
// stopped at A and started at B.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/CesarManzoCode/sello/internal/gen"
	"github.com/CesarManzoCode/sello/internal/history"
	"github.com/CesarManzoCode/sello/internal/httprec"
	"github.com/CesarManzoCode/sello/internal/model"
	"github.com/CesarManzoCode/sello/internal/stack"
)

// Classes of a server response.
const (
	Success      = "exito"
	Expected     = "esperado"    // a rejection the model can require; history.Check judges it
	Transient    = "transitorio" // the auth is restarting
	Unclassified = "no-clasificado"
)

// modelCodes are the error_code values with which auth rejects a login, a
// refresh or a logout that the model can reject
// (internal/api/apierrors/errorcode.go of v2.184.0 and v2.199.0).
var modelCodes = map[string]bool{
	"invalid_credentials":        true,
	"refresh_token_not_found":    true,
	"refresh_token_already_used": true,
	"session_not_found":          true,
	"session_expired":            true,
}

// transient are the transport errors of a request to an auth that is being
// stopped or started, each with its reason. They carry no response, so the
// operation may or may not have taken effect.
var transient = []struct {
	err error
	why string
}{
	{syscall.ECONNREFUSED, "auth container stopped: nothing listens on the published port"},
	{syscall.ECONNRESET, "Docker accepted the connection before auth listens, or auth exited mid-request"},
	{io.EOF, "auth closed the connection while stopping"},
	{io.ErrUnexpectedEOF, "auth closed the connection mid-response while stopping"},
}

// serverClosedIdle is the message of errServerClosedIdle of net/http
// (transport.go, Go 1.27), which is unexported and not retried for a POST:
// auth closed a kept-alive connection when it stopped.
const serverClosedIdle = "http: server closed idle connection"

// Classify puts a response (status and body) or a transport error into one of
// the four classes, with a detail: the error_code, the reason of the
// transient error, or what was not recognized.
func Classify(status int, body []byte, err error) (string, string) {
	if err != nil {
		for _, t := range transient {
			if errors.Is(err, t.err) {
				return Transient, t.why
			}
		}
		if strings.Contains(err.Error(), serverClosedIdle) {
			return Transient, "auth closed a kept-alive connection when it stopped"
		}
		return Unclassified, err.Error()
	}
	if status >= 200 && status < 300 {
		return Success, ""
	}
	var out struct {
		ErrorCode string `json:"error_code"`
	}
	json.Unmarshal(body, &out)
	if status >= 400 && status < 500 && modelCodes[out.ErrorCode] {
		return Expected, out.ErrorCode
	}
	detail := strings.Join(strings.Fields(string(body)), " ")
	if len(detail) > 200 {
		detail = detail[:200]
	}
	return Unclassified, fmt.Sprintf("status %d %s", status, detail)
}

// Window returns the records of recs invoked within [start, end].
func Window(recs []history.Record, start, end time.Time) []history.Record {
	var out []history.Record
	for _, r := range recs {
		if !r.TInvoke.Before(start) && !r.TInvoke.After(end) {
			out = append(out, r)
		}
	}
	return out
}

// trafficUser is the user of the generator, apart from the victim and noise
// users of Program, so it does not change what Expect deduces.
var trafficUser = gen.User{Email: "traffic@migrate.sello.test", Password: "migrate-traffic-Pw7x"}

// trafficClients are the workers on every base; each repeats a cycle of
// login, three refreshes and a local logout on its own session.
var trafficClients = []string{"t1", "t2"}

// trafficPause goes before every operation of a worker; it bounds the size
// of the history that history.Check searches.
const trafficPause = 100 * time.Millisecond

// traffic is the generator of one base.
type traffic struct {
	url          string
	rec          *httprec.Recorder
	mu           sync.Mutex
	last         int              // last op id handed out
	recs         []history.Record // operations with a success or expected response
	transient    int
	unclassified []string
}

type session struct{ refresh, access, id string }

// worker runs cycles until stop is closed.
func (t *traffic) worker(ctx context.Context, stop <-chan struct{}, client string) {
	for t.pause(stop) {
		t.cycle(ctx, stop, client)
	}
}

// pause waits trafficPause and reports whether the generator still runs.
func (t *traffic) pause(stop <-chan struct{}) bool {
	select {
	case <-stop:
		return false
	case <-time.After(trafficPause):
		return true
	}
}

// cycle abandons its session at the first response that is not a success:
// after a transient error the history lacks what the server did, so no later
// operation may depend on it.
func (t *traffic) cycle(ctx context.Context, stop <-chan struct{}, client string) {
	s, ok := t.op(ctx, client, "login", map[string]string{"email": trafficUser.Email}, "",
		"/token?grant_type=password", map[string]string{"email": trafficUser.Email, "password": trafficUser.Password})
	for range 3 {
		if !ok || !t.pause(stop) {
			return
		}
		s, ok = t.op(ctx, client, "refresh", map[string]string{"refresh_token": s.refresh}, "",
			"/token?grant_type=refresh_token", map[string]string{"refresh_token": s.refresh})
	}
	if ok && t.pause(stop) {
		t.op(ctx, client, "logout", map[string]string{"session_id": s.id, "scope": "local"}, "Bearer "+s.access,
			"/logout?scope=local", nil)
	}
}

// op sends one operation, classifies its response and keeps its record if it
// has a success or expected response. ok is true only on success.
func (t *traffic) op(ctx context.Context, client, kind string, args map[string]string, bearer, path string, body any) (session, bool) {
	t.mu.Lock()
	t.last++
	id := t.last
	t.mu.Unlock()
	h := http.Header{}
	var data []byte
	if body != nil {
		data, _ = json.Marshal(body)
		h.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		h.Set("Authorization", bearer)
	}
	r := history.Record{Op: id, Client: client, Kind: kind, Phase: "trafico", Args: args, HTTP: []int{}, TInvoke: time.Now()}
	resp, err := t.rec.Do(ctx, client, http.MethodPost, t.url+path, h, data)
	r.TComplete = time.Now()
	var status int
	var respBody []byte
	if resp != nil {
		status, respBody = resp.Status, resp.Body
	}
	class, detail := Classify(status, respBody, err)
	t.mu.Lock()
	defer t.mu.Unlock()
	switch class {
	case Transient:
		t.transient++
		return session{}, false
	case Unclassified:
		t.unclassified = append(t.unclassified, fmt.Sprintf("op=%d %s %s", id, kind, detail))
		return session{}, false
	}
	r.HTTP = []int{resp.ID}
	r.Result = gen.Result(resp)
	t.recs = append(t.recs, r)
	var out struct {
		Access string `json:"access_token"`
	}
	json.Unmarshal(resp.Body, &out)
	return session{r.Result.RefreshToken, out.Access, r.Result.SessionID}, class == Success
}

// base is one Postgres/auth pair of the run.
type base struct {
	n       int
	dir     string
	rec     *httprec.Recorder
	program []history.Record
	want    map[string]string
	traffic *traffic
}

// migration is migration.json.
type migration struct {
	From          string `json:"from"`
	To            string `json:"to"`
	Start         string `json:"start"`
	End           string `json:"end"`
	LastMigration string `json:"last_migration"`
}

// RunDBs runs Program on dbs bases at version from, migrates them together
// to version to (with the traffic generator active on each if traffic is
// set), presents every session again and checks each base's whole history
// against the model. It writes db-<i>/history.jsonl, http.jsonl and
// migration.json and report.txt to dir. It returns 1 if a session or a model
// check fails or a response is unclassified, and 0 otherwise; an error means
// the bench could not be driven.
func RunDBs(ctx context.Context, from, to string, dbs int, traffic bool, dir string, stdout, log io.Writer) (int, error) {
	if err := stack.Down(ctx, log); err != nil {
		return 0, err
	}
	defer func() {
		if err := stack.DownDBs(context.Background(), log); err != nil {
			fmt.Fprintf(log, "sello: %v\n", err)
		}
	}()
	if err := stack.UpDBs(ctx, from, dbs, log); err != nil {
		return 0, err
	}
	bases := make([]*base, dbs)
	errs := make([]error, dbs)
	var wg sync.WaitGroup
	for i := range dbs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			bases[i], errs[i] = runA(ctx, i+1, from, dir)
		}()
	}
	wg.Wait()
	for _, b := range bases {
		if b != nil {
			defer b.rec.Close()
		}
	}
	if err := errors.Join(errs...); err != nil {
		return 0, err
	}
	stop := make(chan struct{})
	if traffic {
		for _, b := range bases {
			for _, c := range trafficClients {
				wg.Add(1)
				go func() {
					defer wg.Done()
					b.traffic.worker(ctx, stop, c)
				}()
			}
		}
	}
	start, ends, err := stack.SwitchDBs(ctx, to, dbs, log)
	close(stop)
	wg.Wait()
	if err != nil {
		return 0, err
	}
	var lines []string
	fail := 0
	for i, b := range bases {
		out, failed, err := b.after(ctx, from, to, start, ends[i], traffic)
		if err != nil {
			return 0, err
		}
		lines, fail = append(lines, out...), fail+failed
	}
	lines = append(lines, fmt.Sprintf("RESUMEN bases=%d fallas=%d", dbs, fail))
	fmt.Fprintln(stdout, strings.Join(lines, "\n"))
	if err := os.WriteFile(filepath.Join(dir, "report.txt"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		return 0, err
	}
	if fail > 0 {
		return 1, nil
	}
	return 0, nil
}

// runA runs Program on base n and deduces what each session must do on B.
func runA(ctx context.Context, n int, from, dir string) (*base, error) {
	b := &base{n: n, dir: filepath.Join(dir, fmt.Sprintf("db-%d", n))}
	if err := os.MkdirAll(b.dir, 0o755); err != nil {
		return nil, err
	}
	rec, err := httprec.New(filepath.Join(b.dir, "http.jsonl"))
	if err != nil {
		return nil, err
	}
	b.rec = rec
	url := stack.DBAuthURL(n)
	p := Program()
	p.URL = url
	if b.program, err = gen.Run(ctx, p, rec); err != nil {
		return b, fmt.Errorf("db-%d: %w", n, err)
	}
	if b.want, err = Expect(b.program, from); err != nil {
		return b, fmt.Errorf("db-%d: %w", n, err)
	}
	b.traffic = &traffic{url: url, rec: rec, last: len(b.program)}
	admin, err := stack.AdminToken()
	if err != nil {
		return b, err
	}
	user, _ := json.Marshal(map[string]any{"email": trafficUser.Email, "password": trafficUser.Password, "email_confirm": true})
	resp, err := rec.Do(ctx, "c0", http.MethodPost, url+"/admin/users",
		http.Header{"Content-Type": {"application/json"}, "Authorization": {"Bearer " + admin}}, user)
	if err != nil {
		return b, fmt.Errorf("db-%d: POST /admin/users: %w", n, err)
	}
	if resp.Status != 200 {
		return b, fmt.Errorf("db-%d: POST /admin/users %s: status %d: %s", n, trafficUser.Email, resp.Status, resp.Body)
	}
	return b, nil
}

// after presents every session of Program to B, checks the whole history of
// the base, writes its files and returns its report lines and how many of
// them fail.
func (b *base) after(ctx context.Context, from, to string, start, end time.Time, traffic bool) ([]string, int, error) {
	label := fmt.Sprintf("db-%d", b.n)
	conn, err := pgx.Connect(ctx, stack.DBsURL(b.n))
	if err != nil {
		return nil, 0, fmt.Errorf("%s postgres: %w", label, err)
	}
	var last string
	err = conn.QueryRow(ctx, "select max(version) from auth.schema_migrations").Scan(&last)
	conn.Close(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("%s postgres auth.schema_migrations: %w", label, err)
	}
	m, _ := json.MarshalIndent(migration{From: from, To: to, Start: stamp(start), End: stamp(end), LastMigration: last}, "", "  ")
	if err := os.WriteFile(filepath.Join(b.dir, "migration.json"), append(m, '\n'), 0o644); err != nil {
		return nil, 0, err
	}
	recs := append(b.program, b.traffic.recs...)
	window := len(Window(b.traffic.recs, start, end))
	if traffic && window == 0 {
		return nil, 0, fmt.Errorf("%s: no traffic operation invoked during the migration", label)
	}
	var lines []string
	fail := len(b.traffic.unclassified)
	for _, u := range b.traffic.unclassified {
		lines = append(lines, "ERROR-NO-CLASIFICADO "+label+" "+u)
	}
	held := Held(b.program)
	op := b.traffic.last
	for _, s := range []string{"s1", "s2", "s3", "s4"} {
		op++
		r, body, err := present(ctx, b.rec, b.traffic.url, op, s, held[s])
		if err != nil {
			return nil, 0, fmt.Errorf("%s: %w", label, err)
		}
		if class, detail := Classify(r.Result.Status, body, nil); class == Unclassified {
			lines = append(lines, fmt.Sprintf("ERROR-NO-CLASIFICADO %s op=%d refresh %s", label, op, detail))
			fail++
			continue
		}
		recs = append(recs, r)
		got := Revoked
		if r.Result.OK {
			got = Alive
		}
		if got != b.want[s] {
			fail++
		}
		lines = append(lines, Line(label+"/"+s, b.want[s], got))
	}
	if err := history.Write(filepath.Join(b.dir, "history.jsonl"), recs); err != nil {
		return nil, 0, err
	}
	reuse, err := stack.ReuseWindow(to)
	if err != nil {
		return nil, 0, err
	}
	v, err := history.Check(recs, model.BenchParams(reuse))
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %w", label, err)
	}
	got := "modelo-ok"
	if !v.OK {
		got = fmt.Sprintf("op=%d,regla=%s", v.Op, v.Rule)
		fail++
	}
	lines = append(lines, Line(label+"/historial", "modelo-ok", got), "MODELO "+label+" "+v.Line(), "MIGRACION "+label+" "+last,
		fmt.Sprintf("TRAFICO %s operaciones=%d en-ventana=%d transitorios=%d no-clasificados=%d",
			label, len(b.traffic.recs), window, b.traffic.transient, len(b.traffic.unclassified)))
	return lines, fail, nil
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }
