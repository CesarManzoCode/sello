package gen

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/CesarManzoCode/sello/internal/history"
	"github.com/CesarManzoCode/sello/internal/httprec"
	"github.com/CesarManzoCode/sello/internal/oauthdrv"
	"github.com/CesarManzoCode/sello/internal/stack"
)

const authURL = "http://auth.sello.test:9999"

// setupClient labels the admin requests that create the users and the OAuth
// client registration and authorization; they are not operations of the
// history.
const setupClient = "c0"

// outcome is what later steps need from an op.
type outcome struct {
	presented, refresh, access, session string
	factor, secret                      string
}

type runner struct {
	rec     *httprec.Recorder
	p       *Program
	admin   string
	recs    []history.Record
	pos     map[int]int // op id -> index in recs
	outs    []outcome   // indexed by op id
	client  *oauthdrv.Client
	grant   oauthdrv.Grant // the code redeemed by every code_exchange step
	observe func(kind string, status int, body []byte)
}

// Run creates the users of p through the admin API and executes its groups
// against the bench, recording every exchange in rec. It returns one record
// per step in op order; p may hold only some ops (Program.Keep). An error means the bench could not be driven: a
// transport failure, or a setup operation (user creation, login, factor
// enrollment) that did not succeed.
func Run(ctx context.Context, p *Program, rec *httprec.Recorder) ([]history.Record, error) {
	return RunObserved(ctx, p, rec, nil)
}

// RunObserved is Run that also passes the kind (login, refresh, ...; noise
// steps by the operation they make) and the last response of every step to
// observe, if not nil, as soon as the step completes.
func RunObserved(ctx context.Context, p *Program, rec *httprec.Recorder, observe func(kind string, status int, body []byte)) ([]history.Record, error) {
	admin, err := stack.AdminToken()
	if err != nil {
		return nil, err
	}
	steps := p.Steps()
	r := &runner{rec: rec, p: p, admin: admin, recs: make([]history.Record, len(steps)), pos: map[int]int{}, observe: observe}
	last := 0
	for i, s := range steps {
		r.pos[s.Op], last = i, max(last, s.Op)
	}
	r.outs = make([]outcome, last+1)
	for _, u := range []User{p.Victim, p.Noise} {
		resp, err := r.call(ctx, setupClient, http.MethodPost, "/admin/users", "Bearer "+admin,
			map[string]any{"email": u.Email, "password": u.Password, "email_confirm": true})
		if err != nil {
			return nil, err
		}
		if resp.Status != 200 {
			return nil, fmt.Errorf("POST /admin/users %s: status %d: %s", u.Email, resp.Status, resp.Body)
		}
	}
	for _, g := range p.Groups {
		if g.Wait > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(g.Wait):
			}
		}
		if err := r.authorize(ctx, g); err != nil {
			return nil, err
		}
		if err := r.group(ctx, g); err != nil {
			return nil, err
		}
	}
	return r.recs, nil
}

// authorize obtains, once and before the barrier, the authorization code
// that the code_exchange steps redeem: a registered OAuth client and an
// approved authorization for the user of the login the steps name.
func (r *runner) authorize(ctx context.Context, g Group) error {
	for _, s := range g.Steps {
		if s.Kind != "code_exchange" || r.client != nil {
			continue
		}
		c, err := oauthdrv.Register(ctx, r.rec, setupClient, r.admin)
		if err != nil {
			return err
		}
		if r.grant, err = c.Authorize(ctx, r.rec, setupClient, r.outs[s.Session].access); err != nil {
			return err
		}
		r.client = c
	}
	return nil
}

// group starts every step after a barrier and waits for all of them.
func (r *runner) group(ctx context.Context, g Group) error {
	var ready, done sync.WaitGroup
	start := make(chan struct{})
	errs := make([]error, len(g.Steps))
	for i, s := range g.Steps {
		ready.Add(1)
		done.Add(1)
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			if s.OffsetMS > 0 {
				time.Sleep(time.Duration(s.OffsetMS) * time.Millisecond)
			}
			errs[i] = r.step(ctx, s)
		}()
	}
	ready.Wait()
	close(start)
	done.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// token resolves a Ref against the outcomes of earlier groups.
func (r *runner) token(ref Ref) string {
	o := r.outs[ref.Op]
	if (ref.Returned || o.presented == "") && o.refresh != "" {
		return o.refresh
	}
	return o.presented
}

func (r *runner) step(ctx context.Context, s Step) error {
	h := history.Record{Op: s.Op, Client: s.Client, Kind: s.Kind, Phase: s.Phase, Args: map[string]string{}, HTTP: []int{}}
	out := outcome{}
	kind := s.Kind
	if kind == "noise" {
		kind = s.NoiseOp
	}
	sess := r.outs[s.Session]
	var resps []*httprec.Response
	do := func(method, path, bearer string, body any) (*httprec.Response, error) {
		resp, err := r.call(ctx, s.Client, method, path, bearer, body)
		if err == nil {
			resps = append(resps, resp)
			h.HTTP = append(h.HTTP, resp.ID)
		}
		return resp, err
	}
	h.TInvoke = time.Now()
	var err error
	switch kind {
	case "login":
		u := r.p.Victim
		if s.Kind == "noise" {
			u = r.p.Noise
		}
		h.Args["email"] = u.Email
		_, err = do(http.MethodPost, "/token?grant_type=password", "", map[string]any{"email": u.Email, "password": u.Password})
	case "refresh":
		out.presented = r.token(s.Token)
		h.Args["refresh_token"] = out.presented
		_, err = do(http.MethodPost, "/token?grant_type=refresh_token", "", map[string]any{"refresh_token": out.presented})
	case "logout":
		h.Args["session_id"], h.Args["scope"] = sess.session, s.Scope
		_, err = do(http.MethodPost, "/logout?scope="+s.Scope, "Bearer "+sess.access, nil)
	case "password":
		h.Args["session_id"] = sess.session
		_, err = do(http.MethodPut, "/user", "Bearer "+sess.access, map[string]any{"password": r.p.NewPassword})
	case "mfa_enroll":
		h.Args["session_id"] = sess.session
		_, err = do(http.MethodPost, "/factors", "Bearer "+sess.access, map[string]any{"factor_type": "totp", "friendly_name": "sello"})
	case "mfa_verify":
		h.Args["session_id"] = sess.session
		err = r.verify(r.outs[s.Factor], sess.access, do)
	case "code_exchange":
		h.Args["email"], h.Args["code"] = r.p.Victim.Email, r.grant.Code
		var resp *httprec.Response
		if resp, err = r.client.Exchange(ctx, r.rec, s.Client, r.grant); err == nil {
			resps, h.HTTP = append(resps, resp), append(h.HTTP, resp.ID)
		}
	default:
		err = fmt.Errorf("op %d: unknown kind %q", s.Op, s.Kind)
	}
	h.TComplete = time.Now()
	if err != nil {
		return fmt.Errorf("op %d (%s %s): %w", s.Op, s.Client, s.Kind, err)
	}
	last := resps[len(resps)-1]
	if r.observe != nil {
		r.observe(kind, last.Status, last.Body)
	}
	h.Result = Result(last)
	out.refresh, out.session = h.Result.RefreshToken, h.Result.SessionID
	var body struct {
		Access string `json:"access_token"`
		ID     string `json:"id"`
		TOTP   struct {
			Secret string `json:"secret"`
		} `json:"totp"`
	}
	json.Unmarshal(last.Body, &body)
	out.access = body.Access
	if kind == "mfa_enroll" {
		out.factor, out.secret = body.ID, body.TOTP.Secret
	}
	if (kind == "login" || kind == "mfa_enroll") && !h.Result.OK {
		return fmt.Errorf("op %d (%s %s): status %d: %s", s.Op, s.Client, kind, last.Status, last.Body)
	}
	r.outs[s.Op] = out
	r.recs[r.pos[s.Op]] = h
	return nil
}

type doFunc func(method, path, bearer string, body any) (*httprec.Response, error)

// verify asks for a challenge of the enrolled factor and answers it with the
// TOTP code of the current time.
func (r *runner) verify(factor outcome, access string, do doFunc) error {
	resp, err := do(http.MethodPost, "/factors/"+factor.factor+"/challenge", "Bearer "+access, map[string]any{})
	if err != nil || resp.Status != 200 {
		return err
	}
	var ch struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(resp.Body, &ch); err != nil {
		return fmt.Errorf("challenge response: %w", err)
	}
	secret, err := DecodeSecret(factor.secret)
	if err != nil {
		return fmt.Errorf("TOTP secret: %w", err)
	}
	_, err = do(http.MethodPost, "/factors/"+factor.factor+"/verify", "Bearer "+access,
		map[string]any{"challenge_id": ch.ID, "code": TOTP(secret, time.Now())})
	return err
}

func (r *runner) call(ctx context.Context, client, method, path, bearer string, body any) (*httprec.Response, error) {
	h := http.Header{}
	var data []byte
	if body != nil {
		var err error
		if data, err = json.Marshal(body); err != nil {
			return nil, err
		}
		h.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		h.Set("Authorization", bearer)
	}
	base := authURL
	if r.p.URL != "" {
		base = r.p.URL
	}
	return r.rec.Do(ctx, client, method, base+path, h, data)
}

// Result reads the observed result from the last response of an op: the
// refresh token from the body and session_id and aal from the access token.
func Result(resp *httprec.Response) history.Result {
	var body struct {
		Access    string `json:"access_token"`
		Refresh   string `json:"refresh_token"`
		ErrorCode string `json:"error_code"`
	}
	json.Unmarshal(resp.Body, &body)
	res := history.Result{OK: resp.Status >= 200 && resp.Status < 300, Status: resp.Status, ErrorCode: body.ErrorCode, RefreshToken: body.Refresh}
	if parts := strings.Split(body.Access, "."); len(parts) == 3 {
		var claims struct {
			SessionID string `json:"session_id"`
			AAL       string `json:"aal"`
		}
		if payload, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil && json.Unmarshal(payload, &claims) == nil {
			res.SessionID, res.AAL = claims.SessionID, claims.AAL
		}
	}
	return res
}
