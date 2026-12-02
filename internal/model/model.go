// Package model is the pure session and token model of the contract (§7). It
// receives operations with their observed result and real-time interval and
// says which model states can follow, or which rule the observation breaks.
// It does no I/O.
//
// Line references point to supabase/auth v2.199.0 (commit 0725a1d9). The model
// is the same for refresh token algorithms v1 and v2; where both are observed
// differently over HTTP the model admits both and says so next to the rule.
package model

import (
	"fmt"
	"time"

	"github.com/CesarManzoCode/sello/internal/trace"
)

// AAL is an authenticator assurance level; 0 means not observed.
type AAL int

const (
	AAL1 AAL = 1
	AAL2 AAL = 2
)

// Kind is the operation kind, as in history.jsonl.
type Kind string

const (
	Login        Kind = "login"
	Refresh      Kind = "refresh"
	Logout       Kind = "logout"
	Password     Kind = "password"
	MFAVerify    Kind = "mfa_verify"
	CodeExchange Kind = "code_exchange"
)

// Scope is the logout scope.
type Scope string

const (
	ScopeGlobal Scope = "global"
	ScopeLocal  Scope = "local"
	ScopeOthers Scope = "others"
)

// Interval is the real-time span [Invoke, Complete] in which an operation
// took effect, measured with the host clock.
type Interval struct {
	Invoke, Complete time.Time
}

// Result is the observed outcome of an operation.
type Result struct {
	OK           bool
	RefreshToken string
	SessionID    string
	AAL          AAL
}

// Op is one operation. User is used by login and code_exchange, Token by
// refresh, Session by logout, password and mfa_verify, Scope by logout and
// Code by code_exchange.
type Op struct {
	Kind    Kind
	User    string
	Token   string
	Session string
	Scope   Scope
	Code    string
	Time    Interval
	Result  Result
}

// Params are the reuse window and the ambiguity margin around it.
type Params struct {
	Window, Margin time.Duration
}

// BenchParams are the model values for a bench whose reuse window is w
// (contract §7): S2 and S4 both classify a reuse against w, with a 1 s
// ambiguity margin.
func BenchParams(w time.Duration) Params {
	return Params{Window: w, Margin: time.Second}
}

// Session is a session of a user. EndedBy is the rule (or, for mfa_verify,
// the operation) that terminated it.
type Session struct {
	User        string
	Alive       bool
	EndedBy     string
	AAL         AAL
	LastRefresh Interval
}

// Token is a refresh token. AAL is the level it was issued with; Seq orders
// tokens by creation. RevokedAt is when it was revoked; TouchedAt is the last
// time the server rewrote its row (revocation or an allowed reuse).
type Token struct {
	Session   string
	Parent    string
	AAL       AAL
	Seq       int
	Revoked   bool
	RevokedAt Interval
	TouchedAt Interval
}

// State is the model state. Codes maps an authorization code to whether it
// was redeemed.
type State struct {
	Users    map[string]bool
	Sessions map[string]Session
	Tokens   map[string]Token
	Codes    map[string]bool
	Seq      int
}

// Violation names the rule an observation breaks.
type Violation struct {
	Rule, Detail string
}

func (v *Violation) Error() string { return v.Rule + " " + v.Detail }

// Rule is one rule of the model with its source and label.
type Rule struct {
	ID, Name, Label, Source string
}

const (
	Documented     = "documentado"
	Implementation = "implementación"

	sessionsDoc = "doc:https://supabase.com/docs/guides/auth/sessions"
)

// Rules are S1 to S9 of the contract (§7).
var Rules = []Rule{
	// S1: v1 swaps the token (service.go:417, refresh_token.go:75-80); v2
	// increments the session counter (service.go:486-495).
	{"S1", "un-solo-uso", Documented, sessionsDoc},
	// S2: v1 counts the window from the token's updated_at (service.go:395-398),
	// which every UpdateOnly rewrites (storage/dial.go:412), so each allowed
	// reuse restarts it and issues a new child (service.go:417). v2 counts it
	// from the session's last refresh (service.go:523, sessions.go:156,
	// refreshed_at set on every success at service.go:612-629) and returns the
	// current token (service.go:556-560). The model requires success only
	// inside the bench window and accepts both results while either
	// implementation reference is not outside. The window is the bench's
	// (stack.ReuseWindow), 0 s when the bench does not set it.
	{"S2", "ventana", Documented, sessionsDoc},
	// S3: v1 returns the active token when the parent is presented
	// (service.go:375-391, active = newest non-revoked, sessions.go:434-437);
	// v2 allows counter difference 1 at any time (service.go:507, 543).
	{"S3", "padre", Documented, sessionsDoc},
	// S4: v1 revokes every non-revoked token of the session and keeps the
	// session row (service.go:398-407, refresh_token.go:90-91); v2 deletes the
	// session (service.go:562-576, sessions.go:369). Both answer
	// refresh_token_already_used; the model ends the session in both.
	{"S4", "familia", Documented, sessionsDoc},
	// S5: logout.go:54-64; global deletes every session of the user
	// (sessions.go:364), local the current one (sessions.go:369), others all
	// but the current one (sessions.go:374).
	{"S5", "logout", Implementation, "impl:internal/api/logout.go:54"},
	// S6: user.go:519-525 calls LogoutAllExceptMe (sessions.go:374) when the
	// change comes from a session. The contract names the trigger as
	// documented and the scope as implementation.
	{"S6", "contraseña", Implementation, "impl:internal/models/user.go:524"},
	// S7: GenerateAccessToken takes the session AAL (service.go:598-603). MFA
	// verification issues the AAL2 token as child of the current AAL1 token:
	// v1 swaps the oldest non-revoked token (api/token.go:430-442,
	// refresh_token.go:113), v2 jumps the counter by 2 (api/token.go:411-424).
	{"S7", "aal", Documented, "doc:https://red.anthropic.com/2026/cvd/findings/ANT-2026-CT4ZXP4Z"},
	{"S8", "código", Documented, "RFC 6749 §4.1.2"},
	{"S9", "sesión-terminada", Documented, sessionsDoc},
}

// rotation are the RFC 9700 and OAuth 2.1 clauses on refresh token rotation
// and reuse detection for public clients (RFC 9700 §2.2.2 and §4.14.2, OAuth
// 2.1 §4.3.1), which S1 to S4 model: rotation on each use, the tolerated
// reuse, and revoking the family when a reuse is detected.
var rotation = []string{"rfc9700:2.2.2:1", "rfc9700:4.14.2:3", "oauth21:4.3.1:5"}

// Clauses are the clause ids each rule cites. S5 and S6 have none: their
// cases are documented by Source (contract §6).
var Clauses = map[string][]string{
	"S1": rotation,
	"S2": rotation,
	"S3": rotation,
	"S4": rotation,
	// S7: a refresh grants nothing beyond what the refreshed grant had.
	"S7": {"rfc6749:6:2", "rfc6749:6:6", "oauth21:4.3.1:1", "oauth21:4.3.3:1"},
	"S8": {"rfc6749:4.1.2:3", "rfc6749:10.5:2", "oauth21:4.1.3:2", "oauth21:4.1.3:3", "rfc9700:4.2.4:1"},
	// S9: once the family is revoked (RFC 9700 §4.14.2) no later refresh of
	// it succeeds.
	"S9": {"rfc9700:4.14.2:3", "oauth21:4.3.1:5"},
}

func init() {
	for _, r := range Rules {
		c := trace.Case{ID: "model." + r.ID, Clauses: Clauses[r.ID]}
		if r.ID == "S5" || r.ID == "S6" {
			c.Source = r.Source
		}
		trace.Register(c)
	}
}

// New returns the empty state.
func New() State {
	return State{Users: map[string]bool{}, Sessions: map[string]Session{}, Tokens: map[string]Token{}, Codes: map[string]bool{}}
}

func (s State) clone() State {
	n := State{Users: map[string]bool{}, Sessions: map[string]Session{}, Tokens: map[string]Token{}, Codes: map[string]bool{}, Seq: s.Seq}
	for k, v := range s.Users {
		n.Users[k] = v
	}
	for k, v := range s.Sessions {
		n.Sessions[k] = v
	}
	for k, v := range s.Tokens {
		n.Tokens[k] = v
	}
	for k, v := range s.Codes {
		n.Codes[k] = v
	}
	return n
}

func violation(rule, format string, args ...any) *Violation {
	return &Violation{Rule: rule, Detail: fmt.Sprintf(format, args...)}
}

// Step applies op to s. It returns the states that can follow, or the rule
// the observed result breaks when none can.
func Step(s State, op Op, p Params) ([]State, *Violation) {
	switch op.Kind {
	case Login:
		if !op.Result.OK {
			return []State{s}, nil
		}
		return []State{s.issue(op)}, nil
	case CodeExchange:
		if !op.Result.OK {
			return []State{s}, nil
		}
		if s.Codes[op.Code] {
			return nil, violation("S8", "código %s canjeado con éxito por segunda vez", op.Code)
		}
		n := s.issue(op)
		n.Codes[op.Code] = true
		return []State{n}, nil
	case Refresh:
		return s.refresh(op, p)
	case Logout, Password, MFAVerify:
		sess, ok := s.Sessions[op.Session]
		if !op.Result.OK {
			return []State{s}, nil
		}
		if !ok || !sess.Alive {
			return nil, violation("S9", "%s con éxito sobre la sesión terminada %s", op.Kind, op.Session)
		}
		n := s.clone()
		switch op.Kind {
		case Logout:
			n.logout(op)
		case Password:
			n.endUser(sess.User, op.Session, "S6", op.Time)
		case MFAVerify:
			n.mfaVerify(op)
		}
		return []State{n}, nil
	}
	// mfa_enroll and the other kinds do not change the model.
	return []State{s}, nil
}

// issue records the AAL1 session and token created by a login or a code
// exchange.
func (s State) issue(op Op) State {
	n := s.clone()
	id := op.Result.SessionID
	if id == "" {
		id = "rt:" + op.Result.RefreshToken
	}
	n.Users[op.User] = true
	n.Sessions[id] = Session{User: op.User, Alive: true, AAL: AAL1, LastRefresh: op.Time}
	if op.Result.RefreshToken != "" {
		n.addToken(op.Result.RefreshToken, Token{Session: id, AAL: AAL1}, op.Time)
	}
	return n
}

func (s *State) addToken(id string, t Token, at Interval) {
	s.Seq++
	t.Seq = s.Seq
	t.TouchedAt = at
	s.Tokens[id] = t
}

func (s *State) revoke(id string, at Interval) {
	t := s.Tokens[id]
	if !t.Revoked {
		t.Revoked, t.RevokedAt = true, at
	}
	t.TouchedAt = at
	s.Tokens[id] = t
}

// end terminates a session and revokes its tokens.
func (s *State) end(id, rule string, at Interval) {
	sess := s.Sessions[id]
	if !sess.Alive {
		return
	}
	sess.Alive, sess.EndedBy = false, rule
	s.Sessions[id] = sess
	for tid, t := range s.Tokens {
		if t.Session == id && !t.Revoked {
			s.revoke(tid, at)
		}
	}
}

// endUser terminates every live session of user except keep.
func (s *State) endUser(user, keep, rule string, at Interval) {
	for id, sess := range s.Sessions {
		if sess.User == user && id != keep {
			s.end(id, rule, at)
		}
	}
}

// logout applies S5.
func (s *State) logout(op Op) {
	user := s.Sessions[op.Session].User
	switch op.Scope {
	case ScopeLocal:
		s.end(op.Session, "S5", op.Time)
	case ScopeOthers:
		s.endUser(user, op.Session, "S5", op.Time)
	default:
		s.endUser(user, "", "S5", op.Time)
	}
}

// mfaVerify raises the session to AAL2, revokes the oldest live token as the
// parent of the new AAL2 token and deletes the user's other sessions below
// AAL2 (api/mfa.go:732, sessions.go:359-360).
func (s *State) mfaVerify(op Op) {
	sess := s.Sessions[op.Session]
	sess.AAL = AAL2
	s.Sessions[op.Session] = sess
	parent := s.liveToken(op.Session, true)
	if parent != "" {
		s.revoke(parent, op.Time)
	}
	if op.Result.RefreshToken != "" {
		s.addToken(op.Result.RefreshToken, Token{Session: op.Session, Parent: parent, AAL: AAL2}, op.Time)
	}
	for id, o := range s.Sessions {
		if o.User == sess.User && id != op.Session && o.AAL < AAL2 {
			s.end(id, string(MFAVerify), op.Time)
		}
	}
}

// liveToken returns the oldest or the newest non-revoked token of a session.
func (s State) liveToken(session string, oldest bool) string {
	best, seq := "", 0
	for id, t := range s.Tokens {
		if t.Session != session || t.Revoked {
			continue
		}
		if seq == 0 || (oldest && t.Seq < seq) || (!oldest && t.Seq > seq) {
			best, seq = id, t.Seq
		}
	}
	return best
}

type window int

const (
	inside window = iota
	ambiguous
	outside
)

// classify places op relative to the window counted from ref (contract §7).
func classify(op, ref Interval, p Params) window {
	if op.Complete.Sub(ref.Invoke) < p.Window-p.Margin {
		return inside
	}
	if op.Invoke.Sub(ref.Complete) > p.Window+p.Margin {
		return outside
	}
	return ambiguous
}

func (s State) refresh(op Op, p Params) ([]State, *Violation) {
	r := op.Result
	t, known := s.Tokens[op.Token]
	sess := s.Sessions[t.Session]
	if !known || !sess.Alive {
		if !r.OK {
			return []State{s}, nil
		}
		if known && sess.EndedBy == "S4" {
			return nil, violation("S4", "refresco con éxito de la sesión %s terminada por reúso", t.Session)
		}
		return nil, violation("S9", "refresco con éxito de un token sin sesión viva")
	}
	if r.OK && r.AAL > t.AAL {
		return nil, violation("S7", "token emitido con aal%d devolvió aal%d", t.AAL, r.AAL)
	}
	_, childKnown := s.Tokens[r.RefreshToken]

	if !t.Revoked {
		if !r.OK {
			return nil, violation("S1", "token activo rechazado")
		}
		if childKnown {
			return nil, violation("S1", "el canje no emitió un token nuevo")
		}
		n := s.clone()
		n.revoke(op.Token, op.Time)
		n.refreshed(t.Session, op.Time)
		if r.RefreshToken != "" {
			n.addToken(r.RefreshToken, Token{Session: t.Session, Parent: op.Token, AAL: t.AAL}, op.Time)
		}
		return []State{n}, nil
	}

	active := s.liveToken(t.Session, false)
	// A token issued below the session's AAL is not covered by S3 or by the
	// S2 obligation: honoring them would hand out the higher AAL (S7).
	lowAAL := t.AAL < sess.AAL
	if active != "" && s.Tokens[active].Parent == op.Token && !lowAAL {
		if !r.OK {
			return nil, violation("S3", "padre del token activo rechazado")
		}
		if r.RefreshToken != "" && r.RefreshToken != active {
			return nil, violation("S3", "padre del token activo no devolvió el activo")
		}
		n := s.clone()
		n.refreshed(t.Session, op.Time)
		return []State{n}, nil
	}

	doc := classify(op.Time, t.RevokedAt, p)
	mustOK := doc == inside && !lowAAL
	mayOK := doc != outside || classify(op.Time, t.TouchedAt, p) != outside || classify(op.Time, sess.LastRefresh, p) != outside
	if !r.OK {
		if mustOK {
			return nil, violation("S2", "reúso dentro de la ventana rechazado")
		}
		n := s.clone()
		n.end(t.Session, "S4", op.Time)
		return []State{n}, nil
	}
	if !mayOK {
		return nil, violation("S4", "reúso fuera de la ventana aceptado")
	}
	n := s.clone()
	n.refreshed(t.Session, op.Time)
	switch {
	case r.RefreshToken == "" || r.RefreshToken == active:
		// v2: the current token is returned unchanged.
	case !childKnown:
		// v1: a new child of the reused token, which is rewritten.
		n.revoke(op.Token, op.Time)
		n.addToken(r.RefreshToken, Token{Session: t.Session, Parent: op.Token, AAL: t.AAL}, op.Time)
	default:
		return nil, violation("S2", "reúso devolvió un token que no es el activo ni uno nuevo")
	}
	return []State{n}, nil
}

func (s *State) refreshed(session string, at Interval) {
	sess := s.Sessions[session]
	sess.LastRefresh = at
	s.Sessions[session] = sess
}
