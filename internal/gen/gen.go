// Package gen is the scenario generator of the contract (§8). A scenario is a
// template of steps; the seed (math/rand/v2 with PCG) fixes the program:
// clients, order, offsets in milliseconds, emails and passwords. Tokens are
// whatever the bench returns, so they change between runs of one program.
//
// The steps of a group start together after a barrier, each after its offset;
// groups run one after the other. Every group except the posterior and
// reuso-inyectado ones also carries one operation of each noise client (kind
// noise, valid operations on another user): the posterior phase holds only
// refreshes the model requires rejecting (§8), and reuso-inyectado only the
// injected reuses of sello metrics.
package gen

import (
	"fmt"
	"math/rand/v2"
	"time"
)

// Scenarios maps each scenario to the phases the contract fixes for it.
// Every scenario also starts with the phase inicio (the logins it needs).
// In mfa-refresh the AAL1 token is presented in the phase atacante, not in
// posterior: the model does not require rejecting it, only that it never
// yields aal2 (vault/adr/0003-fases-de-escenario.md).
var Scenarios = map[string][]string{
	"refresh-race":         {"concurrente", "dentro-ventana", "padre", "fuera-ventana", "posterior"},
	"logout-rotation":      {"concurrente", "posterior"},
	"reuse-revoked":        {"rotacion", "fuera-ventana", "posterior"},
	"password-change":      {"concurrente", "posterior", "propia"},
	"mfa-refresh":          {"alta", "concurrente", "atacante"},
	"code-double-exchange": {"concurrente"},
}

// Bench timings of the contract (§7, §12).
const (
	// OutsideWait separates an "outside the window" reuse from the last
	// operation on the session.
	OutsideWait = 12 * time.Second
	// MaxOffset bounds the offsets of a concurrent group.
	MaxOffset = 20
	// NoiseClients is the number of noise clients of every scenario.
	NoiseClients = 2
	// DefaultN is the number of concurrent clients (§12).
	DefaultN = 8
)

// Program is the seeded plan of one scenario.
type Program struct {
	Scenario    string
	Seed        uint64
	N           int
	Victim      User
	Noise       User
	NewPassword string
	Noisy       []string // noise client names
	Groups      []Group
	URL         string // auth base URL; "" is the bench's auth.sello.test:9999
}

// User is a user created through the admin API before the scenario.
type User struct {
	Email, Password string
}

// Group is a set of steps launched together, Wait after the previous group.
type Group struct {
	Wait  time.Duration
	Steps []Step
}

// Step is one operation of the program. Op is its id in history.jsonl.
// Login and noise logins act on User (victim or noise); refresh presents the
// token of Token; logout, password, mfa_enroll and mfa_verify use the session
// and access token of the login Session; mfa_verify uses the factor enrolled
// by Factor; code_exchange redeems the authorization code issued to the user
// of the login Session. For kind noise, NoiseOp is login or refresh.
type Step struct {
	Op       int
	Client   string
	Kind     string
	Phase    string
	OffsetMS int
	Token    Ref
	Session  int
	Factor   int
	Scope    string
	NoiseOp  string
}

// Ref names a refresh token by the op that produced it: the token returned by
// Op if Returned and Op returned one, otherwise the token Op presented (or,
// for a login, returned).
type Ref struct {
	Op       int
	Returned bool
}

type builder struct {
	r         *rand.Rand
	p         *Program
	ops       int
	lastNoise map[string]int
}

// Generate builds the program of scenario for seed with n victim clients.
func Generate(scenario string, seed uint64, n int) (*Program, error) {
	if _, ok := Scenarios[scenario]; !ok {
		return nil, fmt.Errorf("unknown scenario %q", scenario)
	}
	if n < 4 || n > 64 {
		return nil, fmt.Errorf("--n must be between 4 and 64, got %d", n)
	}
	r := rand.New(rand.NewPCG(seed, seed^0x5e110))
	p := &Program{Scenario: scenario, Seed: seed, N: n}
	p.Victim = User{Email: fmt.Sprintf("victim-%016x@gen.sello.test", r.Uint64()), Password: password(r)}
	p.Noise = User{Email: fmt.Sprintf("noise-%016x@gen.sello.test", r.Uint64()), Password: password(r)}
	p.NewPassword = password(r)
	for i := range NoiseClients {
		p.Noisy = append(p.Noisy, client(n+1+i))
	}
	b := &builder{r: r, p: p, lastNoise: map[string]int{}}
	switch scenario {
	case "refresh-race":
		b.refreshRace()
	case "logout-rotation":
		b.logoutRotation()
	case "reuse-revoked":
		b.reuseRevoked()
	case "password-change":
		b.passwordChange()
	case "mfa-refresh":
		b.mfaRefresh()
	case "code-double-exchange":
		b.codeDoubleExchange()
	}
	return p, nil
}

func client(i int) string { return fmt.Sprintf("c%d", i) }

func password(r *rand.Rand) string {
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 20)
	for i := range b {
		b[i] = alphabet[r.IntN(len(alphabet))]
	}
	return string(b)
}

// clients returns the victim clients in seeded order.
func (b *builder) clients() []string {
	out := make([]string, b.p.N)
	for i, j := range b.r.Perm(b.p.N) {
		out[i] = client(j + 1)
	}
	return out
}

// group appends steps (one per distinct client) plus, outside the posterior
// phase, one step per noise client, numbers them and draws the offsets when
// the group is concurrent. It returns the op ids of steps.
func (b *builder) group(wait time.Duration, phase string, steps ...Step) []int {
	g := Group{Wait: wait}
	ids := make([]int, len(steps))
	for i, s := range steps {
		b.ops++
		s.Op, s.Phase = b.ops, phase
		if len(steps) > 1 {
			s.OffsetMS = b.r.IntN(MaxOffset)
		}
		ids[i] = s.Op
		g.Steps = append(g.Steps, s)
	}
	noisy := b.p.Noisy
	if phase == "posterior" || phase == "reuso-inyectado" {
		noisy = nil
	}
	for _, c := range noisy {
		b.ops++
		s := Step{Op: b.ops, Client: c, Kind: "noise", Phase: phase, OffsetMS: b.r.IntN(MaxOffset), NoiseOp: "login"}
		if last, ok := b.lastNoise[c]; ok {
			s.NoiseOp, s.Token = "refresh", Ref{Op: last, Returned: true}
		}
		b.lastNoise[c] = s.Op
		g.Steps = append(g.Steps, s)
	}
	b.p.Groups = append(b.p.Groups, g)
	return ids
}

func login(c string) Step                  { return Step{Client: c, Kind: "login"} }
func refresh(c string, t Ref) Step         { return Step{Client: c, Kind: "refresh", Token: t} }
func onSession(c, kind string, s int) Step { return Step{Client: c, Kind: kind, Session: s} }

// refreshRace: N clients redeem the same token, then a reuse inside the
// window, the parent of the active token, a reuse outside the window and
// every token of the family.
func (b *builder) refreshRace() {
	l := b.group(0, "inicio", login(b.clients()[0]))[0]
	var conc []Step
	for _, c := range b.clients() {
		conc = append(conc, refresh(c, Ref{Op: l}))
	}
	cs := b.group(0, "concurrente", conc...)
	d := b.group(0, "dentro-ventana", refresh(b.clients()[0], Ref{Op: l}))[0]
	p1 := b.group(0, "padre", refresh(b.clients()[0], Ref{Op: d, Returned: true}))[0]
	b.group(0, "padre", refresh(b.clients()[0], Ref{Op: d, Returned: true}))
	b.group(OutsideWait, "fuera-ventana", refresh(b.clients()[0], Ref{Op: l}))
	tokens := []Ref{{Op: p1, Returned: true}, {Op: d, Returned: true}}
	for _, c := range cs[:b.p.N-len(tokens)] {
		tokens = append(tokens, Ref{Op: c, Returned: true})
	}
	b.posterior(tokens)
}

// logoutRotation: N-1 clients redeem the token while one logs out locally,
// then every token of the session.
func (b *builder) logoutRotation() {
	l := b.group(0, "inicio", login(b.clients()[0]))[0]
	cl := b.clients()
	conc := []Step{{Client: cl[0], Kind: "logout", Session: l, Scope: "local"}}
	for _, c := range cl[1:] {
		conc = append(conc, refresh(c, Ref{Op: l}))
	}
	ids := b.group(0, "concurrente", conc...)
	tokens := []Ref{{Op: l}}
	for i, s := range conc {
		if s.Kind == "refresh" {
			tokens = append(tokens, Ref{Op: ids[i], Returned: true})
		}
	}
	b.posterior(tokens)
}

// reuseRevoked: two to four rotations, a reuse of the first token outside
// the window and then every token of the family.
func (b *builder) reuseRevoked() {
	l := b.group(0, "inicio", login(b.clients()[0]))[0]
	tokens := []Ref{{Op: l}}
	prev := Ref{Op: l}
	for range 2 + b.r.IntN(min(3, b.p.N-3)) {
		op := b.group(0, "rotacion", refresh(b.clients()[0], prev))[0]
		prev = Ref{Op: op, Returned: true}
		tokens = append(tokens, prev)
	}
	b.group(OutsideWait, "fuera-ventana", refresh(b.clients()[0], Ref{Op: l}))
	b.posterior(tokens)
}

// passwordChange: three live sessions; one changes the password while the
// other two refresh, then the tokens of the other two and finally the
// session that changed it.
func (b *builder) passwordChange() {
	cl := b.clients()
	ls := b.group(0, "inicio", login(cl[0]), login(cl[1]), login(cl[2]))
	cs := b.group(0, "concurrente", onSession(cl[0], "password", ls[0]), refresh(cl[1], Ref{Op: ls[1]}), refresh(cl[2], Ref{Op: ls[2]}))
	b.posterior([]Ref{{Op: ls[1]}, {Op: ls[2]}, {Op: cs[1], Returned: true}, {Op: cs[2], Returned: true}})
	b.group(0, "propia", refresh(cl[0], Ref{Op: ls[0]}))
}

// mfaRefresh: an AAL1 login enrolls and verifies TOTP while another client
// refreshes the AAL1 token; then a third client presents the AAL1 token.
func (b *builder) mfaRefresh() {
	cl := b.clients()
	l := b.group(0, "inicio", login(cl[0]))[0]
	e := b.group(0, "alta", onSession(cl[0], "mfa_enroll", l))[0]
	verify := onSession(cl[0], "mfa_verify", l)
	verify.Factor = e
	b.group(0, "concurrente", verify, refresh(cl[1], Ref{Op: l}))
	b.group(0, "atacante", refresh(cl[2], Ref{Op: l}))
}

// codeDoubleExchange: N clients redeem the same authorization code of the
// OAuth server, issued to the user of the login.
func (b *builder) codeDoubleExchange() {
	l := b.group(0, "inicio", login(b.clients()[0]))[0]
	var conc []Step
	for _, c := range b.clients() {
		conc = append(conc, onSession(c, "code_exchange", l))
	}
	b.group(0, "concurrente", conc...)
}

// Inject builds the program of sello metrics: r victim sessions, each on its
// own client and rotated twice, and, OutsideWait later, the first token of
// every session presented again in the phase reuso-inyectado. Each is a reuse
// outside the window that is not the parent of the active token, so the
// server must reject it with the reuse error (S4): r injected reuses on
// distinct sessions.
func Inject(seed uint64, r int) (*Program, error) {
	if r < 1 || r > 64 {
		return nil, fmt.Errorf("--inject must be between 1 and 64, got %d", r)
	}
	rng := rand.New(rand.NewPCG(seed, seed^0x5e110))
	p := &Program{Scenario: "metrics", Seed: seed, N: r}
	p.Victim = User{Email: fmt.Sprintf("victim-%016x@gen.sello.test", rng.Uint64()), Password: password(rng)}
	p.Noise = User{Email: fmt.Sprintf("noise-%016x@gen.sello.test", rng.Uint64()), Password: password(rng)}
	p.NewPassword = password(rng)
	for i := range NoiseClients {
		p.Noisy = append(p.Noisy, client(r+1+i))
	}
	b := &builder{r: rng, p: p, lastNoise: map[string]int{}}
	cl := b.clients()
	var logins []Step
	for _, c := range cl {
		logins = append(logins, login(c))
	}
	ls := b.group(0, "inicio", logins...)
	prev := ls
	for range 2 {
		var rot []Step
		for i, c := range cl {
			rot = append(rot, refresh(c, Ref{Op: prev[i], Returned: true}))
		}
		prev = b.group(0, "rotacion", rot...)
	}
	var reuse []Step
	for i, c := range cl {
		reuse = append(reuse, refresh(c, Ref{Op: ls[i]}))
	}
	b.group(OutsideWait, "reuso-inyectado", reuse...)
	return p, nil
}

// posterior presents tokens, each from its own client; the model requires
// rejecting every one of them.
func (b *builder) posterior(tokens []Ref) {
	cl := b.clients()
	steps := make([]Step, len(tokens))
	for i, t := range tokens {
		steps[i] = refresh(cl[i], t)
	}
	b.group(0, "posterior", steps...)
}

// Steps lists every step of p in op order.
func (p *Program) Steps() []Step {
	var out []Step
	for _, g := range p.Groups {
		out = append(out, g.Steps...)
	}
	return out
}

// Keep returns a copy of p with only the steps whose op is in ops; op ids do
// not change. A group left empty is dropped and its wait carried to the next
// kept group. It fails if a kept step uses the token, session or factor of a
// dropped op.
func (p *Program) Keep(ops []int) (*Program, error) {
	keep := map[int]bool{}
	for _, op := range ops {
		keep[op] = true
	}
	q := *p
	q.Groups = nil
	var wait time.Duration
	for _, g := range p.Groups {
		wait += g.Wait
		var steps []Step
		for _, s := range g.Steps {
			if !keep[s.Op] {
				continue
			}
			var uses []int
			switch {
			case s.Kind == "refresh" || s.NoiseOp == "refresh":
				uses = []int{s.Token.Op}
			case s.Kind == "mfa_verify":
				uses = []int{s.Session, s.Factor}
			case s.Kind == "logout" || s.Kind == "password" || s.Kind == "mfa_enroll" || s.Kind == "code_exchange":
				uses = []int{s.Session}
			}
			for _, u := range uses {
				if !keep[u] {
					return nil, fmt.Errorf("op %d uses dropped op %d", s.Op, u)
				}
			}
			steps = append(steps, s)
		}
		if len(steps) > 0 {
			q.Groups = append(q.Groups, Group{Wait: wait, Steps: steps})
			wait = 0
		}
	}
	return &q, nil
}
