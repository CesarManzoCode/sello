// Package history reads and writes history.jsonl (contract §5) and checks a
// history against the model (contract §8): it looks for a linear order of the
// operations, compatible with real time, in which internal/model produces
// exactly the observed results, and reports the first violation.
//
// The checker reads these args: refresh_token (refresh), email (login and
// code_exchange), session_id (logout, password and mfa_verify), scope
// (logout) and code (code_exchange).
package history

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/CesarManzoCode/sello/internal/model"
)

// Record is one line of history.jsonl.
type Record struct {
	Op        int               `json:"op"`
	Client    string            `json:"client"`
	Kind      string            `json:"kind"`
	Phase     string            `json:"phase"`
	Args      map[string]string `json:"args"`
	TInvoke   time.Time         `json:"t_invoke"`
	TComplete time.Time         `json:"t_complete"`
	HTTP      []int             `json:"http"`
	Result    Result            `json:"result"`
}

// Result is the observed result of a record; AAL is "aal1", "aal2" or "".
type Result struct {
	OK           bool   `json:"ok"`
	Status       int    `json:"status"`
	ErrorCode    string `json:"error_code"`
	RefreshToken string `json:"refresh_token"`
	SessionID    string `json:"session_id"`
	AAL          string `json:"aal"`
}

var kinds = map[string]bool{"login": true, "refresh": true, "logout": true, "password": true,
	"mfa_enroll": true, "mfa_verify": true, "code_exchange": true, "noise": true}

// Read parses a history.jsonl file.
func Read(path string) ([]Record, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var recs []Record
	for i, line := range bytes.Split(data, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var r Record
		if err := json.Unmarshal(line, &r); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, i+1, err)
		}
		recs = append(recs, r)
	}
	return recs, nil
}

// Write writes recs as history.jsonl, one object per line, times in UTC.
func Write(path string, recs []Record) error {
	var buf bytes.Buffer
	for _, r := range recs {
		r.TInvoke, r.TComplete = r.TInvoke.UTC(), r.TComplete.UTC()
		line, err := json.Marshal(r)
		if err != nil {
			return err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

// Verdict is the result of Check. When OK, Order holds the op ids in the
// order found and Final the model state it leads to. Otherwise Op is the op
// that closes the shortest prefix without a valid order and Rule the rule
// that rejects it.
type Verdict struct {
	OK           bool
	Op           int
	Rule, Detail string
	Order        []int
	Final        model.State
}

// Line is line 1 of verdict.txt.
func (v Verdict) Line() string {
	if v.OK {
		return "MODELO OK"
	}
	return fmt.Sprintf("MODELO VIOLACION op=%d regla=%s %s", v.Op, v.Rule, v.Detail)
}

// WriteVerdict writes verdict.txt with line 1 from v and line 2, the
// Postgres comparison, as given by the caller.
func WriteVerdict(path string, v Verdict, db string) error {
	return os.WriteFile(path, []byte(v.Line()+"\n"+db+"\n"), 0o644)
}

// MaxStates bounds the (ordered ops, model state) pairs visited by one Check.
const MaxStates = 1_000_000

// ErrLimit means the search visited more than MaxStates pairs; it is an
// internal error (exit 2), not a verdict.
var ErrLimit = fmt.Errorf("history: search visited more than %d states", MaxStates)

type checker struct {
	ops     []model.Op // sorted by (t_complete, op id)
	ids     []int
	p       model.Params
	words   int
	visited map[string]bool
	count   int
	err     error

	goal     int // ops[0:goal] must be ordered
	path     []int
	found    []int
	final    model.State
	rejected map[string]string // rule -> smallest detail, for ops[goal-1]
}

// Check decides whether recs admit a valid linear order under p.
//
// The search for prefix k (the k ops with the smallest t_complete) orders ops
// one at a time; an op can be ordered only if no unordered op completed before
// it was invoked, so ops outside the prefix that started in time may be
// ordered too. A valid order of prefix k+1, cut after its last op of prefix k,
// is a valid order of prefix k; hence failing prefixes are upward closed and
// the shortest one is found by binary search.
func Check(recs []Record, p model.Params) (Verdict, error) {
	c, err := newChecker(recs, p)
	if err != nil {
		return Verdict{}, err
	}
	n := len(c.ops)
	ok, err := c.search(n)
	if err != nil {
		return Verdict{}, err
	}
	if ok {
		v := Verdict{OK: true, Final: c.final}
		for _, i := range c.found {
			v.Order = append(v.Order, c.ids[i])
		}
		return v, nil
	}
	rejected := map[int]map[string]string{n: c.rejected}
	lo, hi := 1, n
	for lo < hi {
		mid := (lo + hi) / 2
		ok, err := c.search(mid)
		if err != nil {
			return Verdict{}, err
		}
		if ok {
			lo = mid + 1
		} else {
			hi = mid
			rejected[mid] = c.rejected
		}
	}
	return c.violation(hi, rejected[hi])
}

func newChecker(recs []Record, p model.Params) (*checker, error) {
	sorted := slices.Clone(recs)
	sort.SliceStable(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if !a.TComplete.Equal(b.TComplete) {
			return a.TComplete.Before(b.TComplete)
		}
		return a.Op < b.Op
	})
	c := &checker{p: p, words: (len(recs) + 63) / 64}
	seen := map[int]bool{}
	for _, r := range sorted {
		switch {
		case !kinds[r.Kind]:
			return nil, fmt.Errorf("history: op %d has unknown kind %q", r.Op, r.Kind)
		case r.TComplete.Before(r.TInvoke):
			return nil, fmt.Errorf("history: op %d completes before it is invoked", r.Op)
		case seen[r.Op]:
			return nil, fmt.Errorf("history: duplicate op %d", r.Op)
		}
		seen[r.Op] = true
		aal := map[string]model.AAL{"aal1": model.AAL1, "aal2": model.AAL2}[r.Result.AAL]
		c.ops = append(c.ops, model.Op{
			Kind:    model.Kind(r.Kind),
			User:    r.Args["email"],
			Token:   r.Args["refresh_token"],
			Session: r.Args["session_id"],
			Scope:   model.Scope(r.Args["scope"]),
			Code:    r.Args["code"],
			Time:    model.Interval{Invoke: r.TInvoke, Complete: r.TComplete},
			Result:  model.Result{OK: r.Result.OK, RefreshToken: r.Result.RefreshToken, SessionID: r.Result.SessionID, AAL: aal},
		})
		c.ids = append(c.ids, r.Op)
	}
	return c, nil
}

// search reports whether ops[0:k] admit a valid order. On failure c.rejected
// holds the rules that reject ops[k-1] in every state reached with
// ops[0:k-1] ordered.
func (c *checker) search(k int) (bool, error) {
	c.goal, c.path, c.visited, c.rejected = k, nil, map[string]bool{}, map[string]string{}
	ok := c.dfs(make([]uint64, c.words), model.New())
	return ok, c.err
}

func (c *checker) dfs(done []uint64, s model.State) bool {
	first := 0
	for first < len(c.ops) && done[first/64]&(1<<(first%64)) != 0 {
		first++
	}
	if first >= c.goal {
		c.found, c.final = slices.Clone(c.path), s
		return true
	}
	fp, err := json.Marshal(s)
	if err != nil {
		c.err = err
		return false
	}
	sum := sha256.Sum256(fp)
	key := sum[:]
	for _, w := range done {
		key = binary.LittleEndian.AppendUint64(key, w)
	}
	if c.visited[string(key)] {
		return false
	}
	c.visited[string(key)] = true
	if c.count++; c.count > MaxStates {
		c.err = ErrLimit
		return false
	}
	// ops[first] has the smallest t_complete among the unordered ops.
	horizon := c.ops[first].Time.Complete
	for i := first; i < len(c.ops) && c.err == nil; i++ {
		if done[i/64]&(1<<(i%64)) != 0 || c.ops[i].Time.Invoke.After(horizon) {
			continue
		}
		next, v := model.Step(s, c.ops[i], c.p)
		if v != nil && i == c.goal-1 && first == c.goal-1 {
			if d, ok := c.rejected[v.Rule]; !ok || v.Detail < d {
				c.rejected[v.Rule] = v.Detail
			}
		}
		if len(next) == 0 {
			continue
		}
		nd := slices.Clone(done)
		nd[i/64] |= 1 << (i % 64)
		c.path = append(c.path, i)
		for _, n := range next {
			if c.dfs(nd, n) {
				return true
			}
		}
		c.path = c.path[:len(c.path)-1]
	}
	return false
}

// violation reports ops[k-1]. If different rules reject it in different
// states, the smallest rule id is reported and the others are named.
func (c *checker) violation(k int, rejected map[string]string) (Verdict, error) {
	// The order that is valid for ops[0:k-1] can always be extended by
	// ops[k-1], so ops[k-1] is rejected at least there; none means a bug.
	if len(rejected) == 0 {
		return Verdict{}, fmt.Errorf("history: op %d closes the first failing prefix but no rule rejects it", c.ids[k-1])
	}
	rules := make([]string, 0, len(rejected))
	for r := range rejected {
		rules = append(rules, r)
	}
	sort.Strings(rules)
	v := Verdict{Op: c.ids[k-1], Rule: rules[0], Detail: rejected[rules[0]]}
	if len(rules) > 1 {
		v.Detail += "; en otros estados " + strings.Join(rules[1:], ",")
	}
	return v, nil
}
