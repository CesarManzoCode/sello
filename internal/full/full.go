// Package full runs every step of sello ("sello all"), samples each second the
// memory of the project containers and of the own processes (criterion C31)
// and, offline, drops the outgoing traffic that leaves loopback and the
// project Docker networks with nftables (criterion C32).
package full

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/CesarManzoCode/sello/internal/stack"
)

// DefaultMemLimit is the memory peak allowed by default (6 GiB, contract §11).
const DefaultMemLimit = 6442450944

// Timeout is the maximum duration of the whole run (contract §11).
const Timeout = 60 * time.Minute

// table is the nftables table of the offline mode, in the inet family.
const table = "sello_offline"

// step is one sello command; out says whether it accepts --out.
type step struct {
	name string
	args []string
	out  bool
}

// steps run in this order; migrate goes last because it replaces the bench.
var steps = func() []step {
	s := []step{{name: "up", args: []string{"up"}}}
	for _, n := range []string{"authcode", "email", "idtoken", "jwt", "pkce", "redirect", "rp-oidc", "saml", "saml-replay"} {
		s = append(s, step{"suite-" + n, []string{"suite", n}, true})
	}
	for _, n := range []string{"refresh-race", "logout-rotation", "reuse-revoked", "password-change", "mfa-refresh", "code-double-exchange"} {
		s = append(s, step{"run-" + n, []string{"run", n, "--seed", "1"}, true})
	}
	for _, n := range []string{"ghsa-3529", "ant-cgr7y3j8", "ant-ct4zxp4z", "ghsa-v36f"} {
		s = append(s, step{"regress-" + n, []string{"regress", n}, true})
	}
	s = append(s, step{"conformance", []string{"conformance"}, true})
	for _, n := range []string{"ts", "nextjs", "django"} {
		s = append(s, step{"client-" + n, []string{"client", n, "--seed", "1"}, true})
	}
	return append(s,
		step{"metrics", []string{"metrics", "--seed", "1", "--inject", "5"}, true},
		step{"migrate", []string{"migrate", "--from", "v2.184.0", "--to", stack.DefaultVersion}, true})
}()

// Run runs every step with the binary exe, each one in dir/<step>/ with its
// output in stdout.log and stderr.log, while memory.tsv gets one sample per
// second; then it writes report.txt with "<step> SALIDA <code> [<reason>]"
// per step and "PICO <bytes> UMBRAL <limit>". It returns 2 if a step exited
// with 2 or did not finish, else 77 if a step lacked a dependency, else 1 if
// the peak passes limit, else 0; a step exit 1 is a result of that step. With
// offline it first installs the nftables table (error wrapping
// stack.ErrMissing if sudo -n nft is not allowed), saves it in offline.txt
// and deletes it at the end.
func Run(ctx context.Context, dir, exe string, limit int64, offline bool, log io.Writer) (code int, err error) {
	if offline {
		remove, err := offlineOn(ctx, dir)
		if err != nil {
			return 0, err
		}
		defer func() {
			if rerr := remove(); err == nil && rerr != nil {
				err = rerr
			}
		}()
	}
	mem, err := os.Create(filepath.Join(dir, "memory.tsv"))
	if err != nil {
		return 0, err
	}
	defer mem.Close()
	if _, err := io.WriteString(mem, "t\tfuente\tbytes\n"); err != nil {
		return 0, err
	}
	sctx, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); sample(sctx, mem, os.Getpid()) }()

	rctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	var lines []string
	worst := map[int]bool{}
	for _, s := range steps {
		c, reason := runStep(rctx, dir, exe, s)
		fmt.Fprintf(log, "sello: all: %s exited %d\n", s.name, c)
		line := fmt.Sprintf("%s SALIDA %d", s.name, c)
		if c != 0 && reason != "" {
			line += " " + reason
		}
		lines = append(lines, line)
		worst[c] = true
	}
	stop()
	wg.Wait()
	if err := mem.Sync(); err != nil {
		return 0, err
	}
	peak, err := Peak(filepath.Join(dir, "memory.tsv"))
	if err != nil {
		return 0, err
	}
	lines = append(lines, fmt.Sprintf("PICO %d UMBRAL %d", peak, limit))
	if err := os.WriteFile(filepath.Join(dir, "report.txt"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		return 0, err
	}
	switch {
	case worst[2]:
		return 2, nil
	case worst[77]:
		return 77, nil
	case peak > limit:
		return 1, nil
	}
	return 0, nil
}

// runStep runs one step and returns its exit code (2 if it did not finish)
// and, as reason, the last line of its stderr.
func runStep(ctx context.Context, dir, exe string, s step) (int, string) {
	sd := filepath.Join(dir, s.name)
	if err := os.MkdirAll(sd, 0o755); err != nil {
		return 2, err.Error()
	}
	args := s.args
	if s.out {
		args = append(append([]string{}, args...), "--out", sd)
	}
	stdout, err := os.Create(filepath.Join(sd, "stdout.log"))
	if err != nil {
		return 2, err.Error()
	}
	defer stdout.Close()
	stderr, err := os.Create(filepath.Join(sd, "stderr.log"))
	if err != nil {
		return 2, err.Error()
	}
	defer stderr.Close()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err = cmd.Run()
	code := 0
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return 2, fmt.Sprintf("not finished within %s", Timeout)
	case errors.As(err, &exit):
		code = exit.ExitCode()
	case err != nil:
		return 2, err.Error()
	}
	data, _ := os.ReadFile(filepath.Join(sd, "stderr.log"))
	reason := ""
	for _, l := range strings.Split(string(data), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			reason = l
		}
	}
	return code, reason
}

// sample writes to w, each second until ctx ends, one row "t fuente bytes"
// per project container and per process of the tree of root; all the rows of
// a sample share t.
func sample(ctx context.Context, w io.Writer, root int) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		t := time.Now().UTC().Format(time.RFC3339Nano)
		for _, r := range append(containers(ctx), processes(root)...) {
			fmt.Fprintf(w, "%s\t%s\t%d\n", t, r.source, r.bytes)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

type row struct {
	source string
	bytes  int64
}

// projectNetworks are the Docker networks whose name starts with "sello"
// (sello, sello-dbs, sello-conformance_default).
func projectNetworks(ctx context.Context) ([]string, error) {
	out, err := exec.CommandContext(ctx, "docker", "network", "ls", "--format", "{{.Name}}").Output()
	if err != nil {
		return nil, fmt.Errorf("docker network ls: %w", err)
	}
	var nets []string
	for _, n := range strings.Fields(string(out)) {
		if strings.HasPrefix(n, "sello") {
			nets = append(nets, n)
		}
	}
	return nets, nil
}

// containers reads with docker stats --no-stream the memory in use of the
// running containers attached to a project network; a sample that fails (no
// Docker, a container that ended in between) gives no rows.
func containers(ctx context.Context) []row {
	nets, err := projectNetworks(ctx)
	if err != nil {
		return nil
	}
	ids := map[string]bool{}
	for _, n := range nets {
		out, err := exec.CommandContext(ctx, "docker", "ps", "-q", "--filter", "network="+n).Output()
		if err != nil {
			return nil
		}
		for _, id := range strings.Fields(string(out)) {
			ids[id] = true
		}
	}
	if len(ids) == 0 {
		return nil
	}
	args := []string{"stats", "--no-stream", "--format", "{{.Name}}\t{{.MemUsage}}"}
	for id := range ids {
		args = append(args, id)
	}
	out, err := exec.CommandContext(ctx, "docker", args...).Output()
	if err != nil {
		return nil
	}
	var rows []row
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		name, usage, ok := strings.Cut(l, "\t")
		used, _, _ := strings.Cut(usage, " / ")
		if b, err := parseSize(used); ok && err == nil {
			rows = append(rows, row{name, b})
		}
	}
	return rows
}

// binaryUnits are the suffixes of units.BytesSize (docker/go-units), which
// docker stats uses for MemUsage.
var binaryUnits = map[string]float64{"B": 1, "KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30, "TiB": 1 << 40, "PiB": 1 << 50, "EiB": 1 << 60}

// parseSize reads a size such as "13.96MiB".
func parseSize(s string) (int64, error) {
	i := strings.IndexFunc(s, func(r rune) bool { return r >= 'A' && r <= 'Z' })
	if i <= 0 {
		return 0, fmt.Errorf("size %q without unit", s)
	}
	unit, ok := binaryUnits[s[i:]]
	if !ok {
		return 0, fmt.Errorf("size %q with unknown unit", s)
	}
	n, err := strconv.ParseFloat(s[:i], 64)
	if err != nil {
		return 0, err
	}
	return int64(n * unit), nil
}

// processes reads VmRSS (kB) from /proc/<pid>/status for root and all of its
// descendants by PPid; kernel threads have no VmRSS and are left out.
func processes(root int) []row {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	type proc struct {
		name string
		rss  int64
	}
	procs := map[int]proc{}
	children := map[int][]int{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		data, err := os.ReadFile(filepath.Join("/proc", e.Name(), "status"))
		if err != nil {
			continue
		}
		var p proc
		ppid := -1
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			key, val, _ := strings.Cut(sc.Text(), ":")
			val = strings.TrimSpace(val)
			switch key {
			case "Name":
				p.name = strings.ReplaceAll(val, "\t", " ")
			case "PPid":
				ppid, _ = strconv.Atoi(val)
			case "VmRSS":
				kb, _ := strconv.ParseInt(strings.TrimSuffix(val, " kB"), 10, 64)
				p.rss = kb * 1024
			}
		}
		procs[pid] = p
		children[ppid] = append(children[ppid], pid)
	}
	var rows []row
	for queue := []int{root}; len(queue) > 0; queue = queue[1:] {
		pid := queue[0]
		if p, ok := procs[pid]; ok && p.rss > 0 {
			rows = append(rows, row{fmt.Sprintf("proc:%d:%s", pid, p.name), p.rss})
		}
		queue = append(queue, children[pid]...)
	}
	return rows
}

// Peak reads memory.tsv and returns the largest sum of bytes over the rows of
// one instant t; the header and malformed rows are skipped.
func Peak(path string) (int64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	sums := map[string]int64{}
	for _, l := range strings.Split(string(data), "\n") {
		f := strings.Split(l, "\t")
		if len(f) != 3 {
			continue
		}
		b, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil {
			continue
		}
		sums[f[0]] += b
	}
	var peak int64
	for _, s := range sums {
		peak = max(peak, s)
	}
	return peak, nil
}

// Rules is the nftables table of the offline mode: an output chain that
// accepts loopback and the given subnets (IPv4 or IPv6) and drops the rest.
func Rules(subnets []string) string {
	var v4, v6 []string
	for _, s := range subnets {
		if strings.Contains(s, ":") {
			v6 = append(v6, s)
		} else {
			v4 = append(v4, s)
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	var b strings.Builder
	b.WriteString("table inet " + table + " {\n\tchain output {\n\t\ttype filter hook output priority 0; policy accept;\n")
	b.WriteString("\t\toifname \"lo\" accept\n")
	if len(v4) > 0 {
		b.WriteString("\t\tip daddr { " + strings.Join(v4, ", ") + " } accept\n")
	}
	if len(v6) > 0 {
		b.WriteString("\t\tip6 daddr { " + strings.Join(v6, ", ") + " } accept\n")
	}
	b.WriteString("\t\tdrop\n\t}\n}\n")
	return b.String()
}

// offlineOn installs the offline table for the subnets of the project
// networks that exist now, writes nft list table in dir/offline.txt and
// returns the function that deletes the table.
func offlineOn(ctx context.Context, dir string) (func() error, error) {
	if out, err := exec.CommandContext(ctx, "sudo", "-n", "nft", "list", "tables").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("%w: sudo -n nft list tables: %v: %s", stack.ErrMissing, err, strings.TrimSpace(string(out)))
	}
	nets, err := projectNetworks(ctx)
	if err != nil {
		return nil, err
	}
	var subnets []string
	if len(nets) > 0 {
		args := append([]string{"network", "inspect", "--format", "{{range .IPAM.Config}}{{.Subnet}} {{end}}"}, nets...)
		out, err := exec.CommandContext(ctx, "docker", args...).Output()
		if err != nil {
			return nil, fmt.Errorf("docker network inspect: %w", err)
		}
		subnets = strings.Fields(string(out))
	}
	// destroy removes a table left by an interrupted run and does not fail
	// if there is none; the file is applied as one transaction.
	if err := nft(ctx, strings.NewReader("destroy table inet "+table+"\n"+Rules(subnets)), "-f", "-"); err != nil {
		return nil, err
	}
	remove := func() error { return nft(context.Background(), nil, "delete", "table", "inet", table) }
	out, err := exec.CommandContext(ctx, "sudo", "-n", "nft", "list", "table", "inet", table).Output()
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, "offline.txt"), out, 0o644)
	}
	if err != nil {
		remove()
		return nil, fmt.Errorf("nft list table inet %s: %w", table, err)
	}
	return remove, nil
}

// nft runs sudo -n nft with args.
func nft(ctx context.Context, stdin io.Reader, args ...string) error {
	cmd := exec.CommandContext(ctx, "sudo", append([]string{"-n", "nft"}, args...)...)
	cmd.Stdin = stdin
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("sudo -n nft %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
