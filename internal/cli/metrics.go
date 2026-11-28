package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/CesarManzoCode/sello/internal/gen"
	"github.com/CesarManzoCode/sello/internal/history"
	"github.com/CesarManzoCode/sello/internal/httprec"
	"github.com/CesarManzoCode/sello/internal/metrics"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/stack"
)

// serverMetricsURL is the Prometheus endpoint of supabase/auth (contract §3).
const serverMetricsURL = "http://auth.sello.test:9100/metrics"

var reuseLine = regexp.MustCompile(`(?m)^sello_refresh_reuse_detected_total(?:\{\})? (\S+)$`)

// metricsCmd runs "sello metrics --seed S --inject R": the program of
// gen.Inject with sello's metrics served, then the raw scrapes of its own
// endpoint (sello-metrics.txt) and of auth's (server-metrics.txt), and R in
// injected.txt. It exits 0 only if the scraped reuse counter equals R.
func metricsCmd(ctx context.Context, args []string, fl *flag.FlagSet, stdout, stderr io.Writer) int {
	out := fl.String("out", "", "run directory")
	seed := fl.Uint64("seed", 0, "seed of the program")
	inject := fl.Int("inject", 0, "reuses to inject")
	if fl.Parse(args[1:]) != nil || fl.NArg() != 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	set := map[string]bool{}
	fl.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if !set["seed"] || !set["inject"] {
		fmt.Fprint(stderr, usage)
		return 2
	}
	prog, err := gen.Inject(*seed, *inject)
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	if err := stack.Up(ctx, stack.DefaultVersion, stack.DefaultRTVersion, stderr); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return stack.ExitCode(err)
	}
	rep, err := report.Open(strings.Join(args, " "), "metrics", *out, stack.DefaultVersion, seed, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	code := 2
	err = func() error {
		m := metrics.New()
		stop, err := m.Serve()
		if err != nil {
			return err
		}
		defer stop()
		rec, err := httprec.New(filepath.Join(rep.Dir, "http.jsonl"))
		if err != nil {
			return err
		}
		sctx, cancel := context.WithTimeout(ctx, scenarioTimeout)
		defer cancel()
		err = stack.Reset(sctx)
		var recs []history.Record
		if err == nil {
			recs, err = gen.RunObserved(sctx, prog, rec, m.Observe)
		}
		if cerr := rec.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		if err := history.Write(filepath.Join(rep.Dir, "history.jsonl"), recs); err != nil {
			return err
		}
		own, err := scrape(ctx, "http://"+metrics.Addr+"/metrics", filepath.Join(rep.Dir, "sello-metrics.txt"))
		if err != nil {
			return err
		}
		if _, err := scrape(ctx, serverMetricsURL, filepath.Join(rep.Dir, "server-metrics.txt")); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(rep.Dir, "injected.txt"), []byte(strconv.Itoa(*inject)+"\n"), 0o644); err != nil {
			return err
		}
		mt := reuseLine.FindStringSubmatch(own)
		if mt == nil {
			return fmt.Errorf("sello-metrics.txt has no sello_refresh_reuse_detected_total")
		}
		counter, err := strconv.ParseFloat(mt[1], 64)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "sello_refresh_reuse_detected_total %v inyectados %d\n", counter, *inject)
		code = 1
		if counter == float64(*inject) {
			code = 0
		}
		return nil
	}()
	if err != nil {
		fmt.Fprintf(stderr, "sello: metrics %s: %v\n", rep.Dir, err)
	}
	if err := rep.WriteMeta(code); err != nil {
		fmt.Fprintf(stderr, "sello: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "sello: run in %s\n", rep.Dir)
	return code
}

// scrape writes the raw body of GET url to path and returns it.
func scrape(ctx context.Context, url, path string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := stack.Client().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s: status %d", url, resp.StatusCode)
	}
	return string(body), os.WriteFile(path, body, 0o644)
}
