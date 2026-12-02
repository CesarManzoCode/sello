package stack

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"
)

// MaxDBs is the number of Postgres/auth pairs of deploy/compose-dbs.yaml, the
// bench of "sello migrate --dbs M" (criterion C26). It is a Compose project of
// its own; its db-1 publishes 127.0.0.1:54329 like the db of the main bench,
// so the two do not run together.
const MaxDBs = 3

const dbsProject = "sello-dbs"

// DBAuthURL is the base URL of auth-<i>.sello.test, which listens on and
// publishes port 999<i>.
func DBAuthURL(i int) string { return fmt.Sprintf("http://auth-%d.sello.test:999%d", i, i) }

// DBsURL is db-<i>.sello.test as superuser, published on 127.0.0.1:5432<8+i>.
func DBsURL(i int) string {
	return fmt.Sprintf("postgres://postgres:root@127.0.0.1:%d/postgres", 54328+i)
}

func openDBs(version string, log io.Writer) (*bench, error) {
	b, err := open(version, DefaultRTVersion, log)
	if err != nil {
		return nil, err
	}
	b.project, b.file = dbsProject, "compose-dbs.yaml"
	return b, nil
}

func services(prefix string, n int) []string {
	var out []string
	for i := 1; i <= n; i++ {
		out = append(out, fmt.Sprintf("%s-%d", prefix, i))
	}
	return out
}

// UpDBs recreates db-1..db-n (and the mail sink) on empty Postgres, which
// --always-recreate-deps guarantees, with auth-1..auth-n at the
// given tag and waits for every auth.
func UpDBs(ctx context.Context, version string, n int, log io.Writer) error {
	b, err := openDBs(version, log)
	if err != nil {
		return err
	}
	if err := b.compose(ctx, append([]string{"up", "-d", "--force-recreate", "--always-recreate-deps"}, services("auth", n)...)...); err != nil {
		return err
	}
	for i := 1; i <= n; i++ {
		if err := b.waitDB(ctx, i); err != nil {
			return err
		}
	}
	return nil
}

// SwitchDBs stops auth-1..auth-n together and starts them at the given tag
// on the same Postgres, as Switch does for the main bench. It returns, per
// base, when the stop began and when its auth answered /health 200 with the
// new tag.
func SwitchDBs(ctx context.Context, version string, n int, log io.Writer) (time.Time, []time.Time, error) {
	b, err := openDBs(version, log)
	if err != nil {
		return time.Time{}, nil, err
	}
	auths := services("auth", n)
	start := time.Now()
	if err := b.compose(ctx, append([]string{"stop"}, auths...)...); err != nil {
		return start, nil, err
	}
	if err := b.compose(ctx, append([]string{"up", "-d", "--no-deps", "--force-recreate"}, auths...)...); err != nil {
		return start, nil, err
	}
	ends := make([]time.Time, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = b.waitDB(ctx, i+1)
			ends[i] = time.Now()
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return start, nil, err
		}
	}
	return start, ends, nil
}

// DownDBs stops and removes the bench of deploy/compose-dbs.yaml.
func DownDBs(ctx context.Context, log io.Writer) error {
	b, err := openDBs("", log)
	if err != nil {
		return err
	}
	return b.compose(ctx, "down")
}

// waitDB waits for /health 200 of auth-<i> and checks its image tag.
func (b *bench) waitDB(ctx context.Context, i int) error {
	url := DBAuthURL(i) + "/health"
	deadline := time.Now().Add(healthTimeout)
	for !b.healthy(ctx, url) {
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not answer 200 within %s", url, healthTimeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	return b.check(ctx, fmt.Sprintf("auth-%d", i), "{{.Image}}", "supabase/auth:"+b.version)
}
