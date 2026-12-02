// Package k8s runs refresh-race on the bench in a local kind cluster and in
// Docker and compares the two verdicts (criterion C27).
package k8s

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/CesarManzoCode/sello/internal/stack"
)

const (
	cluster       = "sello"
	kubeContext   = "kind-" + cluster // kubeconfig context that kind creates
	healthURL     = "http://auth.sello.test:9999/health"
	healthTimeout = 5 * time.Minute
)

// hostPorts are the ports the bench publishes on 127.0.0.1 (contract §3);
// each one is a hostPort of a pod in deploy/k8s/.
var hostPorts = []int{9999, 9100, 54329, 58025, 59000, 59001, 53000}

// manifests are applied in this order; fixturesTag is replaced with the
// image of the embedded files.
var manifests = []string{"postgres.yaml", "mail.yaml", "fixtures.yaml", "auth.yaml"}

const fixturesTag = "sello/fixtures:dev"

// images are loaded into the node besides the fixtures image.
var images = []string{"supabase/auth:" + stack.DefaultVersion, "postgres:15.20", "axllent/mailpit:v1.34.0"}

// lookPath is replaced in tests.
var lookPath = exec.LookPath

// Race runs refresh-race against the bench answering on the contract ports,
// writes its run in dir and returns its verdict.
type Race func(ctx context.Context, dir string) (string, error)

// Config is the kind cluster configuration: one control-plane node that maps
// every bench port of 127.0.0.1 to the same port of the node, where the pods
// listen with hostPort, and the default service subnet, which holds the fixed
// ClusterIPs of deploy/k8s/.
func Config() string {
	var b strings.Builder
	b.WriteString("kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nname: " + cluster + "\n")
	b.WriteString("networking:\n  serviceSubnet: 10.96.0.0/16\n")
	b.WriteString("nodes:\n- role: control-plane\n  extraPortMappings:\n")
	for _, p := range hostPorts {
		fmt.Fprintf(&b, "  - containerPort: %d\n    hostPort: %d\n    listenAddress: 127.0.0.1\n    protocol: TCP\n", p, p)
	}
	return b.String()
}

// Run brings the bench up in the kind cluster sello, runs race, saves
// kubectl get pods -A in kubectl-pods.txt and deletes the cluster; then it runs
// race on the Docker bench and writes report.txt with "DOCKER <verdict>" and
// "K8S <verdict>". It returns 0 if the verdicts are equal and 1 otherwise; an
// error wrapping stack.ErrMissing means kind, kubectl or Docker is absent.
func Run(ctx context.Context, dir string, race Race, log io.Writer) (int, error) {
	for _, tool := range []string{"kind", "kubectl"} {
		if _, err := lookPath(tool); err != nil {
			return 0, fmt.Errorf("%w: %s: %v", stack.ErrMissing, tool, err)
		}
	}
	// The Docker bench publishes the same host ports as the cluster.
	if err := stack.Down(ctx, log); err != nil {
		return 0, err
	}
	k8sVerdict, err := inCluster(ctx, dir, race, log)
	if err != nil {
		return 0, err
	}
	if err := stack.Up(ctx, stack.DefaultVersion, stack.DefaultRTVersion, log); err != nil {
		return 0, err
	}
	dockerVerdict, err := race(ctx, filepath.Join(dir, "docker"))
	if err != nil {
		return 0, err
	}
	report := "DOCKER " + dockerVerdict + "\nK8S " + k8sVerdict + "\n"
	if err := os.WriteFile(filepath.Join(dir, "report.txt"), []byte(report), 0o644); err != nil {
		return 0, err
	}
	if dockerVerdict != k8sVerdict {
		return 1, nil
	}
	return 0, nil
}

// inCluster creates the cluster, runs race in it and deletes it.
func inCluster(ctx context.Context, dir string, race Race, log io.Writer) (verdict string, err error) {
	fixtures, err := stack.FixturesImage(ctx, log)
	if err != nil {
		return "", err
	}
	for _, img := range images {
		if exec.CommandContext(ctx, "docker", "image", "inspect", img).Run() != nil {
			if err := command(ctx, log, nil, "docker", "pull", img); err != nil {
				return "", err
			}
		}
	}
	root, err := stack.Dir()
	if err != nil {
		return "", err
	}
	config := filepath.Join(dir, "cluster.yaml")
	if err := os.WriteFile(config, []byte(Config()), 0o644); err != nil {
		return "", err
	}
	// Idempotent: removes a cluster left by an interrupted run.
	if err := command(ctx, log, nil, "kind", "delete", "cluster", "--name", cluster); err != nil {
		return "", err
	}
	if err := command(ctx, log, nil, "kind", "create", "cluster", "--name", cluster, "--config", config, "--wait", "5m"); err != nil {
		return "", err
	}
	defer func() {
		if derr := command(context.Background(), log, nil, "kind", "delete", "cluster", "--name", cluster); err == nil {
			err = derr
		}
	}()
	if err := command(ctx, log, nil, "kind", append([]string{"load", "docker-image", "--name", cluster, fixtures}, images...)...); err != nil {
		return "", err
	}
	deploy := filepath.Join(root, "deploy")
	if err := kubectl(ctx, log, nil, "create", "configmap", "auth-env", "--from-env-file="+filepath.Join(deploy, "auth.env")); err != nil {
		return "", err
	}
	if err := kubectl(ctx, log, nil, "create", "configmap", "sello-files",
		"--from-file=init.sql="+filepath.Join(deploy, "postgres", "init.sql"),
		"--from-file=idp-oidc-tls.crt="+filepath.Join(deploy, "keys", "idp-oidc-tls.crt")); err != nil {
		return "", err
	}
	var all []string
	for _, m := range manifests {
		data, err := os.ReadFile(filepath.Join(deploy, "k8s", m))
		if err != nil {
			return "", err
		}
		all = append(all, strings.ReplaceAll(string(data), fixturesTag, fixtures))
	}
	if err := kubectl(ctx, log, strings.NewReader(strings.Join(all, "\n---\n")), "apply", "-f", "-"); err != nil {
		return "", err
	}
	if err := waitHealth(ctx); err != nil {
		return "", err
	}
	verdict, err = race(ctx, filepath.Join(dir, "k8s"))
	if err != nil {
		return "", err
	}
	pods, err := exec.CommandContext(ctx, "kubectl", "--context", kubeContext, "get", "pods", "-A").Output()
	if err != nil {
		return "", fmt.Errorf("kubectl get pods -A: %w", err)
	}
	return verdict, os.WriteFile(filepath.Join(dir, "kubectl-pods.txt"), pods, 0o644)
}

func kubectl(ctx context.Context, log io.Writer, stdin io.Reader, args ...string) error {
	return command(ctx, log, stdin, "kubectl", append([]string{"--context", kubeContext}, args...)...)
}

// command runs name with its output on the log.
func command(ctx context.Context, log io.Writer, stdin io.Reader, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, log, log
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

// waitHealth waits for /health 200 from auth in the cluster.
func waitHealth(ctx context.Context) error {
	deadline := time.Now().Add(healthTimeout)
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
		if err != nil {
			return err
		}
		if resp, err := stack.Client().Do(req); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not answer 200 within %s", healthURL, healthTimeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}
