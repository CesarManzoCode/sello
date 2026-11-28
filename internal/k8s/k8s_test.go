package k8s

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/CesarManzoCode/sello/internal/stack"
)

func TestMissingToolExits77(t *testing.T) {
	defer func(f func(string) (string, error)) { lookPath = f }(lookPath)
	for _, missing := range []string{"kind", "kubectl"} {
		lookPath = func(name string) (string, error) {
			if name == missing {
				return "", errors.New("not found")
			}
			return "/usr/bin/" + name, nil
		}
		race := func(context.Context, string) (string, error) {
			t.Fatalf("race ran without %s", missing)
			return "", nil
		}
		_, err := Run(context.Background(), t.TempDir(), race, io.Discard)
		if code := stack.ExitCode(err); code != 77 {
			t.Fatalf("without %s: exit %d (%v), want 77", missing, code, err)
		}
	}
}

func TestConfigMapsContractPorts(t *testing.T) {
	c := Config()
	for _, want := range []string{"kind: Cluster\n", "apiVersion: kind.x-k8s.io/v1alpha4\n", "name: sello\n", "- role: control-plane\n"} {
		if !strings.Contains(c, want) {
			t.Fatalf("config lacks %q:\n%s", want, c)
		}
	}
	// API and metrics of auth, Postgres, Mailpit API, OIDC and SAML IdPs and
	// consent screen (contract §3).
	ports := []int{9999, 9100, 54329, 58025, 59000, 59001, 53000}
	for _, p := range ports {
		m := fmt.Sprintf("  - containerPort: %d\n    hostPort: %d\n    listenAddress: 127.0.0.1\n    protocol: TCP\n", p, p)
		if !strings.Contains(c, m) {
			t.Fatalf("config lacks the mapping of %d:\n%s", p, c)
		}
	}
	if n := strings.Count(c, "containerPort:"); n != len(ports) {
		t.Fatalf("config has %d mappings, want %d", n, len(ports))
	}
}
