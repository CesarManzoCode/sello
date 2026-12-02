package regress

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

// TestGHSA3529LinkHost checks the host read from a confirmation mail whose link
// points to the forwarded host and to the real one.
func TestGHSA3529LinkHost(t *testing.T) {
	for _, tc := range []struct {
		name, link, want string
	}{
		{"poisoned", "http://attacker.sello.test/verify?token=abc", attackerHost},
		{"clean", "http://auth.sello.test:9999/verify?token=abc", "auth.sello.test"},
	} {
		raw := []byte("Content-Type: text/html\r\n\r\n<p><a href=\"" + tc.link + "\">Confirm</a></p>\r\n")
		host, err := linkHost(raw)
		if err != nil {
			t.Fatalf("%s: linkHost: %v", tc.name, err)
		}
		if host != tc.want {
			t.Errorf("%s: host = %q, want %q", tc.name, host, tc.want)
		}
	}
	if vulnerable := mustHost(t, "http://attacker.sello.test/x") == attackerHost; !vulnerable {
		t.Error("poisoned link should read as vulnerable")
	}
	if vulnerable := mustHost(t, "http://auth.sello.test:9999/x") == attackerHost; vulnerable {
		t.Error("clean link should read as fixed")
	}
}

func mustHost(t *testing.T, link string) string {
	t.Helper()
	host, err := linkHost([]byte("Content-Type: text/html\r\n\r\n<a href=\"" + link + "\">x</a>\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	return host
}

// TestCGRCodeVerdict decides ant-cgr7y3j8 from the successes per attempt.
func TestCGRCodeVerdict(t *testing.T) {
	for _, tc := range []struct {
		name      string
		successes []int
		vuln, err bool
	}{
		{"double", []int{1, 1, 2}, true, false},
		{"all-single", []int{1, 1, 1}, false, false},
		{"zero", []int{1, 0, 1}, false, true},
	} {
		vuln, _, err := codeVerdict(tc.successes)
		if (err != nil) != tc.err {
			t.Errorf("%s: err = %v, want err %v", tc.name, err, tc.err)
		}
		if vuln != tc.vuln {
			t.Errorf("%s: vulnerable = %v, want %v", tc.name, vuln, tc.vuln)
		}
	}
}

// TestCT4AALVerdict decides ant-ct4zxp4z from the response to the attacker's R1.
func TestCT4AALVerdict(t *testing.T) {
	aal2 := jwt(t, map[string]string{"aal": "aal2"})
	aal1 := jwt(t, map[string]string{"aal": "aal1"})
	for _, tc := range []struct {
		name   string
		status int
		body   []byte
		vuln   bool
	}{
		{"aal2", 200, []byte(`{"access_token":"` + aal2 + `"}`), true},
		{"aal1", 200, []byte(`{"access_token":"` + aal1 + `"}`), false},
		{"rejected", 400, []byte(`{"error_code":"refresh_token_already_used"}`), false},
	} {
		vuln, _, err := aalVerdict(tc.status, tc.body)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if vuln != tc.vuln {
			t.Errorf("%s: vulnerable = %v, want %v", tc.name, vuln, tc.vuln)
		}
	}
}

// jwt builds an unsigned JWT with the given claims for claimAAL.
func jwt(t *testing.T, claims map[string]string) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	return b64([]byte(`{"alg":"none"}`)) + "." + b64(payload) + ".sig"
}
