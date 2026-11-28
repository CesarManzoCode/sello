package migrate

import (
	"context"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/CesarManzoCode/sello/internal/history"
)

// postErr wraps err the way net/http returns a failed POST to auth-1.
func postErr(err error) error {
	return &url.Error{Op: "Post", URL: "http://auth-1.sello.test:9991/token?grant_type=refresh_token", Err: err}
}

func dialErr(errno syscall.Errno) error {
	return postErr(&net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", errno)})
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		err    error
		want   string
	}{
		{"refresh", 200, `{"access_token":"x.y.z","token_type":"bearer","expires_in":3600,"refresh_token":"abc123","user":{}}`, nil, Success},
		{"logout", 204, ``, nil, Success},
		{"reuse", 400, `{"code":400,"error_code":"refresh_token_already_used","msg":"Invalid Refresh Token: Already Used"}`, nil, Expected},
		{"revoked", 400, `{"code":400,"error_code":"refresh_token_not_found","msg":"Invalid Refresh Token: Refresh Token Not Found"}`, nil, Expected},
		{"logout ended", 403, `{"code":403,"error_code":"session_not_found","msg":"Session from session_id claim in JWT does not exist"}`, nil, Expected},
		{"bad password", 400, `{"code":400,"error_code":"invalid_credentials","msg":"Invalid login credentials"}`, nil, Expected},
		{"stopped", 0, ``, dialErr(syscall.ECONNREFUSED), Transient},
		{"starting", 0, ``, postErr(&net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)}), Transient},
		{"closed", 0, ``, postErr(io.EOF), Transient},
		{"closed mid-body", 0, ``, postErr(io.ErrUnexpectedEOF), Transient},
		{"idle closed", 0, ``, postErr(errorString("http: server closed idle connection")), Transient},
		{"server error", 500, `{"code":500,"error_code":"unexpected_failure","msg":"Unexpected failure, please check server logs for more information"}`, nil, Unclassified},
		{"model code on 5xx", 500, `{"code":500,"error_code":"refresh_token_not_found"}`, nil, Unclassified},
		{"unknown 4xx", 422, `{"code":422,"error_code":"validation_failed","msg":"Unsupported grant type"}`, nil, Unclassified},
		{"not json", 502, `<html>Bad Gateway</html>`, nil, Unclassified},
		{"timeout", 0, ``, postErr(context.DeadlineExceeded), Unclassified},
		{"unknown host", 0, ``, dialErr(syscall.EHOSTUNREACH), Unclassified},
	}
	for _, c := range cases {
		got, detail := Classify(c.status, []byte(c.body), c.err)
		if got != c.want {
			t.Errorf("%s: got %s (%s), want %s", c.name, got, detail, c.want)
		}
		if got == Unclassified && detail == "" {
			t.Errorf("%s: unclassified without detail", c.name)
		}
	}
}

func TestClassifyDetailIsOneShortLine(t *testing.T) {
	_, detail := Classify(500, []byte("line one\nline two\n"+strings.Repeat("x", 500)), nil)
	if strings.Contains(detail, "\n") || len(detail) > 220 {
		t.Errorf("detail %q", detail)
	}
}

type errorString string

func (e errorString) Error() string { return string(e) }

func TestWindow(t *testing.T) {
	start, end := t0.Add(10*time.Second), t0.Add(20*time.Second)
	at := func(op int, invoke, complete float64) history.Record {
		s := func(x float64) time.Time { return t0.Add(time.Duration(x * float64(time.Second))) }
		return history.Record{Op: op, TInvoke: s(invoke), TComplete: s(complete)}
	}
	recs := []history.Record{
		at(1, 9, 9.5),    // before
		at(2, 9.9, 10.2), // invoked before, completed inside: out
		at(3, 10, 10.1),  // invoked at start: in
		at(4, 15, 15.1),
		at(5, 20, 21), // invoked at end: in
		at(6, 20.1, 20.2),
	}
	got := Window(recs, start, end)
	var ops []int
	for _, r := range got {
		ops = append(ops, r.Op)
	}
	if want := []int{3, 4, 5}; len(ops) != len(want) || ops[0] != 3 || ops[1] != 4 || ops[2] != 5 {
		t.Errorf("ops %v, want %v", ops, want)
	}
	if got := Window(recs, t0.Add(30*time.Second), t0.Add(40*time.Second)); len(got) != 0 {
		t.Errorf("window after the history: %d records", len(got))
	}
}
