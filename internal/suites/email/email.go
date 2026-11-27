// Package email is the C23 suite: password, magic link and email OTP against
// the bench, with links and codes read from the raw Mailpit messages.
package email

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/CesarManzoCode/sello"
	"github.com/CesarManzoCode/sello/internal/httprec"
	"github.com/CesarManzoCode/sello/internal/mail"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/trace"
)

const (
	authURL      = "http://auth.sello.test:9999"
	passwordless = "doc:https://supabase.com/docs/guides/auth/auth-email-passwordless"
	otpExp       = 1 * time.Second // GOTRUE_MAILER_OTP_EXP of deploy/auth.env
	mailTimeout  = 10 * time.Second
)

// Case ids of the suite.
const (
	PasswordWrong   = "email.password.incorrecta"
	MagicLinkFirst  = "email.magiclink.primer-uso"
	MagicLinkSecond = "email.magiclink.segundo-uso"
	OTPFirst        = "email.otp.primer-uso"
	OTPSecond       = "email.otp.segundo-uso"
	OTPExpired      = "email.otp.vencido"
)

var sources = map[string]string{
	PasswordWrong:   "doc:https://supabase.com/docs/reference/javascript/auth-signinwithpassword",
	MagicLinkFirst:  passwordless,
	MagicLinkSecond: passwordless,
	OTPFirst:        passwordless,
	OTPSecond:       passwordless,
	OTPExpired:      passwordless,
}

func init() {
	for _, id := range []string{PasswordWrong, MagicLinkFirst, MagicLinkSecond, OTPFirst, OTPSecond, OTPExpired} {
		trace.Register(trace.Case{ID: id, Source: sources[id]})
	}
}

type suite struct {
	rec   *httprec.Recorder
	mail  *mail.Client
	rep   *report.Run
	admin string
	nonce string
}

// Run executes the six cases and adds their lines to rep. An error means the
// bench could not be driven (transport failure or admin API refusal).
func Run(ctx context.Context, rec *httprec.Recorder, rep *report.Run) error {
	admin, err := adminToken()
	if err != nil {
		return err
	}
	s := &suite{rec: rec, mail: mail.New(rec), rep: rep, admin: admin, nonce: fmt.Sprint(time.Now().UnixNano())}
	for _, f := range []func(context.Context) error{s.password, s.magicLink, s.otp, s.otpExpired} {
		if err := f(ctx); err != nil {
			return err
		}
	}
	return nil
}

// address is unique per run so earlier users and messages never match.
func (s *suite) address(caseID string) string {
	return caseID + "+" + s.nonce + "@email.sello.test"
}

func (s *suite) password(ctx context.Context) error {
	addr := s.address(PasswordWrong)
	if err := s.createUser(ctx, PasswordWrong, addr, "right-password-1"); err != nil {
		return err
	}
	resp, err := s.post(ctx, PasswordWrong, "/token?grant_type=password", map[string]any{"email": addr, "password": "wrong-password-1"})
	if err != nil {
		return err
	}
	ok := resp.Status == 400 && errorCode(resp.Body) == "invalid_credentials" && !hasAccessToken(resp.Body)
	s.add(ok, PasswordWrong, "status=%d error_code=%s", resp.Status, errorCode(resp.Body))
	return nil
}

func (s *suite) magicLink(ctx context.Context) error {
	addr := s.address("email.magiclink")
	if err := s.createUser(ctx, MagicLinkFirst, addr, "magic-password-1"); err != nil {
		return err
	}
	resp, err := s.post(ctx, MagicLinkFirst, "/magiclink", map[string]any{"email": addr})
	if err != nil {
		return err
	}
	if resp.Status != 200 {
		s.add(false, MagicLinkFirst, "POST /magiclink status=%d", resp.Status)
		s.add(false, MagicLinkSecond, "sin enlace: POST /magiclink status=%d", resp.Status)
		return nil
	}
	link, err := s.readMail(ctx, MagicLinkFirst, addr, mail.Link)
	if err != nil {
		s.add(false, MagicLinkFirst, "%v", err)
		s.add(false, MagicLinkSecond, "sin enlace: %v", err)
		return nil
	}
	first, err := s.rec.Do(ctx, MagicLinkFirst, http.MethodGet, link, nil, nil)
	if err != nil {
		return err
	}
	loc := first.Header.Get("Location")
	s.add(first.Status == 303 && strings.Contains(loc, "access_token="), MagicLinkFirst, "status=%d location=%s", first.Status, redact(loc))
	second, err := s.rec.Do(ctx, MagicLinkSecond, http.MethodGet, link, nil, nil)
	if err != nil {
		return err
	}
	loc = second.Header.Get("Location")
	s.add(!strings.Contains(loc, "access_token=") && !hasAccessToken(second.Body), MagicLinkSecond, "status=%d location=%s", second.Status, redact(loc))
	return nil
}

func (s *suite) otp(ctx context.Context) error {
	addr := s.address("email.otp.uso")
	code, ok, err := s.requestOTP(ctx, OTPFirst, addr)
	if err != nil {
		return err
	}
	if !ok {
		s.add(false, OTPSecond, "sin código para el segundo uso")
		return nil
	}
	verify := map[string]any{"type": "email", "email": addr, "token": code}
	first, err := s.post(ctx, OTPFirst, "/verify", verify)
	if err != nil {
		return err
	}
	s.add(first.Status == 200 && hasAccessToken(first.Body), OTPFirst, "status=%d error_code=%s", first.Status, errorCode(first.Body))
	second, err := s.post(ctx, OTPSecond, "/verify", verify)
	if err != nil {
		return err
	}
	s.add(second.Status == 403 && !hasAccessToken(second.Body), OTPSecond, "status=%d error_code=%s", second.Status, errorCode(second.Body))
	return nil
}

func (s *suite) otpExpired(ctx context.Context) error {
	addr := s.address(OTPExpired)
	code, ok, err := s.requestOTP(ctx, OTPExpired, addr)
	if err != nil || !ok {
		return err
	}
	// The code was sent before the message was read, so after twice the
	// configured expiration it is past it on the shared host clock.
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(2 * otpExp):
	}
	resp, err := s.post(ctx, OTPExpired, "/verify", map[string]any{"type": "email", "email": addr, "token": code})
	if err != nil {
		return err
	}
	s.add(resp.Status == 403 && errorCode(resp.Body) == "otp_expired" && !hasAccessToken(resp.Body), OTPExpired,
		"espera=%s status=%d error_code=%s", 2*otpExp, resp.Status, errorCode(resp.Body))
	return nil
}

// requestOTP creates the user, asks POST /otp and reads the code from the
// raw message. ok is false when a FALLA line was already added for caseID.
func (s *suite) requestOTP(ctx context.Context, caseID, addr string) (code string, ok bool, err error) {
	if err := s.createUser(ctx, caseID, addr, "otp-password-1"); err != nil {
		return "", false, err
	}
	resp, err := s.post(ctx, caseID, "/otp", map[string]any{"email": addr, "create_user": false})
	if err != nil {
		return "", false, err
	}
	if resp.Status != 200 {
		s.add(false, caseID, "POST /otp status=%d", resp.Status)
		return "", false, nil
	}
	code, err = s.readMail(ctx, caseID, addr, mail.OTP)
	if err != nil {
		s.add(false, caseID, "%v", err)
		return "", false, nil
	}
	return code, true, nil
}

func (s *suite) readMail(ctx context.Context, caseID, addr string, extract func([]byte) (string, error)) (string, error) {
	raw, err := s.mail.Raw(ctx, caseID, addr, mailTimeout)
	if err != nil {
		return "", err
	}
	return extract(raw)
}

func (s *suite) createUser(ctx context.Context, caseID, addr, password string) error {
	resp, err := s.post(ctx, caseID, "/admin/users", map[string]any{"email": addr, "password": password, "email_confirm": true})
	if err != nil {
		return err
	}
	if resp.Status != 200 {
		return fmt.Errorf("POST /admin/users for %s: status %d: %s", caseID, resp.Status, resp.Body)
	}
	return nil
}

func (s *suite) post(ctx context.Context, caseID, path string, body map[string]any) (*httprec.Response, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	h := http.Header{"Content-Type": {"application/json"}}
	if strings.HasPrefix(path, "/admin/") {
		h.Set("Authorization", "Bearer "+s.admin)
	}
	return s.rec.Do(ctx, caseID, http.MethodPost, authURL+path, h, data)
}

func (s *suite) add(ok bool, caseID, format string, args ...any) {
	verdict := report.Fail
	if ok {
		verdict = report.Pass
	}
	s.rep.Add(verdict, caseID, nil, fmt.Sprintf(format, args...))
}

func errorCode(body []byte) string {
	var v struct {
		ErrorCode string `json:"error_code"`
	}
	json.Unmarshal(body, &v)
	if v.ErrorCode == "" {
		return "-"
	}
	return v.ErrorCode
}

func hasAccessToken(body []byte) bool {
	var v struct {
		AccessToken string `json:"access_token"`
	}
	return json.Unmarshal(body, &v) == nil && v.AccessToken != ""
}

// redact keeps the report line short; the full Location stays in http.jsonl.
func redact(loc string) string {
	if i := strings.IndexAny(loc, "#?"); i >= 0 {
		keys := []string{}
		for _, kv := range strings.FieldsFunc(loc[i+1:], func(r rune) bool { return r == '&' }) {
			keys = append(keys, strings.SplitN(kv, "=", 2)[0])
		}
		return loc[:i+1] + strings.Join(keys, ",")
	}
	return loc
}

// adminToken signs a service_role JWT with the bench key (RS256, kid of
// GOTRUE_JWT_KEYS in deploy/auth.env).
func adminToken() (string, error) {
	data, err := sello.Files.ReadFile("deploy/keys/jwt.key")
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return "", errors.New("deploy/keys/jwt.key: no PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return "", err
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return "", errors.New("deploy/keys/jwt.key: not an RSA key")
	}
	now := time.Now().Unix()
	b64 := base64.RawURLEncoding.EncodeToString
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "sello-test-jwt"})
	claims, _ := json.Marshal(map[string]any{"role": "service_role", "iat": now, "exp": now + 3600})
	signing := b64(header) + "." + b64(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + b64(sig), nil
}
