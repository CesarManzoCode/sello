package authcode

// Cases on the rest of the OAuth 2.1 / OIDC server surface: token response,
// request parameters, client registration and authentication, refresh,
// UserInfo, discovery and the OIDC authorization parameters.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/CesarManzoCode/sello/internal/httprec"
	"github.com/CesarManzoCode/sello/internal/oauthdrv"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/stack"
)

// consentURL is SITE_URL plus GOTRUE_OAUTH_SERVER_AUTHORIZATION_PATH of
// deploy/auth.env, where /oauth/authorize sends the browser.
const consentURL = "http://consent.sello.test:53000/oauth/consent"

// promptErrors are the errors OIDC Core §3.1.2.6 defines for prompt=none.
var promptErrors = map[string]bool{"login_required": true, "consent_required": true,
	"interaction_required": true, "account_selection_required": true}

func (s *suite) tokenResponse(ctx context.Context, id string) error {
	e, g, err := s.grantWith(ctx, id, url.Values{"scope": {"openid"}})
	if err != nil {
		return err
	}
	resp, err := e.client.Exchange(ctx, s.rec, id, g)
	if err != nil {
		return err
	}
	typ, cc, pragma := field(resp.Body, "token_type"), resp.Header.Get("Cache-Control"), resp.Header.Get("Pragma")
	ok := resp.Status == http.StatusOK && strings.EqualFold(typ, "Bearer") && strings.Contains(cc, "no-store") &&
		strings.Contains(pragma, "no-cache") && field(resp.Body, "id_token") != ""
	s.add(id, Verdict{ok, fmt.Sprintf("esperado=200,token_type=Bearer,Cache-Control=no-store,Pragma=no-cache,id_token observado=%s,token_type=%s,Cache-Control=%q,Pragma=%q,id_token=%t",
		observed(resp), orDash(typ), cc, pragma, field(resp.Body, "id_token") != "")})
	return nil
}

func (s *suite) noOpenID(ctx context.Context, id string) error {
	e, g, err := s.grant(ctx, id)
	if err != nil {
		return err
	}
	resp, err := e.client.Exchange(ctx, s.rec, id, g)
	if err != nil {
		return err
	}
	ok := Issued(resp).OK && field(resp.Body, "id_token") == ""
	s.add(id, Verdict{ok, fmt.Sprintf("esperado=200 sin id_token observado=%s,id_token=%t", observed(resp), field(resp.Body, "id_token") != "")})
	return nil
}

// ignoredParams sends an unknown parameter and an empty state to
// /oauth/authorize, and an unknown parameter and an empty client_id to
// /oauth/token; both must behave as if they were absent.
func (s *suite) ignoredParams(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	verifier := oauthdrv.NewVerifier()
	q := e.client.Query(verifier)
	q.Set("sello_desconocido", "1")
	q.Set("state", "")
	resp, err := oauthdrv.Request(ctx, s.rec, id, q)
	if err != nil {
		return err
	}
	if !toConsent(resp) {
		s.add(id, Verdict{false, fmt.Sprintf("esperado=302 a consentimiento observado=status=%d,Location=%s", resp.Status, orDash(resp.Header.Get("Location")))})
		return nil
	}
	code, err := s.approveCode(ctx, id, e.access, resp)
	if err != nil {
		return err
	}
	tok, err := e.client.Token(ctx, s.rec, id, url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {oauthdrv.RedirectURI}, "code_verifier": {verifier}, "sello_desconocido": {"1"}, "client_id": {""}})
	if err != nil {
		return err
	}
	s.add(id, Verdict{Issued(tok).OK, "esperado=302 a consentimiento,200 observado=302," + observed(tok)})
	return nil
}

// noRepeat sends state twice and checks that no response parameter of the
// authorization redirects or the token response appears more than once.
func (s *suite) noRepeat(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	verifier := oauthdrv.NewVerifier()
	q := e.client.Query(verifier)
	q.Add("state", "sello-a")
	q.Add("state", "sello-b")
	resp, err := oauthdrv.Request(ctx, s.rec, id, q)
	if err != nil {
		return err
	}
	locs := []string{resp.Header.Get("Location")}
	var tokBody []byte
	if toConsent(resp) {
		redirect, err := oauthdrv.Approve(ctx, s.rec, id, e.access, resp)
		if err != nil {
			return err
		}
		locs = append(locs, redirect)
		if u, err := url.Parse(redirect); err == nil && u.Query().Get("code") != "" {
			tok, err := e.client.Exchange(ctx, s.rec, id, oauthdrv.Grant{Code: u.Query().Get("code"), Verifier: verifier})
			if err != nil {
				return err
			}
			tokBody = tok.Body
		}
	}
	dup := []string{}
	for _, l := range locs {
		dup = append(dup, repeatedQuery(l)...)
	}
	dup = append(dup, repeatedKeys(tokBody)...)
	s.add(id, Verdict{len(dup) == 0, fmt.Sprintf("esperado=sin parámetros repetidos observado=repetidos=%s", orDash(strings.Join(dup, ",")))})
	return nil
}

// postAuthorize sends the same authorization request by GET and by POST.
func (s *suite) postAuthorize(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	q := e.client.Query(oauthdrv.NewVerifier())
	get, err := oauthdrv.Request(ctx, s.rec, id, q)
	if err != nil {
		return err
	}
	post, err := s.rec.Do(ctx, id, http.MethodPost, authURL+"/oauth/authorize",
		http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(q.Encode()))
	if err != nil {
		return err
	}
	s.add(id, Verdict{toConsent(get) && toConsent(post), fmt.Sprintf("esperado=GET 302,POST 302 a consentimiento observado=GET %d,POST %d", get.Status, post.Status)})
	return nil
}

func (s *suite) noCORSAuthorize(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	target := authURL + "/oauth/authorize?" + e.client.Query(oauthdrv.NewVerifier()).Encode()
	origin := "http://app.sello.test:53001"
	get, err := s.rec.Do(ctx, id, http.MethodGet, target, http.Header{"Origin": {origin}}, nil)
	if err != nil {
		return err
	}
	pre, err := s.rec.Do(ctx, id, http.MethodOptions, target, http.Header{"Origin": {origin}, "Access-Control-Request-Method": {"GET"}}, nil)
	if err != nil {
		return err
	}
	a, b := get.Header.Get("Access-Control-Allow-Origin"), pre.Header.Get("Access-Control-Allow-Origin")
	s.add(id, Verdict{a == "" && b == "", fmt.Sprintf("esperado=sin Access-Control-Allow-Origin observado=GET %q,OPTIONS %q", a, b)})
	return nil
}

// corsToken preflights the token, UserInfo and discovery endpoints from a
// browser origin.
func (s *suite) corsToken(ctx context.Context, id string) error {
	origin := "http://app.sello.test:53001"
	got := []string{}
	ok := true
	for _, p := range []string{"/oauth/token", "/oauth/userinfo", "/.well-known/openid-configuration"} {
		resp, err := s.rec.Do(ctx, id, http.MethodOptions, authURL+p, http.Header{"Origin": {origin},
			"Access-Control-Request-Method": {"POST"}, "Access-Control-Request-Headers": {"authorization,content-type"}}, nil)
		if err != nil {
			return err
		}
		acao := resp.Header.Get("Access-Control-Allow-Origin")
		ok = ok && (acao == "*" || acao == origin)
		got = append(got, fmt.Sprintf("%s=%q", p, acao))
	}
	s.add(id, Verdict{ok, "esperado=Access-Control-Allow-Origin en cada endpoint observado=" + strings.Join(got, ",")})
	return nil
}

// no307 looks at every redirect of a success and an error authorization.
func (s *suite) no307(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	ok, got := s.authorize(ctx, id, e.access, e.client.Query(oauthdrv.NewVerifier()))
	q := e.client.Query(oauthdrv.NewVerifier())
	q.Set("scope", "sello-no-existe")
	bad, err := oauthdrv.Request(ctx, s.rec, id, q)
	if err != nil {
		return err
	}
	pass := ok != nil && ok.Status != http.StatusTemporaryRedirect && bad.Status != http.StatusTemporaryRedirect
	s.add(id, Verdict{pass, fmt.Sprintf("esperado=redirecciones distintas de 307 observado=exito %s,error %d", got, bad.Status)})
	return nil
}

// consentRequired: the authorization request goes to the consent page, not
// to the client, and the authorization cannot be read or approved without
// the user's access token.
func (s *suite) consentRequired(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	resp, err := oauthdrv.Request(ctx, s.rec, id, e.client.Query(oauthdrv.NewVerifier()))
	if err != nil {
		return err
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if !toConsent(resp) || loc == nil {
		s.add(id, Verdict{false, fmt.Sprintf("esperado=302 a %s observado=status=%d,Location=%s", consentURL, resp.Status, orDash(resp.Header.Get("Location")))})
		return nil
	}
	path := authURL + "/oauth/authorizations/" + url.PathEscape(loc.Query().Get("authorization_id"))
	read, err := s.rec.Do(ctx, id, http.MethodGet, path, nil, nil)
	if err != nil {
		return err
	}
	approve, err := s.rec.Do(ctx, id, http.MethodPost, path+"/consent", http.Header{"Content-Type": {"application/json"}}, []byte(`{"action":"approve"}`))
	if err != nil {
		return err
	}
	ok := strings.HasPrefix(loc.String(), consentURL) && read.Status == http.StatusUnauthorized && approve.Status == http.StatusUnauthorized &&
		!strings.Contains(string(approve.Body), "code=")
	s.add(id, Verdict{ok, fmt.Sprintf("esperado=302 a consentimiento,401,401 observado=302,%d,%d", read.Status, approve.Status)})
	return nil
}

func (s *suite) refresh(ctx context.Context, id string) error {
	e, rt, err := s.refreshToken(ctx, id, nil)
	if err != nil {
		return err
	}
	ok, err := e.client.Token(ctx, s.rec, id, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}})
	if err != nil {
		return err
	}
	bad, err := e.client.Token(ctx, s.rec, id, url.Values{"grant_type": {"refresh-token"}, "refresh_token": {field(ok.Body, "refresh_token")}})
	if err != nil {
		return err
	}
	pass := Issued(ok).OK && field(ok.Body, "refresh_token") != "" && Denied(bad, "").OK
	s.add(id, Verdict{pass, fmt.Sprintf("esperado=200,rechazo(unsupported_grant_type) observado=%s,%s", observed(ok), observed(bad))})
	return nil
}

func (s *suite) refreshOtherClient(ctx context.Context, id string) error {
	_, rt, err := s.refreshToken(ctx, id, nil)
	if err != nil {
		return err
	}
	other, err := oauthdrv.Register(ctx, s.rec, id, s.admin)
	if err != nil {
		return err
	}
	resp, err := other.Token(ctx, s.rec, id, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}})
	if err != nil {
		return err
	}
	s.add(id, Denied(resp, "invalid_grant"))
	return nil
}

// refreshScope asks a refresh of an openid-only grant for more scopes; the
// new access token must not reach the email claims of UserInfo.
func (s *suite) refreshScope(ctx context.Context, id string) error {
	e, rt, err := s.refreshToken(ctx, id, url.Values{"scope": {"openid"}})
	if err != nil {
		return err
	}
	resp, err := e.client.Token(ctx, s.rec, id, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt},
		"scope": {"openid email profile phone"}})
	if err != nil {
		return err
	}
	if resp.Status != http.StatusOK {
		s.add(id, Verdict{Denied(resp, "").OK, "esperado=rechazo o alcance original observado=" + observed(resp)})
		return nil
	}
	info, err := s.userinfo(ctx, id, http.MethodGet, field(resp.Body, "access_token"))
	if err != nil {
		return err
	}
	var claims map[string]any
	json.Unmarshal(info.Body, &claims)
	_, email := claims["email"]
	s.add(id, Verdict{info.Status == http.StatusOK && !email, fmt.Sprintf("esperado=userinfo sin email observado=%s,userinfo=%d,email=%t", observed(resp), info.Status, email)})
	return nil
}

func (s *suite) refreshTampered(ctx context.Context, id string) error {
	e, rt, err := s.refreshToken(ctx, id, nil)
	if err != nil {
		return err
	}
	last := rt[len(rt)-1]
	swap := byte('A')
	if last == 'A' {
		swap = 'B'
	}
	resp, err := e.client.Token(ctx, s.rec, id, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt[:len(rt)-1] + string(swap)}})
	if err != nil {
		return err
	}
	v := Denied(resp, "invalid_grant")
	v.Detail += fmt.Sprintf(" longitud_refresh_token=%d", len(rt))
	s.add(id, v)
	return nil
}

func (s *suite) tokenInQuery(ctx context.Context, id string) error {
	access, _, err := s.accessToken(ctx, id, url.Values{"scope": {"openid"}})
	if err != nil {
		return err
	}
	resp, err := s.rec.Do(ctx, id, http.MethodGet, authURL+"/oauth/userinfo?access_token="+url.QueryEscape(access), nil, nil)
	if err != nil {
		return err
	}
	ok := resp.Status == http.StatusUnauthorized && field(resp.Body, "sub") == ""
	s.add(id, Verdict{ok, fmt.Sprintf("esperado=401 observado=status=%d,sub=%t", resp.Status, field(resp.Body, "sub") != "")})
	return nil
}

func (s *suite) userInfo(ctx context.Context, id string) error {
	access, idToken, err := s.accessToken(ctx, id, url.Values{"scope": {"openid email"}})
	if err != nil {
		return err
	}
	resp, err := s.userinfo(ctx, id, http.MethodGet, access)
	if err != nil {
		return err
	}
	var claims map[string]any
	isObject := json.Unmarshal(resp.Body, &claims) == nil
	sub, _ := claims["sub"].(string)
	email, _ := claims["email"].(string)
	ct := resp.Header.Get("Content-Type")
	idSub, _ := decode(idToken, 1)["sub"].(string)
	accessSub, _ := decode(access, 1)["sub"].(string)
	ok := resp.Status == http.StatusOK && isObject && strings.HasPrefix(ct, "application/json") && sub != "" &&
		sub == idSub && sub == accessSub && addrSpec(email)
	s.add(id, Verdict{ok, fmt.Sprintf("esperado=200 JSON application/json,sub=sub del id_token y del usuario,email addr-spec observado=status=%d,Content-Type=%q,sub_igual=%t,email=%q",
		resp.Status, ct, sub != "" && sub == idSub && sub == accessSub, email)})
	return nil
}

func (s *suite) userInfoPost(ctx context.Context, id string) error {
	access, _, err := s.accessToken(ctx, id, url.Values{"scope": {"openid"}})
	if err != nil {
		return err
	}
	resp, err := s.userinfo(ctx, id, http.MethodPost, access)
	if err != nil {
		return err
	}
	s.add(id, Verdict{resp.Status == http.StatusOK && field(resp.Body, "sub") != "", fmt.Sprintf("esperado=200 con sub observado=status=%d", resp.Status)})
	return nil
}

// userInfoNoToken: without a token and with an invalid one, UserInfo answers
// 401 with a single Bearer challenge whose attributes appear once and use the
// allowed characters.
func (s *suite) userInfoNoToken(ctx context.Context, id string) error {
	got := []string{}
	ok := true
	for _, h := range []http.Header{nil, {"Authorization": {"Bearer sello-token-invalido"}}} {
		resp, err := s.rec.Do(ctx, id, http.MethodGet, authURL+"/oauth/userinfo", h, nil)
		if err != nil {
			return err
		}
		www := resp.Header.Get("WWW-Authenticate")
		ok = ok && resp.Status == http.StatusUnauthorized && bearerChallenge(www)
		got = append(got, fmt.Sprintf("%d,WWW-Authenticate=%q", resp.Status, www))
	}
	s.add(id, Verdict{ok, "esperado=401,WWW-Authenticate=Bearer válido observado=" + strings.Join(got, ";")})
	return nil
}

// discovery reads both metadata documents and the JWKS they point to.
func (s *suite) discovery(ctx context.Context, id string) error {
	meta, bad, err := s.metadata(ctx, id)
	if err != nil {
		return err
	}
	for _, k := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri"} {
		if u, err := url.Parse(str(meta[k])); err != nil || !u.IsAbs() || u.Fragment != "" || strings.Contains(str(meta[k]), "#") {
			bad = append(bad, k)
		}
	}
	if !contains(meta["code_challenge_methods_supported"], "S256") {
		bad = append(bad, "code_challenge_methods_supported")
	}
	if list(meta["subject_types_supported"]) == 0 {
		bad = append(bad, "subject_types_supported")
	}
	if !contains(meta["id_token_signing_alg_values_supported"], "RS256") {
		bad = append(bad, "id_token_signing_alg_values_supported")
	}
	jwks, err := s.rec.Do(ctx, id, http.MethodGet, str(meta["jwks_uri"]), nil, nil)
	if err != nil {
		return err
	}
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	if jwks.Status != http.StatusOK || json.Unmarshal(jwks.Body, &set) != nil || len(set.Keys) == 0 {
		bad = append(bad, "jwks")
	}
	for _, k := range set.Keys {
		bare := str(k["kty"]) == "RSA" && str(k["n"]) != "" && str(k["e"]) != "" ||
			str(k["kty"]) == "EC" && str(k["x"]) != "" && str(k["y"]) != "" && str(k["crv"]) != ""
		if !bare || len(set.Keys) > 1 && str(k["kid"]) == "" {
			bad = append(bad, "jwk:"+str(k["kid"]))
		}
	}
	s.add(id, Verdict{len(bad) == 0, "esperado=metadatos y JWKS completos observado=fallan=" + orDash(strings.Join(bad, ","))})
	return nil
}

// dynamicOP checks what OIDC Core §15.2 asks from an OP with dynamic
// registration: the metadata, the response types and a registration.
func (s *suite) dynamicOP(ctx context.Context, id string) error {
	meta, bad, err := s.metadata(ctx, id)
	if err != nil {
		return err
	}
	for _, k := range []string{"registration_endpoint", "userinfo_endpoint"} {
		if str(meta[k]) == "" {
			bad = append(bad, k)
		}
	}
	for _, rt := range []string{"code", "id_token", "id_token token"} {
		if !contains(meta["response_types_supported"], rt) {
			bad = append(bad, "response_type:"+rt)
		}
	}
	if b, _ := meta["request_uri_parameter_supported"].(bool); !b {
		bad = append(bad, "request_uri_parameter_supported")
	}
	body, _ := json.Marshal(map[string]any{"redirect_uris": []string{oauthdrv.RedirectURI}, "client_name": "sello-dinamico"})
	reg, err := s.rec.Do(ctx, id, http.MethodPost, authURL+"/oauth/clients/register", http.Header{"Content-Type": {"application/json"}}, body)
	if err != nil {
		return err
	}
	if reg.Status != http.StatusCreated || field(reg.Body, "client_id") == "" {
		bad = append(bad, fmt.Sprintf("registro=%d", reg.Status))
	}
	s.add(id, Verdict{len(bad) == 0, "esperado=OP dinámico completo observado=fallan=" + orDash(strings.Join(bad, ","))})
	return nil
}

// promptNone: with prompt=none and no session in the request, the server
// must not show its interface and must answer the client with an error.
func (s *suite) promptNone(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	q := e.client.Query(oauthdrv.NewVerifier())
	q.Set("scope", "openid")
	q.Set("prompt", "none")
	resp, err := oauthdrv.Request(ctx, s.rec, id, q)
	if err != nil {
		return err
	}
	loc := resp.Header.Get("Location")
	got := ""
	if u, err := url.Parse(loc); err == nil {
		got = u.Query().Get("error")
	}
	ok := resp.Status == http.StatusFound && strings.HasPrefix(loc, oauthdrv.RedirectURI+"?") && promptErrors[got]
	s.add(id, Verdict{ok, fmt.Sprintf("esperado=302 al cliente con login_required|consent_required|interaction_required|account_selection_required observado=status=%d,Location=%s",
		resp.Status, orDash(strings.SplitN(loc, "?", 2)[0])+",error="+orDash(got))})
	return nil
}

// reauth sends extra and approves with the access token the user already
// had; a server that reauthenticates does not hand out a code for it.
func (s *suite) reauth(ctx context.Context, id string, extra url.Values, wait time.Duration) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	time.Sleep(wait)
	q := e.client.Query(oauthdrv.NewVerifier())
	for k, v := range extra {
		q[k] = v
	}
	resp, err := oauthdrv.Request(ctx, s.rec, id, q)
	if err != nil {
		return err
	}
	code := ""
	if toConsent(resp) {
		if c, err := s.approveCode(ctx, id, e.access, resp); err == nil {
			code = c
		}
	}
	s.add(id, Verdict{code == "", fmt.Sprintf("esperado=sin código con la sesión previa observado=status=%d,código=%t", resp.Status, code != "")})
	return nil
}

func (s *suite) promptLogin(ctx context.Context, id string) error {
	return s.reauth(ctx, id, url.Values{"scope": {"openid"}, "prompt": {"login"}}, 0)
}

func (s *suite) maxAgeZero(ctx context.Context, id string) error {
	return s.reauth(ctx, id, url.Values{"scope": {"openid"}, "max_age": {"1"}}, 2*time.Second)
}

func (s *suite) authTime(ctx context.Context, id string) error {
	_, idToken, err := s.accessToken(ctx, id, url.Values{"scope": {"openid"}, "max_age": {"3600"}})
	if err != nil {
		return err
	}
	at, ok := decode(idToken, 1)["auth_time"].(float64)
	s.add(id, Verdict{ok && at > 0, fmt.Sprintf("esperado=auth_time numérico observado=auth_time=%v", decode(idToken, 1)["auth_time"])})
	return nil
}

func (s *suite) oidcParams(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	q := e.client.Query(oauthdrv.NewVerifier())
	for k, v := range map[string]string{"scope": "openid", "display": "page", "ui_locales": "es", "claims_locales": "es", "acr_values": "urn:sello:acr"} {
		q.Set(k, v)
	}
	ok, got := s.authorize(ctx, id, e.access, q)
	s.add(id, Verdict{ok != nil, "esperado=302 a consentimiento y código observado=" + got})
	return nil
}

// requestObject sends request and request_uri, which /oauth/authorize does
// not read (authorize.go:91-101); OIDC Core §6 asks for their errors.
func (s *suite) requestObject(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	want := map[string][]string{"request": {"request_not_supported", "invalid_request_object"},
		"request_uri": {"request_uri_not_supported", "invalid_request_uri"}}
	values := map[string]string{"request": "eyJhbGciOiJub25lIn0.eyJzY29wZSI6Im9wZW5pZCJ9.", "request_uri": "http://idp.sello.test:59000/sello-request"}
	ok := true
	got := []string{}
	for _, p := range []string{"request", "request_uri"} {
		q := e.client.Query(oauthdrv.NewVerifier())
		q.Set("scope", "openid")
		q.Set(p, values[p])
		resp, err := oauthdrv.Request(ctx, s.rec, id, q)
		if err != nil {
			return err
		}
		errCode := ""
		if u, err := url.Parse(resp.Header.Get("Location")); err == nil && strings.HasPrefix(resp.Header.Get("Location"), oauthdrv.RedirectURI+"?") {
			errCode = u.Query().Get("error")
		}
		ok = ok && (errCode == want[p][0] || errCode == want[p][1])
		got = append(got, fmt.Sprintf("%s:status=%d,error=%s", p, resp.Status, orDash(errCode)))
	}
	s.add(id, Verdict{ok, "esperado=request_not_supported,request_uri_not_supported observado=" + strings.Join(got, ",")})
	return nil
}

// offlineAccess asks offline_access without prompt=consent; the server must
// ignore it, so the authorization the user sees does not carry it.
func (s *suite) offlineAccess(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	q := e.client.Query(oauthdrv.NewVerifier())
	q.Set("scope", "openid offline_access")
	resp, err := oauthdrv.Request(ctx, s.rec, id, q)
	if err != nil {
		return err
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if !toConsent(resp) || loc == nil {
		s.add(id, Verdict{false, fmt.Sprintf("esperado=302 a consentimiento sin offline_access observado=status=%d,Location=%s", resp.Status, orDash(resp.Header.Get("Location")))})
		return nil
	}
	read, err := s.rec.Do(ctx, id, http.MethodGet, authURL+"/oauth/authorizations/"+url.PathEscape(loc.Query().Get("authorization_id")),
		http.Header{"Authorization": {"Bearer " + e.access}}, nil)
	if err != nil {
		return err
	}
	scope := field(read.Body, "scope")
	ok := read.Status == http.StatusOK && !strings.Contains(" "+scope+" ", " offline_access ")
	s.add(id, Verdict{ok, fmt.Sprintf("esperado=autorización sin offline_access observado=status=%d,scope=%q", read.Status, scope)})
	return nil
}

// registerRedirect tries client registrations the clauses forbid and reads
// what a valid registration records.
func (s *suite) registerRedirect(ctx context.Context, id string) error {
	bad := map[string][]string{
		"sin-redirect":    nil,
		"relativa":        {"/callback"},
		"fragmento":       {"https://app.sello.test/callback#sello"},
		"http-no-local":   {"http://app.sello.test/callback"},
		"query-respuesta": {"https://app.sello.test/callback?code=sello"},
	}
	got := []string{}
	ok := true
	for _, name := range []string{"sin-redirect", "relativa", "fragmento", "http-no-local", "query-respuesta"} {
		resp, err := s.registerRaw(ctx, id, bad[name], "client_secret_basic")
		if err != nil {
			return err
		}
		ok = ok && resp.Status >= 400 && resp.Status < 500
		got = append(got, fmt.Sprintf("%s=%d", name, resp.Status))
	}
	valid, err := s.registerRaw(ctx, id, []string{oauthdrv.RedirectURI}, "client_secret_basic")
	if err != nil {
		return err
	}
	var c struct {
		ClientType   string   `json:"client_type"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	json.Unmarshal(valid.Body, &c)
	ok = ok && valid.Status == http.StatusCreated && c.ClientType != "" && len(c.RedirectURIs) == 1
	s.add(id, Verdict{ok, fmt.Sprintf("esperado=4xx en cada registro inválido,201 con client_type y redirect_uris observado=%s,valido=%d,client_type=%s",
		strings.Join(got, ","), valid.Status, orDash(c.ClientType))})
	return nil
}

func (s *suite) redirectQuery(ctx context.Context, id string) error {
	return s.otherRedirect(ctx, id, "https://app.sello.test/callback?sello=1", "https://app.sello.test/callback?sello=1", func(redirect string) bool {
		u, err := url.Parse(redirect)
		return err == nil && u.Query().Get("sello") == "1" && u.Query().Get("code") != "" && u.Fragment == ""
	})
}

func (s *suite) loopback(ctx context.Context, id string) error {
	return s.otherRedirect(ctx, id, "http://127.0.0.1/callback", "http://127.0.0.1:51234/callback", func(redirect string) bool {
		return strings.HasPrefix(redirect, "http://127.0.0.1:51234/callback?")
	})
}

// otherRedirect registers a client with registered, authorizes with used and
// judges the redirect to the client with check.
func (s *suite) otherRedirect(ctx context.Context, id, registered, used string, check func(string) bool) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	resp, err := s.registerRaw(ctx, id, []string{registered}, "client_secret_basic")
	if err != nil {
		return err
	}
	q := (&oauthdrv.Client{ID: field(resp.Body, "client_id")}).Query(oauthdrv.NewVerifier())
	q.Set("redirect_uri", used)
	auth, err := oauthdrv.Request(ctx, s.rec, id, q)
	if err != nil {
		return err
	}
	redirect := ""
	if toConsent(auth) {
		if redirect, err = oauthdrv.Approve(ctx, s.rec, id, e.access, auth); err != nil {
			return err
		}
	}
	s.add(id, Verdict{check(redirect), fmt.Sprintf("esperado=redirección a %s con code observado=status=%d,redirect=%s", used, auth.Status, orDash(redirect))})
	return nil
}

// publicClient registers a client without secret and redeems its code with
// client_id and PKCE only; without client_id the exchange is refused.
func (s *suite) publicClient(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	reg, err := s.registerRaw(ctx, id, []string{oauthdrv.RedirectURI}, "none")
	if err != nil {
		return err
	}
	c := &oauthdrv.Client{ID: field(reg.Body, "client_id")}
	g1, err := c.Authorize(ctx, s.rec, id, e.access)
	if err != nil {
		return err
	}
	g2, err := c.Authorize(ctx, s.rec, id, e.access)
	if err != nil {
		return err
	}
	noID, err := s.formToken(ctx, id, url.Values{"grant_type": {"authorization_code"}, "code": {g1.Code},
		"redirect_uri": {oauthdrv.RedirectURI}, "code_verifier": {g1.Verifier}})
	if err != nil {
		return err
	}
	withID, err := s.formToken(ctx, id, url.Values{"grant_type": {"authorization_code"}, "code": {g2.Code}, "client_id": {c.ID},
		"redirect_uri": {oauthdrv.RedirectURI}, "code_verifier": {g2.Verifier}})
	if err != nil {
		return err
	}
	ok := reg.Status == http.StatusCreated && field(reg.Body, "client_secret") == "" && field(reg.Body, "client_type") == "public" &&
		Denied(noID, "").OK && Issued(withID).OK
	s.add(id, Verdict{ok, fmt.Sprintf("esperado=201 sin client_secret y public,rechazo sin client_id,200 con client_id observado=%d,secreto=%t,client_type=%s,%s,%s",
		reg.Status, field(reg.Body, "client_secret") != "", orDash(field(reg.Body, "client_type")), observed(noID), observed(withID))})
	return nil
}

// onlyClientID: a confidential client that sends its client_id without its
// secret cannot redeem a code nor refresh.
func (s *suite) onlyClientID(ctx context.Context, id string) error {
	e, rt, err := s.refreshToken(ctx, id, nil)
	if err != nil {
		return err
	}
	g, err := e.client.Authorize(ctx, s.rec, id, e.access)
	if err != nil {
		return err
	}
	code, err := s.formToken(ctx, id, url.Values{"grant_type": {"authorization_code"}, "code": {g.Code}, "client_id": {e.client.ID},
		"redirect_uri": {oauthdrv.RedirectURI}, "code_verifier": {g.Verifier}})
	if err != nil {
		return err
	}
	ref, err := s.formToken(ctx, id, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {e.client.ID}})
	if err != nil {
		return err
	}
	ok := code.Status == http.StatusUnauthorized && Denied(code, "").OK && ref.Status == http.StatusUnauthorized && Denied(ref, "").OK
	s.add(id, Verdict{ok, fmt.Sprintf("esperado=401,401 observado=%s,%s", observed(code), observed(ref))})
	return nil
}

// secretInURI sends the client credentials of a client_secret_post client in
// the query of the token request instead of its body.
func (s *suite) secretInURI(ctx context.Context, id string) error {
	c, g, err := s.postClientGrant(ctx, id)
	if err != nil {
		return err
	}
	q := url.Values{"client_id": {c.ID}, "client_secret": {c.Secret}}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {g.Code}, "redirect_uri": {oauthdrv.RedirectURI}, "code_verifier": {g.Verifier}}
	resp, err := s.rec.Do(ctx, id, http.MethodPost, authURL+"/oauth/token?"+q.Encode(),
		http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(form.Encode()))
	if err != nil {
		return err
	}
	s.add(id, Denied(resp, "invalid_client"))
	return nil
}

func (s *suite) secretInBody(ctx context.Context, id string) error {
	c, g, err := s.postClientGrant(ctx, id)
	if err != nil {
		return err
	}
	resp, err := s.formToken(ctx, id, url.Values{"grant_type": {"authorization_code"}, "code": {g.Code}, "client_id": {c.ID},
		"client_secret": {c.Secret}, "redirect_uri": {oauthdrv.RedirectURI}, "code_verifier": {g.Verifier}})
	if err != nil {
		return err
	}
	s.add(id, Issued(resp))
	return nil
}

// entropy bounds the bits a code and a refresh token can carry from their
// length and alphabet; a bound under 128 cannot meet the clause. A bound
// above it does not prove the values are random.
func (s *suite) entropy(ctx context.Context, id string) error {
	e, g, err := s.grant(ctx, id)
	if err != nil {
		return err
	}
	resp, err := e.client.Exchange(ctx, s.rec, id, g)
	if err != nil {
		return err
	}
	rt, access := field(resp.Body, "refresh_token"), field(resp.Body, "access_token")
	codeBits, rtBits := bits(g.Code), bits(rt)
	ok := Issued(resp).OK && codeBits >= 128 && rtBits >= 128 && strings.Count(access, ".") == 2
	s.add(id, Verdict{ok, fmt.Sprintf("esperado=cota>=128 bits en código y refresh_token,access_token JWS observado=código=%.0f bits (%d car.),refresh_token=%.0f bits (%d car.),jws=%t",
		codeBits, len(g.Code), rtBits, len(rt), strings.Count(access, ".") == 2)})
	return nil
}

// notExposed follows a grant and looks for its tokens in every URL and
// cookie the server sent, and for the access token in the session rows.
func (s *suite) notExposed(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	verifier := oauthdrv.NewVerifier()
	auth, err := oauthdrv.Request(ctx, s.rec, id, e.client.Query(verifier))
	if err != nil {
		return err
	}
	redirect, err := oauthdrv.Approve(ctx, s.rec, id, e.access, auth)
	if err != nil {
		return err
	}
	u, _ := url.Parse(redirect)
	resp, err := e.client.Exchange(ctx, s.rec, id, oauthdrv.Grant{Code: u.Query().Get("code"), Verifier: verifier})
	if err != nil {
		return err
	}
	access, rt := field(resp.Body, "access_token"), field(resp.Body, "refresh_token")
	if !Issued(resp).OK {
		s.add(id, Verdict{false, "esperado=200 observado=" + observed(resp)})
		return nil
	}
	exposed := []string{}
	seen := strings.Join([]string{auth.Header.Get("Location"), redirect, strings.Join(auth.Header.Values("Set-Cookie"), " "),
		strings.Join(resp.Header.Values("Set-Cookie"), " ")}, " ")
	for name, t := range map[string]string{"access_token": access, "refresh_token": rt} {
		if strings.Contains(seen, t) {
			exposed = append(exposed, name+" en URL o cookie")
		}
	}
	n, err := rowsWith(ctx, access)
	if err != nil {
		return err
	}
	if n > 0 {
		exposed = append(exposed, fmt.Sprintf("access_token en %d filas", n))
	}
	s.add(id, Verdict{len(exposed) == 0, "esperado=tokens fuera de URLs, cookies y filas observado=" + orDash(strings.Join(exposed, ","))})
	return nil
}

func (s *suite) longValue(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	long := strings.Repeat("sello", 800) + "ä"
	q := e.client.Query(oauthdrv.NewVerifier())
	q.Set("state", long)
	resp, err := oauthdrv.Request(ctx, s.rec, id, q)
	if err != nil {
		return err
	}
	redirect := ""
	if toConsent(resp) {
		if redirect, err = oauthdrv.Approve(ctx, s.rec, id, e.access, resp); err != nil {
			return err
		}
	}
	got := ""
	if u, err := url.Parse(redirect); err == nil {
		got = u.Query().Get("state")
	}
	s.add(id, Verdict{got == long, fmt.Sprintf("esperado=state de %d bytes intacto observado=status=%d,state=%d bytes", len(long), resp.Status, len(got))})
	return nil
}

// scopeOmitted: without scope the server grants its default scope, which
// differs from the (empty) request, so the response must carry scope, its
// values delimited by single spaces.
func (s *suite) scopeOmitted(ctx context.Context, id string) error {
	e, g, err := s.grant(ctx, id)
	if err != nil {
		return err
	}
	resp, err := e.client.Exchange(ctx, s.rec, id, g)
	if err != nil {
		return err
	}
	scope := field(resp.Body, "scope")
	ok := Issued(resp).OK && scope != "" && strings.Join(strings.Fields(scope), " ") == scope
	s.add(id, Verdict{ok, fmt.Sprintf("esperado=200 con scope separado por un espacio observado=%s,scope=%q", observed(resp), scope)})
	return nil
}

func (s *suite) tokenErrorChars(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	resp, err := e.client.Exchange(ctx, s.rec, id, oauthdrv.Grant{Code: "sello-codigo-inexistente", Verifier: oauthdrv.NewVerifier()})
	if err != nil {
		return err
	}
	bad := []string{}
	for _, p := range []string{"error", "error_description"} {
		if !allowed(field(resp.Body, p), true) {
			bad = append(bad, p)
		}
	}
	if !allowed(field(resp.Body, "error_uri"), false) {
		bad = append(bad, "error_uri")
	}
	ok := resp.Status >= 400 && field(resp.Body, "error") != "" && len(bad) == 0
	s.add(id, Verdict{ok, fmt.Sprintf("esperado=error sin caracteres fuera del conjunto observado=%s,fuera=%s", observed(resp), orDash(strings.Join(bad, ",")))})
	return nil
}

func (s *suite) noPasswordGrant(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	resp, err := e.client.Token(ctx, s.rec, id, url.Values{"grant_type": {"password"},
		"username": {id + "+" + s.nonce + "@authcode.sello.test"}, "password": {"Authcode-password-1"}})
	if err != nil {
		return err
	}
	s.add(id, Denied(resp, "unsupported_grant_type"))
	return nil
}

// refreshLifetime reads not_after of the session behind an OAuth grant
// before and after a refresh (auth.sessions, sessions.go:82).
func (s *suite) refreshLifetime(ctx context.Context, id string) error {
	e, g, err := s.grant(ctx, id)
	if err != nil {
		return err
	}
	resp, err := e.client.Exchange(ctx, s.rec, id, g)
	if err != nil {
		return err
	}
	sid, _ := decode(field(resp.Body, "access_token"), 1)["session_id"].(string)
	before, err := notAfter(ctx, sid)
	if err != nil {
		return err
	}
	ref, err := e.client.Token(ctx, s.rec, id, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {field(resp.Body, "refresh_token")}})
	if err != nil {
		return err
	}
	after, err := notAfter(ctx, sid)
	if err != nil {
		return err
	}
	ok := Issued(ref).OK && before != nil && after != nil && !after.After(*before)
	s.add(id, Verdict{ok, fmt.Sprintf("esperado=not_after fijo y no extendido observado=%s,not_after_antes=%s,not_after_despues=%s",
		observed(ref), timeOrDash(before), timeOrDash(after))})
	return nil
}

// subStable: two grants of one user carry the same sub, another user gets
// another sub, and sub fits in 255 ASCII characters.
func (s *suite) subStable(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	subs := []string{}
	for _, c := range []*oauthdrv.Client{e.client, e.client} {
		_, idToken, err := s.exchangeFor(ctx, id, c, e.access, url.Values{"scope": {"openid"}})
		if err != nil {
			return err
		}
		sub, _ := decode(idToken, 1)["sub"].(string)
		subs = append(subs, sub)
	}
	e2, err := s.envFor(ctx, id, id+"-otro")
	if err != nil {
		return err
	}
	_, other, err := s.exchangeFor(ctx, id, e2.client, e2.access, url.Values{"scope": {"openid"}})
	if err != nil {
		return err
	}
	otherSub, _ := decode(other, 1)["sub"].(string)
	ok := subs[0] != "" && subs[0] == subs[1] && otherSub != "" && otherSub != subs[0] && len(subs[0]) <= 255 && ascii(subs[0])
	s.add(id, Verdict{ok, fmt.Sprintf("esperado=sub igual para el mismo usuario y distinto para otro observado=igual=%t,distinto=%t,longitud=%d",
		subs[0] == subs[1], otherSub != subs[0], len(subs[0]))})
	return nil
}

// idTokenSignature reads the JOSE header of an ID token and the JWKS key it
// names.
func (s *suite) idTokenSignature(ctx context.Context, id string) error {
	_, idToken, err := s.accessToken(ctx, id, url.Values{"scope": {"openid"}})
	if err != nil {
		return err
	}
	h := decode(idToken, 0)
	alg, kid := str(h["alg"]), str(h["kid"])
	jwks, err := s.rec.Do(ctx, id, http.MethodGet, authURL+"/.well-known/jwks.json", nil, nil)
	if err != nil {
		return err
	}
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	json.Unmarshal(jwks.Body, &set)
	var key map[string]any
	for _, k := range set.Keys {
		if str(k["kid"]) == kid {
			key = k
		}
	}
	signs := key != nil && (str(key["use"]) == "sig" || contains(key["key_ops"], "verify"))
	fits := key != nil && (str(key["kty"]) == "RSA" && (strings.HasPrefix(alg, "RS") || strings.HasPrefix(alg, "PS")) ||
		str(key["kty"]) == "EC" && strings.HasPrefix(alg, "ES") || str(key["kty"]) == "oct" && strings.HasPrefix(alg, "HS"))
	ok := alg == "RS256" && kid != "" && signs && fits
	s.add(id, Verdict{ok, fmt.Sprintf("esperado=alg=RS256,kid de una clave de firma del JWKS observado=alg=%s,kid=%s,clave=%t,firma=%t", orDash(alg), orDash(kid), key != nil, signs)})
	return nil
}

// refreshIDToken compares the ID token of a refresh, if any, with the one of
// the original authentication (OIDC Core §12.2).
func (s *suite) refreshIDToken(ctx context.Context, id string) error {
	e, g, err := s.grantWith(ctx, id, url.Values{"scope": {"openid"}, "nonce": {"sello-nonce-" + s.nonce}})
	if err != nil {
		return err
	}
	first, err := e.client.Exchange(ctx, s.rec, id, g)
	if err != nil {
		return err
	}
	ref, err := e.client.Token(ctx, s.rec, id, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {field(first.Body, "refresh_token")}})
	if err != nil {
		return err
	}
	if !Issued(ref).OK {
		s.add(id, Verdict{false, "esperado=200 observado=" + observed(ref)})
		return nil
	}
	second := field(ref.Body, "id_token")
	if second == "" {
		s.add(id, Verdict{true, "esperado=id_token del refresco igual en iss,sub,aud,auth_time,nonce observado=refresco sin id_token"})
		return nil
	}
	a, b := decode(field(first.Body, "id_token"), 1), decode(second, 1)
	diff := []string{}
	for _, k := range []string{"iss", "sub", "aud", "auth_time", "azp"} {
		if fmt.Sprint(a[k]) != fmt.Sprint(b[k]) {
			diff = append(diff, k)
		}
	}
	if _, ok := b["nonce"]; ok && fmt.Sprint(a["nonce"]) != fmt.Sprint(b["nonce"]) {
		diff = append(diff, "nonce")
	}
	ia, _ := a["iat"].(float64)
	ib, _ := b["iat"].(float64)
	if ib < ia {
		diff = append(diff, "iat")
	}
	s.add(id, Verdict{len(diff) == 0, "esperado=id_token del refresco igual en iss,sub,aud,auth_time,nonce observado=distintos=" + orDash(strings.Join(diff, ","))})
	return nil
}

// ---------- helpers ----------

// grantWith is grant with extra authorization parameters.
func (s *suite) grantWith(ctx context.Context, id string, extra url.Values) (env, oauthdrv.Grant, error) {
	e, err := s.env(ctx, id)
	if err != nil {
		return env{}, oauthdrv.Grant{}, err
	}
	g, err := e.client.AuthorizeWith(ctx, s.rec, id, e.access, extra)
	return e, g, err
}

// refreshToken is a grant with extra redeemed for its refresh token.
func (s *suite) refreshToken(ctx context.Context, id string, extra url.Values) (env, string, error) {
	e, g, err := s.grantWith(ctx, id, extra)
	if err != nil {
		return env{}, "", err
	}
	resp, err := e.client.Exchange(ctx, s.rec, id, g)
	if err != nil {
		return env{}, "", err
	}
	if rt := field(resp.Body, "refresh_token"); resp.Status == http.StatusOK && rt != "" {
		return e, rt, nil
	}
	return env{}, "", fmt.Errorf("POST /oauth/token: status %d: %s", resp.Status, resp.Body)
}

// accessToken is a grant with extra redeemed for its access and ID tokens.
func (s *suite) accessToken(ctx context.Context, id string, extra url.Values) (string, string, error) {
	e, err := s.env(ctx, id)
	if err != nil {
		return "", "", err
	}
	return s.exchangeFor(ctx, id, e.client, e.access, extra)
}

func (s *suite) exchangeFor(ctx context.Context, id string, c *oauthdrv.Client, user string, extra url.Values) (string, string, error) {
	g, err := c.AuthorizeWith(ctx, s.rec, id, user, extra)
	if err != nil {
		return "", "", err
	}
	resp, err := c.Exchange(ctx, s.rec, id, g)
	if err != nil {
		return "", "", err
	}
	if resp.Status != http.StatusOK || field(resp.Body, "access_token") == "" {
		return "", "", fmt.Errorf("POST /oauth/token: status %d: %s", resp.Status, resp.Body)
	}
	return field(resp.Body, "access_token"), field(resp.Body, "id_token"), nil
}

// authorize sends q and approves it; it returns the client redirect response
// when a code came back, and what was observed.
func (s *suite) authorize(ctx context.Context, id, access string, q url.Values) (*httprec.Response, string) {
	resp, err := oauthdrv.Request(ctx, s.rec, id, q)
	if err != nil {
		return nil, err.Error()
	}
	if !toConsent(resp) {
		return nil, fmt.Sprintf("status=%d,Location=%s", resp.Status, orDash(resp.Header.Get("Location")))
	}
	if _, err := s.approveCode(ctx, id, access, resp); err != nil {
		return nil, fmt.Sprintf("status=%d,aprobación=%s", resp.Status, err)
	}
	return resp, fmt.Sprintf("status=%d,código", resp.Status)
}

func (s *suite) approveCode(ctx context.Context, id, access string, resp *httprec.Response) (string, error) {
	redirect, err := oauthdrv.Approve(ctx, s.rec, id, access, resp)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(redirect)
	if err != nil || u.Query().Get("code") == "" {
		return "", fmt.Errorf("no code in redirect_url %q", redirect)
	}
	return u.Query().Get("code"), nil
}

func (s *suite) userinfo(ctx context.Context, id, method, access string) (*httprec.Response, error) {
	return s.rec.Do(ctx, id, method, authURL+"/oauth/userinfo", http.Header{"Authorization": {"Bearer " + access}}, nil)
}

// metadata reads /.well-known/openid-configuration and
// /.well-known/oauth-authorization-server; it returns the first and the
// documents that did not answer 200 with JSON.
func (s *suite) metadata(ctx context.Context, id string) (map[string]any, []string, error) {
	var first map[string]any
	bad := []string{}
	for _, p := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
		resp, err := s.rec.Do(ctx, id, http.MethodGet, authURL+p, nil, nil)
		if err != nil {
			return nil, nil, err
		}
		var m map[string]any
		if resp.Status != http.StatusOK || json.Unmarshal(resp.Body, &m) != nil {
			bad = append(bad, p)
		}
		if first == nil {
			first = m
		}
	}
	if first == nil {
		first = map[string]any{}
	}
	return first, bad, nil
}

// registerRaw posts a client to /admin/oauth/clients and returns the answer.
func (s *suite) registerRaw(ctx context.Context, id string, redirects []string, method string) (*httprec.Response, error) {
	v := map[string]any{"client_name": "sello", "token_endpoint_auth_method": method}
	if redirects != nil {
		v["redirect_uris"] = redirects
	}
	body, _ := json.Marshal(v)
	return s.rec.Do(ctx, id, http.MethodPost, authURL+"/admin/oauth/clients",
		http.Header{"Content-Type": {"application/json"}, "Authorization": {"Bearer " + s.admin}}, body)
}

// postClientGrant registers a client_secret_post client and gets it a code.
func (s *suite) postClientGrant(ctx context.Context, id string) (*oauthdrv.Client, oauthdrv.Grant, error) {
	e, err := s.env(ctx, id)
	if err != nil {
		return nil, oauthdrv.Grant{}, err
	}
	reg, err := s.registerRaw(ctx, id, []string{oauthdrv.RedirectURI}, "client_secret_post")
	if err != nil {
		return nil, oauthdrv.Grant{}, err
	}
	c := &oauthdrv.Client{ID: field(reg.Body, "client_id"), Secret: field(reg.Body, "client_secret")}
	if reg.Status != http.StatusCreated || c.Secret == "" {
		return nil, oauthdrv.Grant{}, fmt.Errorf("POST /admin/oauth/clients: status %d: %s", reg.Status, reg.Body)
	}
	g, err := c.Authorize(ctx, s.rec, id, e.access)
	return c, g, err
}

// formToken posts form to /oauth/token without client authentication header.
func (s *suite) formToken(ctx context.Context, id string, form url.Values) (*httprec.Response, error) {
	return s.rec.Do(ctx, id, http.MethodPost, authURL+"/oauth/token",
		http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(form.Encode()))
}

// toConsent: resp is the 302 of /oauth/authorize to the consent page.
func toConsent(resp *httprec.Response) bool {
	return resp.Status == http.StatusFound && strings.HasPrefix(resp.Header.Get("Location"), consentURL) &&
		strings.Contains(resp.Header.Get("Location"), "authorization_id=")
}

// repeatedQuery lists the query parameters of raw that appear more than once.
func repeatedQuery(raw string) []string {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	out := []string{}
	for k, v := range u.Query() {
		if len(v) > 1 {
			out = append(out, k)
		}
	}
	return out
}

// repeatedKeys lists the top-level members of a JSON object that appear
// more than once.
func repeatedKeys(body []byte) []string {
	dec := json.NewDecoder(bytes.NewReader(body))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil
	}
	seen := map[string]bool{}
	out := []string{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return out
		}
		k, _ := t.(string)
		if seen[k] {
			out = append(out, k)
		}
		seen[k] = true
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			return out
		}
	}
	return out
}

// bearerChallenge: www is one Bearer challenge whose realm, scope, error,
// error_description and error_uri appear at most once with allowed bytes
// (OAuth 2.1 §5.3.1).
func bearerChallenge(www string) bool {
	if !strings.HasPrefix(www, "Bearer") || strings.Count(www, "Bearer") != 1 {
		return false
	}
	count := map[string]int{}
	for _, part := range strings.Split(strings.TrimSpace(strings.TrimPrefix(www, "Bearer")), ",") {
		k, v, found := strings.Cut(strings.TrimSpace(part), "=")
		if !found {
			continue
		}
		v = strings.Trim(v, `"`)
		count[k]++
		switch k {
		case "scope":
			if !allowed(v, true) {
				return false
			}
		case "error", "error_description":
			if !allowed(v, true) {
				return false
			}
		case "error_uri":
			if !allowed(v, false) {
				return false
			}
		}
	}
	for _, k := range []string{"realm", "scope", "error", "error_description", "error_uri"} {
		if count[k] > 1 {
			return false
		}
	}
	return true
}

// decode is segment i (0 header, 1 payload) of a compact JWS as JSON.
func decode(token string, i int) map[string]any {
	parts := strings.Split(token, ".")
	m := map[string]any{}
	if len(parts) != 3 {
		return m
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[i])
	if err == nil {
		json.Unmarshal(raw, &m)
	}
	return m
}

// bits is len(v) times log2 of the smallest usual alphabet that holds v:
// hex, lowercase alphanumeric, alphanumeric or base64url.
func bits(v string) float64 {
	sizes := []struct {
		n   float64
		set string
	}{
		{16, "0123456789abcdef"},
		{36, "0123456789abcdefghijklmnopqrstuvwxyz"},
		{62, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"},
	}
	for _, a := range sizes {
		if strings.Trim(v, a.set) == "" {
			return float64(len(v)) * math.Log2(a.n)
		}
	}
	return float64(len(v)) * 6
}

// addrSpec is a minimal RFC 5322 addr-spec check: one @ with a non-empty
// local part and a dotted domain, and no spaces.
func addrSpec(s string) bool {
	local, domain, ok := strings.Cut(s, "@")
	return ok && local != "" && strings.Contains(domain, ".") && !strings.ContainsAny(s, " \t<>") && !strings.Contains(domain, "@")
}

func ascii(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7e || s[i] < 0x20 {
			return false
		}
	}
	return true
}

// rowsWith counts rows of auth.sessions and auth.refresh_tokens whose text
// contains token.
func rowsWith(ctx context.Context, token string) (int, error) {
	conn, err := pgx.Connect(ctx, stack.DBURL)
	if err != nil {
		return 0, fmt.Errorf("postgres: %w", err)
	}
	defer conn.Close(ctx)
	var n int
	err = conn.QueryRow(ctx, `select (select count(*) from auth.sessions s where strpos(s::text, $1) > 0) +
		(select count(*) from auth.refresh_tokens r where strpos(r::text, $1) > 0)`, token).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("postgres auth.sessions: %w", err)
	}
	return n, nil
}

func notAfter(ctx context.Context, sessionID string) (*time.Time, error) {
	conn, err := pgx.Connect(ctx, stack.DBURL)
	if err != nil {
		return nil, fmt.Errorf("postgres: %w", err)
	}
	defer conn.Close(ctx)
	var t *time.Time
	if err := conn.QueryRow(ctx, `select not_after from auth.sessions where id = $1`, sessionID).Scan(&t); err != nil {
		return nil, fmt.Errorf("postgres auth.sessions %s: %w", sessionID, err)
	}
	return t, nil
}

func timeOrDash(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func list(v any) int {
	l, _ := v.([]any)
	return len(l)
}

func contains(v any, want string) bool {
	l, _ := v.([]any)
	for _, x := range l {
		if x == want {
			return true
		}
	}
	return false
}

// userCredential: the password of a user who approves authorizations must not
// be kept in auth.users as itself; encrypted_password must be a one-way hash
// in modular crypt format ($<id>$...).
func (s *suite) userCredential(ctx context.Context, id string) error {
	if _, err := s.env(ctx, id); err != nil {
		return err
	}
	conn, err := pgx.Connect(ctx, stack.DBURL)
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	defer conn.Close(ctx)
	var stored string
	if err := conn.QueryRow(ctx, `select coalesce(encrypted_password, '') from auth.users where email = $1`,
		s.address(id)).Scan(&stored); err != nil {
		return fmt.Errorf("postgres auth.users: %w", err)
	}
	prefix, _, _ := strings.Cut(strings.TrimPrefix(stored, "$"), "$")
	ok := strings.HasPrefix(stored, "$") && prefix != "" && !strings.Contains(stored, userPassword)
	s.add(id, Verdict{ok, fmt.Sprintf("esperado=hash de un solo sentido observado=esquema=%s,longitud=%d", orDash(prefix), len(stored))})
	return nil
}

// refreshReduced refreshes an "openid email" grant asking only for openid.
// If the new access token no longer reaches the email claim of UserInfo, its
// scope was reduced and the token response must carry scope.
func (s *suite) refreshReduced(ctx context.Context, id string) error {
	e, rt, err := s.refreshToken(ctx, id, url.Values{"scope": {"openid email"}})
	if err != nil {
		return err
	}
	resp, err := e.client.Token(ctx, s.rec, id, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt},
		"scope": {"openid"}})
	if err != nil {
		return err
	}
	if resp.Status != http.StatusOK {
		s.rep.Add(report.NotApp, id, Clauses[id], "sin token de alcance reducido observado="+observed(resp))
		return nil
	}
	info, err := s.userinfo(ctx, id, http.MethodGet, field(resp.Body, "access_token"))
	if err != nil {
		return err
	}
	var claims map[string]any
	json.Unmarshal(info.Body, &claims)
	_, email := claims["email"]
	scope := field(resp.Body, "scope")
	s.add(id, Verdict{info.Status == http.StatusOK && (email || scope != ""),
		fmt.Sprintf("esperado=scope en la respuesta si el alcance se redujo observado=userinfo=%d,email=%t,scope=%s", info.Status, email, orDash(scope))})
	return nil
}
