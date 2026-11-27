// Package oauthdrv is the client of the supabase/auth OAuth 2.1 server: client
// registration, authorization with PKCE S256, consent and code exchange.
//
// Line references point to internal/api/oauthserver of supabase/auth v2.199.0
// (commit 0725a1d9); v2.193.0 and v2.193.1 have the same bodies and fields.
package oauthdrv

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"github.com/CesarManzoCode/sello/internal/httprec"
)

const authURL = "http://auth.sello.test:9999"

// RedirectURI is the redirect URI of the registered client. It is never
// followed; plain http is accepted only for localhost (service.go
// validateRedirectURI).
const RedirectURI = "http://localhost/callback"

// Client is a confidential client authenticated with client_secret_basic.
type Client struct {
	ID, Secret string
}

// Grant is an authorization code and the PKCE verifier of its request.
type Grant struct {
	Code, Verifier string
}

// Register creates a client with POST /admin/oauth/clients (201,
// handlers.go AdminOAuthServerClientRegister); admin is a service_role JWT.
func Register(ctx context.Context, rec *httprec.Recorder, recClient, admin string) (*Client, error) {
	body, _ := json.Marshal(map[string]any{"redirect_uris": []string{RedirectURI}, "client_name": "sello",
		"token_endpoint_auth_method": "client_secret_basic"})
	h := http.Header{"Content-Type": {"application/json"}, "Authorization": {"Bearer " + admin}}
	resp, err := rec.Do(ctx, recClient, http.MethodPost, authURL+"/admin/oauth/clients", h, body)
	if err != nil {
		return nil, err
	}
	var c struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	if resp.Status != http.StatusCreated || json.Unmarshal(resp.Body, &c) != nil || c.ClientSecret == "" {
		return nil, fmt.Errorf("POST /admin/oauth/clients: status %d: %s", resp.Status, resp.Body)
	}
	return &Client{ID: c.ClientID, Secret: c.ClientSecret}, nil
}

// Authorize asks GET /oauth/authorize for a code with a fresh S256 verifier
// and approves it with Approve. The code is read from redirect_url.
func (c *Client) Authorize(ctx context.Context, rec *httprec.Recorder, recClient, access string) (Grant, error) {
	return c.AuthorizeWith(ctx, rec, recClient, access, nil)
}

// AuthorizeWith is Authorize with extra query parameters, such as scope and
// nonce (authorize.go:91-101).
func (c *Client) AuthorizeWith(ctx context.Context, rec *httprec.Recorder, recClient, access string, extra url.Values) (Grant, error) {
	verifier := NewVerifier()
	q := c.Query(verifier)
	for k, v := range extra {
		q[k] = v
	}
	resp, err := Request(ctx, rec, recClient, q)
	if err != nil {
		return Grant{}, err
	}
	redirect, err := Approve(ctx, rec, recClient, access, resp)
	if err != nil {
		return Grant{}, err
	}
	u, err := url.Parse(redirect)
	if err != nil || u.Query().Get("code") == "" {
		return Grant{}, fmt.Errorf("no code in redirect_url %q", redirect)
	}
	return Grant{Code: u.Query().Get("code"), Verifier: verifier}, nil
}

// NewVerifier is a fresh PKCE code verifier of 43 characters.
func NewVerifier() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Query is the query of GET /oauth/authorize for c with the S256 challenge
// of verifier.
func (c *Client) Query(verifier string) url.Values {
	return url.Values{"client_id": {c.ID}, "redirect_uri": {RedirectURI}, "response_type": {"code"},
		"code_challenge": {Challenge(verifier)}, "code_challenge_method": {"S256"}}
}

// Request sends GET /oauth/authorize with q without following the redirect.
func Request(ctx context.Context, rec *httprec.Recorder, recClient string, q url.Values) (*httprec.Response, error) {
	return rec.Do(ctx, recClient, http.MethodGet, authURL+"/oauth/authorize?"+q.Encode(), nil, nil)
}

// Approve takes authorization_id from resp, the redirect of GET
// /oauth/authorize to the consent page, claims the authorization for the user
// of access with GET /oauth/authorizations/{id} and approves it with POST
// .../consent unless it was auto-approved (authorize.go
// OAuthServerGetAuthorization). It returns the redirect_url for the client.
func Approve(ctx context.Context, rec *httprec.Recorder, recClient, access string, resp *httprec.Response) (string, error) {
	loc, err := url.Parse(resp.Header.Get("Location"))
	if resp.Status != http.StatusFound || err != nil || loc.Query().Get("authorization_id") == "" {
		return "", fmt.Errorf("GET /oauth/authorize: status %d, Location %q", resp.Status, resp.Header.Get("Location"))
	}
	path := authURL + "/oauth/authorizations/" + url.PathEscape(loc.Query().Get("authorization_id"))
	h := http.Header{"Authorization": {"Bearer " + access}}
	resp, err = rec.Do(ctx, recClient, http.MethodGet, path, h, nil)
	if err != nil {
		return "", err
	}
	var out struct {
		RedirectURL string `json:"redirect_url"`
	}
	if resp.Status != http.StatusOK || json.Unmarshal(resp.Body, &out) != nil {
		return "", fmt.Errorf("GET /oauth/authorizations: status %d: %s", resp.Status, resp.Body)
	}
	if out.RedirectURL == "" {
		h.Set("Content-Type", "application/json")
		resp, err = rec.Do(ctx, recClient, http.MethodPost, path+"/consent", h, []byte(`{"action":"approve"}`))
		if err != nil {
			return "", err
		}
		if resp.Status != http.StatusOK || json.Unmarshal(resp.Body, &out) != nil {
			return "", fmt.Errorf("POST /oauth/authorizations/consent: status %d: %s", resp.Status, resp.Body)
		}
	}
	return out.RedirectURL, nil
}

// Exchange redeems g with POST /oauth/token (grant_type=authorization_code).
// The caller judges the response.
func (c *Client) Exchange(ctx context.Context, rec *httprec.Recorder, recClient string, g Grant) (*httprec.Response, error) {
	return c.Token(ctx, rec, recClient, url.Values{"grant_type": {"authorization_code"}, "code": {g.Code},
		"redirect_uri": {RedirectURI}, "code_verifier": {g.Verifier}})
}

// Token sends form to POST /oauth/token as a form body authenticated with
// client_secret_basic (handlers.go OAuthToken).
func (c *Client) Token(ctx context.Context, rec *httprec.Recorder, recClient string, form url.Values) (*httprec.Response, error) {
	h := http.Header{"Content-Type": {"application/x-www-form-urlencoded"},
		"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(c.ID+":"+c.Secret))}}
	return rec.Do(ctx, recClient, http.MethodPost, authURL+"/oauth/token", h, []byte(form.Encode()))
}

// Challenge is the S256 code challenge of verifier (RFC 7636 §4.2).
func Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
