// Package authcode is the C4 suite: the authorization code grant of the
// supabase/auth OAuth 2.1 server, one case per applicable clause of RFC 6749
// §4.1 and OAuth 2.1 on /oauth/authorize and /oauth/token.
//
// Line references point to supabase/auth v2.199.0 (commit 0725a1d9).
package authcode

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/CesarManzoCode/sello/internal/httprec"
	"github.com/CesarManzoCode/sello/internal/oauthdrv"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/stack"
	"github.com/CesarManzoCode/sello/internal/trace"
)

const authURL = "http://auth.sello.test:9999"

// maxCodeLifetime is the maximum code lifetime RFC 6749 §4.1.2 recommends.
const maxCodeLifetime = 10 * time.Minute

// Case ids of the suite.
const (
	ValidExchange      = "authcode.canje-valido"
	BadGrantType       = "authcode.grant-type-invalido"
	SingleUse          = "authcode.codigo-un-solo-uso"
	Expired            = "authcode.expiracion"
	RedirectMismatch   = "authcode.redirect-uri-distinta"
	RedirectMissing    = "authcode.redirect-uri-ausente"
	OtherClient        = "authcode.codigo-de-otro-cliente"
	InvalidCode        = "authcode.codigo-invalido"
	BadClientAuth      = "authcode.cliente-sin-autenticar"
	StateReturned      = "authcode.state-devuelto"
	UnknownRespType    = "authcode.response-type-desconocido"
	MissingRespType    = "authcode.response-type-ausente"
	ErrorChars         = "authcode.error-caracteres"
	UnregisteredRedir  = "authcode.redirect-uri-no-registrada"
	InvalidClientID    = "authcode.client-id-invalido"
	NoChallenge        = "authcode.sin-code-challenge"
	ChallengeNotLeaked = "authcode.code-challenge-no-expuesto"

	TokenResponse      = "authcode.respuesta-token"
	NoOpenID           = "authcode.sin-openid"
	IgnoredParams      = "authcode.parametros-ignorados"
	NoRepeat           = "authcode.parametros-sin-repetir"
	PostAuthorize      = "authcode.autorizacion-post"
	NoCORSAuthorize    = "authcode.sin-cors-autorizacion"
	CORSToken          = "authcode.cors-token"
	No307              = "authcode.redireccion-sin-307"
	ConsentRequired    = "authcode.consentimiento-requerido"
	Refresh            = "authcode.refresco"
	RefreshOtherClient = "authcode.refresco-otro-cliente"
	RefreshScope       = "authcode.refresco-alcance"
	RefreshTampered    = "authcode.refresco-alterado"
	RefreshIDToken     = "authcode.refresco-id-token"
	RefreshLifetime    = "authcode.vida-refresh"
	TokenInQuery       = "authcode.token-en-query"
	UserInfo           = "authcode.userinfo"
	UserInfoPost       = "authcode.userinfo-post"
	UserInfoNoToken    = "authcode.userinfo-sin-token"
	Discovery          = "authcode.discovery"
	DynamicOP          = "authcode.op-dinamico"
	PromptNone         = "authcode.prompt-none"
	PromptLogin        = "authcode.prompt-login"
	MaxAgeZero         = "authcode.max-age-vencido"
	AuthTime           = "authcode.auth-time"
	OIDCParams         = "authcode.parametros-oidc"
	RequestObject      = "authcode.request-no-soportado"
	OfflineAccess      = "authcode.offline-access"
	RegisterRedirect   = "authcode.registro-redirect"
	RedirectQuery      = "authcode.redirect-con-query"
	Loopback           = "authcode.loopback-puerto"
	PublicClient       = "authcode.cliente-publico"
	OnlyClientID       = "authcode.solo-client-id"
	SecretInURI        = "authcode.secreto-en-uri"
	SecretInBody       = "authcode.secreto-en-cuerpo"
	Entropy            = "authcode.entropia"
	NotExposed         = "authcode.tokens-sin-exponer"
	LongValue          = "authcode.valor-largo"
	ScopeOmitted       = "authcode.alcance-omitido"
	TokenErrorChars    = "authcode.error-token-caracteres"
	NoPasswordGrant    = "authcode.sin-password-grant"
	SubStable          = "authcode.sub-estable"
	IDTokenSignature   = "authcode.id-token-firma"
	UserCredential     = "authcode.credencial-usuario-protegida"
	RefreshReduced     = "authcode.refresco-alcance-reducido"
)

// Order is the order of the cases in the report.
var Order = []string{ValidExchange, BadGrantType, SingleUse, Expired, RedirectMismatch, RedirectMissing,
	OtherClient, InvalidCode, BadClientAuth, StateReturned, UnknownRespType, MissingRespType, ErrorChars,
	UnregisteredRedir, InvalidClientID, NoChallenge, ChallengeNotLeaked,
	TokenResponse, NoOpenID, IgnoredParams, NoRepeat, PostAuthorize, NoCORSAuthorize, CORSToken, No307,
	ConsentRequired, Refresh, RefreshOtherClient, RefreshScope, RefreshTampered, RefreshIDToken, RefreshLifetime,
	TokenInQuery, UserInfo, UserInfoPost, UserInfoNoToken, Discovery, DynamicOP, PromptNone, PromptLogin, MaxAgeZero,
	AuthTime, OIDCParams, RequestObject, OfflineAccess, RegisterRedirect, RedirectQuery, Loopback, PublicClient,
	OnlyClientID, SecretInURI, SecretInBody, Entropy, NotExposed, LongValue, ScopeOmitted, TokenErrorChars,
	NoPasswordGrant, SubStable, IDTokenSignature, UserCredential, RefreshReduced}

// Clauses are the clause ids each case cites.
var Clauses = map[string][]string{
	ValidExchange: {"oauth21:4.1.1:3", "rfc7636:4.6:1", "rfc9700:2.1.1:4", "rfc6749:2.3.1:1", "rfc6749:3.3:2",
		"oauth21:1.4.1:2", "rfc6749:3.1:5", "oauth21:3.1:4"},
	BadGrantType: {"rfc6749:4.1.3:1"},
	SingleUse: {"rfc6749:4.1.2:3", "rfc6749:10.5:2", "oauth21:4.1.3:2", "oauth21:4.1.3:3", "rfc9700:4.2.4:1",
		"oauth21:3.2.2:2", "oidc-core:3.1.3.2:1"},
	Expired:          {"rfc6749:4.1.2:1", "rfc6749:10.5:2", "oauth21:4.1.2:1"},
	RedirectMismatch: {"rfc6749:4.1.3:2", "rfc6749:4.1.3:4", "oauth21:10.2:1", "rfc6749:10.6:1", "oidc-core:3.1.3.2:1"},
	RedirectMissing:  {"rfc6749:4.1.3:2", "rfc6749:4.1.3:4", "oauth21:10.2:1"},
	OtherClient:      {"rfc6749:4.1.3:4", "rfc6749:10.5:3", "oauth21:4.1.3:4", "oauth21:3.2.2:2", "oidc-core:3.1.3.2:1"},
	InvalidCode:      {"rfc6749:4.1.3:4", "oauth21:4.1.3:4", "oidc-core:3.1.3.2:1"},
	BadClientAuth:    {"rfc6749:4.1.3:3", "rfc6749:5.2:1", "oauth21:3.2.4:1", "rfc6749:10.2:1", "oauth21:3.2.2:2"},
	StateReturned:    {"rfc6749:4.1.2.1:4", "rfc6749:B:1", "oauth21:B:1"},
	UnknownRespType: {"rfc6749:4.1.1:1", "oauth21:4.1.1:1", "rfc6749:3.1.1:1", "rfc6749:3.1.1:2",
		"oidc-core:3.1.2.2:1", "oidc-core:3.1.2.2:2", "oidc-core:3.1.2.2:7"},
	MissingRespType: {"oauth21:4.1.1:1", "rfc6749:3.1.1:2", "oidc-core:3.1.2.2:3", "oidc-core:3.1.2.2:7"},
	ErrorChars:      {"rfc6749:4.1.2.1:2", "rfc6749:4.1.2.1:3", "rfc6749:4.1.2.1:4", "oauth21:4.1.2.1:5", "oauth21:4.1.2.1:6", "oauth21:4.1.2.1:7"},
	UnregisteredRedir: {"rfc6749:4.1.2.1:1", "oauth21:4.1.1:5", "oauth21:4.1.2.1:1", "oauth21:4.1.2.1:2",
		"rfc6749:3.1.2.3:2", "rfc6749:3.1.2.4:1", "rfc6749:10.6:3", "oauth21:2.3.5:1", "oauth21:7.13.2:1",
		"oauth21:7.13.2:2", "rfc9700:4.11.2:1", "rfc9700:4.11.2:2", "oidc-core:3.1.2.1:3", "oidc-core:3.1.2.6:1"},
	InvalidClientID: {"rfc6749:4.1.2.1:1", "oauth21:4.1.2.1:1", "oauth21:4.1.2.1:2", "oidc-core:3.1.2.2:2",
		"oauth21:7.13.2:1", "oauth21:7.13.2:2", "rfc9700:4.11.2:1", "rfc9700:4.11.2:2"},
	NoChallenge: {"rfc7636:4.4.1:1", "oauth21:4.1.1:4", "oauth21:4.1.2.1:3", "oauth21:7.5.1.1:1", "rfc9700:2.1.1:6",
		"rfc9700:4.8.2:1", "rfc9700:4.8.2:3", "oidc-core:3.1.2.2:3"},
	ChallengeNotLeaked: {"rfc7636:4.4:2", "oauth21:4.1.2:4"},

	TokenResponse: {"rfc6749:5.1:1", "oauth21:3.2.3:3", "oidc-core:3.1.3.3:1", "oidc-core:3.1.3.3:2", "oidc-core:3.1.3.3:3"},
	NoOpenID:      {"oidc-core:3.1.2.1:2"},
	IgnoredParams: {"rfc6749:3.1:6", "rfc6749:3.1:7", "rfc6749:3.2:5", "rfc6749:3.2:6", "oauth21:3.1:5", "oauth21:3.1:7",
		"oauth21:3.2:3", "oauth21:3.2:4"},
	NoRepeat:        {"rfc6749:3.1:8", "rfc6749:3.2:7", "oauth21:3.1:6", "oauth21:3.2:5"},
	PostAuthorize:   {"oidc-core:3.1.2.1:1"},
	NoCORSAuthorize: {"oauth21:3.1:9", "rfc9700:2.6:4"},
	CORSToken:       {"oauth21:3.2:6", "oauth21:3.2:7", "oauth21:9.3.4:1"},
	No307:           {"oauth21:7.5.4:1", "oauth21:3.1:8", "rfc9700:4.12:1", "rfc9700:2.1:5", "oidc-core:16.22:1"},
	ConsentRequired: {"rfc6749:3.1:1", "oauth21:3.1:1", "rfc6749:10.12:3", "oidc-core:3.1.2.4:1", "oauth21:7.13.2:3",
		"rfc9700:4.11.2:3", "oidc-core:11:2"},
	Refresh: {"rfc6749:6:1", "rfc6749:6:4"},
	RefreshOtherClient: {"rfc6749:6:4", "rfc6749:10.4:2", "rfc6749:10.4:4", "oauth21:4.3:2", "oauth21:4.3:3",
		"oauth21:4.3.1:3", "oidc-core:12.1:2"},
	RefreshScope: {"rfc6749:6:2", "rfc6749:6:6", "oauth21:4.3.1:1", "oauth21:4.3.3:1", "oauth21:3.2.3:2",
		"rfc9700:4.14.2:2", "oauth21:7.1.4:2"},
	RefreshTampered: {"oauth21:4.3.1:6", "rfc9700:4.14.2:4", "rfc6749:10.4:5", "oauth21:4.3:4"},
	RefreshIDToken: {"oidc-core:12.2:1", "oidc-core:12.2:2", "oidc-core:12.2:3", "oidc-core:12.2:4", "oidc-core:12.2:5",
		"oidc-core:12.2:6", "oidc-core:12.2:7"},
	RefreshLifetime: {"oauth21:9.3.2:1", "oauth21:9.3.2:2", "oauth21:2.4:4"},
	TokenInQuery:    {"oauth21:5.1:2"},
	UserInfo: {"oidc-core:5.3:3", "oidc-core:5.3.2:1", "oidc-core:5.3.2:2", "oidc-core:5.3.2:4", "oidc-core:5.3.2:5",
		"oidc-core:5.3.2:6", "oidc-core:15.2:5", "oidc-core:5.6:1", "oidc-core:3.1.2.2:5", "oidc-core:5.1:3",
		"oauth21:5.1.1:1"},
	UserInfoPost: {"oidc-core:5.3:2"},
	UserInfoNoToken: {"oauth21:5.3.1:1", "oauth21:5.3.1:2", "oauth21:5.3.1:3", "oauth21:5.3.1:4", "oauth21:5.3.1:5",
		"oauth21:5.3.1:6", "oauth21:5.3.1:7", "oauth21:5.3.1:8", "rfc6749:7:1", "oauth21:5:1", "oauth21:5.2:1"},
	Discovery: {"oauth21:7.10:4", "rfc9700:2.1.1:7", "rfc9700:4.7.1:4", "oidc-core:8:1", "rfc6749:3.1:3", "rfc6749:3.2:2",
		"oauth21:3.1:2", "oauth21:3.1:3", "oauth21:3.2:1", "oidc-core:15.1:1", "oidc-core:15.1:3", "oidc-core:15.2:3",
		"oidc-core:15.2:6"},
	DynamicOP: {"oidc-core:15.2:1", "oidc-core:15.2:2", "oidc-core:15.2:4", "oidc-core:15.2:7"},
	PromptNone: {"oidc-core:3.1.2.1:5", "oidc-core:3.1.2.1:6", "oidc-core:3.1.2.1:7", "oidc-core:3.1.2.1:8",
		"oidc-core:3.1.2.3:3", "oidc-core:3.1.2.3:4", "oidc-core:15.1:4"},
	PromptLogin:   {"oidc-core:3.1.2.3:1", "oidc-core:3.1.2.3:2"},
	MaxAgeZero:    {"oidc-core:3.1.2.1:9", "oidc-core:15.1:8"},
	AuthTime:      {"oidc-core:3.1.2.1:10", "oidc-core:15.1:7"},
	OIDCParams:    {"oidc-core:15.1:5", "oidc-core:15.1:6", "oidc-core:15.1:9"},
	RequestObject: {"oidc-core:6.1:1", "oidc-core:6.2:1"},
	OfflineAccess: {"oidc-core:11:3", "oidc-core:11:4", "oidc-core:11:5"},
	RegisterRedirect: {"rfc6749:3.1.2:1", "rfc6749:3.1.2:3", "rfc6749:3.1.2.2:1", "rfc6749:10.6:2", "rfc6749:10.2:2",
		"oauth21:2:1", "oauth21:2.3:1", "oauth21:2.3:3", "oauth21:2.3.1:1", "rfc9700:2.6:2", "oauth21:8.1.1:2"},
	RedirectQuery: {"rfc6749:3.1.2:2", "oauth21:2.3:2", "oidc-core:3.1.2.5:1"},
	Loopback:      {"oauth21:4.1.1:7", "oauth21:8.4.2:1", "rfc9700:4.1.3:2"},
	PublicClient: {"rfc6749:10.1:2", "rfc6749:3.2.1:2", "oauth21:8.1:1", "oauth21:8.1:2", "oauth21:9.3.1:1",
		"oauth21:9.3.1:2"},
	OnlyClientID: {"rfc6749:2.2:1", "oauth21:2.2:1", "rfc6749:2.3:1", "rfc6749:3.2.1:1", "rfc6749:6:3",
		"oauth21:3.2.1:1", "oauth21:3.2.2:1", "oauth21:4.3.1:2", "oauth21:2.4:1", "oidc-core:3.1.3.1:1", "oidc-core:12.1:1"},
	SecretInURI:  {"rfc6749:2.3.1:2", "oauth21:2.4.1:2"},
	SecretInBody: {"oauth21:2.4.1:1"},
	Entropy: {"rfc6749:10.10:1", "rfc6749:10.10:2", "oauth21:7.7:1", "oauth21:7.7:2", "oauth21:1.4.2:2",
		"rfc6749:10.4:5", "oauth21:4.3:4"},
	NotExposed: {"rfc6749:10.3:1", "rfc6749:10.4:1", "oauth21:1.4:2", "oauth21:4.3:1", "oauth21:7.1.1.2:2",
		"oauth21:7.1.3.4:1", "oauth21:7.1.3.4:2", "oauth21:7.1.3.7:1", "rfc9700:4.9.3:1", "oidc-core:16.4:1",
		"rfc7519:12:1"},
	LongValue:        {"oauth21:1.7.1:1"},
	ScopeOmitted:     {"rfc6749:3.3:1", "oauth21:1.4.1:1", "oidc-core:14:4"},
	TokenErrorChars:  {"rfc6749:5.2:2", "rfc6749:5.2:3", "rfc6749:5.2:4", "oauth21:3.2.4:2", "oauth21:3.2.4:3", "oauth21:3.2.4:4"},
	NoPasswordGrant:  {"rfc9700:2.4:1", "oauth21:9:2"},
	SubStable:        {"oidc-core:5.7:1", "oidc-core:2:1", "rfc7519:4.1.2:1"},
	IDTokenSignature: {"oidc-core:2:12", "oidc-core:10.1:1", "oidc-core:10.1:2", "oidc-core:10.1:4", "oidc-core:10.1:5", "oidc-core:10.1:6"},
	UserCredential:   {"rfc6749:10.10:3", "oauth21:7.7:3"},
	RefreshReduced:   {"oauth21:4.3.1:4"},
}

func init() {
	for _, id := range Order {
		trace.Register(trace.Case{ID: id, Clauses: Clauses[id]})
	}
}

type suite struct {
	rec   *httprec.Recorder
	rep   *report.Run
	admin string
	nonce string
}

// env is what one case drives: a registered client and the access token of
// a user that approves its authorizations.
type env struct {
	client *oauthdrv.Client
	access string
}

// Run executes the cases and adds their lines to rep. An error means the
// bench could not be driven; a FALLA is a line, not an error.
func Run(ctx context.Context, rec *httprec.Recorder, rep *report.Run) error {
	admin, err := stack.AdminToken()
	if err != nil {
		return err
	}
	s := &suite{rec: rec, rep: rep, admin: admin, nonce: fmt.Sprint(time.Now().UnixNano())}
	run := map[string]func(context.Context, string) error{
		ValidExchange: s.validExchange, BadGrantType: s.badGrantType, SingleUse: s.singleUse, Expired: s.expired,
		RedirectMismatch: s.redirectMismatch, RedirectMissing: s.redirectMissing, OtherClient: s.otherClient,
		InvalidCode: s.invalidCode, BadClientAuth: s.badClientAuth, StateReturned: s.stateReturned,
		UnknownRespType: s.unknownRespType, MissingRespType: s.missingRespType, ErrorChars: s.errorChars,
		UnregisteredRedir: s.unregisteredRedir, InvalidClientID: s.invalidClientID, NoChallenge: s.noChallenge,
		ChallengeNotLeaked: s.challengeNotLeaked,

		TokenResponse: s.tokenResponse, NoOpenID: s.noOpenID, IgnoredParams: s.ignoredParams, NoRepeat: s.noRepeat,
		PostAuthorize: s.postAuthorize, NoCORSAuthorize: s.noCORSAuthorize, CORSToken: s.corsToken, No307: s.no307,
		ConsentRequired: s.consentRequired, Refresh: s.refresh, RefreshOtherClient: s.refreshOtherClient,
		RefreshScope: s.refreshScope, RefreshTampered: s.refreshTampered, RefreshIDToken: s.refreshIDToken,
		RefreshLifetime: s.refreshLifetime, TokenInQuery: s.tokenInQuery, UserInfo: s.userInfo, UserInfoPost: s.userInfoPost,
		UserInfoNoToken: s.userInfoNoToken, Discovery: s.discovery, DynamicOP: s.dynamicOP, PromptNone: s.promptNone,
		PromptLogin: s.promptLogin, MaxAgeZero: s.maxAgeZero, AuthTime: s.authTime, OIDCParams: s.oidcParams,
		RequestObject: s.requestObject, OfflineAccess: s.offlineAccess, RegisterRedirect: s.registerRedirect,
		RedirectQuery: s.redirectQuery, Loopback: s.loopback, PublicClient: s.publicClient, OnlyClientID: s.onlyClientID,
		SecretInURI: s.secretInURI, SecretInBody: s.secretInBody, Entropy: s.entropy, NotExposed: s.notExposed,
		LongValue: s.longValue, ScopeOmitted: s.scopeOmitted, TokenErrorChars: s.tokenErrorChars,
		NoPasswordGrant: s.noPasswordGrant, SubStable: s.subStable, IDTokenSignature: s.idTokenSignature,
		UserCredential: s.userCredential, RefreshReduced: s.refreshReduced,
	}
	for _, id := range Order {
		if err := run[id](ctx, id); err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
	}
	return nil
}

func (s *suite) validExchange(ctx context.Context, id string) error {
	e, g, err := s.grant(ctx, id)
	if err != nil {
		return err
	}
	resp, err := e.client.Exchange(ctx, s.rec, id, g)
	if err != nil {
		return err
	}
	s.add(id, Issued(resp))
	return nil
}

func (s *suite) badGrantType(ctx context.Context, id string) error {
	e, g, err := s.grant(ctx, id)
	if err != nil {
		return err
	}
	resp, err := e.client.Token(ctx, s.rec, id, url.Values{"grant_type": {"authorization-code"}, "code": {g.Code},
		"redirect_uri": {oauthdrv.RedirectURI}, "code_verifier": {g.Verifier}})
	if err != nil {
		return err
	}
	s.add(id, Denied(resp, "unsupported_grant_type"))
	return nil
}

// singleUse redeems a code twice. The second request must be denied; the
// SHOULD of revoking the tokens of the first is reported, not judged.
func (s *suite) singleUse(ctx context.Context, id string) error {
	e, g, err := s.grant(ctx, id)
	if err != nil {
		return err
	}
	first, err := e.client.Exchange(ctx, s.rec, id, g)
	if err != nil {
		return err
	}
	second, err := e.client.Exchange(ctx, s.rec, id, g)
	if err != nil {
		return err
	}
	refresh := "sin refresh_token"
	if rt := field(first.Body, "refresh_token"); rt != "" {
		resp, err := e.client.Token(ctx, s.rec, id, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}})
		if err != nil {
			return err
		}
		refresh = fmt.Sprintf("status=%d", resp.Status)
	}
	s.add(id, SingleUseVerdict(first, second, refresh))
	return nil
}

// expired reads the lifetime the server gave the authorization, moves its
// expires_at into the past in Postgres (the server clock is not controlled,
// contract §7) and redeems the code.
func (s *suite) expired(ctx context.Context, id string) error {
	e, g, err := s.grant(ctx, id)
	if err != nil {
		return err
	}
	ttl, err := expire(ctx, g.Code)
	if err != nil {
		return err
	}
	resp, err := e.client.Exchange(ctx, s.rec, id, g)
	if err != nil {
		return err
	}
	s.add(id, ExpiredVerdict(ttl, resp))
	return nil
}

func (s *suite) redirectMismatch(ctx context.Context, id string) error {
	e, g, err := s.grant(ctx, id)
	if err != nil {
		return err
	}
	resp, err := e.client.Token(ctx, s.rec, id, url.Values{"grant_type": {"authorization_code"}, "code": {g.Code},
		"redirect_uri": {oauthdrv.RedirectURI + "/otra"}, "code_verifier": {g.Verifier}})
	if err != nil {
		return err
	}
	s.add(id, Denied(resp, "invalid_grant"))
	return nil
}

func (s *suite) redirectMissing(ctx context.Context, id string) error {
	e, g, err := s.grant(ctx, id)
	if err != nil {
		return err
	}
	resp, err := e.client.Token(ctx, s.rec, id, url.Values{"grant_type": {"authorization_code"}, "code": {g.Code},
		"code_verifier": {g.Verifier}})
	if err != nil {
		return err
	}
	s.add(id, Denied(resp, "invalid_request"))
	return nil
}

func (s *suite) otherClient(ctx context.Context, id string) error {
	_, g, err := s.grant(ctx, id)
	if err != nil {
		return err
	}
	other, err := oauthdrv.Register(ctx, s.rec, id, s.admin)
	if err != nil {
		return err
	}
	resp, err := other.Exchange(ctx, s.rec, id, g)
	if err != nil {
		return err
	}
	s.add(id, Denied(resp, "invalid_grant"))
	return nil
}

func (s *suite) invalidCode(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	resp, err := e.client.Exchange(ctx, s.rec, id, oauthdrv.Grant{Code: "sello-codigo-inexistente", Verifier: oauthdrv.NewVerifier()})
	if err != nil {
		return err
	}
	s.add(id, Denied(resp, "invalid_grant"))
	return nil
}

func (s *suite) badClientAuth(ctx context.Context, id string) error {
	e, g, err := s.grant(ctx, id)
	if err != nil {
		return err
	}
	wrong := &oauthdrv.Client{ID: e.client.ID, Secret: e.client.Secret + "x"}
	resp, err := wrong.Exchange(ctx, s.rec, id, g)
	if err != nil {
		return err
	}
	s.add(id, ClientAuthVerdict(resp))
	return nil
}

// state is sent with characters that need encoding so a change shows.
const state = "sello state/ä+&=%"

func (s *suite) stateReturned(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	q := e.client.Query(oauthdrv.NewVerifier())
	q.Set("state", state)
	resp, err := oauthdrv.Request(ctx, s.rec, id, q)
	if err != nil {
		return err
	}
	success, err := oauthdrv.Approve(ctx, s.rec, id, e.access, resp)
	if err != nil {
		return err
	}
	q.Set("response_type", "token")
	failure, err := oauthdrv.Request(ctx, s.rec, id, q)
	if err != nil {
		return err
	}
	s.add(id, StateVerdict(state, success, failure.Header.Get("Location")))
	return nil
}

func (s *suite) unknownRespType(ctx context.Context, id string) error {
	return s.authorizeError(ctx, id, func(q url.Values) { q.Set("response_type", "token") }, "")
}

func (s *suite) missingRespType(ctx context.Context, id string) error {
	return s.authorizeError(ctx, id, func(q url.Values) { q.Del("response_type") }, "")
}

func (s *suite) noChallenge(ctx context.Context, id string) error {
	return s.authorizeError(ctx, id, func(q url.Values) {
		q.Del("code_challenge")
		q.Del("code_challenge_method")
	}, "invalid_request")
}

// authorizeError sends an authorization request changed by edit and judges
// the error response redirected to the client.
func (s *suite) authorizeError(ctx context.Context, id string, edit func(url.Values), want string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	q := e.client.Query(oauthdrv.NewVerifier())
	edit(q)
	resp, err := oauthdrv.Request(ctx, s.rec, id, q)
	if err != nil {
		return err
	}
	s.add(id, RedirectError(resp, oauthdrv.RedirectURI, want))
	return nil
}

func (s *suite) errorChars(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	q := e.client.Query(oauthdrv.NewVerifier())
	q.Set("scope", "sello-no-existe")
	resp, err := oauthdrv.Request(ctx, s.rec, id, q)
	if err != nil {
		return err
	}
	s.add(id, ErrorCharsVerdict(resp))
	return nil
}

func (s *suite) unregisteredRedir(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	bad := "http://localhost/no-registrada"
	q := e.client.Query(oauthdrv.NewVerifier())
	q.Set("redirect_uri", bad)
	resp, err := oauthdrv.Request(ctx, s.rec, id, q)
	if err != nil {
		return err
	}
	s.add(id, NoRedirect(resp, bad))
	return nil
}

func (s *suite) invalidClientID(ctx context.Context, id string) error {
	q := (&oauthdrv.Client{ID: "00000000-0000-4000-8000-000000000000"}).Query(oauthdrv.NewVerifier())
	resp, err := oauthdrv.Request(ctx, s.rec, id, q)
	if err != nil {
		return err
	}
	s.add(id, NoRedirect(resp, oauthdrv.RedirectURI))
	return nil
}

func (s *suite) challengeNotLeaked(ctx context.Context, id string) error {
	e, err := s.env(ctx, id)
	if err != nil {
		return err
	}
	verifier := oauthdrv.NewVerifier()
	resp, err := oauthdrv.Request(ctx, s.rec, id, e.client.Query(verifier))
	if err != nil {
		return err
	}
	redirect, err := oauthdrv.Approve(ctx, s.rec, id, e.access, resp)
	if err != nil {
		return err
	}
	s.add(id, NotLeaked(oauthdrv.Challenge(verifier), resp.Header.Get("Location"), redirect))
	return nil
}

// env creates the user of case id, logs it in and registers a client. Every
// exchange is recorded with client id.
func (s *suite) env(ctx context.Context, id string) (env, error) {
	return s.envFor(ctx, id, id)
}

// envFor is env for the user whose address starts with local.
func (s *suite) envFor(ctx context.Context, id, local string) (env, error) {
	addr := s.address(local)
	body, _ := json.Marshal(map[string]any{"email": addr, "password": userPassword, "email_confirm": true})
	h := http.Header{"Content-Type": {"application/json"}, "Authorization": {"Bearer " + s.admin}}
	resp, err := s.rec.Do(ctx, id, http.MethodPost, authURL+"/admin/users", h, body)
	if err != nil {
		return env{}, err
	}
	if resp.Status != http.StatusOK {
		return env{}, fmt.Errorf("POST /admin/users: status %d: %s", resp.Status, resp.Body)
	}
	body, _ = json.Marshal(map[string]string{"email": addr, "password": userPassword})
	resp, err = s.rec.Do(ctx, id, http.MethodPost, authURL+"/token?grant_type=password", http.Header{"Content-Type": {"application/json"}}, body)
	if err != nil {
		return env{}, err
	}
	access := field(resp.Body, "access_token")
	if resp.Status != http.StatusOK || access == "" {
		return env{}, fmt.Errorf("POST /token?grant_type=password: status %d: %s", resp.Status, resp.Body)
	}
	c, err := oauthdrv.Register(ctx, s.rec, id, s.admin)
	if err != nil {
		return env{}, err
	}
	return env{client: c, access: access}, nil
}

// userPassword is the password of every user the suite creates.
const userPassword = "Authcode-password-1"

// address is the email of the user whose address starts with local.
func (s *suite) address(local string) string {
	return local + "+" + s.nonce + "@authcode.sello.test"
}

// grant is env plus an approved authorization code.
func (s *suite) grant(ctx context.Context, id string) (env, oauthdrv.Grant, error) {
	e, err := s.env(ctx, id)
	if err != nil {
		return env{}, oauthdrv.Grant{}, err
	}
	g, err := e.client.Authorize(ctx, s.rec, id, e.access)
	return e, g, err
}

// expire returns expires_at - created_at of the authorization of code and
// sets expires_at to created_at plus 1 µs, already past and still allowed by
// the check oauth_authorizations_expires_at_future (expires_at > created_at,
// migration 20250804100000_add_oauth_authorizations_consents).
func expire(ctx context.Context, code string) (time.Duration, error) {
	conn, err := pgx.Connect(ctx, stack.DBURL)
	if err != nil {
		return 0, fmt.Errorf("postgres: %w", err)
	}
	defer conn.Close(ctx)
	var secs float64
	err = conn.QueryRow(ctx, `select extract(epoch from expires_at - created_at)::float8 from auth.oauth_authorizations
		where authorization_code = $1`, code).Scan(&secs)
	if err != nil {
		return 0, fmt.Errorf("postgres auth.oauth_authorizations: %w", err)
	}
	if _, err := conn.Exec(ctx, `update auth.oauth_authorizations set expires_at = created_at + interval '1 microsecond'
		where authorization_code = $1`, code); err != nil {
		return 0, fmt.Errorf("postgres auth.oauth_authorizations: %w", err)
	}
	return time.Duration(secs * float64(time.Second)), nil
}

// Verdict is the decision on one case and its detail.
type Verdict struct {
	OK     bool
	Detail string
}

func (s *suite) add(id string, v Verdict) {
	verdict := report.Fail
	if v.OK {
		verdict = report.Pass
	}
	s.rep.Add(verdict, id, Clauses[id], v.Detail)
}

// Issued: the token endpoint answered 200 with an access token and its type.
func Issued(resp *httprec.Response) Verdict {
	ok := resp.Status == http.StatusOK && field(resp.Body, "access_token") != "" && field(resp.Body, "token_type") != ""
	return Verdict{ok, fmt.Sprintf("esperado=200 con access_token observado=%s", observed(resp))}
}

// Denied: the token endpoint refused the request without issuing a token.
// The clauses of these cases require the refusal and name no error code, so
// want is reported and not judged.
func Denied(resp *httprec.Response, want string) Verdict {
	ok := resp.Status >= 400 && field(resp.Body, "access_token") == ""
	return Verdict{ok, fmt.Sprintf("esperado=rechazo(%s) observado=%s", want, observed(resp))}
}

// SingleUseVerdict: the first redemption succeeded and the second was
// refused; refresh is what the refresh token of the first gave afterwards.
func SingleUseVerdict(first, second *httprec.Response, refresh string) Verdict {
	ok := Issued(first).OK && Denied(second, "").OK
	return Verdict{ok, fmt.Sprintf("esperado=200,rechazo observado=%s,%s refresh_token_del_primer_canje_tras_reuso=%s",
		observed(first), observed(second), refresh)}
}

// ExpiredVerdict: the server gave the code at most maxCodeLifetime and
// refused it once expired.
func ExpiredVerdict(ttl time.Duration, resp *httprec.Response) Verdict {
	ok := ttl > 0 && ttl <= maxCodeLifetime && Denied(resp, "").OK
	return Verdict{ok, fmt.Sprintf("esperado=vida<=%s,rechazo(invalid_grant) observado=vida=%s,%s", maxCodeLifetime, ttl, observed(resp))}
}

// ClientAuthVerdict: a client that failed client_secret_basic gets 401 with
// WWW-Authenticate for Basic and error invalid_client (RFC 6749 §5.2).
func ClientAuthVerdict(resp *httprec.Response) Verdict {
	www := resp.Header.Get("WWW-Authenticate")
	ok := resp.Status == http.StatusUnauthorized && strings.HasPrefix(strings.ToLower(www), "basic") &&
		ErrorOf(resp.Body) == "invalid_client" && field(resp.Body, "access_token") == ""
	return Verdict{ok, fmt.Sprintf("esperado=401,WWW-Authenticate=Basic,invalid_client observado=%s,WWW-Authenticate=%q", observed(resp), www)}
}

// StateVerdict: the success and the error redirects carry state unchanged.
func StateVerdict(want, success, failure string) Verdict {
	got := func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil {
			return ""
		}
		return u.Query().Get("state")
	}
	s, f := got(success), got(failure)
	return Verdict{s == want && f == want, fmt.Sprintf("esperado=%q observado=exito:%q,error:%q", want, s, f)}
}

// RedirectError: the authorization endpoint redirected to redirectURI with
// an error parameter, equal to want when the clause names it.
func RedirectError(resp *httprec.Response, redirectURI, want string) Verdict {
	loc := resp.Header.Get("Location")
	got := ""
	if u, err := url.Parse(loc); err == nil {
		got = u.Query().Get("error")
	}
	ok := resp.Status == http.StatusFound && strings.HasPrefix(loc, redirectURI+"?") && got != "" && (want == "" || got == want)
	if want == "" {
		want = "cualquiera"
	}
	return Verdict{ok, fmt.Sprintf("esperado=302,error=%s observado=status=%d,error=%s", want, resp.Status, orDash(got))}
}

// ErrorCharsVerdict: the error response redirected to the client has error,
// and error, error_description and error_uri use only the characters the
// clauses allow.
func ErrorCharsVerdict(resp *httprec.Response) Verdict {
	u, err := url.Parse(resp.Header.Get("Location"))
	if resp.Status != http.StatusFound || err != nil || u.Query().Get("error") == "" {
		return Verdict{false, fmt.Sprintf("esperado=302 con error observado=status=%d", resp.Status)}
	}
	q := u.Query()
	bad := []string{}
	for _, p := range []string{"error", "error_description"} {
		if !allowed(q.Get(p), true) {
			bad = append(bad, p)
		}
	}
	if !allowed(q.Get("error_uri"), false) {
		bad = append(bad, "error_uri")
	}
	return Verdict{len(bad) == 0, fmt.Sprintf("esperado=sin caracteres fuera del conjunto observado=error=%s,fuera=%s",
		q.Get("error"), orDash(strings.Join(bad, ",")))}
}

// allowed: every byte of s is in %x20-21 / %x23-5B / %x5D-7E, without %x20
// when space is false (error_uri).
func allowed(s string, space bool) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' && !space || c < 0x20 || c == '"' || c == '\\' || c > 0x7e {
			return false
		}
	}
	return true
}

// NoRedirect: the authorization endpoint did not redirect to uri.
func NoRedirect(resp *httprec.Response, uri string) Verdict {
	loc := resp.Header.Get("Location")
	redirected := resp.Status >= 300 && resp.Status < 400 && strings.HasPrefix(loc, uri)
	return Verdict{!redirected, fmt.Sprintf("esperado=sin redirección a %s observado=status=%d,Location=%s", uri, resp.Status, orDash(loc))}
}

// NotLeaked: neither the redirect to the consent page nor the redirect to
// the client carries the code challenge.
func NotLeaked(challenge string, urls ...string) Verdict {
	for _, u := range urls {
		if u == "" {
			return Verdict{false, "esperado=redirecciones sin code_challenge observado=redirección ausente"}
		}
		if strings.Contains(u, challenge) || strings.Contains(u, url.QueryEscape(challenge)) {
			return Verdict{false, "esperado=redirecciones sin code_challenge observado=code_challenge en " + strings.SplitN(u, "?", 2)[0]}
		}
	}
	return Verdict{true, "esperado=redirecciones sin code_challenge observado=sin code_challenge"}
}

// ErrorOf is the error of a JSON error body: the OAuth error parameter, or
// the error_code of the supabase/auth API error.
func ErrorOf(body []byte) string {
	if e := field(body, "error"); e != "" {
		return e
	}
	return orDash(field(body, "error_code"))
}

func observed(resp *httprec.Response) string {
	return fmt.Sprintf("status=%d,error=%s", resp.Status, ErrorOf(resp.Body))
}

// field is a top-level string field of a JSON body, or "".
func field(body []byte, name string) string {
	var v map[string]any
	json.Unmarshal(body, &v)
	s, _ := v[name].(string)
	return s
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
