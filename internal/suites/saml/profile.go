package saml

// Cases beyond C10 and C11: one Response manipulation per remaining SP-side
// rule of the Web Browser SSO profile, the HTTP-Artifact binding resolved by
// SOAP against the fixtures, the AuthnRequest the SP sends, and the HTTP
// status the ACS uses for failures.

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/beevik/etree"

	"github.com/CesarManzoCode/sello/internal/httprec"
	"github.com/CesarManzoCode/sello/internal/report"
	"github.com/CesarManzoCode/sello/internal/trace"
)

// Case ids of the profile cases.
const (
	AuthnRequest    = "saml.authnrequest"
	NoHTTPErrors    = "saml.errores-sin-status-http"
	ResponseByGET   = "saml.respuesta-por-redirect"
	ExtraControl    = "saml.control-extra"
	Artifact        = "saml.artefacto"
	ArtifactGET     = "saml.artefacto-get"
	ArtifactPrefix  = "saml.artefacto-"
	manipulationsNS = "saml."
	Encrypted       = "saml.cifrada"
	AudienceRef     = "saml.audiencia-referencia"
	OneTimeUse      = "saml.un-solo-uso"
)

// Rejected are the cases whose manipulated Response the SP must refuse, in
// report order; the manipulation is the id without "saml.".
var Rejected = []string{
	"saml.sin-authnstatement", "saml.sin-subject", "saml.confirmacion-no-bearer", "saml.emisor-ajeno",
	"saml.emisor-formato", "saml.inresponseto-ajeno", "saml.status-error", "saml.status-desconocido",
	"saml.sin-assertion", "saml.version-1", "saml.vigencia-invertida", "saml.confirmacion-notbefore",
	"saml.condiciones-duplicadas", "saml.id-duplicado", "saml.nameid-vacio", "saml.audiencia-mayusculas",
	"saml.hora-no-utc", "saml.destino-relativo", "saml.firma-no-envuelta", "saml.referencia-distinta",
	"saml.sin-xsi-type", "saml.extension-saml", "saml.atributo-nulo", "saml.friendlyname",
	"saml.persistente-largo", "saml.transitorio-largo", "saml.entity-calificado", "saml.sesion-vencida",
	"saml.artefacto-inresponseto", "saml.artefacto-status", "saml.artefacto-sin-emisor",
	"saml.artefacto-sin-firma", "saml.artefacto-audiencia-ajena", "saml.cifrada-sin-assertion",
}

// Accepted are the cases that must log their user in.
var Accepted = []string{ExtraControl, Artifact, ArtifactGET, Encrypted, AudienceRef}

// ProfileClauses are the clause ids each profile case cites.
var ProfileClauses = map[string][]string{
	"saml.sin-authnstatement": {"saml-core:3.4:1", "saml-core:3.4.1.4:7", "saml-core:3.4.1.4:1",
		"saml-profiles:4.1.4.2:2", "saml-profiles:4.1.4.2:6"},
	"saml.sin-subject": {"saml-core:2.3.3:4", "saml-core:2.7.2:1", "saml-core:2.7.3:1", "saml-core:3.4.1.4:6",
		"saml-profiles:4.1.4.2:7"},
	"saml.confirmacion-no-bearer":    {"saml-profiles:4.1.4.2:7"},
	"saml.emisor-ajeno":              {"saml-profiles:4.1.4.2:3", "saml-profiles:4.1.4.2:5"},
	"saml.emisor-formato":            {"saml-profiles:4.1.4.2:3", "saml-profiles:4.1.4.2:5"},
	"saml.inresponseto-ajeno":        {"saml-profiles:4.1.4.2:11"},
	"saml.status-error":              {"saml-profiles:4.1.4.2:1", "saml-core:3.2.2:8"},
	"saml.status-desconocido":        {"saml-core:3.2.2.2:1"},
	"saml.sin-assertion":             {"saml-profiles:4.1.4.2:4"},
	"saml.version-1":                 {"saml-core:4.1.2:2", "saml-core:4.1.3.3:1"},
	"saml.vigencia-invertida":        {"saml-core:2.5.1.2:1"},
	"saml.confirmacion-notbefore":    {"saml-profiles:4.1.4.2:10", "saml-core:2.4.1.2:2"},
	"saml.condiciones-duplicadas":    {"saml-core:2.5.1:3", "saml-core:2.5.1:4", "saml-core:2.5.1.5:3", "saml-core:2.5.1.6:5"},
	"saml.id-duplicado":              {"saml-core:1.3.4:1", "saml-core:1.3.4:3", "saml-core:2.3.3:1", "saml-core:3.2.2:1"},
	"saml.nameid-vacio":              {"saml-core:1.3.1:1"},
	"saml.audiencia-mayusculas":      {"saml-core:1.3.1:2", "saml-core:1.3.1:3"},
	"saml.hora-no-utc":               {"saml-core:1.3.3:1"},
	"saml.destino-relativo":          {"saml-core:1.3.2:1"},
	"saml.firma-no-envuelta":         {"saml-core:5:1", "saml-core:5.4.1:1"},
	"saml.referencia-distinta":       {"saml-core:5.4.2:1", "saml-core:5.4.2:3", "saml-core:3.2.2:7"},
	"saml.sin-xsi-type":              {"saml-core:2.3.3:3", "saml-core:2.5.1:1"},
	"saml.extension-saml":            {"saml-core:3.2.2:6"},
	"saml.atributo-nulo":             {"saml-core:2.7.3.1.1:1", "saml-core:2.7.3.1.1:2"},
	"saml.friendlyname":              {"saml-core:2.7.3.1:1"},
	"saml.persistente-largo":         {"saml-core:8.3.7:2"},
	"saml.transitorio-largo":         {"saml-core:8.3.8:1"},
	"saml.entity-calificado":         {"saml-core:8.3.6:1"},
	"saml.sesion-vencida":            {"saml-core:2.7.2:2"},
	"saml.artefacto-inresponseto":    {"saml-core:3.5.3:5"},
	"saml.artefacto-status":          {"saml-core:3.5.3:1", "saml-bindings:3.2.2.1:7"},
	"saml.artefacto-sin-emisor":      {"saml-profiles:5.4.2:1"},
	"saml.artefacto-sin-firma":       {"saml-profiles:5.3.2:3", "saml-profiles:5.4.2:2"},
	"saml.artefacto-audiencia-ajena": {"saml-core:3.5:2", "saml-core:3.5.3:6"},
	// the encrypted content is an Attribute, not an assertion
	"saml.cifrada-sin-assertion": {"saml-core:2.3.4:2"},

	ExtraControl: {"saml-bindings:3.5.4:4"},
	// signed, then encrypted: the SP decrypts before it verifies
	Encrypted: {"saml-core:6.2:1"},
	// the Audience is compared after XML parsing, not as raw bytes
	AudienceRef: {"saml-core:1.3.1:4", "saml-core:1.3.1:5"},
	// an assertion with OneTimeUse logs in once and is not kept for reuse
	OneTimeUse: {"saml-core:2.5.1:2", "saml-core:2.5.1.5:1", "saml-core:2.5.1.5:2"},
	Artifact: {"saml-bindings:3.2.2.1:1", "saml-bindings:3.2.2.1:2", "saml-bindings:3.2.3:1", "saml-bindings:3.6.5:1",
		"saml-bindings:3.6.3.3:3", "saml-profiles:5.3.1:1", "saml-profiles:5.4.1:1", "saml-core:3.2.1:1"},
	ArtifactGET: {"saml-bindings:3.6.3:1", "saml-bindings:3.6.3.3:7"},
	AuthnRequest: {"saml-core:1.3.1:1", "saml-core:1.3.3:1", "saml-core:1.3.3:2", "saml-core:1.3.4:2",
		"saml-core:1.3.4:4", "saml-core:1.3.4:5", "saml-core:3.2.1:1", "saml-core:3.2.1:5", "saml-core:3.4.1.1:3",
		"saml-core:4.1.3.1:1", "saml-profiles:4.1.4.1:3", "saml-profiles:4.1.4.1:4", "saml-bindings:3.4.3:1",
		"saml-bindings:3.5.3:1", "saml-bindings:3.6.3.1:1", "saml-bindings:3.5.5.2:3", "saml-bindings:3.6.5.2:3",
		"saml-bindings:3.4.4:4", "saml-bindings:3.4.4.1:1", "saml-bindings:3.4.4.1:2", "saml-bindings:3.4.4.1:5",
		"saml-bindings:3.4.4.1:6", "saml-bindings:3.4.4.1:7", "saml-bindings:3.4.4.1:8", "saml-bindings:3.4.4.1:9",
		"saml-bindings:3.4.5.2:1"},
	NoHTTPErrors:  {"saml-bindings:3.4.6:1", "saml-bindings:3.5.6:1", "saml-bindings:3.6.6:1"},
	ResponseByGET: {"saml-profiles:4.1.2:1"},
}

// ProfileOrder is the report order of the profile cases.
var ProfileOrder = append(append(append([]string{}, Rejected...), Accepted...), AuthnRequest, ResponseByGET, OneTimeUse, NoHTTPErrors)

func init() {
	for _, id := range ProfileOrder {
		trace.Register(trace.Case{ID: id, Clauses: ProfileClauses[id]})
	}
}

// runProfile runs the profile cases after the C10 ones, on the same provider.
func runProfile(ctx context.Context, rec *httprec.Recorder, rep *report.Run) error {
	var requests []string
	failures := []string{}
	for _, id := range append(append([]string{}, Rejected...), Accepted...) {
		addr := Email(id)
		manipulation := strings.TrimPrefix(id, manipulationsNS)
		if id == ArtifactGET {
			manipulation = "artefacto"
		}
		if err := control(ctx, rec, id, manipulation, addr); err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		form, err := login(ctx, rec, id)
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		requests = append(requests, form.request)
		var resp *httprec.Response
		switch id {
		case ExtraControl:
			form.values.Set("sello_extra", "1")
			resp, err = deliver(ctx, rec, id, form.action, form.values)
		case ArtifactGET:
			resp, err = rec.Do(ctx, id, http.MethodGet, form.action+"?"+form.values.Encode(), nil, nil)
		default:
			resp, err = deliver(ctx, rec, id, form.action, form.values)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		users, sessions, err := counts(ctx, addr)
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		accept := slices.Contains(Accepted, id)
		ok := tokenEmail(resp) != addr && users == 0 && sessions == 0
		if accept {
			ok = tokenEmail(resp) == addr && users == 1 && sessions == 1
		}
		detail := fmt.Sprintf("usuario=%s acs=%s usuarios=%d sesiones=%d", addr, observed(resp), users, sessions)
		if !accept && resp.Status >= 400 {
			failures = append(failures, fmt.Sprintf("%s=%d", id, resp.Status))
		}
		if strings.HasPrefix(id, ArtifactPrefix) || id == Artifact {
			soap, err := soapRequests(ctx, rec, id)
			if err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
			bad := ArtifactResolveProblems(soap)
			ok = ok && len(bad) == 0
			detail += fmt.Sprintf(" soap=%d fallan=%s", len(soap), dash(strings.Join(bad, ",")))
		}
		rep.Add(passIf(ok), id, ProfileClauses[id], detail)
	}

	md, err := rec.Do(ctx, AuthnRequest, http.MethodGet, authURL+"/sso/saml/metadata", nil, nil)
	if err != nil {
		return fmt.Errorf("%s: %w", AuthnRequest, err)
	}
	bad := AuthnRequestProblems(requests, spCertificate(md.Body))
	rep.Add(passIf(len(bad) == 0), AuthnRequest, ProfileClauses[AuthnRequest],
		fmt.Sprintf("peticiones=%d fallan=%s", len(requests), dash(strings.Join(bad, ","))))

	if err := responseByGET(ctx, rec, rep); err != nil {
		return fmt.Errorf("%s: %w", ResponseByGET, err)
	}
	if err := oneTimeUse(ctx, rec, rep); err != nil {
		return fmt.Errorf("%s: %w", OneTimeUse, err)
	}
	rep.Add(passIf(len(failures) == 0), NoHTTPErrors, ProfileClauses[NoHTTPErrors],
		"esperado=errores sin estado HTTP de error observado="+dash(strings.Join(failures, ",")))
	return nil
}

// responseByGET sends a valid Response by HTTP-Redirect (query of a GET),
// which the profile forbids; the SP must not log the user in from it.
func responseByGET(ctx context.Context, rec *httprec.Recorder, rep *report.Run) error {
	addr := Email(ResponseByGET)
	if err := control(ctx, rec, ResponseByGET, "", addr); err != nil {
		return err
	}
	form, err := login(ctx, rec, ResponseByGET)
	if err != nil {
		return err
	}
	resp, err := rec.Do(ctx, ResponseByGET, http.MethodGet, form.action+"?"+form.values.Encode(), nil, nil)
	if err != nil {
		return err
	}
	users, sessions, err := counts(ctx, addr)
	if err != nil {
		return err
	}
	ok := tokenEmail(resp) != addr && sessions == 0
	rep.Add(passIf(ok), ResponseByGET, ProfileClauses[ResponseByGET],
		fmt.Sprintf("usuario=%s acs=%s usuarios=%d sesiones=%d", addr, observed(resp), users, sessions))
	return nil
}

// oneTimeUse delivers a valid Response whose assertion has OneTimeUse twice:
// the first must log the user in and the second must not open another
// session.
func oneTimeUse(ctx context.Context, rec *httprec.Recorder, rep *report.Run) error {
	addr := Email(OneTimeUse)
	if err := control(ctx, rec, OneTimeUse, "un-solo-uso", addr); err != nil {
		return err
	}
	form, err := login(ctx, rec, OneTimeUse)
	if err != nil {
		return err
	}
	first, err := deliver(ctx, rec, OneTimeUse, form.action, form.values)
	if err != nil {
		return err
	}
	_, afterFirst, err := counts(ctx, addr)
	if err != nil {
		return err
	}
	second, err := deliver(ctx, rec, OneTimeUse, form.action, form.values)
	if err != nil {
		return err
	}
	users, sessions, err := counts(ctx, addr)
	if err != nil {
		return err
	}
	ok := tokenEmail(first) == addr && afterFirst == 1 && tokenEmail(second) != addr && sessions == 1
	rep.Add(passIf(ok), OneTimeUse, ProfileClauses[OneTimeUse],
		fmt.Sprintf("usuario=%s primera=%s segunda=%s usuarios=%d sesiones=%d->%d", addr, observed(first), observed(second), users, afterFirst, sessions))
	return nil
}

// soapRequests are the SOAP requests the fixtures received for the case.
func soapRequests(ctx context.Context, rec *httprec.Recorder, id string) ([]string, error) {
	resp, err := rec.Do(ctx, id, http.MethodGet, idpURL+"/artifact-requests", nil, nil)
	if err != nil {
		return nil, err
	}
	var out []string
	if resp.Status != http.StatusOK || json.Unmarshal(resp.Body, &out) != nil {
		return nil, fmt.Errorf("GET /artifact-requests: status %d: %s", resp.Status, resp.Body)
	}
	return out, nil
}

// ArtifactResolveProblems lists what the SOAP exchange of one artifact
// breaks: exactly one request (no fault sent back), a SOAP 1.1 envelope whose
// body holds exactly one ArtifactResolve and nothing else, with an ID and an
// Issuer present, non-empty, and without a Format other than entity.
func ArtifactResolveProblems(soap []string) []string {
	if len(soap) != 1 {
		return []string{fmt.Sprintf("peticiones-soap=%d", len(soap))}
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromString(soap[0]); err != nil || doc.Root() == nil {
		return []string{"xml"}
	}
	bad := []string{}
	root := doc.Root()
	if root.Tag != "Envelope" || root.NamespaceURI() != "http://schemas.xmlsoap.org/soap/envelope/" {
		bad = append(bad, "envelope")
	}
	body := root.SelectElement("Body")
	if body == nil || len(body.ChildElements()) != 1 || body.ChildElements()[0].Tag != "ArtifactResolve" {
		return append(bad, "body")
	}
	ar := body.ChildElements()[0]
	if strings.TrimSpace(ar.SelectAttrValue("ID", "")) == "" {
		bad = append(bad, "id")
	}
	issuer := ar.SelectElement("Issuer")
	if issuer == nil || strings.TrimSpace(issuer.Text()) == "" {
		bad = append(bad, "issuer")
	} else if f := issuer.SelectAttrValue("Format", ""); f != "" && f != "urn:oasis:names:tc:SAML:2.0:nameid-format:entity" {
		bad = append(bad, "issuer-format")
	}
	return bad
}

var certPattern = regexp.MustCompile(`<(?:ds:)?X509Certificate>([^<]+)</`)

// spCertificate is the first certificate of the SP metadata, or nil.
func spCertificate(md []byte) *x509.Certificate {
	m := certPattern.FindSubmatch(md)
	if m == nil {
		return nil
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(m[1])), ""))
	if err != nil {
		return nil
	}
	cert, _ := x509.ParseCertificate(der)
	return cert
}

// AuthnRequestProblems lists what the HTTP-Redirect AuthnRequests of urls
// break (saml-bindings §3.4.4.1, saml-core §1.3 and §3.4.1, saml-profiles
// §4.1.4.1), with their signatures checked against cert.
func AuthnRequestProblems(urls []string, cert *x509.Certificate) []string {
	bad := map[string]bool{}
	ids := map[string]bool{}
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil {
			bad["url"] = true
			continue
		}
		params := rawParams(u.RawQuery)
		q := u.Query()
		if strings.ContainsAny(q.Get("SAMLRequest"), " \r\n\t") || strings.ContainsAny(q.Get("Signature"), " \r\n\t") {
			bad["espacios"] = true
		}
		deflated, err := base64.StdEncoding.DecodeString(q.Get("SAMLRequest"))
		if err != nil {
			bad["base64"] = true
			continue
		}
		xmlBytes, err := io.ReadAll(flate.NewReader(bytes.NewReader(deflated)))
		if err != nil {
			bad["deflate"] = true
			continue
		}
		doc := etree.NewDocument()
		if doc.ReadFromBytes(xmlBytes) != nil || doc.Root() == nil {
			bad["xml"] = true
			continue
		}
		r := doc.Root()
		id := r.SelectAttrValue("ID", "")
		if ids[id] {
			bad["id-repetido"] = true
		}
		ids[id] = true
		if len(strings.TrimPrefix(id, "id-"))*4 < 128 {
			bad["id-corto"] = true
		}
		if r.SelectAttrValue("Version", "") != "2.0" {
			bad["version"] = true
		}
		instant := r.SelectAttrValue("IssueInstant", "")
		if t, err := time.Parse(time.RFC3339Nano, instant); err != nil || !strings.HasSuffix(instant, "Z") || t.Second() == 60 {
			bad["issueinstant"] = true
		}
		if d, err := url.Parse(r.SelectAttrValue("Destination", "")); err != nil || !d.IsAbs() || !strings.HasPrefix(raw, d.String()) {
			bad["destination"] = true
		}
		for _, e := range append([]*etree.Element{r}, r.FindElements(".//*")...) {
			if len(e.ChildElements()) == 0 && strings.TrimSpace(e.Text()) == "" && e.Tag != "NameIDPolicy" {
				bad["cadena-vacia:"+e.Tag] = true
			}
			for _, a := range e.Attr {
				if strings.TrimSpace(a.Value) == "" {
					bad["atributo-vacio:"+a.Key] = true
				}
			}
		}
		if r.FindElement(".//Signature") != nil {
			bad["signature-en-xml"] = true
		}
		if ext := r.SelectElement("Extensions"); ext != nil {
			for _, c := range ext.ChildElements() {
				if strings.HasPrefix(c.NamespaceURI(), "urn:oasis:names:tc:SAML:") || c.NamespaceURI() == "" {
					bad["extensions"] = true
				}
			}
		}
		if p := r.SelectElement("NameIDPolicy"); p == nil || p.SelectAttrValue("AllowCreate", "") != "true" {
			bad["allowcreate"] = true
		}
		if r.FindElement("./Subject/SubjectConfirmation") != nil {
			bad["subjectconfirmation"] = true
		}
		relay := q.Get("RelayState")
		if len(relay) > 80 || strings.Contains(relay, "@") || strings.Contains(relay, "://") {
			bad["relaystate"] = true
		}
		if !signedRedirect(params, q, cert) {
			bad["firma"] = true
		}
	}
	out := []string{}
	for k := range bad {
		out = append(out, k)
	}
	return out
}

// rawParams are the query parameters of raw as they were encoded, which the
// HTTP-Redirect signature covers (saml-bindings §3.4.4.1).
func rawParams(raw string) map[string]string {
	out := map[string]string{}
	for _, kv := range strings.Split(raw, "&") {
		k, v, _ := strings.Cut(kv, "=")
		out[k] = v
	}
	return out
}

// signedRedirect: the request carries SigAlg as an RSA signature URI and a
// Signature that verifies with cert over SAMLRequest, RelayState and SigAlg
// in that order.
func signedRedirect(params map[string]string, q url.Values, cert *x509.Certificate) bool {
	alg, sig := q.Get("SigAlg"), q.Get("Signature")
	if alg == "" || sig == "" || cert == nil {
		return false
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return false
	}
	var h hash.Hash
	var id crypto.Hash
	switch alg {
	case "http://www.w3.org/2000/09/xmldsig#rsa-sha1":
		h, id = sha1.New(), crypto.SHA1
	case "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256":
		h, id = sha256.New(), crypto.SHA256
	default:
		return false
	}
	signed := "SAMLRequest=" + params["SAMLRequest"]
	if _, ok := params["RelayState"]; ok {
		signed += "&RelayState=" + params["RelayState"]
	}
	signed += "&SigAlg=" + params["SigAlg"]
	h.Write([]byte(signed))
	raw, err := base64.StdEncoding.DecodeString(sig)
	return err == nil && rsa.VerifyPKCS1v15(pub, id, h.Sum(nil), raw) == nil
}

func passIf(ok bool) string {
	if ok {
		return report.Pass
	}
	return report.Fail
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
