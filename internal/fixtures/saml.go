package fixtures

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// WrappedSignedEmail is the subject of the signed assertion that envoltura-firma
// keeps next to the unsigned one: a legitimate login of another user.
const WrappedSignedEmail = "atacante@saml.sello.test"

// Values the manipulations put in place of the SP's own.
const (
	foreignAudience  = "http://evil.sello.test:9999/sso/saml/metadata"
	foreignRecipient = "http://evil.sello.test:9999/sso/saml/acs"
)

const (
	nsSAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
	nsSAML  = "urn:oasis:names:tc:SAML:2.0:assertion"
)

// SAML serves a minimal SAML identity provider: GET /metadata with its signing
// certificate; GET /sso, which takes an AuthnRequest by HTTP-Redirect (DEFLATE
// and base64) and answers with the HTTP-POST form of a Response whose assertion
// it signs; and POST /control, which fixes, for the next /sso, one
// manipulation and the subject email. The manipulations are the ones the saml
// suite drives: firma-invalida, audiencia-ajena, destinatario-ajeno, vencida,
// envoltura-firma, or "" for none.
func SAML(baseURL string, key *rsa.PrivateKey, cert *x509.Certificate) http.Handler {
	idp := &samlIDP{entityID: baseURL + "/metadata", key: key, cert: cert}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metadata", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		fmt.Fprintf(w, metadata, idp.entityID, base64.StdEncoding.EncodeToString(cert.Raw), baseURL)
	})
	mux.HandleFunc("POST /control", idp.control)
	mux.HandleFunc("GET /sso", idp.sso)
	return mux
}

type samlIDP struct {
	entityID string
	key      *rsa.PrivateKey
	cert     *x509.Certificate

	mu   sync.Mutex
	next oidcControl
}

func (s *samlIDP) control(w http.ResponseWriter, r *http.Request) {
	var c oidcControl
	if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.next = c
	s.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

// authnRequest is what the IdP reads from the SP's AuthnRequest.
type authnRequest struct {
	ID     string `xml:"ID,attr"`
	ACS    string `xml:"AssertionConsumerServiceURL,attr"`
	Issuer string `xml:"Issuer"`
}

// sso decodes the AuthnRequest (saml-bindings §3.4.4.1), consumes the pending
// control and returns the auto-submit form of saml-bindings §3.5.4 that posts
// the Response and the RelayState to the request's ACS URL.
func (s *samlIDP) sso(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	deflated, err := base64.StdEncoding.DecodeString(q.Get("SAMLRequest"))
	if err != nil {
		http.Error(w, "SAMLRequest: "+err.Error(), http.StatusBadRequest)
		return
	}
	raw, err := io.ReadAll(flate.NewReader(bytes.NewReader(deflated)))
	if err != nil {
		http.Error(w, "SAMLRequest: "+err.Error(), http.StatusBadRequest)
		return
	}
	var req authnRequest
	if err := xml.Unmarshal(raw, &req); err != nil || req.ID == "" || req.ACS == "" || req.Issuer == "" {
		http.Error(w, fmt.Sprintf("AuthnRequest without ID, ACS URL or Issuer: %v", err), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	c := s.next
	s.next = oidcControl{}
	s.mu.Unlock()

	p := SAMLParams{
		Issuer: s.entityID, Audience: req.Issuer, ACS: req.ACS, InResponseTo: req.ID, Email: c.Email,
		ResponseID: "_" + randHex(), AssertionID: "_" + randHex(), Now: time.Now(),
	}
	doc, err := SAMLResponse(p, c.Manipulation, s.key, s.cert)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, postForm, html.EscapeString(req.ACS), base64.StdEncoding.EncodeToString(doc), html.EscapeString(q.Get("RelayState")))
}

// SAMLParams are the inputs of one Response: the IdP entity ID, the SP entity
// ID and ACS URL, the AuthnRequest ID, the subject email, the IDs and the
// issue instant.
type SAMLParams struct {
	Issuer, Audience, ACS, InResponseTo, Email string
	ResponseID, AssertionID                    string
	Now                                        time.Time
}

// SAMLResponse builds the Response for p with its assertion signed (enveloped,
// exclusive C14N, RSA-SHA256) by key and cert, and applies manipulation:
//   - firma-invalida: the SignatureValue has one bit flipped;
//   - audiencia-ajena: the Audience is another SP's entity ID;
//   - destinatario-ajeno: the Response Destination and the bearer Recipient
//     are another ACS URL;
//   - vencida: both NotOnOrAfter (Conditions and SubjectConfirmationData) are
//     an hour in the past;
//   - envoltura-firma: the signed assertion is a valid one for
//     WrappedSignedEmail and, before it, the Response carries an unsigned
//     assertion for p.Email with another ID, the one a wrapping-vulnerable SP
//     processes.
//
// Apart from the manipulated elements and the signature over them, the
// Response is the valid one for the same p.
func SAMLResponse(p SAMLParams, manipulation string, key *rsa.PrivateKey, cert *x509.Certificate) ([]byte, error) {
	audience, recipient, notOnOrAfter := p.Audience, p.ACS, p.Now.Add(5*time.Minute)
	switch manipulation {
	case "", "firma-invalida", "envoltura-firma":
	case "audiencia-ajena":
		audience = foreignAudience
	case "destinatario-ajeno":
		recipient = foreignRecipient
	case "vencida":
		notOnOrAfter = p.Now.Add(-time.Hour)
	default:
		return nil, fmt.Errorf("unknown manipulation %q", manipulation)
	}

	email := p.Email
	if manipulation == "envoltura-firma" {
		email = WrappedSignedEmail
	}
	signed, err := signAssertion(assertion(p, p.AssertionID, email, audience, recipient, notOnOrAfter), key, cert)
	if err != nil {
		return nil, err
	}
	if manipulation == "firma-invalida" {
		v := signed.FindElement("./Signature/SignatureValue")
		sig, err := base64.StdEncoding.DecodeString(v.Text())
		if err != nil {
			return nil, err
		}
		sig[0] ^= 1
		v.SetText(base64.StdEncoding.EncodeToString(sig))
	}

	resp := etree.NewElement("samlp:Response")
	resp.CreateAttr("xmlns:samlp", nsSAMLP)
	resp.CreateAttr("xmlns:saml", nsSAML)
	resp.CreateAttr("ID", p.ResponseID)
	resp.CreateAttr("Version", "2.0")
	resp.CreateAttr("IssueInstant", samlTime(p.Now))
	resp.CreateAttr("Destination", recipient)
	resp.CreateAttr("InResponseTo", p.InResponseTo)
	resp.CreateElement("saml:Issuer").SetText(p.Issuer)
	resp.CreateElement("samlp:Status").CreateElement("samlp:StatusCode").CreateAttr("Value", "urn:oasis:names:tc:SAML:2.0:status:Success")
	if manipulation == "envoltura-firma" {
		resp.AddChild(assertion(p, p.AssertionID+"-unsigned", p.Email, audience, recipient, notOnOrAfter))
	}
	resp.AddChild(signed)

	doc := etree.NewDocument()
	doc.SetRoot(resp)
	return doc.WriteToBytes()
}

// assertion is the unsigned bearer assertion of the Web Browser SSO profile
// (saml-profiles §4.1.4.2) for email, with the NameID in emailAddress format
// and the email also as attribute "email".
func assertion(p SAMLParams, id, email, audience, recipient string, notOnOrAfter time.Time) *etree.Element {
	a := etree.NewElement("saml:Assertion")
	a.CreateAttr("xmlns:saml", nsSAML)
	a.CreateAttr("ID", id)
	a.CreateAttr("Version", "2.0")
	a.CreateAttr("IssueInstant", samlTime(p.Now))
	a.CreateElement("saml:Issuer").SetText(p.Issuer)

	subject := a.CreateElement("saml:Subject")
	nameID := subject.CreateElement("saml:NameID")
	nameID.CreateAttr("Format", "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")
	nameID.SetText(email)
	confirmation := subject.CreateElement("saml:SubjectConfirmation")
	confirmation.CreateAttr("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")
	data := confirmation.CreateElement("saml:SubjectConfirmationData")
	data.CreateAttr("InResponseTo", p.InResponseTo)
	data.CreateAttr("NotOnOrAfter", samlTime(notOnOrAfter))
	data.CreateAttr("Recipient", recipient)

	conditions := a.CreateElement("saml:Conditions")
	conditions.CreateAttr("NotOnOrAfter", samlTime(notOnOrAfter))
	conditions.CreateElement("saml:AudienceRestriction").CreateElement("saml:Audience").SetText(audience)

	authn := a.CreateElement("saml:AuthnStatement")
	authn.CreateAttr("AuthnInstant", samlTime(p.Now))
	authn.CreateAttr("SessionIndex", id)
	authn.CreateElement("saml:AuthnContext").CreateElement("saml:AuthnContextClassRef").
		SetText("urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport")

	attr := a.CreateElement("saml:AttributeStatement").CreateElement("saml:Attribute")
	attr.CreateAttr("Name", "email")
	attr.CreateElement("saml:AttributeValue").SetText(email)
	return a
}

// signAssertion signs a enveloped and moves ds:Signature right after
// saml:Issuer, where the assertion schema puts it (saml-core §2.3.3); the
// enveloped-signature transform removes it wherever it is.
func signAssertion(a *etree.Element, key *rsa.PrivateKey, cert *x509.Certificate) (*etree.Element, error) {
	ctx, err := dsig.NewSigningContext(key, [][]byte{cert.Raw})
	if err != nil {
		return nil, err
	}
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signed, err := ctx.SignEnveloped(a)
	if err != nil {
		return nil, err
	}
	sig := signed.RemoveChildAt(len(signed.Child) - 1)
	signed.InsertChildAt(1, sig)
	return signed, nil
}

// samlTime is an xs:dateTime in UTC with no time zone offset (saml-core §1.3.3).
func samlTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// randHex is 128 random bits in hex, an identifier of saml-core §1.3.4.
func randHex() string {
	b := make([]byte, 16)
	rand.Read(b)
	return fmt.Sprintf("%x", b)
}

const postForm = `<!DOCTYPE html>
<html><body onload="document.forms[0].submit()">
<form method="post" action="%s">
<input type="hidden" name="SAMLResponse" value="%s">
<input type="hidden" name="RelayState" value="%s">
<input type="submit" value="Continue">
</form>
</body></html>
`

const metadata = `<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="%s">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>
`
