package fixtures

import (
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"net/http"
	"strings"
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
	nsXENC  = "http://www.w3.org/2001/04/xmlenc#"
	nsDS    = "http://www.w3.org/2000/09/xmldsig#"
)

// SAML serves a minimal SAML identity provider: GET /metadata with its signing
// certificate; GET /sso, which takes an AuthnRequest by HTTP-Redirect (DEFLATE
// and base64) and answers with the HTTP-POST form of a Response whose assertion
// it signs; and POST /control, which fixes, for the next /sso, one
// manipulation and the subject email. The manipulations are the ones the saml
// suite drives: firma-invalida, audiencia-ajena, destinatario-ajeno, vencida,
// envoltura-firma, the ones listed in SAMLResponse, or "" for none. A
// manipulation starting with "artefacto" answers /sso with an HTTP-Artifact
// form (saml-bindings §3.6) instead, and POST /artifact resolves the artifact
// by SOAP (saml-bindings §3.2) with an ArtifactResponse changed as
// ArtifactResponse says. GET /artifact-requests returns the SOAP requests
// received since the last /control. A manipulation starting with "cifrada"
// sends the assertion encrypted for sp, the SP's public key, as
// EncryptAssertion says.
func SAML(baseURL string, key *rsa.PrivateKey, cert *x509.Certificate, sp *rsa.PublicKey) http.Handler {
	idp := &samlIDP{entityID: baseURL + "/metadata", key: key, cert: cert, sp: sp, artifacts: map[string]pendingArtifact{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metadata", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		fmt.Fprintf(w, metadata, idp.entityID, base64.StdEncoding.EncodeToString(cert.Raw), baseURL, baseURL)
	})
	mux.HandleFunc("POST /control", idp.control)
	mux.HandleFunc("GET /sso", idp.sso)
	mux.HandleFunc("POST /artifact", idp.artifact)
	mux.HandleFunc("GET /artifact-requests", func(w http.ResponseWriter, r *http.Request) {
		idp.mu.Lock()
		defer idp.mu.Unlock()
		writeJSON(w, idp.soapRequests)
	})
	return mux
}

type samlIDP struct {
	entityID string
	key      *rsa.PrivateKey
	cert     *x509.Certificate
	sp       *rsa.PublicKey

	mu           sync.Mutex
	next         oidcControl
	artifacts    map[string]pendingArtifact
	soapRequests []string
}

// pendingArtifact is the Response an artifact stands for and the
// manipulation of its ArtifactResponse.
type pendingArtifact struct {
	response     []byte
	manipulation string
}

func (s *samlIDP) control(w http.ResponseWriter, r *http.Request) {
	var c oidcControl
	if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.next = c
	s.soapRequests = []string{}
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
	inner, artifact := c.Manipulation, strings.HasPrefix(c.Manipulation, "artefacto")
	if artifact {
		inner = strings.TrimPrefix(strings.TrimPrefix(c.Manipulation, "artefacto"), "-")
		if inner != "audiencia-ajena" {
			inner = ""
		}
	}
	doc, err := SAMLResponse(p, inner, s.key, s.cert)
	if err == nil && strings.HasPrefix(inner, "cifrada") {
		doc, err = EncryptAssertion(doc, inner, s.sp)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if artifact {
		art := s.newArtifact()
		s.mu.Lock()
		s.artifacts[art] = pendingArtifact{response: doc, manipulation: c.Manipulation}
		s.mu.Unlock()
		fmt.Fprintf(w, artifactForm, html.EscapeString(req.ACS), art, html.EscapeString(q.Get("RelayState")))
		return
	}
	fmt.Fprintf(w, postForm, html.EscapeString(req.ACS), base64.StdEncoding.EncodeToString(doc), html.EscapeString(q.Get("RelayState")))
}

// newArtifact is a type 0x0004 artifact (saml-bindings §3.6.4): endpoint
// index 0, SourceID the SHA-1 of the entity ID and a random message handle.
func (s *samlIDP) newArtifact() string {
	source := sha1.Sum([]byte(s.entityID))
	handle := make([]byte, 20)
	rand.Read(handle)
	b := append([]byte{0, 4, 0, 0}, source[:]...)
	return base64.StdEncoding.EncodeToString(append(b, handle...))
}

// artifact answers an ArtifactResolve in a SOAP envelope with the
// ArtifactResponse of its artifact.
func (s *samlIDP) artifact(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.soapRequests = append(s.soapRequests, string(body))
	s.mu.Unlock()
	req := etree.NewDocument()
	if err := req.ReadFromBytes(body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resolve := req.FindElement("//ArtifactResolve")
	art := req.FindElement("//ArtifactResolve/Artifact")
	if resolve == nil || art == nil {
		http.Error(w, "no ArtifactResolve", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	pending, ok := s.artifacts[art.Text()]
	delete(s.artifacts, art.Text())
	s.mu.Unlock()
	if !ok {
		http.Error(w, "unknown artifact", http.StatusBadRequest)
		return
	}
	doc, err := ArtifactResponse(s.entityID, resolve.SelectAttrValue("ID", ""), pending.response, pending.manipulation, s.key, s.cert)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/xml")
	w.Write(doc)
}

// ArtifactResponse wraps response in a signed ArtifactResponse to the
// ArtifactResolve inResponseTo, inside a SOAP envelope, and applies
// manipulation:
//   - artefacto-inresponseto: InResponseTo is another ID;
//   - artefacto-status: the top-level status is Responder;
//   - artefacto-sin-emisor: there is no Issuer;
//   - artefacto-sin-firma: the ArtifactResponse is not signed.
func ArtifactResponse(issuer, inResponseTo string, response []byte, manipulation string, key *rsa.PrivateKey, cert *x509.Certificate) ([]byte, error) {
	inner := etree.NewDocument()
	if err := inner.ReadFromBytes(response); err != nil {
		return nil, err
	}
	if manipulation == "artefacto-inresponseto" {
		inResponseTo = "_" + randHex()
	}
	ar := etree.NewElement("samlp:ArtifactResponse")
	ar.CreateAttr("xmlns:samlp", nsSAMLP)
	ar.CreateAttr("xmlns:saml", nsSAML)
	ar.CreateAttr("ID", "_"+randHex())
	ar.CreateAttr("Version", "2.0")
	ar.CreateAttr("IssueInstant", samlTime(time.Now()))
	ar.CreateAttr("InResponseTo", inResponseTo)
	if manipulation != "artefacto-sin-emisor" {
		ar.CreateElement("saml:Issuer").SetText(issuer)
	}
	status := "urn:oasis:names:tc:SAML:2.0:status:Success"
	if manipulation == "artefacto-status" {
		status = "urn:oasis:names:tc:SAML:2.0:status:Responder"
	}
	ar.CreateElement("samlp:Status").CreateElement("samlp:StatusCode").CreateAttr("Value", status)
	ar.AddChild(inner.Root())
	if manipulation != "artefacto-sin-firma" {
		signed, err := signAssertion(ar, key, cert)
		if err != nil {
			return nil, err
		}
		ar = signed
	}
	env := etree.NewElement("soapenv:Envelope")
	env.CreateAttr("xmlns:soapenv", "http://schemas.xmlsoap.org/soap/envelope/")
	env.CreateElement("soapenv:Body").AddChild(ar)
	doc := etree.NewDocument()
	doc.SetRoot(env)
	return doc.WriteToBytes()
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
//     processes;
//   - audiencia-mayusculas: the Audience is the SP's entity ID in uppercase;
//   - control-extra: none (the saml suite adds a form field);
//   - cifrada, cifrada-sin-assertion: none (sso encrypts the result);
//   - audiencia-referencia: the first character of the Audience is written
//     as a character reference, the same value in another encoding;
//   - the edits of assertionEdits and responseEdits.
//
// Apart from the manipulated elements and the signature over them, the
// Response is the valid one for the same p.
func SAMLResponse(p SAMLParams, manipulation string, key *rsa.PrivateKey, cert *x509.Certificate) ([]byte, error) {
	audience, recipient, notOnOrAfter := p.Audience, p.ACS, p.Now.Add(5*time.Minute)
	edit, known := assertionEdits[manipulation]
	switch manipulation {
	case "", "firma-invalida", "envoltura-firma", "control-extra", "cifrada", "cifrada-sin-assertion", "audiencia-referencia":
	case "audiencia-ajena":
		audience = foreignAudience
	case "audiencia-mayusculas":
		audience = strings.ToUpper(audience)
	case "destinatario-ajeno":
		recipient = foreignRecipient
	case "vencida":
		notOnOrAfter = p.Now.Add(-time.Hour)
	case "id-duplicado":
		p.AssertionID = p.ResponseID
	default:
		if !known && !responseEdits[manipulation] {
			return nil, fmt.Errorf("unknown manipulation %q", manipulation)
		}
	}

	email := p.Email
	if manipulation == "envoltura-firma" {
		email = WrappedSignedEmail
	}
	a := assertion(p, p.AssertionID, email, audience, recipient, notOnOrAfter)
	if edit != nil {
		edit(a, p)
	}
	signed, err := signAssertion(a, key, cert)
	if err != nil {
		return nil, err
	}
	if manipulation == "referencia-distinta" {
		signed.SelectAttr("ID").Value = p.AssertionID + "-otro"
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
	issuer := resp.CreateElement("saml:Issuer")
	issuer.SetText(p.Issuer)
	status := "urn:oasis:names:tc:SAML:2.0:status:Success"
	switch manipulation {
	case "emisor-ajeno":
		issuer.SetText(foreignIssuer)
	case "emisor-formato":
		issuer.CreateAttr("Format", emailFormat)
	case "inresponseto-ajeno":
		resp.SelectAttr("InResponseTo").Value = "_" + randHex()
	case "destino-relativo":
		resp.SelectAttr("Destination").Value = "/sso/saml/acs"
	case "hora-no-utc":
		resp.SelectAttr("IssueInstant").Value = offsetTime(p.Now)
	case "extension-saml":
		resp.CreateElement("samlp:Extensions").CreateElement("saml:Issuer").SetText(p.Issuer)
	case "status-error":
		status = "urn:oasis:names:tc:SAML:2.0:status:Responder"
	case "status-desconocido":
		status = "urn:sello:status:Inventado"
	}
	resp.CreateElement("samlp:Status").CreateElement("samlp:StatusCode").CreateAttr("Value", status)
	if manipulation == "envoltura-firma" {
		resp.AddChild(assertion(p, p.AssertionID+"-unsigned", p.Email, audience, recipient, notOnOrAfter))
	}
	if manipulation == "firma-no-envuelta" {
		// the signature leaves the assertion it references and becomes a
		// sibling of it (saml-core §5.4.1 asks for enveloped signatures)
		sig := signed.SelectElement("Signature")
		signed.RemoveChild(sig)
		resp.AddChild(sig)
	}
	if manipulation != "sin-assertion" {
		resp.AddChild(signed)
	}

	doc := etree.NewDocument()
	doc.SetRoot(resp)
	out, err := doc.WriteToBytes()
	if err == nil && manipulation == "audiencia-referencia" {
		// exclusive C14N turns the reference back into the character, so the
		// digest of the signed assertion does not change
		out = bytes.Replace(out, []byte("<saml:Audience>"+audience[:1]), []byte(fmt.Sprintf("<saml:Audience>&#%d;", audience[0])), 1)
	}
	return out, err
}

// EncryptAssertion replaces the signed assertion of the Response doc with an
// EncryptedAssertion for sp (saml-core §2.3.4 and §6): the content in
// AES-128-CBC and its key transported with RSA-OAEP (MGF1, SHA-1) in an
// EncryptedKey next to the EncryptedData. With cifrada-sin-assertion the
// encrypted content is the email Attribute instead of the assertion.
func EncryptAssertion(doc []byte, manipulation string, sp *rsa.PublicKey) ([]byte, error) {
	d := etree.NewDocument()
	if err := d.ReadFromBytes(doc); err != nil {
		return nil, err
	}
	resp := d.Root()
	a := resp.SelectElement("Assertion")
	if a == nil {
		return nil, fmt.Errorf("no assertion to encrypt")
	}
	plain := a.Copy()
	if manipulation == "cifrada-sin-assertion" {
		plain = a.FindElement("./AttributeStatement/Attribute").Copy()
		plain.CreateAttr("xmlns:saml", nsSAML)
	}
	inner := etree.NewDocument()
	inner.SetRoot(plain)
	text, err := inner.WriteToBytes()
	if err != nil {
		return nil, err
	}
	key, iv := make([]byte, 16), make([]byte, aes.BlockSize)
	rand.Read(key)
	rand.Read(iv)
	pad := aes.BlockSize - len(text)%aes.BlockSize
	text = append(text, bytes.Repeat([]byte{byte(pad)}, pad)...)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	ciphertext := make([]byte, len(text))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, text)
	wrapped, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, sp, key, nil)
	if err != nil {
		return nil, err
	}

	enc := etree.NewElement("saml:EncryptedAssertion")
	data := enc.CreateElement("xenc:EncryptedData")
	data.CreateAttr("xmlns:xenc", nsXENC)
	data.CreateAttr("Type", nsXENC+"Element")
	data.CreateElement("xenc:EncryptionMethod").CreateAttr("Algorithm", nsXENC+"aes128-cbc")
	data.CreateElement("xenc:CipherData").CreateElement("xenc:CipherValue").
		SetText(base64.StdEncoding.EncodeToString(append(iv, ciphertext...)))
	ek := enc.CreateElement("xenc:EncryptedKey")
	ek.CreateAttr("xmlns:xenc", nsXENC)
	method := ek.CreateElement("xenc:EncryptionMethod")
	method.CreateAttr("Algorithm", nsXENC+"rsa-oaep-mgf1p")
	digest := method.CreateElement("ds:DigestMethod")
	digest.CreateAttr("xmlns:ds", nsDS)
	digest.CreateAttr("Algorithm", nsDS+"sha1")
	ek.CreateElement("xenc:CipherData").CreateElement("xenc:CipherValue").SetText(base64.StdEncoding.EncodeToString(wrapped))

	i := a.Index()
	resp.RemoveChild(a)
	resp.InsertChildAt(i, enc)
	return d.WriteToBytes()
}

// Values of the issuer manipulations.
const (
	foreignIssuer   = "http://evil.sello.test:59001/metadata"
	emailFormat     = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	persistentFmt   = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
	nsXSI           = "http://www.w3.org/2001/XMLSchema-instance"
	longIdentifier  = 300
	offsetTimeZone  = 2 * 60 * 60
	futureNotBefore = 10 * time.Minute
)

// responseEdits are the manipulations SAMLResponse applies to the Response
// element itself.
var responseEdits = map[string]bool{"emisor-ajeno": true, "emisor-formato": true, "inresponseto-ajeno": true,
	"destino-relativo": true, "hora-no-utc": true, "extension-saml": true, "status-error": true,
	"status-desconocido": true, "sin-assertion": true, "firma-no-envuelta": true, "referencia-distinta": true}

// assertionEdits change the assertion before it is signed:
//   - sin-authnstatement, sin-subject: the element is removed;
//   - confirmacion-no-bearer: the SubjectConfirmation method is holder-of-key;
//   - emisor-ajeno, emisor-formato: the Issuer is another entity, or has the
//     emailAddress Format (the Response Issuer too);
//   - inresponseto-ajeno: the bearer InResponseTo (and the Response one) is
//     another ID;
//   - version-1: Version is 1.0;
//   - vigencia-invertida: Conditions NotBefore is after NotOnOrAfter;
//   - confirmacion-notbefore: the bearer SubjectConfirmationData has a
//     NotBefore after its NotOnOrAfter;
//   - condiciones-duplicadas: two OneTimeUse and two ProxyRestriction;
//   - nameid-vacio: the NameID is only spaces;
//   - hora-no-utc: every time is written with a +02:00 offset;
//   - sin-xsi-type: a Statement and a Condition without xsi:type;
//   - atributo-nulo: the email attribute gets an xsi:nil value with content;
//   - friendlyname: the email goes in an attribute whose FriendlyName, not
//     Name, is "email", and the NameID is persistent and opaque;
//   - persistente-largo, transitorio-largo: a persistent or transient NameID
//     of longIdentifier characters;
//   - entity-calificado: an entity NameID with NameQualifier;
//   - sesion-vencida: SessionNotOnOrAfter an hour in the past;
//   - un-solo-uso: one OneTimeUse condition.
//
// The Response manipulations are id-duplicado (the assertion has the
// Response ID), referencia-distinta (the assertion ID changes after
// signing), firma-no-envuelta (the signature moves out of the assertion),
// sin-assertion, destino-relativo, extension-saml (an Extensions element in
// the SAML namespace), status-error (Responder with the assertion) and
// status-desconocido (an unknown top-level StatusCode).
var assertionEdits = map[string]func(a *etree.Element, p SAMLParams){
	"sin-authnstatement": func(a *etree.Element, p SAMLParams) { a.RemoveChild(a.SelectElement("AuthnStatement")) },
	"sin-subject":        func(a *etree.Element, p SAMLParams) { a.RemoveChild(a.SelectElement("Subject")) },
	"confirmacion-no-bearer": func(a *etree.Element, p SAMLParams) {
		a.FindElement("./Subject/SubjectConfirmation").SelectAttr("Method").Value = "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"
	},
	"emisor-ajeno":   func(a *etree.Element, p SAMLParams) { a.SelectElement("Issuer").SetText(foreignIssuer) },
	"emisor-formato": func(a *etree.Element, p SAMLParams) { a.SelectElement("Issuer").CreateAttr("Format", emailFormat) },
	"inresponseto-ajeno": func(a *etree.Element, p SAMLParams) {
		a.FindElement("./Subject/SubjectConfirmation/SubjectConfirmationData").SelectAttr("InResponseTo").Value = "_" + randHex()
	},
	"version-1": func(a *etree.Element, p SAMLParams) { a.SelectAttr("Version").Value = "1.0" },
	"vigencia-invertida": func(a *etree.Element, p SAMLParams) {
		a.SelectElement("Conditions").CreateAttr("NotBefore", samlTime(p.Now.Add(futureNotBefore)))
	},
	"confirmacion-notbefore": func(a *etree.Element, p SAMLParams) {
		a.FindElement("./Subject/SubjectConfirmation/SubjectConfirmationData").CreateAttr("NotBefore", samlTime(p.Now.Add(futureNotBefore)))
	},
	"condiciones-duplicadas": func(a *etree.Element, p SAMLParams) {
		c := a.SelectElement("Conditions")
		for i := 0; i < 2; i++ {
			c.CreateElement("saml:OneTimeUse")
		}
		for i := 0; i < 2; i++ {
			c.CreateElement("saml:ProxyRestriction").CreateAttr("Count", "1")
		}
	},
	"nameid-vacio": func(a *etree.Element, p SAMLParams) { a.FindElement("./Subject/NameID").SetText("   ") },
	"hora-no-utc": func(a *etree.Element, p SAMLParams) {
		for _, e := range append([]*etree.Element{a}, a.FindElements(".//*")...) {
			for i, attr := range e.Attr {
				if t, err := time.Parse("2006-01-02T15:04:05Z", attr.Value); err == nil {
					e.Attr[i].Value = offsetTime(t)
				}
			}
		}
	},
	"sin-xsi-type": func(a *etree.Element, p SAMLParams) {
		a.SelectElement("Conditions").CreateElement("saml:Condition")
		a.CreateElement("saml:Statement")
	},
	"atributo-nulo": func(a *etree.Element, p SAMLParams) {
		v := a.FindElement("./AttributeStatement/Attribute").CreateElement("saml:AttributeValue")
		v.CreateAttr("xmlns:xsi", nsXSI)
		v.CreateAttr("xsi:nil", "true")
		v.SetText(p.Email)
	},
	"friendlyname": func(a *etree.Element, p SAMLParams) {
		attr := a.FindElement("./AttributeStatement/Attribute")
		attr.SelectAttr("Name").Value = "urn:sello:otro"
		attr.CreateAttr("FriendlyName", "email")
		n := a.FindElement("./Subject/NameID")
		n.SelectAttr("Format").Value = persistentFmt
		n.SetText("_" + randHex())
	},
	"persistente-largo": func(a *etree.Element, p SAMLParams) { longNameID(a, persistentFmt) },
	"transitorio-largo": func(a *etree.Element, p SAMLParams) {
		longNameID(a, "urn:oasis:names:tc:SAML:2.0:nameid-format:transient")
	},
	"entity-calificado": func(a *etree.Element, p SAMLParams) {
		n := a.FindElement("./Subject/NameID")
		n.SelectAttr("Format").Value = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"
		n.CreateAttr("NameQualifier", p.Issuer)
	},
	"un-solo-uso": func(a *etree.Element, p SAMLParams) { a.SelectElement("Conditions").CreateElement("saml:OneTimeUse") },
	"sesion-vencida": func(a *etree.Element, p SAMLParams) {
		a.SelectElement("AuthnStatement").CreateAttr("SessionNotOnOrAfter", samlTime(p.Now.Add(-time.Hour)))
	},
}

func longNameID(a *etree.Element, format string) {
	n := a.FindElement("./Subject/NameID")
	n.SelectAttr("Format").Value = format
	n.SetText(strings.Repeat("s", longIdentifier))
}

// offsetTime is t as an xs:dateTime with a +02:00 time zone offset.
func offsetTime(t time.Time) string {
	return t.In(time.FixedZone("sello", offsetTimeZone)).Format("2006-01-02T15:04:05-07:00")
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

// artifactForm is the HTTP-Artifact form of saml-bindings §3.6.3.3.
const artifactForm = `<!DOCTYPE html>
<html><body onload="document.forms[0].submit()">
<form method="post" action="%s">
<input type="hidden" name="SAMLart" value="%s">
<input type="hidden" name="RelayState" value="%s">
<input type="submit" value="Continue">
</form>
</body></html>
`

const metadata = `<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="%s">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:ArtifactResolutionService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="%s/artifact" index="0"/>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>
`
