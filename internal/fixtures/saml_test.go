package fixtures

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"html"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

var testSAML = SAMLParams{
	Issuer:       "http://idp.sello.test:59001/metadata",
	Audience:     "http://auth.sello.test:9999/sso/saml/metadata",
	ACS:          "http://auth.sello.test:9999/sso/saml/acs",
	InResponseTo: "id-sello-test-request",
	Email:        "saml.valida@saml.sello.test",
	ResponseID:   "_sello-test-response",
	AssertionID:  "_sello-test-assertion",
}

func newSAMLKey(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// goxmldsig rejects a certificate outside its validity period.
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

// build returns the root of the Response for p with manipulation.
func build(t *testing.T, p SAMLParams, manipulation string, key *rsa.PrivateKey, cert *x509.Certificate) *etree.Element {
	t.Helper()
	b, err := SAMLResponse(p, manipulation, key, cert)
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(b); err != nil {
		t.Fatal(err)
	}
	return doc.Root()
}

// verifySAML checks the enveloped signature of el against the IdP certificate.
func verifySAML(cert *x509.Certificate, el *etree.Element) error {
	_, err := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}}).Validate(el)
	return err
}

// field is an element text (attr "") or attribute, by path from the Response.
type field struct{ path, attr string }

var (
	audience     = field{"./Assertion/Conditions/AudienceRestriction/Audience", ""}
	destination  = field{".", "Destination"}
	recipient    = field{"./Assertion/Subject/SubjectConfirmation/SubjectConfirmationData", "Recipient"}
	confirmUntil = field{"./Assertion/Subject/SubjectConfirmation/SubjectConfirmationData", "NotOnOrAfter"}
	conditionsTo = field{"./Assertion/Conditions", "NotOnOrAfter"}
	sigValue     = field{"./Assertion/Signature/SignatureValue", ""}
	nameID       = field{"./Assertion/Subject/NameID", ""}
)

func get(t *testing.T, root *etree.Element, f field) string {
	t.Helper()
	el := root.FindElement(f.path)
	if el == nil {
		t.Fatalf("no element %s", f.path)
	}
	if f.attr == "" {
		return el.Text()
	}
	return el.SelectAttrValue(f.attr, "")
}

// blank serializes a copy of root with the fields emptied and, if dropSig,
// without the assertion signature.
func blank(t *testing.T, root *etree.Element, dropSig bool, fs ...field) string {
	t.Helper()
	root = root.Copy()
	for _, f := range fs {
		get(t, root, f)
		if el := root.FindElement(f.path); f.attr == "" {
			el.SetText("")
		} else {
			el.CreateAttr(f.attr, "")
		}
	}
	if sig := root.FindElement("./Assertion/Signature"); dropSig && sig != nil {
		sig.Parent().RemoveChild(sig)
	}
	return serialize(t, root)
}

func serialize(t *testing.T, el *etree.Element) string {
	t.Helper()
	doc := etree.NewDocument()
	doc.SetRoot(el.Copy())
	s, err := doc.WriteToString()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSAMLValidVerifies(t *testing.T) {
	key, cert := newSAMLKey(t)
	p := testSAML
	p.Now = time.Now()
	root := build(t, p, "", key, cert)
	as := root.SelectElements("Assertion")
	if len(as) != 1 {
		t.Fatalf("%d assertions, want 1", len(as))
	}
	if err := verifySAML(cert, as[0]); err != nil {
		t.Fatalf("valid assertion does not verify: %v", err)
	}
	want := map[field]string{audience: p.Audience, destination: p.ACS, recipient: p.ACS, nameID: p.Email,
		{".", "InResponseTo"}: p.InResponseTo, {"./Assertion/Subject/SubjectConfirmation/SubjectConfirmationData", "InResponseTo"}: p.InResponseTo}
	for f, v := range want {
		if got := get(t, root, f); got != v {
			t.Errorf("%s@%s = %q, want %q", f.path, f.attr, got, v)
		}
	}
	for _, f := range []field{confirmUntil, conditionsTo} {
		until, err := time.Parse(time.RFC3339, get(t, root, f))
		if err != nil || !until.After(p.Now) {
			t.Errorf("%s@%s = %v (%v), want after now", f.path, f.attr, until, err)
		}
	}
}

func TestSAMLInvalidSignature(t *testing.T) {
	key, cert := newSAMLKey(t)
	p := testSAML
	p.Now = time.Now()
	valid, bad := build(t, p, "", key, cert), build(t, p, "firma-invalida", key, cert)
	if err := verifySAML(cert, bad.SelectElement("Assertion")); err == nil {
		t.Fatal("firma-invalida assertion verifies")
	}
	if get(t, bad, sigValue) == get(t, valid, sigValue) {
		t.Fatal("SignatureValue unchanged")
	}
	if blank(t, bad, false, sigValue) != blank(t, valid, false, sigValue) {
		t.Fatal("firma-invalida changes more than the SignatureValue")
	}
}

// TestSAMLManipulatedElement checks that each manipulation keeps a valid
// signature and changes exactly its elements, so a rejection can only come
// from them.
func TestSAMLManipulatedElement(t *testing.T) {
	key, cert := newSAMLKey(t)
	p := testSAML
	p.Now = time.Now()
	valid := build(t, p, "", key, cert)
	for manipulation, fs := range map[string][]field{
		"audiencia-ajena":    {audience},
		"destinatario-ajeno": {destination, recipient},
		"vencida":            {confirmUntil, conditionsTo},
	} {
		root := build(t, p, manipulation, key, cert)
		if err := verifySAML(cert, root.SelectElement("Assertion")); err != nil {
			t.Errorf("%s: signature does not verify: %v", manipulation, err)
		}
		for _, f := range fs {
			if get(t, root, f) == get(t, valid, f) {
				t.Errorf("%s: %s@%s unchanged", manipulation, f.path, f.attr)
			}
		}
		if blank(t, root, true, fs...) != blank(t, valid, true, fs...) {
			t.Errorf("%s: changes more than %v", manipulation, fs)
		}
	}
	for _, f := range []field{confirmUntil, conditionsTo} {
		root := build(t, p, "vencida", key, cert)
		if until, err := time.Parse(time.RFC3339, get(t, root, f)); err != nil || !until.Before(p.Now) {
			t.Errorf("vencida: %s@%s = %v (%v), want before now", f.path, f.attr, until, err)
		}
	}
}

func TestSAMLWrapping(t *testing.T) {
	key, cert := newSAMLKey(t)
	p := testSAML
	p.Now = time.Now()
	root := build(t, p, "envoltura-firma", key, cert)
	as := root.SelectElements("Assertion")
	if len(as) != 2 {
		t.Fatalf("%d assertions, want 2", len(as))
	}
	processed, signed := as[0], as[1]
	if processed.SelectElement("Signature") != nil || verifySAML(cert, processed) == nil {
		t.Fatal("the processed assertion is signed")
	}
	if got := processed.FindElement("./Subject/NameID").Text(); got != p.Email {
		t.Fatalf("processed NameID %q, want %q", got, p.Email)
	}
	if processed.SelectAttrValue("ID", "") == signed.SelectAttrValue("ID", "") {
		t.Fatal("both assertions share the ID")
	}
	if err := verifySAML(cert, signed); err != nil {
		t.Fatalf("the kept signed assertion does not verify: %v", err)
	}
	// The kept assertion is byte for byte the valid one of WrappedSignedEmail.
	q := p
	q.Email = WrappedSignedEmail
	if serialize(t, signed) != serialize(t, build(t, q, "", key, cert).SelectElement("Assertion")) {
		t.Fatal("the signed assertion is not the valid one of WrappedSignedEmail")
	}
}

// TestSAMLSSO drives /sso as the SP does: the control, then an AuthnRequest by
// HTTP-Redirect, and reads the HTTP-POST form.
func TestSAMLSSO(t *testing.T) {
	key, cert := newSAMLKey(t)
	srv := httptest.NewServer(SAML("http://idp.sello.test:59001", key, cert, &key.PublicKey))
	defer srv.Close()
	ctl, err := srv.Client().Post(srv.URL+"/control", "application/json", strings.NewReader(`{"manipulation":"","email":"saml.valida@saml.sello.test"}`))
	if err != nil || ctl.StatusCode != http.StatusOK {
		t.Fatalf("control: %v %v", ctl, err)
	}

	req := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="id-sso-test" AssertionConsumerServiceURL="` + testSAML.ACS + `"><saml:Issuer>` + testSAML.Audience + `</saml:Issuer></samlp:AuthnRequest>`
	var buf bytes.Buffer
	fw, _ := flate.NewWriter(&buf, flate.BestCompression)
	io.WriteString(fw, req)
	fw.Close()
	q := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(buf.Bytes())}, "RelayState": {"sello-relay-state"}}
	resp, err := srv.Client().Get(srv.URL + "/sso?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	formValue := func(re string) string {
		m := regexp.MustCompile(re).FindStringSubmatch(string(body))
		if m == nil {
			t.Fatalf("no %s in %s", re, body)
		}
		return html.UnescapeString(m[1])
	}
	if got := formValue(`action="([^"]*)"`); got != testSAML.ACS {
		t.Fatalf("form action %q, want %q", got, testSAML.ACS)
	}
	if got := formValue(`name="RelayState" value="([^"]*)"`); got != "sello-relay-state" {
		t.Fatalf("RelayState %q", got)
	}
	raw, err := base64.StdEncoding.DecodeString(formValue(`name="SAMLResponse" value="([^"]*)"`))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		InResponseTo string `xml:"InResponseTo,attr"`
		Audience     string `xml:"Assertion>Conditions>AudienceRestriction>Audience"`
	}
	if err := xml.Unmarshal(raw, &got); err != nil || got.InResponseTo != "id-sso-test" || got.Audience != testSAML.Audience {
		t.Fatalf("response %+v: %v", got, err)
	}
}

func TestSAMLMetadata(t *testing.T) {
	key, cert := newSAMLKey(t)
	srv := httptest.NewServer(SAML("http://idp.sello.test:59001", key, cert, &key.PublicKey))
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL + "/metadata")
	if err != nil {
		t.Fatal(err)
	}
	var md struct {
		XMLName  xml.Name
		EntityID string `xml:"entityID,attr"`
	}
	if err := xml.NewDecoder(resp.Body).Decode(&md); err != nil || md.XMLName.Local != "EntityDescriptor" || md.EntityID == "" {
		t.Fatalf("metadata %+v: %v", md, err)
	}
}
