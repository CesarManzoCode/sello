package fixtures

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/xml"
	"math/big"
	"net/http/httptest"
	"testing"
)

func TestOIDCDiscovery(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	srv := httptest.NewServer(OIDC("http://idp.sello.test:59000", &key.PublicKey, "k"))
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil || doc["issuer"] == nil || doc["jwks_uri"] == nil {
		t.Fatalf("discovery %v: %v", doc, err)
	}
}

func TestSAMLMetadata(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	srv := httptest.NewServer(SAML("http://idp.sello.test:59001", cert))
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
