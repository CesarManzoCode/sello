// Command fixtures runs the bench identity providers, OIDC over HTTPS on 59000
// and SAML on 59001, and the site with the consent screen on 53000.
package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"log"
	"net/http"
	"os"

	"github.com/CesarManzoCode/sello/internal/fixtures"
)

func main() {
	k, err := x509.ParsePKCS8PrivateKey(readPEM("/keys/idp-oidc.key"))
	if err != nil {
		log.Fatal(err)
	}
	samlKey, err := x509.ParsePKCS8PrivateKey(readPEM("/keys/idp-saml.key"))
	if err != nil {
		log.Fatal(err)
	}
	cert, err := x509.ParseCertificate(readPEM("/keys/idp-saml.crt"))
	if err != nil {
		log.Fatal(err)
	}
	sp, err := x509.ParseCertificate(readPEM("/keys/saml-sp.crt"))
	if err != nil {
		log.Fatal(err)
	}
	oidc := fixtures.OIDC("https://idp.sello.test:59000", k.(*rsa.PrivateKey), "sello-test-idp-oidc")
	go func() {
		log.Fatal(http.ListenAndServeTLS(":59000", "/keys/idp-oidc-tls.crt", "/keys/idp-oidc-tls.key", oidc))
	}()
	go func() { log.Fatal(http.ListenAndServe(":53000", fixtures.Site())) }()
	log.Fatal(http.ListenAndServe(":59001", fixtures.SAML("http://idp.sello.test:59001", samlKey.(*rsa.PrivateKey), cert, sp.PublicKey.(*rsa.PublicKey))))
}

func readPEM(path string) []byte {
	data, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}
	b, _ := pem.Decode(data)
	if b == nil {
		log.Fatalf("%s: no PEM block", path)
	}
	return b.Bytes
}
