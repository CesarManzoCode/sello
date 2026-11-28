// Command fixtures runs the bench identity providers, OIDC over HTTPS on 59000
// (which also answers plain HTTP) and SAML on 59001, and the site with the
// consent screen on 53000.
package main

import (
	"bufio"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"log"
	"net"
	"net/http"
	"os"
	"time"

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
	tlsCert, err := tls.LoadX509KeyPair("/keys/idp-oidc-tls.crt", "/keys/idp-oidc-tls.key")
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", ":59000")
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		log.Fatal(http.Serve(eitherListener{ln, &tls.Config{Certificates: []tls.Certificate{tlsCert}}}, oidc))
	}()
	go func() { log.Fatal(http.ListenAndServe(":53000", fixtures.Site())) }()
	log.Fatal(http.ListenAndServe(":59001", fixtures.SAML("http://idp.sello.test:59001", samlKey.(*rsa.PrivateKey), cert, sp.PublicKey.(*rsa.PublicKey))))
}

// eitherListener serves TLS when a connection starts with a TLS handshake
// record (0x16) and plain HTTP otherwise: auth needs https for the issuer
// (vault/adr/0010-proveedor-oidc-personalizado.md), and the bench contract
// still reaches the discovery document over http on the same port.
type eitherListener struct {
	net.Listener
	config *tls.Config
}

func (l eitherListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	r := bufio.NewReader(c)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	first, err := r.Peek(1)
	c.SetReadDeadline(time.Time{})
	pc := peekedConn{c, r}
	if err == nil && first[0] == 0x16 {
		return tls.Server(pc, l.config), nil
	}
	return pc, nil
}

type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c peekedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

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
