# Claves de prueba

**Solo de prueba.** Claves RSA de 2048 bits generadas con `openssl genpkey` para el banco local de sello. Son públicas por estar en el repositorio: no protegen nada y no deben usarse fuera del banco.

| Archivo | Uso |
| --- | --- |
| `jwt.key` | Firma RS256 de los JWT de supabase/auth; su JWK (`kid` `sello-test-jwt`) va en `GOTRUE_JWT_KEYS` de `deploy/auth.env` |
| `saml-sp.key`, `saml-sp.crt` | Clave y certificado de supabase/auth como SP SAML; el IdP SAML de fixtures cifra con `saml-sp.crt` las aserciones de los casos `saml.cifrada*` |
| `client-assertion.key` | Firma RS256 de las aserciones de cliente (`private_key_jwt`) que supabase/auth envía a los proveedores OIDC personalizados; su JWK (`kid` `sello-test-client-assertion`) va en `GOTRUE_EXPERIMENTAL_CLIENT_ASSERTION_KEYS` de `deploy/auth.env` |
| `idp-oidc.key` | Firma del IdP OIDC de fixtures (JWKS en `https://idp.sello.test:59000/jwks`) |
| `idp-oidc-tls.crt`, `idp-oidc-tls.key` | Certificado TLS autofirmado (SAN `idp.sello.test`) con el que el IdP OIDC de fixtures sirve HTTPS en 59000; auth lo confía con `SSL_CERT_FILE` (ADR 0010) |
| `idp-saml.key`, `idp-saml.crt` | Clave y certificado del IdP SAML de fixtures (metadata en `http://idp.sello.test:59001/metadata`) |
