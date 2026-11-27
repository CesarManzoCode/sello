# Claves de prueba

**Solo de prueba.** Claves RSA de 2048 bits generadas con `openssl genpkey` para el banco local de sello. Son públicas por estar en el repositorio: no protegen nada y no deben usarse fuera del banco.

| Archivo | Uso |
| --- | --- |
| `jwt.key` | Firma RS256 de los JWT de supabase/auth; su JWK (`kid` `sello-test-jwt`) va en `GOTRUE_JWT_KEYS` de `deploy/auth.env` |
| `saml-sp.key`, `saml-sp.crt` | Clave y certificado de supabase/auth como SP SAML |
| `idp-oidc.key` | Firma del IdP OIDC de fixtures (JWKS en `http://idp.sello.test:59000/jwks`) |
| `idp-saml.key`, `idp-saml.crt` | Clave y certificado del IdP SAML de fixtures (metadata en `http://idp.sello.test:59001/metadata`) |
