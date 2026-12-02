# ADR 0010 — Proveedor OIDC personalizado por HTTPS y subred no privada

Fecha: 2026-11-27. Mini sprint k2-07. Estado: aceptada dentro del criterio de ingeniería de `AGENTS.md`; no la aprobó nadie más.

## Contexto

La suite `rp-oidc` (C12) da de alta un proveedor OIDC personalizado en `POST /admin/custom-providers` apuntando al IdP de fixtures, como fija la decisión 19 del contrato. El prompt del mini sprint y el contrato lo describen apuntando a `http://idp.sello.test:59000`.

Leído el 2026-11-27 en un clon temporal de `supabase/auth` en `v2.199.0` (commit `0725a1d90cd9fbbb2a26f3baf18afd400a436f66`, ya borrado), el alta y el flujo de login de un proveedor personalizado no aceptan ese emisor:

- `internal/api/custom_oauth_admin.go:571-601` valida el `issuer` (y el `discovery_url`) con `utilities.ValidateOAuthURL`, que **exige `https`** (`internal/utilities/url_validator.go:27-33`) y **rechaza loopback y direcciones privadas RFC 1918** tras resolver el host (`validateIP`, `url_validator.go:122-149`). La descarga del discovery en el alta y en el login usa `FetchURLWithTimeout`, que repite la validación (`url_validator.go:151-212`).
- El IdP de fixtures servía `http` en 59000 y, en la red `sello` por defecto, su contenedor recibe una IP privada (`172.x`). Ambas cosas hacen que el alta falle con «URL must use HTTPS» o «private network addresses».

Por contraste, el grant `id_token` de GHSA-v36f (`internal/api/token_oidc.go` de v2.184.0) resuelve el emisor con go-oidc y `http.DefaultClient`, sin `ValidateOAuthURL`, así que no impone `https` ni bloquea IPs; pero sí usa las raíces TLS del proceso si el emisor es `https`.

## Decisión

Para que el alta y el login del proveedor personalizado funcionen contra el fixture local, sin cambiar el producto:

1. **El IdP OIDC de fixtures sirve HTTPS en 59000** con un certificado autofirmado para `idp.sello.test` (`deploy/keys/idp-oidc-tls.crt/.key`, solo pruebas, `CA:TRUE` + `serverAuth`, SAN `idp.sello.test`). El emisor pasa a ser `https://idp.sello.test:59000`. SAML (59001) y el sitio (53000) siguen en HTTP. Corrección posterior (fixer de k2): el mismo puerto 59000 también responde HTTP plano —el listener mira el primer byte de cada conexión y sirve TLS solo si es un registro de handshake (`0x16`)—, porque el criterio C2 de k1, ya cerrado, lee el discovery en `http://127.0.0.1:59000` y con solo HTTPS recibía 400. El emisor sigue siendo `https://idp.sello.test:59000`.
2. **auth confía en ese certificado** con `SSL_CERT_FILE=/etc/sello/idp-oidc-tls.crt` (montado desde `deploy/keys/`), que crypto/x509 de Go respeta en Linux. En el banco auth no hace otra salida TLS, así que basta esa raíz.
3. **El cliente Go de sello confía en el mismo certificado**: `stack.Client` lo agrega al pool del sistema (`idpRootCAs`) para poder llamar a `POST /control` y seguir los redirects HTTPS del IdP.
4. **La red `sello` usa la subred `192.0.2.0/24`** (TEST-NET-1, RFC 5737), no privada, no enrutada, para que la IP del contenedor del fixture pase `validateIP`. Verificado en esta máquina: `docker network create --subnet 192.0.2.0/24` y `docker compose config` la aceptan (Docker 29.9.3 / Compose 5.7.1).

El grant `id_token` de GHSA-v36f usa el mismo emisor `https://idp.sello.test:59000`: con `SSL_CERT_FILE` puesto, go-oidc confía en el certificado del fixture.

## Consecuencias

- Cambia `deploy/` (compose, Dockerfile de fixtures, claves, env por versión), así que el hash del paquete embebido cambia y `sello up` recrea el banco y la imagen de fixtures.
- `SSL_CERT_FILE` deja al proceso de auth confiando solo en esa raíz para TLS de salida; en el banco no hay otra salida TLS, pero cualquier K que la agregue debe revisar esto (anotar en `LIMITATIONS.md` si aparece).
- La subred `192.0.2.0/24` es del banco entero; las URLs publicadas en `127.0.0.1` y la resolución por nombre no cambian, así que los demás criterios no se ven afectados en su veredicto.
- Esa subred no está entre los proxies internos por defecto de Tomcat (Spring Boot 4.0.9) en el servidor de la Conformance Suite: su nginx resuelve `server` en la red `sello`, Tomcat ignoraba `X-Forwarded-Proto` y la suite respondía 500 a todo (C7 salía 2). `deploy/conformance/docker-compose-prebuilt.yml` fija `SERVER_TOMCAT_REMOTEIP_INTERNALPROXIES` con la lista por defecto más `192.0.2.0/24`.
- Medido en v2.199.0: el flujo de código del proveedor personalizado reenvía el `nonce` que reciba en la query de `/authorize` pero **no lo verifica** en el callback (no hay comprobación de `nonce` en `internal/api/external.go`; `ParseIDToken` se llama con `oidc.Config{SkipClientIDCheck:true}` y go-oidc no revisa `nonce`). La suite decide por caso según las filas de `auth.sessions`, no por una expectativa fija: si auth crea sesión pese a la manipulación, es FALLA; si no, PASA. Un FALLA sigue el camino de §2/§9 del contrato y no se publica aquí.
