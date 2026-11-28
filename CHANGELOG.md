# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/).

## [Sin publicar] - k3

### Añadido

- `rfc/0001-auth-session-invariant-tests.md`, RFC en el formato de `0000-template.md` de supabase/rfcs (commit `326f528`), en inglés: invariantes de sesión y refresh token escritos, pruebas concurrentes de caja negra contra un modelo y un reproductor por advisory publicado. Cada propuesta cita archivos de `runs/check/k1` y `runs/check/k2` y los advisories públicos; no incluye ningún hallazgo pendiente de reporte.
- `sello metrics`, `sello migrate` (con `--dbs` y `--traffic`), `sello client ts|nextjs|django`, `sello k8s` y `sello all` (con `--mem-limit` y `--offline`), de los mini sprints k3-01 a k3-08. No hay corrida de cierre de K3 en `runs/`, así que esta entrada no trae resultados medidos.
- `sello rfc-check <archivo>`: imprime `SECCION <nombre> PRESENTE|FALTA` por cada sección de la plantilla (encabezado de nivel 1 exacto) y sale 0 si están todas.

## [k2] - 2026-11-28

### Añadido

- `norms/sources.json` con los diez textos normativos fijados por sha256, `sello norms fetch` (descarga a `norms/cache/` y comprobación del hash) y `sello norms extract` (oraciones con MUST/MUST NOT de texto de RFC, HTML de OIDC Core y PDF de SAML vía `pdftotext -layout`), que genera `norms/clauses.json` con 1149 cláusulas.
- `norms/applicability.json` (`sello-applicability/1`): cada cláusula de los diez documentos queda como `aplica` o `no-aplica` con su motivo.
- `sello trace`: cruza el registro de casos con las cláusulas resueltas e imprime `FALTA-PRUEBA`, `PRUEBA-SIN-CLAUSULA`, `DOCUMENTADO` y `RESUMEN`.
- Cobertura de trazabilidad (C3) que tiene el código: 1149 cláusulas en `norms/clauses.json`, 508 aplicables y 641 no aplicables con su motivo. Hay 182 casos registrados: 168 normativos que citan cláusulas aplicables y 14 documentados (correo, reglas S5 y S6 del modelo y casos de redirección). Toda cláusula aplicable tiene al menos un caso que la cita, y las reglas S1–S4, S7, S8 y S9 del modelo citan RFC 6749, OAuth 2.1 y RFC 9700. `internal/trace/coverage_test.go` lo comprueba sobre el registro real.
- `sello suite authcode`: código de autorización del servidor OAuth en `/oauth/authorize` y `/oauth/token`. Cubre código de un solo uso, `redirect_uri`, `state`, expiración, autenticación de cliente y respuestas de error.
- `sello suite pkce`: verificador incorrecto, ausente, de otro código y método no permitido, en el servidor OAuth y en el flujo PKCE propio (`/magiclink` con `code_challenge`, enlace leído de Mailpit, `grant_type=pkce`).
- `sello suite redirect`: 16 variantes de `redirect_uri` contra un cliente OAuth registrado y de `redirect_to` contra la lista permitida.
- `sello suite jwt`: verificación independiente del access token contra el JWKS y cinco tokens manipulados (`alg` none, confusión RS256/HS256, `kid` desconocido, `exp` vencido, firma alterada) contra `GET /user`.
- `sello suite idtoken`: `iss`, `aud`, `exp`, `iat`, `nonce` y `at_hash` del ID token del servidor OAuth.
- `sello suite saml` y `sello suite saml-replay`: SP de SAML contra un IdP de fixtures que firma con goxmldsig y manipula firma, audiencia, destinatario, vigencia y envoltura de firma; replay de la misma aserción. Cada caso se decide por HTTP y por `auth.users`/`auth.sessions`.
- `sello suite rp-oidc`: proveedor OIDC personalizado (`/admin/custom-providers`) contra un IdP de fixtures que altera `state`, `nonce`, `iss` y `aud`; cada caso se decide por `auth.sessions`.
- `sello regress ghsa-v36f`: GHSA-v36f-qvww-8w8m en v2.184.0 y v2.185.0 con el proveedor Apple habilitado y un ID token del emisor del atacante.
- `sello conformance`: corre el plan Basic OP de la OpenID Conformance Suite `release-v5.3.5` contra el banco, con la pantalla de consentimiento de fixtures, y concilia los resultados por módulo con los casos de sello en `reconcile.txt`.
- Casos más allá del mínimo del contrato: `authcode.credencial-usuario-protegida`, `authcode.refresco-alcance-reducido`, `jwt.fuera-bmp`, `rp.private-key-jwt`, `rp.userinfo-sin-id-token`, `saml.cifrada`, `saml.cifrada-sin-assertion`, `saml.audiencia-referencia` y `saml.un-solo-uso`. El IdP OIDC de fixtures gana UserInfo y registro de peticiones; el SAML, aserciones cifradas para el SP.

### Medido

- `make check`: `selftest: passed=107 failed=0`. Los 11 criterios de salida de K2 pasan, y siguen pasando los 15 de K0 y los 12 de K1 (detalle en el README).
- `sello regress ghsa-v36f` sale 0: v2.184.0 emite una sesión al ID token del emisor del atacante.

### Corregido

- `sello conformance` salía 2 porque el servidor de la Conformance Suite rechazaba como no-https cada petición que nginx le reenviaba desde la subred del banco; el servidor ahora confía en esa subred como proxy. Además, `run-test-plan.py` abortaba sin exportar tras tres módulos seguidos en `INTERRUPTED` (los que no llegan al código porque el plan no manda PKCE); sello sube ese límite y el plan corre completo.
- El IdP OIDC de fixtures vuelve a responder el discovery por HTTP en 59000 además de HTTPS.
- `pkce.servidor-oauth.metodo-no-permitido` daba PASA con la redirección `302` de error del endpoint de autorización, que no es una respuesta cruda 4xx con `invalid_request`; ahora es NO-APLICA con el `Location` como evidencia (ADR 0012).
- `jwt.PublicKey` exportaba la clave del JWKS a un destino que jwx v3 no acepta y `sello suite jwt` salía 2.

### Decisiones

- La red del banco usa la subred `192.0.2.0/24` y el IdP OIDC de fixtures sirve HTTPS con un certificado de prueba en el que confía auth, para que el alta de proveedores personalizados lo acepte (ADR 0010).
- El banco fija `GOTRUE_JWT_ISSUER` igual a `API_EXTERNAL_URL` (ADR 0009), agrega una entrada exacta a la lista permitida de redirecciones (ADR 0008), habilita SAML y las aserciones de cliente `private_key_jwt`.
- Las cláusulas de SAML Artifact y SOAP del lado del SP son aplicables (ADR 0007); el replay SAML se prueba con y sin `RelayState` (ADR 0011).

## [k1] - 2026-11-27

### Añadido

- `sello up [--version vX]` y `sello down`: banco local en Docker Compose con `supabase/auth` v2.199.0, `postgres:15.20` en tmpfs, Mailpit v1.34.0 e IdP OIDC y SAML mínimos propios; los archivos de despliegue van embebidos en el binario.
- `sello suite email`: contraseña errónea, magic link y OTP de correo (primer uso, segundo uso y vencido), con el enlace y el código leídos del mensaje crudo de Mailpit. Cada corrida deja `http.jsonl` con todos los intercambios HTTP, `report.txt` y `meta.json`.
- Modelo de sesiones y refresh tokens con las reglas S1–S9 (un solo uso, ventana de reúso, padre, familia, logout, cambio de contraseña, AAL, código de autorización, sesión terminada), el mismo para refresh tokens v1 y v2.
- Comprobador de historiales: busca un orden lineal compatible con el tiempo real que el modelo acepte e informa la primera violación con su operación y su regla.
- `sello run <escenario> --seed S [--n N] [--rt-version 1|2] [--version vX]` y `sello repeat <escenario> --seed S --k K`: escenarios `refresh-race`, `logout-rotation`, `reuse-revoked`, `password-change`, `mfa-refresh` y `code-double-exchange`, generados desde la semilla con barrera de arranque y dos clientes de ruido. Cada corrida deja `http.jsonl`, `history.jsonl`, `db.json`, `verdict.txt` y `meta.json`.
- Observación de Postgres tras cada escenario: `auth.sessions`, `auth.refresh_tokens` y `auth.mfa_amr_claims` se comparan con el estado final del modelo (`DB OK` o `DB DIFERENCIA`).
- `sello reduce <dir-corrida> --out <dir-hallazgo>` y `sello repro <dir-hallazgo> --k K`: reducción ddmin de un historial violatorio a un paquete de hallazgo que se reproduce con un solo comando desde un directorio vacío; si no reproduce K de K queda `descartado`.
- `sello regress <id> [--version vX]` con `ghsa-3529` (v2.163.0/v2.163.1), `ant-cgr7y3j8` y `ant-ct4zxp4z` (v2.193.0/v2.193.1), decididas desde la evidencia cruda.

### Medido

- `make check`: `selftest: passed=64 failed=0`. Los 12 criterios de salida de K1 pasan (detalle en el README).

### Decisiones

- El banco limita el pool de conexiones de supabase/auth a 50 (`GOTRUE_DB_MAX_POOL_SIZE=50`); su motivo y su alcance están en `LIMITATIONS.md`.
- La regresión de ANT-2026-CT4ZXP4Z rota el refresh token en secuencia antes de verificar el MFA.

## [k0] - 2026-11-26

### Añadido

- Fundación del proyecto: contrato del sistema con sus decisiones cerradas (`vault/CONTRACT.md`), investigación con fuentes y revisiones fijadas (`vault/RESEARCH.md`), comando único de chequeo (`make check`) y CI que lo corre.

### Decisiones

- Verificador en Go 1.27.4 contra `supabase/auth` v2.199.0; regresiones con v2.163.0/v2.163.1, v2.184.0/v2.185.0 y v2.193.0/v2.193.1.
- IdP OIDC y SAML propios y mínimos para poder emitir respuestas manipuladas.
- El veredicto sobre supabase/auth es un resultado de la corrida; un hallazgo solo cuenta si se reproduce con su paquete mínimo y uno nuevo se reporta a Supabase antes de publicarse.
