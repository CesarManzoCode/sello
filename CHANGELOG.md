# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/).

## [k3] - 2026-11-30

### Añadido

- `sello client ts --seed S`: arnés TypeScript con @supabase/supabase-js 2.119.2 (Node 26.13.0, pnpm 11.25.0, versiones exactas con lockfile). Ejecuta el mismo programa sembrado que el cliente crudo en `refresh-race`, `logout-rotation`, `reuse-revoked` y `password-change`, juzga ambos historiales con el mismo comprobador e imprime `<escenario> CRUDO <veredicto> TS <veredicto>`; sale 0 solo si todos coinciden.
- `sello client nextjs --seed S`: app Next.js 16.4.6 con @supabase/ssr 0.12.7 que refresca la sesión desde `proxy.ts` y desde un componente de servidor. Manda peticiones concurrentes con la misma cookie, guarda cada `Set-Cookie` crudo en `cookies.txt` y juzga el historial.
- `sello client django --seed S`: cliente Django 6.1.3 que corre el flujo PKCE contra el servidor OAuth de supabase/auth (canje con `client_secret_basic`) y los escenarios `logout-rotation`, `reuse-revoked` y `password-change`, con veredictos `CRUDO`/`DJANGO` por escenario.
- `sello metrics --seed S --inject N`: contador Prometheus `sello_refresh_reuse_detected_total` con reúsos inyectados, raspado crudo de sello y del servidor e `injected.txt`.
- `sello migrate --from vA --to vB`: migra supabase/auth con sesiones vivas y compara el estado de cada sesión antes y después, más la última migración en Postgres. Con `--dbs N --traffic`, migra varias bases bajo tráfico y clasifica cada respuesta como `exito`, `esperado`, `transitorio` o `no-clasificado`.
- `sello k8s --seed S`: corre `refresh-race` en un clúster kind con los manifiestos de `deploy/k8s/` y en el banco Docker, y sale 0 si los veredictos `DOCKER` y `K8S` son iguales.
- `sello all [--mem-limit B] [--offline]`: corre el banco, las nueve suites, los seis escenarios, las cuatro regresiones, la conformance, los tres clientes, las métricas y la migración. Escribe `report.txt` con una línea por paso y el pico de memoria de `memory.tsv` (`docker stats` y `VmRSS`, una muestra por segundo). `--offline` instala la tabla nftables `inet sello_offline` mientras corre y la guarda en `offline.txt`.
- `rfc/0001-auth-session-invariant-tests.md`, RFC en el formato de `0000-template.md` de supabase/rfcs (commit `326f528`), en inglés: invariantes de sesión y refresh token escritos, pruebas concurrentes de caja negra contra un modelo y un reproductor por advisory publicado. Cada propuesta cita archivos de `runs/check/k1` y `runs/check/k2` y los advisories públicos; no incluye ningún hallazgo pendiente de reporte.
- `sello rfc-check <archivo>`: imprime `SECCION <nombre> PRESENTE|FALTA` por cada sección de la plantilla (encabezado de nivel 1 exacto) y sale 0 si están todas.
- `make check` incluye `tsc --noEmit` y `node --test` del arnés TypeScript.

### Medido

- `make check`: `selftest: passed=134 failed=0`. Los 11 criterios de salida de K3 pasan, y siguen pasando los 15 de K0, los 12 de K1 y los 11 de K2 (detalle en el README).
- `sello all`: 26 pasos sin salida 2 ni 77, pico de 1404153984 bytes con umbral de 6442450944, 312,9 s. `sello all --offline`: pico de 1468296786 bytes, 270,1 s.
- `sello client ts`, `sello client nextjs`, `sello client django` y `sello k8s`: `MODELO OK` y `DB OK` en todos sus veredictos.
- `sello migrate` de v2.184.0 a v2.199.0: `RESUMEN pasa=4 falla=0` con la migración `20261116120000`; con 3 bases y tráfico, `RESUMEN bases=3 fallas=0` y ninguna respuesta sin clasificar.

### Corregido

- `sello conformance` instalaba httpx y pyparsing con `pip` en cada corrida y no podía correr sin red. El runner ahora es la imagen `sello/conformance-runner:httpx-0.29.0-pyparsing-3.3.3`, que se construye una vez y se reutiliza.
- El banco no se levantaba si un puerto publicado seguía en TIME-WAIT por un paso anterior: `docker compose up` ahora reintenta durante 90 s mientras Docker responda `address already in use`.
- Los contenedores detenidos de la Conformance Suite guardaban el id de una red `sello` ya recreada y no arrancaban; la suite se levanta con `--force-recreate`.
- `sello client nextjs` y `sello client ts` registraban vacío el `error_code` de los refrescos rechazados: supabase-js manda `X-Supabase-Api-Version: 2024-01-01` y auth responde `{"code","message"}`. Ahora leen `code` cuando es una cadena.
- El modelo juzgaba el reúso de refresh tokens con una ventana fija de 10 s, mientras el banco corre con la de `GOTRUE_SECURITY_REFRESH_TOKEN_REUSE_INTERVAL`, que no está definida y vale 0 s. S2 y S4 toman ahora la ventana del banco en `sello run`, `sello client` y `sello migrate`. Con la ventana fija, `sello client nextjs` daba `MODELO VIOLACION regla=S2`.

### Decisiones

- La salida 1 de un paso de `sello all` queda en su línea de `report.txt` y no hace salir 1 a `sello all`, que sale 1 solo si el pico de memoria pasa el umbral (ADR 0013).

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
