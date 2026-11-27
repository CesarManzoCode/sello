# Investigación — fuentes primarias con revisión fijada

Toda versión, bandera o formato que usa sello sale de esta lista. Cada entrada se verificó el 2026-11-26 en esta máquina (Arch Linux, x86-64, 12 núcleos, 14 GiB visibles de RAM) y en su fuente oficial. Etiquetas: **[hecho]** observado con la fuente indicada; **[hipótesis]** pendiente de medir en un K; **[no encontrado]** buscado sin resultado.

## 1. Servidor bajo prueba: supabase/auth

| Uso | Etiqueta git | Commit | Imagen Docker |
| --- | --- | --- | --- |
| Versión fijada del banco | `v2.199.0` (2026-11-25) | `0725a1d90cd9fbbb2a26f3baf18afd400a436f66` | `supabase/auth:v2.199.0` |
| Antes de los parches del 2026-07-14 | `v2.193.0` (2026-07-13) | `94460b929edb475e39e87dee0d4faeab6896f6f1` | `supabase/auth:v2.193.0` |
| Con los parches del 2026-07-14 | `v2.193.1` (2026-07-20) | `6b7b8e6033c988905fa56e5534b0112ad193aba3` | `supabase/auth:v2.193.1` |
| GHSA-3529 vulnerable | `v2.163.0` | `14b375f8377e1ed2018df005a22fcb92ae3e205c` | `supabase/auth:v2.163.0` |
| GHSA-3529 corregida | `v2.163.1` | `39459c1f2653b6fcd2f47a4a3a77038fb2d545e2` | `supabase/auth:v2.163.1` |
| GHSA-v36f vulnerable / migración A | `v2.184.0` (2025-12-09) | `6a8fc26f6042ba92cda51bc62b70f1b61c2cd12e` | `supabase/auth:v2.184.0` |
| GHSA-v36f corregida | `v2.185.0` (2026-01-12) | `711763ce9c68c2b133e2f284e9e5fe6db56e3be1` | `supabase/auth:v2.185.0` |

- [hecho] Etiquetas y commits: `gh api repos/supabase/auth/git/refs/tags/<tag>`; las siete imágenes responden 200 en `https://hub.docker.com/v2/repositories/supabase/auth/tags/<tag>`.
- [hecho] La imagen oficial se construye desde `Dockerfile` del mismo tag: `FROM golang:1.27.4-alpine3.23` para compilar, `alpine:3` para correr, `CMD ["auth"]`, migraciones en `/usr/local/etc/auth/migrations` (`GOTRUE_DB_MIGRATIONS_PATH`).
- [hecho] Postgres de desarrollo de upstream: `Dockerfile.postgres.dev` usa `postgres:15` y `hack/init_postgres.sql` crea `supabase_auth_admin` y el esquema `auth`. sello fija `postgres:15.20` (200 en Docker Hub).
- [hecho] Rutas en `internal/api/api.go` de v2.199.0: `/health`, `/.well-known/jwks.json`, `/.well-known/openid-configuration`, `/token` (grants `password`, `refresh_token`, `id_token`, `pkce`, `web3`), `/verify`, `/otp`, `/logout` (`scope` = `global`|`local`|`others`), `/user`, `/factors`, `/sso`, `/sso/saml/acs`, `/sso/saml/metadata`, `/admin/users`, `/admin/sso/providers`, `/admin/oauth/clients`, `/admin/custom-providers`, y el servidor OAuth: `/oauth/authorize`, `/oauth/token`, `/oauth/userinfo`, `/oauth/clients/register`, `/oauth/authorizations/{authorization_id}` (GET) y `/oauth/authorizations/{authorization_id}/consent` (POST).
- [hecho] Configuración en `internal/conf/configuration.go` de v2.199.0: `OAuthServerConfiguration{Enabled, AllowDynamicRegistration, AuthorizationPath, AuthorizationTTL=10m, DefaultScope=email}` bajo el prefijo `OAUTH_SERVER`; seguridad: `RefreshTokenAlgorithmVersion` (0, 1 o 2), `RefreshTokenUpgradePercentage`, `RefreshTokenRotationEnabled` (por defecto true), `RefreshTokenReuseInterval`, `RefreshTokenAllowReuse`; `SAMLConfiguration{Enabled, PrivateKey, PrivateKeyNext, AllowEncryptedAssertions, RelayStateValidityPeriod}`; `JWTConfiguration{Secret, Exp, Aud, Issuer, KeyID, Keys, ValidMethods, ...}`; `MetricsConfig{Enabled, Exporter=opentelemetry, OTEL_EXPORTER_PROMETHEUS_HOST=0.0.0.0, OTEL_EXPORTER_PROMETHEUS_PORT=9100}`; `Mailer.ExternalHosts`.
- [hecho] `internal/tokens/service.go` de v2.199.0: `RefreshTokenGrant` devuelve el token activo si se presenta su padre revocado; si no, permite el reúso dentro de `RefreshTokenReuseInterval` contado desde `token.UpdatedAt`; fuera de la ventana y con rotación activa llama `models.RevokeTokenFamily` y responde `refresh_token_already_used`. Encabezados `sb-auth-refresh-token-reuse` y `sb-auth-refresh-token-reuse-cause`. El algoritmo v2 guarda `refresh_token_counter` y `refresh_token_hmac_key` en `auth.sessions` (migración `20251007112900_add_session_refresh_token_columns`).
- [hecho] `internal/models/user.go:524`: cambiar la contraseña llama `LogoutAllExceptMe` (borra todas las sesiones del usuario salvo la actual). `internal/models/sessions.go:364`: `Logout` borra todas las sesiones del usuario.
- [hecho] El ID token del servidor OAuth (`GenerateIDToken`) incluye `nonce` si vino en la autorización; el código de v2.199.0 no emite `at_hash` (solo `token_oidc.go` lo lee como RP).
- [hecho] Como RP, `internal/api/provider/custom_oauth.go` valida el `id_token` de proveedores OIDC personalizados con `ParseIDToken` (go-oidc); los proveedores personalizados se dan de alta en `/admin/custom-providers`.
- [hecho] Migraciones: v2.184.0 tiene 65 archivos (última `20251201000000_add_oauth_client_states_table`), v2.193.0 y v2.193.1 tienen 70, v2.199.0 tiene 78 (última `20261116120000_add_client_auth_method_to_custom_oauth_providers`). Hay comando `auth migrate` (`cmd/migrate_cmd.go`).
- [hecho] Política de seguridad: `SECURITY.md` de supabase/auth remite a https://hackerone.com/supabase y pide no abrir issues públicos.

## 2. Hallazgos públicos que sello reproduce

- [hecho] ANT-2026-CGR7Y3J8, «OAuth authorization code single-use not enforced atomically»: `internal/api/oauthserver/handlers.go:416`, hallado por análisis estático sin reproductor. Corrección `bdbf01eb99ac8750bfa6ec06626002673cf5479d` (#2612, 2026-07-14): bloquea la autorización con `FindOAuthServerAuthorizationByIDForUpdate` dentro de la transacción; prueba upstream `TestAuthCodeReplayRace` con 10 canjes concurrentes que espera 1 éxito. https://red.anthropic.com/2026/cvd/findings/ANT-2026-CGR7Y3J8
- [hecho] ANT-2026-CT4ZXP4Z, «Parent refresh token of post-MFA token yields AAL2 without MFA»: `internal/tokens/service.go:376`, flujo de refresh token v1, sin reproductor. Corrección `87480005e2c3a16e35e5f6eacb97ea22b82ac9a5` (#2624, «fix: ensure legacy refresh token revoked», 2026-07-14). https://red.anthropic.com/2026/cvd/findings/ANT-2026-CT4ZXP4Z
- [hecho] Ambas correcciones están en `gh api repos/supabase/auth/compare/v2.193.0...v2.193.1` y en ningún release anterior; por eso el par es v2.193.0 / v2.193.1.
- [hecho] GHSA-3529-5m8x-rpv3 (alta, 2024-11-06): envenenamiento de enlaces de correo con `X-Forwarded-Host`/`X-Forwarded-Proto`; rango vulnerable `v2.67.1-v2.163.0`, corregida en `v2.163.1`. `gh api repos/supabase/auth/security-advisories`.
- [hecho] GHSA-v36f-qvww-8w8m (moderada, 2026-03-11): sesiones para usuarios arbitrarios con ID tokens de un emisor controlado por el atacante cuando Apple o Azure están habilitados; vulnerable `< 2.185.0`. Corrección `cb79a7414e8b2bff30113bdf2b9ec6d6e93c1146` («fix: additional provider and issuer checks», 2026-01-12): antes, con `provider=apple` se usaba el `issuer` del cuerpo de la petición tal cual; después se exige que el emisor detectado en el token sea de Apple y que coincida con el pedido.
- [hipótesis] GHSA-v36f se reproduce en local con un emisor OIDC propio, porque antes del parche el emisor lo elige la petición y no hace falta emular a Apple. Se mide en K2.

## 3. Textos normativos (sha256 de los bytes descargados)

| Id en sello | Documento | URL | sha256 |
| --- | --- | --- | --- |
| `rfc6749` | RFC 6749 | https://www.rfc-editor.org/rfc/rfc6749.txt | `f204fc8661d6c92d2ec6e0b54808f961a9ad26e792f57f312d9528335519bd71` |
| `rfc7636` | RFC 7636 | https://www.rfc-editor.org/rfc/rfc7636.txt | `1972e5d81cbaba7066cfd46374207bc2b4546b085ed5dd9b034e79e023e0ca31` |
| `oauth21` | draft-ietf-oauth-v2-1-17 (31 oct 2026) | https://www.ietf.org/archive/id/draft-ietf-oauth-v2-1-17.txt | `5762f86fef656f4d5afd1d2fbd3bb79cbd25bbcba8c856dc7e0ad4851437b2a7` |
| `rfc9700` | RFC 9700 | https://www.rfc-editor.org/rfc/rfc9700.txt | `9919d061d40a97886ca866b51c69389b6c81c65cd4b979056c14fdbebfcf622a` |
| `oidc-core` | OpenID Connect Core 1.0 con errata set 2 | https://openid.net/specs/openid-connect-core-1_0.html | `4d016752a645e8a3c259baa4173b5a90cb6c82898ce868fc8444adde262a5aed` |
| `rfc7515` | RFC 7515 | https://www.rfc-editor.org/rfc/rfc7515.txt | `ecbf84674118e62526511c1237e1deaa86aada86d25b247623a2a7e04ae62e40` |
| `rfc7519` | RFC 7519 | https://www.rfc-editor.org/rfc/rfc7519.txt | `fecd930e9ccf2276b95c0017c6c4ff5d09352e4bc3c7629946447894e0f97248` |
| `saml-core` | SAML 2.0 Core (OASIS, 15 mar 2005) | https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf | `dc0890f88bfe862c9b39672bed76e2dcb0bedb03491cc41c161aea472b0468ab` |
| `saml-profiles` | SAML 2.0 Profiles | https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf | `5df9b874551941c7f03cb9270e67ea44f426b44a8fa642b8cf261064cc6f7de2` |
| `saml-bindings` | SAML 2.0 Bindings | https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf | `80dde7953739eeb306484888ea128dd214e2b4a5dd16fbcbb231ef7ae18fa3f1` |

- [hecho] El datatracker reporta la revisión 17 como la última del borrador OAuth 2.1 (`https://datatracker.ietf.org/api/v1/doc/document/draft-ietf-oauth-v2-1/`, `rev: 17`, 2026-10-31). Sigue siendo borrador.
- [hecho] La URL de OIDC Core sin sufijo y la de `-errata2` sirven bytes idénticos; el título es «Final: OpenID Connect Core 1.0 incorporating errata set 2».
- [hecho] Ocurrencias de `MUST`/`MUST NOT` (cuenta bruta con grep, no cláusulas): rfc6749 129, rfc7636 12, rfc9700 64, rfc7515 62, rfc7519 28, oauth21 201, oidc-core 255, saml-core 204, saml-profiles 187, saml-bindings 97.
- [hecho] `pdftotext` 26.11.0 (poppler) está instalado y extrae el texto de los tres PDF de SAML.
- [hecho] Replay SAML: saml-profiles §4.1.4.5 (POST-Specific Processing Rules), línea 602 del PDF: «The service provider MUST ensure that bearer assertions are not replayed, by maintaining the set of used ID values for the length of time for which the assertion would be considered valid based on the NotOnOrAfter attribute». InResponseTo: §4.1.4.3 exige que iguale el ID del `<AuthnRequest>` original salvo respuesta no solicitada (§4.1.5), en cuyo caso no debe estar presente.
- [hecho] En `internal/api/samlacs.go` de v2.199.0 aparecen `RelayState` y su vigencia; no aparece un registro de IDs de aserción usados. El resultado del replay se mide en K2.

## 4. OpenID Foundation Conformance Suite

- [hecho] Etiqueta `release-v5.3.5`, commit `246b2c14b8562012b02d0ac462d667fe49e1a937` (2026-11-24), en https://gitlab.com/openid/conformance-suite.
- [hecho] `docker-compose-prebuilt.yml` del tag: servicios `mongodb` (`mongo:6.0.13`), `nginx` (`registry.gitlab.com/openid/conformance-suite/nginx:${IMAGE_TAG}`, puertos 8443/8444, alias `localhost.emobix.co.uk`) y `server` (`registry.gitlab.com/openid/conformance-suite:${IMAGE_TAG}`, `BASE_URL` por defecto `https://localhost.emobix.co.uk:8443`). El registro tiene las etiquetas `release-v5.3.5` de ambas imágenes.
- [hecho] Plan `oidcc-basic-certification-test-plan`, nombre visible «OpenID Connect Core: Basic Certification Profile Authorization server test» (`OIDCCBasicTestPlan.java`). En `.gitlab-ci/run-tests.sh` se invoca como `oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client] <config.json>`.
- [hecho] Ejecución sin interfaz: `scripts/run-test-plan.py`; dependencias `scripts/requirements.txt` = `httpx`, `pyparsing` (sin versión). Versiones actuales en PyPI: httpx 0.29.0, pyparsing 3.3.3.
- [hecho] La pantalla de login del OP se automatiza con la clave `browser` del JSON de configuración del plan: lista de `{match, tasks:[{task, match, optional, commands}]}` con comandos `["text","name",<campo>,<valor>]`, `["click","class",<clase>]` y `["wait","id","submission_complete",10]` (ejemplo `.gitlab-ci/local-provider-oidcc-conformance-config.json`).
- [no encontrado] Si supabase/auth corre algún perfil de la suite en su CI.

## 5. Herramientas locales verificadas

| Herramienta | Versión observada | Comando |
| --- | --- | --- |
| Go | go1.27.4 linux/amd64 | `go version` |
| Docker / Compose / Buildx | 29.9.3 / 5.7.1 / 0.39.0, cgroup v2 con systemd | `docker info` |
| Node.js / npm / pnpm | v26.13.0 / 12.2.2 / 11.25.0; `process.features.typescript = "strip"` | `node --version`, `pnpm --version` |
| Python | 3.14.10, sin `pip`, `pytest` ni `yaml` | `python3 --version` |
| psql | 18.7 | `psql --version` |
| GNU Make / git / gh / curl / jq | 4.4.1 / 2.56.1 / 2.104.0 / 8.23.0 / 1.8.2 | `--version` |
| nftables | v1.1.7 en `/usr/bin/nft` | `nft --version` |
| kind / kubectl | no instalados; en el repositorio `extra` de Arch: kind 0.33.0-1, kubectl 1.37.2-1 | `pacman -Si kind kubectl` |

- [hecho] kind v0.33.0 es el último release (2026-08-26, `gh api repos/kubernetes-sigs/kind/releases/latest`); Kubernetes v1.37.3 es el último release.

## 6. Imágenes y paquetes de apoyo

- [hecho] `axllent/mailpit:v1.34.0` (tag git `bb7d15e5f029b250823f0baaf65a373006934828`): SMTP en 1025, interfaz y API en 8025; rutas en `server/server.go`: `GET /api/v1/messages`, `GET /api/v1/search`, `GET /api/v1/message/{id}/raw`, `GET /api/v1/message/{id}/headers`.
- [hecho] Imágenes con 200 en Docker Hub: `python:3.14.10-slim`, `node:26.13.0-slim`, `mongo:6.0.13`, `postgres:15.20`.
- [hecho] Módulos Go (último en proxy.golang.org): `github.com/jackc/pgx/v5` v5.13.0, `github.com/russellhaering/goxmldsig` v1.6.1, `github.com/beevik/etree` v1.8.1, `github.com/prometheus/client_golang` v1.25.0, `github.com/lestrrat-go/jwx/v3` v3.4.0.
- [hecho] supabase/auth v2.199.0 usa `github.com/golang-jwt/jwt/v5` v5.3.1, `github.com/go-jose/go-jose/v4` (indirecto), `github.com/crewjam/saml` v0.4.14 y `github.com/russellhaering/goxmldsig` v1.6.0 (indirecto). El verificador JWT independiente de sello usa `lestrrat-go/jwx/v3`, que supabase/auth no usa.
- [hecho] npm: `@supabase/supabase-js` 2.119.2, `@supabase/ssr` 0.12.7 (peer `@supabase/supabase-js ^2.114.0`), `next` 16.4.6 (`engines.node >=20.9.0`), `react` 19.3.1, `typescript` 7.0.2 (binario `tsc`), `@types/node` 26.6.11.
- [hecho] PyPI: Django 6.1.3, `requires_python >=3.12`, clasificadores hasta Python 3.15.
- [hecho] GitHub Actions: `actions/checkout` v7.0.1 (`3d3c42e5aac5ba805825da76410c181273ba90b1`), `actions/setup-go` v7.1.0 (`d8cbb8045d7f43706b9177cceb36c1f91a6644d5`, entrada `go-version`), `actions/setup-node` v7.1.0 (`949feb2413d6458794dcd2491c4babbbce0c15c1`), `pnpm/action-setup` v6.1.1 (`9bbca1e9dc2902adb87e8780fe5c98796985a62d`, entrada `version`).

## 7. Documentación de Supabase

- [hecho] https://supabase.com/docs/guides/auth/sessions (leída 2026-11-26): el refresh token no expira y se canjea una sola vez; «A refresh token can be used more than once within a defined reuse interval. By default this is 10 seconds»; si se usa el padre del token activo, se devuelve el activo; fuera de esas dos excepciones, la sesión entera se da por terminada y todos sus refresh tokens quedan revocados; time-box, inactividad y sesión única se aplican en el siguiente refresco; cerrar sesión borra las sesiones afectadas. No detalla los alcances de logout ni a qué sesiones afecta el cambio de contraseña.
- [hecho] https://supabase.com/docs/guides/auth/oauth-server, `/getting-started` y `/oauth-flows`: authorization code con PKCE y refresh token como únicos grants; el servidor redirige a `SITE_URL` + ruta de autorización con `authorization_id`; la pantalla de consentimiento aprueba o niega y recibe un `redirect_url`.
- [hecho] supabase/rfcs, commit `326f52846985f34a8dcdc10e2aada87a7a3554ba`: `0000-template.md` tiene las secciones Summary, Motivation, Guide-level explanation, Reference-level explanation, Drawbacks, Rationale and alternatives, Prior art, Unresolved questions y Future possibilities.

## 8. Vacante

- [hecho] API de Ashby (`https://api.ashbyhq.com/posting-api/job-board/supabase?includeCompensation=true`, 82 publicaciones, leída completa el 2026-11-26): «Software Engineer - Auth», id `e569b7f7-fa8f-4139-86f6-4f52b456882d`, `isListed: true`, `publishedAt: 2026-04-08T14:16:04.915+00:00`, `applicationDeadline: null`, Remote, Global, tiempo completo.
- [hecho] El texto de la publicación no describe el proceso de entrevista; solo menciona el proceso de RFC.

## 9. Banco local (K1, mini sprint k1-01)

Verificado el 2026-11-26 en esta máquina y en el código del tag o la fuente indicada.

- [hecho] Variables de `deploy/auth.env`, todas en `internal/conf` de supabase/auth v2.199.0 (`0725a1d9`), cargadas con `envconfig.Process("gotrue", ...)` (`internal/conf/confload/confload.go:111`, `github.com/kelseyhightower/envconfig` v1.4.0). Los campos con etiqueta `envconfig:"X"` también se leen sin prefijo: `DATABASE_URL`, `PORT`, `API_EXTERNAL_URL`, `OTEL_EXPORTER_PROMETHEUS_HOST`, `OTEL_EXPORTER_PROMETHEUS_PORT`. Con prefijo `GOTRUE_`: `DB_DRIVER`, `API_HOST`, `SITE_URL`, `JWT_SECRET` (obligatoria aunque haya `JWT_KEYS`), `JWT_KEYS` (arreglo JSON de JWK; exactamente una con `key_ops` `sign`, `internal/conf/jwk.go`), `SMTP_HOST`, `SMTP_PORT`, `SMTP_ADMIN_EMAIL`, `SMTP_MAX_FREQUENCY` (duración; 1 min por defecto), `MAILER_AUTOCONFIRM`, `OAUTH_SERVER_ENABLED`, `OAUTH_SERVER_AUTHORIZATION_PATH`, `MFA_TOTP_ENROLL_ENABLED`, `MFA_TOTP_VERIFY_ENABLED`, `RATE_LIMIT_EMAIL_SENT` (número o `N/duración`, `internal/conf/rate.go`), `RATE_LIMIT_VERIFY`, `RATE_LIMIT_TOKEN_REFRESH`, `RATE_LIMIT_SSO`, `RATE_LIMIT_OTP`, `MFA_RATE_LIMIT_CHALLENGE_AND_VERIFY`, `METRICS_ENABLED`, `METRICS_EXPORTER` (`prometheus` sirve `promhttp` en `HOST:PORT`, `internal/observability/metrics.go`).
- [hecho] Con SMTP sin usuario, `gomail.NewDialer(host, port, "", "")` no autentica (`internal/mailer/mailmeclient/mailmeclient.go:67`).
- [hecho] Migraciones al arrancar: el comando raíz (`CMD ["auth"]` de la imagen) ejecuta `migrate` y luego `serve` (`cmd/root_cmd.go:20-22`); el servicio de Compose no necesita `auth migrate` aparte.
- [hecho] `GET /health` devuelve `{"version", "name", "description"}` con `utilities.Version` (`internal/api/api.go:512`); el `Dockerfile` del tag compila con `RELEASE_VERSION=unspecified`.
- [hipótesis] La versión que publica `/health` en la imagen oficial puede no ser el tag; por eso `sello up` compara además la imagen del contenedor de auth con `supabase/auth:<tag>`. Se mide al correr el banco.
- [hecho] `hack/init_postgres.sql` de v2.199.0 crea `supabase_admin`, `supabase_auth_admin` (contraseña `root`) y el esquema `auth`; se copia a `deploy/postgres/init.sql` con la licencia MIT de upstream.
- [hecho] Imagen `postgres:15.20` (docker-library/postgres, `15/trixie/Dockerfile`, último commit de `15/` `ac9627dcf544a8454f212a12ddeebfcdc0803d3e`): `PGDATA=/var/lib/postgresql/data` y ejecuta los `*.sql` de `/docker-entrypoint-initdb.d/`. `pg_isready` acepta `-U` y `-d` (`pg_isready --help`, 18.7 local).
- [hecho] Docker 29.9.3 / Compose 5.7.1 (`--help` local): `docker compose -p NOMBRE -f ARCHIVO up -d --force-recreate`, `docker compose down`, `docker compose version`, `docker build -t IMAGEN -f DOCKERFILE CONTEXTO`, `docker image inspect IMAGEN`, `docker info --format '{{.ServerVersion}}'`, `docker ps --filter label=... --format '{{.Image}}'`. Etiquetas `com.docker.compose.project` y `com.docker.compose.service` en `pkg/api/labels.go` de docker/compose v5.7.1 (`f01a11925238660eef60b3c8da2508a27e5b4d30`).
- [hecho] Claves de Compose usadas (compose-spec, rama `main`, `container_spec.md` y `workload_spec.md`): `env_file`, `depends_on` con `condition: service_healthy|service_started`, `healthcheck` (`test`, `interval`, `timeout`, `retries`), `networks` con `aliases`, `ports` `"127.0.0.1:H:C"`, `pull_policy: never`, `tmpfs` (aceptado por `docker compose config` local), red con `name`.
- [hecho] Go 1.27.4: `os.CopyFS` crea archivos 0666 y directorios 0777 antes de umask (`go doc os.CopyFS`).
- [hecho] OpenSSL 4.1.0 local generó las claves de `deploy/keys/` con `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048` y los certificados con `openssl req -new -x509`.

## 10. Correo, OTP y reporte (K1, mini sprint k1-02)

Verificado el 2026-11-26 en el código del tag indicado (`gh api repos/<repo>/contents/<ruta>?ref=<tag>`) y en la documentación de Supabase.

- [hecho] Mailpit v1.34.0, `server/apiv1/messages.go` y `swaggerParams.go`: `GET /api/v1/search` exige `query` y acepta `start`, `limit` (50 por defecto) y `tz`; ordena por fecha de recepción descendente y responde `MessagesSummary` con `messages` (campos `ID`, `To`, `Created`, …, sin etiquetas JSON en `internal/storage/structs.go`). En `internal/storage/search.go`, `to:<término>` filtra con `ToJSON LIKE %término%` (subcadena, no igualdad). `GET /api/v1/message/{id}/raw` está en `server/server.go:250`.
- [hecho] supabase/auth v2.199.0, `internal/conf/configuration.go`: `MailerConfiguration.OtpExp` (`uint`, segundos, `split_words`) bajo `Mailer` → `GOTRUE_MAILER_OTP_EXP`; `ApplyDefaults` cambia 0 por 86400 y no impone otro mínimo, así que el valor más corto aceptado es 1. Se aplica a OTP de correo y a enlaces (`internal/api/verify.go:690-696`, `isOtpExpired` en la línea 803: `time.Now().After(sentAt + OtpExp s)`).
- [hecho] supabase/auth v2.199.0: la plantilla de magic link por defecto (`internal/mailer/templatemailer/templatemailer.go:49`) solo lleva `{{ .ConfirmationURL }}`, sin `{{ .Token }}`. `EmailContentConfiguration.MagicLink` (`GOTRUE_MAILER_TEMPLATES_MAGIC_LINK`) es una URL que el servidor descarga con `http.DefaultClient` y analiza con `html/template` (`template.go:442-490`); si no empieza por `http`, se antepone `SITE_URL`. El banco la sirve desde los fixtures en `http://consent.sello.test:53000/templates/magic-link.html`.
- [hecho] supabase/auth v2.199.0: el correo sale por gomail con `SetBody("text/html", body)` (`internal/mailer/mailmeclient/mailmeclient.go:65`); `gopkg.in/gomail.v2` v2.0.0-20160411212932-81ebce5c23df (`go.mod` del tag), cuyo `NewMessage` usa `QuotedPrintable` por defecto (`message.go:37` de go-gomail/gomail, rama `v2`).
- [hecho] supabase/auth v2.199.0: `POST /otp` con correo (`OtpParams{email, create_user, ...}`) delega en `MagicLink` (`internal/api/otp.go:89`); `POST /magiclink` (`MagicLinkParams{email, ...}`); `POST /verify` (`VerifyParams{type, token, token_hash, email, phone, redirect_to}`) con `type=email` para OTP de correo; `GET /verify` redirige con 303 (`verify.go:208`). El código inválido o vencido responde 403 `otp_expired` (`verify.go:733`, `790`). `POST /token?grant_type=password` con contraseña errónea responde 400 `invalid_credentials` (`internal/api/token.go:111-117`).
- [hecho] supabase/auth v2.199.0: `POST /admin/users` (`AdminUserParams{email, password, email_confirm, ...}`) exige un JWT cuyo `role` esté en `JWT.AdminRoles`, por defecto `service_role` y `supabase_admin` (`internal/api/auth.go:79-97`, `configuration.go:1168`). El JWT se valida con la clave pública del `kid` (`auth.go:113-121`) y `ValidMethods` sale de los algoritmos de `JWT_KEYS` (`configuration.go:1197`), aquí RS256.
- [hecho] https://supabase.com/docs/guides/auth/auth-email-passwordless (leída 2026-11-26): «Magic Links only work with email addresses and are one-time use only»; los OTP y enlaces vencen a la hora por defecto y la expiración es configurable («Email OTP expiration»), y la misma opción gobierna los magic links.
- [hecho] https://supabase.com/docs/reference/javascript/auth-signinwithpassword (leída 2026-11-26): con credenciales erróneas se recibe un error que no distingue cuenta inexistente de contraseña equivocada.
- [no encontrado] Una frase de la documentación de Supabase que diga que el OTP de correo es de un solo uso; `email.otp.segundo-uso` cita la página de passwordless, que lo dice de los magic links con el mismo mecanismo de token.
- [hipótesis] Con `GOTRUE_MAILER_OTP_EXP=1`, el envío, la lectura en Mailpit y el primer canje de `email.magiclink.primer-uso` y `email.otp.primer-uso` caben en menos de 1 s en esta máquina. Se mide al correr `sello suite email`.
- [hecho] supabase/auth v2.199.0 (`0725a1d9`, leído en un clon del tag el 2026-11-26), `RefreshTokenGrant` en `internal/tokens/service.go`. v1: el padre revocado del token activo (el más reciente no revocado, `internal/models/sessions.go:434-437`) devuelve el activo sin emitir otro (`service.go:375-391`); otro token revocado se acepta si `now` no pasa de `token.UpdatedAt + RefreshTokenReuseInterval` (`service.go:395-398`) y entonces emite un hijo nuevo con `GrantRefreshTokenSwap` (`service.go:417`); fuera de la ventana revoca los tokens no revocados de la sesión sin borrarla (`service.go:400-407`, `internal/models/refresh_token.go:90-91`). v2: diferencia de contador 1 se acepta siempre (`service.go:507`); mayor que 1 se acepta si la sesión se refrescó hace menos de la ventana (`service.go:523`, `LastRefreshedAt` en `sessions.go:156`) y devuelve el token actual sin incrementar (`service.go:556-560`); si no, borra la sesión con `LogoutSession` (`service.go:570`). Todo refresco con éxito actualiza `refreshed_at` (`service.go:612-629`).
- [hecho] `internal/storage/sql.go:3` (`UpdateOnly`) y `internal/storage/dial.go:412` de v2.199.0: `UpdateOnly` siempre deja `updated_at` entre las columnas escritas, y gobuffalo/pop v6.1.1 (`go.mod` del tag, `executors.go:447` del tag `v6.1.1`) lo fija a la hora actual; por eso en v1 cada revocación o reúso aceptado de un token reinicia su ventana.
- [hecho] `internal/api/logout.go:28-64` de v2.199.0: `scope` vacío o `global` llama `models.Logout` (borra todas las sesiones del usuario, `sessions.go:364`), `local` llama `LogoutSession` (`sessions.go:369`) y `others` llama `LogoutAllExceptMe` (`sessions.go:374`); otro valor responde 400 `validation_failed`. `internal/models/user.go:519-525`: el cambio de contraseña sin sesión llama `Logout` y con sesión `LogoutAllExceptMe`.
- [hecho] `updateMFASessionAndClaims` (`internal/api/token.go:377-468` de v2.199.0): en v2 el contador salta 2 (`token.go:417`); en v1 se hace `GrantRefreshTokenSwap` sobre `FindTokenBySessionID` (`token.go:432-437`), el token no revocado más antiguo de la sesión (`refresh_token.go:113`, condición `revoked = false` agregada por `87480005`). Tras verificar TOTP se borran las demás sesiones del usuario con AAL menor que aal2 y sin cliente OAuth (`internal/api/mfa.go:732`, `sessions.go:359-360`). El access token toma el AAL de la sesión (`service.go:598-603`, `sessions.go:390-417`).

## 11. Historial y comprobador (K1, mini sprint k1-04)

Verificado el 2026-11-26 en esta máquina (`go doc`, Go 1.27.4) y en el código del tag indicado (`gh api repos/<repo>/contents/<ruta>?ref=<tag>`).

- [hecho] `go doc encoding/json.Marshal`: las claves de un mapa se ordenan al codificarlo; por eso la huella del estado del modelo (sha256 de su JSON) no depende del orden de iteración de los mapas.
- [hecho] `go doc time.Time.MarshalJSON` / `UnmarshalJSON`: `time.Time` se escribe y se lee como cadena RFC 3339 con fracción de segundo, que es el formato de `t_invoke` y `t_complete`.
- [hecho] supabase/auth v2.199.0, `internal/models/sessions.go:23-35`: `AuthenticatorAssuranceLevel.String()` da `aal1` y `aal2`; `result.aal` de `history.jsonl` usa esas cadenas.

## 12. Generador, `sello run` y `sello repeat` (K1, mini sprint k1-05)

Verificado el 2026-11-26 en esta máquina (`go doc`, Go 1.27.4), en un clon del tag `v2.199.0` de supabase/auth (`git clone --depth 1 --branch v2.199.0`, commit `0725a1d90cd9fbbb2a26f3baf18afd400a436f66`) y en el código de los módulos descargados de proxy.golang.org.

- [hecho] `go doc math/rand/v2.NewPCG`: `NewPCG(seed1, seed2 uint64) *PCG`; el generador usa `rand.New(rand.NewPCG(seed, seed^0x5e110))`, así que la semilla fija la secuencia completa del programa.
- [hecho] `github.com/jackc/pgx/v5` v5.13.0 (`go get github.com/jackc/pgx/v5@v5.13.0`; agrega `pgpassfile` v1.0.0, `pgservicefile` v0.0.0-20240606120523-5a60cdf6a761 y `golang.org/x/text` v0.41.0 como indirectas): `Connect(ctx, connString)` (`conn.go:136`), `(*Conn).Query` (`conn.go:760`), `(*Conn).Exec` (`conn.go:478`), `(*Conn).Close` (`conn.go:302`), `Identifier.Sanitize` (`conn.go:97`), `CollectRows` y `RowTo` (`rows.go:491`, `rows.go:559`).
- [hecho] supabase/auth v2.199.0, migraciones: la única tabla de migraciones del esquema es `auth.schema_migrations` (`migrations/00_init_auth_schema.up.sql:74`); las demás tablas `auth.*` son de datos. El vaciado entre escenarios trunca todas las de `pg_tables` con `schemaname = 'auth'` salvo esa, conectando como `postgres`/`root` a `127.0.0.1:54329` (`deploy/compose.yaml`).
- [hecho] supabase/auth v2.199.0, rutas (`internal/api/api.go:278-331`): `POST /logout` con `scope` en la query, `PUT /user` (`UserUpdate`, `user.go`), `POST /factors` (`EnrollFactor`, `mfa.go:337`, cuerpo `EnrollFactorParams{friendly_name, factor_type, issuer, phone}`, respuesta `{id, type, friendly_name, totp: {qr_code, secret, uri}}`), `POST /factors/{factor_id}/challenge` (`mfa.go:597`, respuesta con `id`) y `POST /factors/{factor_id}/verify` (`mfa.go:1020`, cuerpo `{challenge_id, code}`; con TOTP responde 200 con `AccessTokenResponse`, `mfa.go:625-757`). `issuer` vacío toma el host de `SITE_URL`.
- [hecho] supabase/auth v2.199.0: `UpdatePasswordRequireReauthentication` y `UpdatePasswordRequireCurrentPassword` (`internal/conf/configuration.go:937-938`) son falsos si no se configuran, así que `PUT /user {"password"}` con el access token basta; la longitud mínima por defecto es 6 (`configuration.go:24`).
- [hecho] supabase/auth v2.199.0: `AccessTokenResponse{access_token, token_type, expires_in, expires_at, refresh_token, user, ...}` (`internal/tokens/service.go:111-122`); el access token lleva los claims `aal` y `session_id` (`service.go:86-88`), de donde sale `result.session_id` y `result.aal`. Los errores llevan `error_code` (`internal/api/apierrors/apierrors.go:50`).
- [hecho] supabase/auth v2.199.0 valida TOTP con `totp.ValidateCustom` de `github.com/pquerna/otp` v1.4.0 con `Period: 30`, `Skew: 1`, `Digits: 6`, `Algorithm: SHA1` (`internal/api/mfa.go:643-647`); el secreto de `POST /factors` es `key.Secret()` (`mfa.go:331`), el parámetro `secret` del URI que `totp.Generate` codifica en base32 sin relleno con 20 bytes por defecto (`totp/totp.go:151-191` del tag `v1.4.0`).
- [hecho] Límites de tasa de las rutas nuevas (`internal/api/apilimiter/apilimiter.go:90-102` de v2.199.0): `/factors/*/challenge` y `/verify` usan `GOTRUE_MFA_RATE_LIMIT_CHALLENGE_AND_VERIFY`, `PUT /user` usa `GOTRUE_RATE_LIMIT_OTP` y `/token` `GOTRUE_RATE_LIMIT_TOKEN_REFRESH`; las tres ya están elevadas en `deploy/auth.env`.
- [hecho] RFC 6238, https://www.rfc-editor.org/rfc/rfc6238.txt (sha256 `82947ed9064450850547f55959dc79d2de775f0fa33f7b3f9622fb6c93e69a7a`), Apéndice B: semilla SHA1 `12345678901234567890`, X = 30 s, filas SHA1 de 8 dígitos `94287082` (59), `07081804` (1111111109), `14050471` (1111111111), `89005924` (1234567890), `69279037` (2000000000), `65353130` (20000000000). El código de 6 dígitos es el mismo valor truncado módulo 10^6.

## 13. Observación de Postgres y refresh tokens v2 (K1, mini sprint k1-06)

Verificado el 2026-11-26 en un clon temporal del tag `v2.199.0` de supabase/auth (`git clone --depth 1 --branch v2.199.0`, commit `0725a1d90cd9fbbb2a26f3baf18afd400a436f66`, borrado al terminar).

- [hecho] `internal/conf/configuration.go:933`: `SecurityConfiguration.RefreshTokenAlgorithmVersion int` con `split_words:"true"`, bajo el campo `Security` (`configuration.go:510`) → `GOTRUE_SECURITY_REFRESH_TOKEN_ALGORITHM_VERSION`; `Validate` acepta 0, 1 o 2 (`configuration.go:954-955`). El banco la fija desde `SELLO_RT_VERSION` en `deploy/compose.yaml` (`environment` gana sobre `env_file`) y la expone en la etiqueta `sello.rt-version` del contenedor.
- [hecho] `migrations/20251007112900_add_session_refresh_token_columns.up.sql`: agrega a `auth.sessions` `refresh_token_hmac_key text` («HMAC-SHA256 key used to sign refresh tokens for this session») y `refresh_token_counter bigint` («ID (counter) of the last issued refresh token»).
- [hecho] Con versión 2, el inicio de sesión crea la sesión con `SetupRefreshTokenData` (clave HMAC aleatoria en base64url, cifrada solo si `DBEncryption.Encrypt`; contador 0, `internal/models/refresh_token.go:151-169`) y no inserta fila en `auth.refresh_tokens` (`internal/tokens/service.go:890-915`). Cada refresco normal incrementa el contador y emite un token con ese valor (`service.go:486-495`); el reúso dentro de la ventana devuelve el token actual sin incrementar (`service.go:556-560`); MFA lo incrementa en 2 (`internal/api/token.go:417`).
- [hecho] `internal/crypto/refresh_tokens.go:59-82`: el token v2 es `base64.RawURLEncoding(0x00 ‖ uuid de la sesión ‖ uvarint(contador) ‖ HMAC-SHA256 truncado a 16 bytes ‖ 4 bytes de sha256)`; sello lee sesión y contador sin la clave.
- [hecho] `internal/models/sessions.go:359-375`: `Logout`, `LogoutSession` y `LogoutAllExceptMe` hacen `DELETE` en `auth.sessions`; `refresh_tokens.session_id` tiene `on delete cascade` (`migrations/20220811173540_add_sessions_table.up.sql:21`), así que los tokens v1 de una sesión borrada desaparecen con ella. `auth.refresh_tokens.token` es `varchar(255)` en claro (`migrations/00_init_auth_schema.up.sql:36`, `refresh_token.go:178`).
- [hecho] `go doc encoding/json.Decoder.UseNumber` (Go 1.27.4): con `UseNumber` un número se decodifica como `json.Number` en lugar de `float64`; `internal/dbobs` lo usa para no redondear `bigint`.
- [diseño, sin medir] `internal/dbobs` lee cada fila con `row_to_json(t)::text`, que debe dar los nombres de columna como claves; se comprueba en la primera corrida contra el banco (C17).
