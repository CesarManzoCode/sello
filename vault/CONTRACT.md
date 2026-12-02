# Contrato de sello

Este archivo dice qué debe hacer el sistema y qué decisiones están cerradas. Las fuentes y versiones están en `vault/RESEARCH.md`; los límites, solo en `LIMITATIONS.md`.

## 1. Qué es

sello es un verificador de conformidad y concurrencia para el servidor de Auth de Supabase (supabase/auth, Go) que corre en local contra Postgres. Hace tres cosas:

1. Convierte cada cláusula MUST/MUST NOT aplicable de RFC 6749, RFC 7636, OAuth 2.1 (borrador 17), RFC 9700, OIDC Core 1.0, RFC 7515, RFC 7519 y SAML 2.0 Web SSO en una prueba ejecutable con trazabilidad cláusula → prueba → resultado.
2. Verifica contra un modelo las operaciones concurrentes sobre sesiones y tokens (refresco simultáneo, doble canje de códigos, logout durante rotación, reúso tras revocación, cambio de contraseña con sesiones vivas, MFA durante refresco) y reduce cada violación a un caso mínimo reproducible.
3. Reproduce los hallazgos públicos conocidos en la versión vulnerable y en la corregida.

Alcance: servidor OAuth 2.1/OIDC y flujo PKCE propio, JWT/JWKS, SAML como SP, contraseña, magic link y OTP con correo local, sesiones y refresh tokens con MFA, clientes supabase-js, @supabase/ssr (Next.js) y Django, migraciones, métricas y Kubernetes local. Fuera: proveedores sociales reales, SMS, web3, CAPTCHA y todo lo que exija la plataforma alojada.

## 2. Principios de veredicto

- **El veredicto sobre supabase/auth es un resultado, no un criterio de salida.** Un criterio que dice «sale con 0 si supabase/auth cumple» se cierra cuando sello decide y su decisión coincide con la evidencia cruda: salida 0 sin ningún FALLA, salida 1 con cada FALLA respaldado por la petición y la respuesta HTTP o por las filas de Postgres. Un FALLA de supabase/auth es un hallazgo candidato y sigue el camino de §9.
- Los criterios sobre sello mismo (determinismo, reducción, reproducción, trazabilidad, regresiones con resultado conocido en cada versión, memoria) sí exigen el resultado.
- Toda comparación declara antes de medir qué puede concluir. Conformance Suite frente a sello: **comparable** (misma pregunta, implementaciones distintas); solo se concluye coincidencia o diferencia por caso común. Cliente crudo frente a supabase-js, Next.js o Django: **equivalente** en veredicto del modelo; no se concluye nada de velocidad. Docker frente a Kubernetes: **equivalente** en veredicto; sin conclusión de rendimiento.
- Un hallazgo en supabase/auth solo cuenta si se reproduce con su paquete mínimo. Un hallazgo nuevo no se publica (README, CHANGELOG, issues, commits con detalle) antes de que César lo reporte por https://hackerone.com/supabase; hasta entonces su paquete vive en `runs/` (ignorado por git) con `"reporte": "pendiente"`.

## 3. Arquitectura

- **Lenguaje.** Go 1.27.4 para el verificador (`cmd/sello`) y los fixtures (`cmd/fixtures`). Módulo `github.com/CesarManzoCode/sello`. Dependencias permitidas: `github.com/jackc/pgx/v5` v5.13.0, `github.com/russellhaering/goxmldsig` v1.6.1, `github.com/beevik/etree` v1.8.1, `github.com/prometheus/client_golang` v1.25.0, `github.com/lestrrat-go/jwx/v3` v3.4.0. Cualquier otra se justifica en el commit que la agrega.
- **Paquetes.** `internal/cli` (subcomandos y códigos de salida), `internal/stack` (Compose, versiones, salud, reinicio de datos), `internal/httprec` (cliente HTTP que graba cada intercambio), `internal/report` (líneas de reporte y directorio de corrida), `internal/mail` (lectura del sumidero), `internal/oauthdrv` (cliente del servidor OAuth: registro de cliente, autorización, consentimiento, canje), `internal/model` (modelo de sesiones, sin E/S), `internal/history` (formato de historial y comprobador), `internal/gen` (generador de escenarios), `internal/dbobs` (observación de Postgres), `internal/reduce` (reducción, repetición y paquetes de hallazgo), `internal/regress` (advisories), `internal/norms` (descarga, extracción, cláusulas, aplicabilidad), `internal/trace` (registro de casos y trazabilidad), `internal/suites/<nombre>` (suites de protocolo), `internal/conformance`, `internal/metrics`, `internal/migrate`, `internal/k8s`, `internal/full` (corrida completa, memoria y modo sin red). Los tests van junto al código (`*_test.go`).
- **Archivos de despliegue** en `deploy/`, embebidos en el binario con `go:embed` (paquete raíz `sello`, archivo `embed.go`) junto con `go.mod`, `go.sum`, `cmd/fixtures` e `internal/fixtures`, para que `sello` funcione desde cualquier directorio: los extrae a `<os.UserCacheDir()>/sello/<hash>/` y construye la imagen de fixtures `sello/fixtures:<hash>` solo si no existe. Contenido: `deploy/compose.yaml`, `deploy/auth.env` (configuración base de supabase/auth), `deploy/auth-<versión>.env` (solo lo que cambia en versiones viejas), `deploy/postgres/init.sql` (copia de `hack/init_postgres.sql` de upstream con su atribución MIT), `deploy/fixtures.Dockerfile`, `deploy/keys/` (claves de prueba RSA para JWT, SAML del SP y de los IdP; solo de prueba), `deploy/conformance/` y `deploy/k8s/`.
- **Banco.** Proyecto de Compose `sello`, red `sello`. Cada servicio tiene un nombre `*.sello.test` en la red y publica en `127.0.0.1` el mismo puerto que escucha dentro, de modo que una URL vale igual dentro y fuera de Docker. El cliente Go resuelve `*.sello.test` a `127.0.0.1` con su propio `DialContext`; los clientes que corren en contenedores (Next.js, Django, Conformance Suite) se unen a la red `sello`.

| Servicio | Nombre | Puerto | Imagen |
| --- | --- | --- | --- |
| supabase/auth | `auth.sello.test` | 9999 (API), 9100 (métricas Prometheus) | `supabase/auth:${SELLO_AUTH_TAG:-v2.199.0}` |
| Postgres | `db.sello.test` | 5432 dentro, `127.0.0.1:54329` fuera | `postgres:15.20`, datos en tmpfs; superusuario `postgres`/`root`, auth conecta como `supabase_auth_admin`/`root` (como el entorno de desarrollo de upstream) |
| Sumidero de correo | `mail.sello.test` | 1025 SMTP dentro, `127.0.0.1:58025` API | `axllent/mailpit:v1.34.0` |
| IdP OIDC (fixtures) | `idp.sello.test` | 59000 | `sello/fixtures:dev`, construida de `cmd/fixtures` |
| IdP SAML (fixtures) | `idp.sello.test` | 59001 | la misma |
| Consentimiento OAuth (fixtures) | `consent.sello.test` | 53000 | la misma |

- `API_EXTERNAL_URL=http://auth.sello.test:9999`, `SITE_URL=http://consent.sello.test:53000`, ruta de autorización del servidor OAuth `/oauth/consent`. JWT firmados con RS256 desde una clave de `deploy/keys/`. Límites de tasa del servidor elevados para las pruebas. Cada nombre de variable `GOTRUE_*` se verifica en `internal/conf` del tag antes de usarse.
- **Fixtures** (`cmd/fixtures`, un binario, tres puertos): IdP OIDC mínimo (discovery, JWKS, authorize, token, con manipulaciones pedidas por parámetro: `state`, `nonce`, `iss`, `aud`), IdP SAML mínimo (metadata, emisión de `Response` firmada con goxmldsig y manipulaciones: firma inválida, audiencia, Recipient/Destination, vigencia, envoltura de firma) y la pantalla de consentimiento para la Conformance Suite (formulario `email`/`password` con botón de clase `submit`, que inicia sesión con `grant_type=password` y aprueba con `POST /oauth/authorizations/{id}/consent`). Los fixtures son apoyo y deben quedar con menos líneas que el verificador.
- **Ciclo del banco.** Todo comando que necesita el banco lo levanta si `GET /health` no responde 200 con la versión pedida, y lo deja arriba; `sello down` lo baja. Antes de cada escenario se vacían las tablas de datos del esquema `auth` con `TRUNCATE ... CASCADE` (no las de migraciones). Cambiar de versión recrea auth y Postgres desde cero.

## 4. Comandos

Binario `bin/sello` (`make build`). Códigos de salida comunes: **0** correcto, **1** violación o diferencia, **2** error de uso o interno, **77** falta una dependencia externa (Docker, kind/kubectl, `sudo -n nft`). Todos aceptan `--out DIR`; si no, escriben en `runs/<comando>/<UTC AAAAMMDDThhmmssZ>/`.

| Comando | Criterio | Qué hace |
| --- | --- | --- |
| `make check` | C1 | gofmt, `go vet`, `go test -count=1 -v ./...` con la salida cruda en `runs/selftest/go-test.log`, e imprime `selftest: passed=<n> failed=<m>`; sale 0 solo si m=0. Desde K3 incluye `tsc --noEmit` y `node --test` del arnés TypeScript |
| `sello up [--version vX]` / `sello down` | C2 | levanta o baja el banco; espera `/health` 200 |
| `sello trace` | C3 | trazabilidad cláusula ↔ prueba |
| `sello norms fetch` / `sello norms extract` | C3 | descarga por hash a `norms/cache/` y regenera `norms/clauses.json` |
| `sello suite <nombre>` | C4–C6, C8–C12, C23 | `authcode`, `pkce`, `redirect`, `jwt`, `idtoken`, `saml`, `saml-replay`, `rp-oidc`, `email` |
| `sello conformance` | C7 | corre el plan Basic OP de la Conformance Suite y concilia |
| `sello regress <id> [--version vX]` | C13, C18, C19, GHSA-v36f | `ghsa-3529`, `ant-cgr7y3j8`, `ant-ct4zxp4z`, `ghsa-v36f`. Sin `--version` corre la versión vulnerable y la corregida y sale 0 si se observa el par esperado; con `--version` corre una y sale 1 si observa el comportamiento vulnerable |
| `sello run <escenario> --seed S [--n N] [--rt-version 1\|2] [--version vX]` | C14, C17, C20 | escenarios `refresh-race`, `logout-rotation`, `reuse-revoked`, `password-change`, `mfa-refresh`, `code-double-exchange`; sale 0 solo si el modelo y la comparación con Postgres dan OK |
| `sello repeat <escenario> --seed S --k K` | C15 | K corridas; imprime `CORRIDA <i> <veredicto>` y sale 0 si los K veredictos son idénticos |
| `sello reduce <dir-corrida> --out <dir-hallazgo>` | C16 | reduce el historial violatorio a uno mínimo y escribe el paquete |
| `sello repro <dir-hallazgo> --k K` | C16, C28 | repite el historial mínimo K veces; sale 0 si la violación se reproduce K de K; si no, marca `"status": "descartado"` y sale 1 |
| `sello client <ts\|nextjs\|django> --seed S` | C21, C22, C30 | corre los escenarios con el cliente y con el cliente crudo, imprime ambos veredictos |
| `sello metrics --seed S --inject R` | C24 | corrida con R reúsos inyectados, métricas propias y del servidor |
| `sello migrate --from vA --to vB [--dbs M] [--traffic]` | C25, C26 | migración con sesiones vivas, opcionalmente con tráfico y M bases |
| `sello k8s --seed S` | C27 | C2 y C14 en Docker y en kind; compara veredictos |
| `sello all [--mem-limit B] [--offline]` | C31, C32 | corrida completa con medición de memoria (B en bytes, por defecto 6442450944) y, opcionalmente, sin red externa |
| `sello rfc-check <archivo>` | C29 | verifica las secciones de la plantilla de supabase/rfcs |

## 5. Formatos de artefactos

Directorio de corrida:

- `meta.json`: `{"command", "auth_version", "seed", "started", "finished", "exit_code"}` (tiempos RFC 3339 con nanosegundos, UTC).
- `http.jsonl`: un objeto por intercambio HTTP: `{"id", "client", "t_start", "t_end", "method", "url", "req_headers", "req_body", "status", "resp_headers", "resp_body", "error"}`. En las suites, `client` es el id del caso; en escenarios, `c<n>`; el actor malicioso de una regresión es `atacante`.
- `report.txt`: una línea por caso, `PASA|FALLA|NO-APLICA <id-caso> <cláusulas separadas por coma o -> <detalle>`, y al final `RESUMEN pasa=<n> falla=<n> no-aplica=<n>`. En regresiones, una línea por versión: `<versión> VULNERABLE|CORREGIDO <evidencia>`.
- `history.jsonl` (escenarios): `{"op", "client", "kind", "phase", "args", "t_invoke", "t_complete", "http": [ids], "result": {"ok", "status", "error_code", "refresh_token", "session_id", "aal"}}`. `kind` ∈ `login`, `refresh`, `logout`, `password`, `mfa_enroll`, `mfa_verify`, `code_exchange`, `noise`. `phase` nombra la parte del escenario (§8). En `refresh`, `args.refresh_token` es el token presentado.
- `verdict.txt`: línea 1 `MODELO OK` o `MODELO VIOLACION op=<id> regla=<id-regla> <detalle>`; línea 2 `DB OK` o `DB DIFERENCIA <detalle>`.
- `db.json`: filas crudas al terminar el escenario, `{"sessions": [...], "refresh_tokens": [...]}`, cada fila un objeto con los nombres de columna de Postgres como claves.
- Paquete de hallazgo: `finding.json` `{"auth_version", "rt_version", "seed", "scenario", "rule", "history_ops", "original_ops", "status": "reproducido|descartado", "reporte": "pendiente", "command"}` donde `command` es la única línea que lo reproduce (`sello repro <dir> --k 5`); `repro.log` con `INTENTO <i> REPRODUCIDO|NO-REPRODUCIDO`; `attempt-<i>/` con su corrida.
- Trazabilidad: `sello trace` imprime `FALTA-PRUEBA <id-cláusula>` y `PRUEBA-SIN-CLAUSULA <id-caso>`, y al final `RESUMEN clausulas=<n> aplicables=<n> no-aplicables=<n> pruebas=<n>`.

## 6. Normas y trazabilidad

- **Fuentes.** `norms/sources.json` lista `{"id", "url", "sha256", "file"}` de los diez documentos de `vault/RESEARCH.md` §3. `sello norms fetch` descarga a `norms/cache/` (ignorado por git) y falla si un hash no coincide. Los textos no se versionan.
- **Extracción.** Una cláusula es una oración que contiene `MUST` o `MUST NOT` en mayúsculas como palabra completa; una oración con ambas cuenta una vez. RFC y borrador: texto plano, sección por numeración de encabezado. OIDC Core: HTML a texto, sección por los anclajes numerados. SAML: `pdftotext -layout`, sección por encabezado numerado. Id de cláusula: `<doc>:<sección>:<n>` (n desde 1 dentro de la sección). `norms/clauses.json` (versionado) guarda `{"id", "doc", "section", "sha256"}` de cada oración, sin el texto.
- **Aplicabilidad.** `norms/applicability.json` con formato `sello-applicability/1`: `{"sections": [{"doc", "section", "status", "motivo"}], "clauses": {"<id>": {"status", "motivo"}}}`; `status` ∈ `aplica`, `no-aplica`. Resolución: la entrada por cláusula gana; si no, la regla de sección cuya sección es igual a la de la cláusula o un prefijo por puntos (gana la más larga); si ninguna, la cláusula queda sin resolver y `sello trace` falla. Motivos de `no-aplica`: `actor-cliente` (obliga al cliente y supabase/auth no actúa como tal ahí), `sin-superficie` (función que supabase/auth no implementa, p. ej. grant implícito o SAML Artifact), `convención` (texto notacional), `fuera-de-alcance` (con la razón).
- **Casos.** Cada caso de suite y cada regla del modelo se registra en `internal/trace` con su id y la lista de ids de cláusula que cita, escritos como literales de cadena en el código. `sello trace` sale 0 solo si toda cláusula aplicable tiene al menos un caso y todo caso normativo cita al menos una cláusula existente.
- **Casos documentados.** Los casos que prueban comportamiento documentado por Supabase sin cláusula en estas normas (correo, magic link, OTP, reglas S5 y S6 del modelo) se registran con fuente `doc:<url>` o `impl:<archivo>:<línea>` en lugar de cláusulas; `sello trace` los lista como `DOCUMENTADO <id-caso> <fuente>` y no cuentan como casos sin cláusula.

## 7. Modelo de sesiones y tokens

El modelo (`internal/model`) es puro: recibe operaciones con su resultado observado y dice si son posibles. Cada regla tiene id, fuente y etiqueta **documentado** (docs de Supabase o norma) o **implementación** (código del tag con archivo y línea).

| Regla | Contenido | Fuente |
| --- | --- | --- |
| S1 un-solo-uso | un refresh token activo se canjea una vez; el canje lo revoca y emite su hijo | documentado (sessions) |
| S2 ventana | un token revocado puede volver a canjearse dentro de la ventana de reúso del banco contada desde su revocación | documentado (sessions); ventana del banco: 0 s |
| S3 padre | presentar el padre revocado del token activo devuelve el token activo | documentado (sessions) |
| S4 familia | un reúso fuera de S2 y S3 termina la sesión y revoca todos sus tokens; todo refresco posterior de esa sesión se rechaza | documentado (sessions), RFC 9700 §2.2.2 |
| S5 logout | `global` borra todas las sesiones del usuario, `local` la actual, `others` todas menos la actual | implementación (`internal/api/logout.go`) |
| S6 contraseña | cambiar la contraseña desde la sesión X termina todas las demás sesiones del usuario; X sigue | documentado como disparador, alcance por implementación (`internal/models/user.go:524`) |
| S7 aal | un access token emitido al canjear un refresh token no tiene AAL mayor que el AAL con el que se emitió ese refresh token | ANT-2026-CT4ZXP4Z; documentado (MFA/AAL) |
| S8 código | un código de autorización produce como máximo un canje exitoso | RFC 6749 §4.1.2, ANT-2026-CGR7Y3J8 |
| S9 sesión-terminada | ninguna operación tiene éxito con una sesión borrada o revocada | documentado (sessions) |

- **v1 y v2.** El modelo es el mismo para ambos algoritmos de refresh token; cambia la observación en Postgres (filas de `auth.refresh_tokens` en v1; `refresh_token_counter` de `auth.sessions` en v2). `--rt-version` fija `RefreshTokenAlgorithmVersion` del banco.
- **Tiempo.** No se controla el reloj del servidor. Cada operación ocurre en algún instante de su intervalo `[t_invoke, t_complete]` (mismo reloj del host). Una reutilización está dentro de la ventana si `t_complete(reúso) − t_invoke(revocación) < ventana − 1 s`, fuera si `t_invoke(reúso) − t_complete(revocación) > ventana + 1 s`; entre ambos es ambigua y se aceptan los dos resultados. Los escenarios evitan la franja ambigua: lo «dentro» ocurre en menos de 2 s y lo «fuera» espera 12 s. La ventana del banco es la que fija `GOTRUE_SECURITY_REFRESH_TOKEN_REUSE_INTERVAL` en `deploy/auth.env` o en `deploy/auth-<versión>.env`; `deploy/auth.env` no la fija y `RefreshTokenReuseInterval` no tiene valor por defecto en supabase/auth (v2.184.0 y v2.199.0), así que el banco corre con ventana 0 s. El modelo toma esa ventana (`stack.ReuseWindow`) y S2 y S4 clasifican cada reúso contra ella: con 0 s ningún reúso está «dentro», un reúso a menos de 1 s es ambiguo y uno posterior que no sea el padre del token activo termina la sesión (S4). La documentación de Supabase dice 10 s por defecto; el banco no usa ese valor.

## 8. Generador, comprobador y reducción

- **Generador** (`internal/gen`): un escenario es una plantilla de pasos; la semilla (`math/rand/v2` con PCG) fija clientes, orden, desfases en milisegundos, correos y contraseñas. Las operaciones concurrentes arrancan juntas tras una barrera. Todo escenario agrega al menos dos clientes de ruido (`kind: noise`, operaciones válidas sobre otro usuario) para que la reducción tenga qué quitar. Fases fijas:
  - `refresh-race`: `concurrente` (N clientes canjean el mismo token), `dentro-ventana`, `padre`, `fuera-ventana`, `posterior`.
  - `logout-rotation`: refrescos concurrentes con un logout `local`, luego `posterior`.
  - `reuse-revoked`: rotación, reúso fuera de ventana, luego `posterior` con todos los tokens de la familia.
  - `password-change`: tres sesiones vivas, cambio de contraseña desde una, refrescos concurrentes de las otras, luego `posterior` (solo tokens de las otras sesiones, que deben rechazarse) y `propia` (la sesión que cambió la contraseña, que sigue).
  - En todo escenario, la fase `posterior` contiene solo refrescos que el modelo exige rechazar.
  - `mfa-refresh`: login AAL1, alta y verificación TOTP (RFC 6238, implementado en sello) mientras otro cliente refresca el token AAL1, luego `posterior` con el token AAL1 (fase `atacante`).
  - `code-double-exchange`: N canjes concurrentes del mismo código del servidor OAuth.
- **Comprobador** (`internal/history`): busca un orden lineal de las operaciones compatible con el tiempo real (si una terminó antes de que otra empezara, va antes) en el que el modelo produce exactamente los resultados observados; búsqueda en profundidad con memoria sobre (operaciones ya ordenadas, estado del modelo) y conjuntos de estados para la ambigüedad temporal. La primera violación es el prefijo más corto, por tiempo de terminación, que no admite orden válido; se informa la operación y la regla.
- **Postgres** (`internal/dbobs`): tras cada escenario lee `auth.sessions` y `auth.refresh_tokens` (y `auth.mfa_amr_claims` cuando aplica) y compara sesiones vivas, tokens revocados y familias revocadas con el estado final que deduce el modelo del orden encontrado.
- **Reducción** (`internal/reduce`): ddmin sobre los pasos del escenario; cada candidato se ejecuta sobre datos vacíos con la misma semilla y se conserva si reproduce la misma regla en hasta 3 intentos. El mínimo final se valida K de K. `sello repro` funciona en un directorio vacío con solo `finding.json` y el binario.

## 9. Hallazgos

Un FALLA o una violación pasa por `sello reduce` y `sello repro --k 5`. Si no se reproduce 5 de 5 queda `descartado` y no se menciona como hallazgo. Si se reproduce y no es uno de los cuatro advisories conocidos, queda `"reporte": "pendiente"` hasta que César lo reporte por HackerOne; ningún archivo versionado lo describe antes.

## 10. Suites y casos fijos

| Suite | Casos obligatorios |
| --- | --- |
| `authcode` (C4) | una línea por cláusula aplicable de RFC 6749 §4.1 y OAuth 2.1 sobre el endpoint de autorización y de token del servidor OAuth, incluidos código de un solo uso, `redirect_uri`, `state` y expiración |
| `pkce` (C5) | `pkce.<superficie>.<caso>` con superficie `servidor-oauth` y `flujo-propio` (`/otp` o `/magiclink` con `code_challenge` y `grant_type=pkce`) y caso `verificador-incorrecto`, `verificador-ausente`, `verificador-de-otro-codigo`, `metodo-no-permitido` |
| `redirect` (C6) | `redirect.<superficie>.<variante>` con superficie `cliente-oauth` y `lista-permitida`, variante `barra-final`, `mayusculas`, `query-extra`, `fragmento`, `puerto`, `subdominio`, `codificacion`, `path-traversal` |
| `jwt` (C8) | `jwt.verificador-independiente`, `jwt.alg-none`, `jwt.confusion-rs-hs`, `jwt.kid-desconocido`, `jwt.exp-vencido`, `jwt.firma-alterada` (los cinco últimos contra `GET /user`, se espera 401) |
| `idtoken` (C9) | `idtoken.iss`, `idtoken.aud`, `idtoken.exp`, `idtoken.iat`, `idtoken.nonce`, `idtoken.at_hash` (ausente en flujo de código es NO-APLICA: OIDC Core lo hace opcional ahí) |
| `saml` (C10) | `saml.valida`, `saml.firma-invalida`, `saml.audiencia-ajena`, `saml.destinatario-ajeno`, `saml.vencida`, `saml.envoltura-firma`; cada caso con su usuario `<id-caso>@saml.sello.test`, comprobado por HTTP y por `auth.users`/`auth.sessions` |
| `saml-replay` (C11) | `saml.replay`: la misma aserción válida dos veces; cláusula saml-profiles §4.1.4.5 (el SP debe impedir el replay); usuario `saml.replay@saml.sello.test` |
| `rp-oidc` (C12) | `rp.state-alterado`, `rp.nonce-ausente`, `rp.nonce-distinto`, `rp.iss-ajeno`, `rp.aud-ajeno`, con usuario `<id-caso>@rp.sello.test`, contra un proveedor OIDC personalizado (`/admin/custom-providers`) apuntando al IdP de fixtures |
| `email` (C23) | `email.password.incorrecta`, `email.magiclink.primer-uso`, `email.magiclink.segundo-uso`, `email.otp.primer-uso`, `email.otp.segundo-uso`, `email.otp.vencido`; el enlace y el OTP se leen del mensaje crudo de Mailpit (`/api/v1/message/{id}/raw`); el OTP vencido usa una expiración corta configurada en el banco |

Regresiones: en `ghsa-3529` la petición lleva `X-Forwarded-Host: attacker.sello.test` y se busca ese host en el enlace del mensaje crudo; en `ant-cgr7y3j8` se hacen hasta 20 intentos de 10 canjes concurrentes y la versión vulnerable cuenta como observada si algún intento da más de un éxito; en `ant-ct4zxp4z` el banco usa refresh tokens v1 y el actor `atacante` presenta el token AAL1 tras el MFA de la víctima; en `ghsa-v36f` el banco habilita el proveedor Apple y el atacante presenta un ID token de su emisor de fixtures.

## 11. Clientes, operación y RFC

- **TypeScript** (`clients/ts/`, pnpm 11.25.0): arnés con `@supabase/supabase-js` 2.119.2 que corre en Node 26.13.0 con el borrado de tipos nativo; escribe `history.jsonl` en el formato de §5 y sello lo clasifica con el mismo comprobador. Tipos con `typescript` 7.0.2 (`tsc --noEmit`), tests con `node --test`.
- **Next.js** (`clients/nextjs/`): `next` 16.4.6, `react` 19.3.1, `@supabase/ssr` 0.12.7, en `node:26.13.0-slim` dentro de la red `sello`; refresca desde middleware y desde un componente de servidor a la vez; su historial usa `client` = `middleware` o `server-component`; sello guarda los `Set-Cookie` crudos en `cookies.txt`.
- **Django** (`clients/django/`): Django 6.1.3 en `python:3.14.10-slim` dentro de la red `sello`; completa el flujo PKCE por HTTP contra auth y corre los escenarios de C20.
- **Métricas**: sello publica Prometheus en `127.0.0.1:9464/metrics` con `sello_refresh_reuse_detected_total`; `sello metrics` guarda `sello-metrics.txt` (raspado crudo propio), `server-metrics.txt` (raspado crudo de `auth.sello.test:9100`) e `injected.txt`.
- **Migraciones**: `sello migrate` arranca la versión A sobre una base nueva, crea sesiones vivas, para auth A, arranca auth B sobre la misma base (que aplica sus migraciones) y corre la suite de sesiones; `report.txt` lleva `PASA|FALLA <sesión> <esperado> <observado>` y, si hay, `ERROR-NO-CLASIFICADO <detalle>`; con `--dbs 3 --traffic` lo hace en tres Postgres (`127.0.0.1:54329..54331`) con el generador activo durante la migración.
- **Kubernetes**: kind v0.33.0 con su imagen de nodo por defecto y kubectl; manifiestos en `deploy/k8s/`; imágenes cargadas con `kind load docker-image`. Sin kind o kubectl, sale 77.
- **Corrida completa**: `sello all` corre `up`, todas las suites, los escenarios, las regresiones, la conformance y los tres clientes, y muestrea cada segundo la memoria de los contenedores (`docker stats --no-stream`) y de los procesos propios (`/proc/<pid>/status` VmRSS) en `memory.tsv`. `--offline` crea con `sudo -n nft` la tabla `inet sello_offline` que descarta todo tráfico de salida que no vaya a loopback ni a las subredes de Docker, guarda `nft list table inet sello_offline` en `offline.txt` y borra la tabla al terminar; si `sudo -n nft list tables` falla, sale 77.
- **RFC**: `rfc/0001-<slug>.md` en el formato de `0000-template.md` de supabase/rfcs (commit `326f528`), en inglés porque se dirige a supabase/rfcs, con propuestas respaldadas por evidencia de sello.

## 12. Umbrales

| Umbral | Valor |
| --- | --- |
| N clientes concurrentes (C14) | 8 |
| N canjes concurrentes de código (C18) | 10, hasta 20 intentos |
| K repeticiones (C15, C16, C28) | 5 |
| Bases Postgres en C26 | 3 |
| Pico de memoria en C31 | 6 GiB (6442450944 bytes) |
| Ventana de reúso del banco | la que fija `GOTRUE_SECURITY_REFRESH_TOKEN_REUSE_INTERVAL` (§7); 0 s si no está definida, como en `deploy/auth.env`; margen de ambigüedad 1 s |
| Espera «fuera de ventana» | 12 s |
| Tiempo máximo por escenario | 120 s |
| Tiempo máximo de `sello all` | 60 min |

## 13. Decisiones cerradas

1. Lenguaje del verificador y del arnés TypeScript.
   - Decisión: Go 1.27.4 para el verificador y los fixtures; TypeScript sobre Node 26.13.0 con borrado de tipos nativo para el arnés de supabase-js y la app Next.js.
   - Razón: supabase/auth está en Go 1.27.4 y la vacante pide Go y TypeScript; el borrado de tipos de Node evita un paso de compilación.
2. Arquitectura, formato del reporte y nombres de comandos.
   - Decisión: un binario `sello` con los subcomandos y formatos de §4 y §5; archivos de despliegue embebidos.
   - Razón: un solo punto de entrada y artefactos crudos estables permiten juzgar cada resultado por la evidencia y no por lo que el programa dice de sí mismo, y que un hallazgo se reproduzca desde un directorio vacío.
3. Diseño del modelo de sesiones (v1 y v2, tiempo y ventana).
   - Decisión: el modelo puro de §7, el mismo para v1 y v2, con tiempo por intervalos y franja ambigua de 1 s.
   - Razón: el reloj del servidor no es controlable sin modificarlo; los intervalos reales dan una decisión correcta sin tocar supabase/auth.
4. Generador de historiales y algoritmo de reducción.
   - Decisión: plantillas sembradas con barrera, clientes de ruido y comprobación por búsqueda de orden lineal; reducción ddmin re-ejecutando sobre datos vacíos.
   - Razón: los historiales son cortos (decenas de operaciones), así que la búsqueda exhaustiva es viable y ddmin da un mínimo local reproducible.
5. IdP OIDC y SAML de prueba.
   - Decisión: fixtures propios mínimos en Go (`cmd/fixtures`).
   - Razón: las pruebas necesitan respuestas manipuladas (state, nonce, iss, aud, firmas, envoltura) que un IdP real no emite, y un fixture propio es más chico que Keycloak.
6. Extracción de cláusulas y versiones de los textos.
   - Decisión: el método de §6 sobre los diez textos de `vault/RESEARCH.md` §3, con OAuth 2.1 en el borrador 17 y OIDC Core con errata set 2.
   - Razón: oraciones con MUST/MUST NOT dan un conteo mecánico y repetible; las reglas por sección mantienen la clasificación manejable y justificada.
7. Versión fijada de supabase/auth y versiones del parche del 2026-07-14.
   - Decisión: banco en v2.199.0; ANT-2026-CGR7Y3J8 y ANT-2026-CT4ZXP4Z con v2.193.0 (antes) y v2.193.1 (después).
   - Razón: v2.199.0 es el último release estable; las dos correcciones aparecen por primera vez en v2.193.1 según la comparación de tags.
8. GHSA-v36f-qvww-8w8m con IdP local.
   - Decisión: sí se intenta, con `sello regress ghsa-v36f` entre v2.184.0 y v2.185.0 y el IdP OIDC de fixtures como emisor del atacante; si no se reproduce, se registra como resultado negativo en `LIMITATIONS.md`.
   - Razón: antes del parche el emisor lo elige la petición, así que no hace falta emular a Apple; el diff de `cb79a7414e` lo muestra.
9. Conformance Suite.
   - Decisión: `release-v5.3.5` con sus imágenes prebuilt, plan `oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]`, `run-test-plan.py` en `python:3.14.10-slim` con httpx 0.29.0 y pyparsing 3.3.3, y la pantalla de autorización automatizada con la clave `browser` contra la pantalla de consentimiento de fixtures.
   - Razón: es la última versión, ya publicada como imagen, y la clave `browser` es el mecanismo de la propia suite para logins sin interfaz.
10. Replay SAML e InResponseTo.
    - Decisión: la segunda entrega de la misma aserción debe rechazarse sin crear sesión (saml-profiles §4.1.4.5); en flujo iniciado por el SP, `InResponseTo` debe igualar el ID del `AuthnRequest`, y en respuesta no solicitada no debe estar presente (§4.1.4.3).
    - Razón: son las cláusulas MUST del perfil Web Browser SSO que supabase/auth implementa por HTTP-POST.
11. Framework tradicional para C30 y versiones de Next.js y @supabase/ssr para C22.
    - Decisión: Django 6.1.3; Next.js 16.4.6 con @supabase/ssr 0.12.7 y React 19.3.1.
    - Razón: la vacante nombra Django entre los tradicionales y hay Python 3.14 en local; son las versiones actuales verificadas en sus registros.
12. Clúster Kubernetes local para C27.
    - Decisión: kind v0.33.0 con kubectl 1.37.
    - Razón: kind corre sobre el Docker que ya está, sin máquina virtual, y está en el repositorio `extra` de Arch.
13. Umbrales numéricos.
    - Decisión: los de §12.
    - Razón: 8 clientes y 10 canjes saturan las carreras sin pasar los 12 núcleos; 5 repeticiones separan determinismo de suerte con costo acotado; 3 bases bastan para «varias»; 6 GiB deja la mitad de la RAM para el escritorio.
14. Versiones A y B de las migraciones en C25.
    - Decisión: A = v2.184.0, B = v2.199.0.
    - Razón: son 13 migraciones (65 → 78) e incluyen cambios de flujo OAuth, passkeys y proveedores personalizados sobre una base que ya tiene refresh tokens v2.
15. Orden de fases.
    - Decisión: K1 banco, sesiones, concurrencia y regresiones; K2 normas y protocolos; K3 clientes, migraciones, operación y RFC.
    - Razón: la concurrencia contra el modelo es lo que distingue a sello y lo de mayor riesgo, y produce el método de reducción que usan los K siguientes; la trazabilidad cierra cuando existen todas las pruebas de protocolo.
16. Estado de la vacante y proceso de entrevista.
    - Decisión: la vacante está publicada y sin fecha límite (Ashby: `isListed: true`, `publishedAt: 2026-04-08`, `applicationDeadline: null`); el proceso de entrevista no está en la publicación actual y no se asume.
    - Razón: la API de Ashby se leyó completa el 2026-11-26.
17. Imagen frente a compilación de supabase/auth.
    - Decisión: se usa la imagen oficial `supabase/auth:<tag>` y se registra el commit del tag.
    - Razón: la imagen se construye desde el `Dockerfile` del mismo tag; compilar cada versión no añade evidencia y cuesta memoria y tiempo.
18. Red del banco.
    - Decisión: nombres `*.sello.test` con el mismo puerto dentro y fuera de Docker, y resolución propia en el cliente Go.
    - Razón: los redirects de OAuth, OIDC y SAML llevan URLs absolutas que deben funcionar igual para el servidor, los fixtures y el cliente.
19. Proveedor OIDC para C12.
    - Decisión: proveedor OIDC personalizado de `/admin/custom-providers`.
    - Razón: en v2.199.0 valida el `id_token` con go-oidc (`custom_oauth.go`), que es lo que C12 pone a prueba.
20. Licencia.
    - Decisión: MIT.
    - Razón: el repositorio será público y supabase/auth también es MIT.
21. Comando único de chequeo.
    - Decisión: `make check`; el CI corre ese mismo comando.
    - Razón: Make ya está en esta máquina y en los runners de GitHub, y es el patrón de CommitProof.

## 14. Criterios por K

| K | Criterios de la idea |
| --- | --- |
| K1 | C1, C2, C13, C14, C15, C16, C17, C18, C19, C20, C23, C28 |
| K2 | C3, C4, C5, C6, C7, C8, C9, C10, C11, C12 y GHSA-v36f |
| K3 | C21, C22, C24, C25, C26, C27, C29, C30, C31, C32 y la publicación del repositorio |

## 15. Contradicciones resueltas

- La idea redacta C4, C6, C8, C12, C14, C20, C26 como «sale con 0 si supabase/auth cumple», y la propia idea dice que un hallazgo se reporta. Se resuelve con §2: el criterio de salida es que sello decida con evidencia cruda; el cumplimiento de supabase/auth es un resultado.
- C3 pide que «toda prueba cite al menos una cláusula», pero C23 prueba correo y OTP, que ninguna de las normas listadas cubre. Se resuelve con los casos documentados de §6: citan su fuente de Supabase y se listan aparte.
- La idea pide la versión «fijada por etiqueta git» y el banco usa imágenes. Se resuelve con la decisión 17: la imagen oficial del tag, con el commit registrado.
- Que el CI corra solo los tests y que corra el comando único de chequeo no choca: `make check` es formato, vet y tests unitarios, sin Docker.
- C11 pide «el resultado que exige la cláusula» sin decir cuál; se fija en la decisión 10.
