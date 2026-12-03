# sello

Verificador de conformidad y concurrencia para el servidor de Auth de Supabase ([supabase/auth](https://github.com/supabase/auth)), en local contra Postgres.

sello convierte las cláusulas MUST/MUST NOT aplicables de RFC 6749, RFC 7636, OAuth 2.1, RFC 9700, OIDC Core 1.0, RFC 7515/7519 y SAML 2.0 Web SSO en pruebas ejecutables con trazabilidad cláusula → prueba → resultado; comprueba contra un modelo las operaciones concurrentes sobre sesiones y refresh tokens; reduce cada violación a un caso mínimo que se reproduce con un comando; y reproduce los hallazgos públicos conocidos en la versión vulnerable y en la corregida.

Todo corre en una máquina, con herramientas gratuitas y sin servicios externos. Lo que sello no demuestra está en [LIMITATIONS.md](LIMITATIONS.md).

<p align="center"><img src=".github/media/sello-clausulas.webp" alt="bin/sello trace: cláusulas MUST y MUST NOT extraídas, las aplicables a un servidor de auth y las pruebas que las citan, junto a las cláusulas por texto normativo." width="100%"></p>

<sub>La trazabilidad cláusula → prueba de <code>bin/sello trace</code> y <code>norms/clauses.json</code> · Imagen del <a href="https://cesarmanzo-portafolio.vercel.app/projects/sello">portafolio</a>.</sub>

<p align="center"><img src=".github/media/sello-flujo.webp" alt="De un texto normativo a un veredicto: textos fijados por SHA-256, cláusulas MUST / MUST NOT, aplicable o no con su motivo, pruebas contra supabase/auth y Postgres, y el veredicto PASA, FALLA o NO-APLICA." width="100%"></p>

<sub>De un texto normativo a un veredicto, como lo documenta este repositorio · Imagen del <a href="https://cesarmanzo-portafolio.vercel.app/projects/sello">portafolio</a>.</sub>

## Estado

| Fase | Contenido | Estado |
| --- | --- | --- |
| K0 | Fundación: contrato, investigación con fuentes fijadas, plan | hecho |
| K1 | Banco local, modelo de sesiones, concurrencia, reducción y regresiones de advisories | Cerrada |
| K2 | Normas, trazabilidad y suites OAuth/OIDC/JWT/SAML, Conformance Suite | Cerrada |
| K3 | Clientes supabase-js, Next.js y Django; migraciones; métricas; Kubernetes; RFC | Cerrada |

## Resultados

Esta sección solo se llena con salidas de corridas. Cada punto cita el archivo de `runs/` del que sale; `runs/` no se versiona, y cada archivo se regenera con el comando de su `meta.json`.

### K1 (corrida de aceptación del 2026-11-27)

| Medición | Resultado |
| --- | --- |
| `make check` | `selftest: passed=64 failed=0`, salida 0, 33,3 s |
| Criterios de salida de K1 | 12 de 12 pasan, salida 0, 356,8 s |
| Criterios de K0 tras K1 | 15 de 15 pasan |

Lo que cubren los 12 criterios de K1:

- `sello up` levanta `supabase/auth:v2.199.0`, `postgres:15.20`, `axllent/mailpit:v1.34.0` y los IdP OIDC y SAML de fixtures, y todos responden.
- `sello regress ghsa-3529` sale 1 contra v2.163.0 y 0 contra v2.163.1; el host `attacker.sello.test` aparece en el correo crudo solo en la vulnerable (`runs/check/k1/c13-v2.163.0/report.txt`, `runs/check/k1/c13-v2.163.1/report.txt`).
- `sello regress ant-cgr7y3j8` sale 0: en v2.193.0 un intento tuvo 10 canjes 200 del mismo código y en v2.193.1 cada uno de los 20 intentos tuvo exactamente uno (`runs/check/k1/c18/report.txt`).
- `sello regress ant-ct4zxp4z`: en v2.193.0 el token AAL1 presentado por el atacante tras el MFA obtuvo 200 con `aal2`; en v2.193.1, 400 sin access token (`runs/check/k1/c19/report.txt`).
- `refresh-race` con 8 clientes, con refresh tokens v1 y v2: los 8 refrescos concurrentes del mismo token dieron 200, `MODELO OK` y `DB OK` (`runs/check/k1/refresh-race-n-8-seed-1-rt-version-1/`, `runs/check/k1/refresh-race-n-8-seed-1-rt-version-2/`).
- `sello repeat` con la misma semilla dio 5 veredictos idénticos y el mismo programa en las 5 corridas (`runs/check/k1/c15/run-*/verdict.txt`).
- Una violación de v2.193.0 se redujo a un historial con menos operaciones, y `sello repro` la reprodujo 5 de 5, también copiada a un directorio limpio; un paquete que no reproduce quedó `descartado` con salida 1.
- Tras `logout-rotation`, `db.json` coincidió con Postgres y `verdict.txt` dio `DB OK` (`runs/check/k1/logout-rotation-seed-2/verdict.txt`).
- `logout-rotation`, `reuse-revoked` y `password-change` tienen fase posterior con refrescos, y la salida coincidió con la evidencia cruda (`runs/check/k1/logout-rotation-seed-4/`, `runs/check/k1/reuse-revoked-seed-4/`, `runs/check/k1/password-change-seed-4/`).
- `sello suite email` trajo los seis casos con `RESUMEN pasa=6 falla=0 no-aplica=0`, leyó al menos dos mensajes crudos de Mailpit y su salida coincidió con su reporte (`runs/check/k1/c23/report.txt`).

### K2 (corrida de aceptación del 2026-11-28)

| Medición | Resultado |
| --- | --- |
| `make check` | `selftest: passed=107 failed=0`, salida 0, 1,9 s |
| Criterios de salida de K2 | 11 de 11 pasan, salida 0, 87,3 s |
| Criterios de K0 tras K2 | 15 de 15 pasan |
| Criterios de K1 tras K2 | 12 de 12 pasan, 257,8 s |
| `sello trace` (corrida de la sesión k2-10, antes del cierre) | `RESUMEN clausulas=1149 aplicables=508 no-aplicables=641 pruebas=182`; 14 de los casos son documentados |

Lo que cubren los 11 criterios de K2:

- Los diez textos normativos coinciden con sus sha256 fijados, toda cláusula aplicable está citada por al menos un caso y `sello trace` sale 0 sin `FALTA-PRUEBA` ni `PRUEBA-SIN-CLAUSULA`.
- `sello suite authcode` imprime una línea por caso con cláusulas que existen, y sale 0 si y solo si no hay FALLA.
- `sello suite pkce` trae los cuatro casos en el servidor OAuth y en el flujo PKCE propio, y cada PASA tiene una respuesta cruda no 2xx con `invalid_grant` o `invalid_request`.
- `sello suite redirect` trae las 16 combinaciones de superficie y variante, y su salida coincide con su reporte (`runs/check/k2/redirect/report.txt`).
- `sello conformance` corre el plan Basic OP de la OpenID Conformance Suite `release-v5.3.5`, guarda los resultados crudos por módulo, concilia al menos un caso común con sello y sale 0 si y solo si no hay DIFIERE.
- `sello suite jwt` descarga el JWKS, trae los seis casos y cada PASA de token manipulado tiene un 401 crudo de `GET /user`.
- `sello suite idtoken` juzga `iss`, `aud`, `exp`, `iat`, `nonce` y `at_hash` sobre un `id_token` presente en una respuesta cruda (`runs/check/k2/idtoken/report.txt`).
- `sello suite saml` trae los seis casos y cada PASA coincide con Postgres: sesión para el caso válido, ninguna para los manipulados.
- `sello suite saml-replay` imprime el resultado y la cláusula, y sale 1 si y solo si la segunda entrega creó sesión.
- `sello suite rp-oidc` trae los cinco casos contra un proveedor OIDC personalizado, y cada PASA coincide con que el usuario del caso no tiene sesión en Postgres.
- `sello regress ghsa-v36f` (GHSA-v36f-qvww-8w8m) reporta v2.184.0 y v2.185.0 y sale 0: en v2.184.0 el ID token del emisor del atacante obtuvo una sesión (respuesta 200 con `access_token` en la evidencia cruda) y en v2.185.0 recibió 400 (`runs/check/k2/ghsa-v36f/report.txt`).

Como en K1, los criterios exigen que la salida de sello coincida con su evidencia cruda; el veredicto de supabase/auth v2.199.0 caso por caso no forma parte de esta tabla.

### K3 (corrida de aceptación del 2026-11-30)

| Medición | Resultado |
| --- | --- |
| `make check` (incluye `tsc --noEmit` y `node --test` del arnés TypeScript) | `selftest: passed=134 failed=0`, salida 0, 5,3 s |
| Criterios de salida de K3 | 11 de 11 pasan, salida 0, 809,3 s |
| Criterios de K0 tras K3 | 15 de 15 pasan, 11,2 s |
| Criterios de K1 tras K3 | 12 de 12 pasan, 208,2 s |
| Criterios de K2 tras K3 | 11 de 11 pasan, 87,5 s |
| `sello all` | 26 pasos, ninguno con salida 2 ni 77, `PICO 1404153984 UMBRAL 6442450944`, salida 0, 312,9 s (`runs/check/k3/all/report.txt`) |
| `sello all --offline` | 26 pasos, ninguno con salida 2 ni 77, `PICO 1468296786 UMBRAL 6442450944`, salida 0, 270,1 s (`runs/check/k3/all-offline/report.txt`) |

Lo que cubren los 11 criterios de K3:

- `sello client ts` (semilla 5) con @supabase/supabase-js 2.119.2: en `refresh-race`, `logout-rotation`, `reuse-revoked` y `password-change` el cliente crudo y el arnés TypeScript dieron `MODELO OK` y `DB OK`, y salió 0 (`runs/check/k3/ts/*/raw/verdict.txt`, `runs/check/k3/ts/*/ts/verdict.txt`).
- `sello client nextjs` (semilla 6) guardó los `Set-Cookie` crudos con la cookie `sb-auth-auth-token` y sus atributos, con 8 refrescos desde `proxy.ts` y 8 desde un componente de servidor; dio `MODELO OK` y `DB OK` y salió 0 (`runs/check/k3/nextjs/`).
- `sello metrics --seed 8 --inject 5`: `sello_refresh_reuse_detected_total 5`, igual a `injected.txt`; el raspado del servidor es texto Prometheus (`runs/check/k3/metrics/`).
- `sello migrate --from v2.184.0 --to v2.199.0`: `MIGRACION 20261116120000` y `RESUMEN pasa=4 falla=0`; tres sesiones siguieron vivas y la revocada siguió revocada (`runs/check/k3/migrate/report.txt`).
- `sello migrate --dbs 3 --traffic`: `RESUMEN bases=3 fallas=0`, 4, 4 y 6 operaciones dentro de la ventana de migración, `no-clasificados=0` y `MODELO OK` en las tres (`runs/check/k3/migrate-traffic/report.txt`).
- `sello k8s` (semilla 9): `DOCKER MODELO OK; DB OK` y `K8S MODELO OK; DB OK`, salida 0 (`runs/check/k3/k8s/report.txt`).
- `sello client django` (semilla 10) completó el flujo PKCE: en `pkce`, `logout-rotation`, `reuse-revoked` y `password-change` el cliente crudo y Django dieron `MODELO OK` y `DB OK`, y salió 0 (`runs/check/k3/django/`).
- `sello all` y `sello all --offline` salieron 0 con el pico bajo 6442450944 bytes. `offline.txt` guarda la tabla `inet sello_offline`, que acepta `lo` y las subredes `172.18.0.0/16` y `192.0.2.0/24` y descarta el resto (`runs/check/k3/all-offline/offline.txt`).
- [`rfc/0001-auth-session-invariant-tests.md`](rfc/0001-auth-session-invariant-tests.md), dirigido a supabase/rfcs, tiene las nueve secciones de `0000-template.md` y `sello rfc-check` sale 0. Propone invariantes de sesión escritos, pruebas concurrentes contra un modelo y un reproductor por advisory publicado, y cada propuesta cita archivos de `runs/check/k1` y `runs/check/k2`.
- El repositorio tiene el remoto `origin`.

Como en K1 y K2, los criterios exigen que la salida de sello coincida con su evidencia cruda. Los veredictos de supabase/auth v2.199.0 por paso de `sello all` no forman parte de esta sección.

## Uso

Requiere Go 1.27, Docker con Compose y GNU Make.

```sh
make check   # formato, vet y tests unitarios
make build   # bin/sello
bin/sello up                                   # levanta el banco
bin/sello suite email
bin/sello run refresh-race --seed 1 --n 8 --rt-version 2
bin/sello repeat refresh-race --seed 7 --k 5
bin/sello regress ant-cgr7y3j8                 # versión vulnerable y corregida
bin/sello reduce <dir-corrida> --out <dir-hallazgo>
bin/sello repro <dir-hallazgo> --k 5
bin/sello rfc-check rfc/0001-auth-session-invariant-tests.md
bin/sello down
```

## Licencia

MIT. Ver [LICENSE](LICENSE).
