# sello

Verificador de conformidad y concurrencia para el servidor de Auth de Supabase ([supabase/auth](https://github.com/supabase/auth)), en local contra Postgres.

sello convierte las cláusulas MUST/MUST NOT aplicables de RFC 6749, RFC 7636, OAuth 2.1, RFC 9700, OIDC Core 1.0, RFC 7515/7519 y SAML 2.0 Web SSO en pruebas ejecutables con trazabilidad cláusula → prueba → resultado; comprueba contra un modelo las operaciones concurrentes sobre sesiones y refresh tokens; reduce cada violación a un caso mínimo que se reproduce con un comando; y reproduce los hallazgos públicos conocidos en la versión vulnerable y en la corregida.

Todo corre en una máquina, con herramientas gratuitas y sin servicios externos. Lo que sello no demuestra está en [LIMITATIONS.md](LIMITATIONS.md).

## Estado

| Fase | Contenido | Estado |
| --- | --- | --- |
| K0 | Fundación: contrato, investigación con fuentes fijadas, plan | hecho |
| K1 | Banco local, modelo de sesiones, concurrencia, reducción y regresiones de advisories | Cerrada |
| K2 | Normas, trazabilidad y suites OAuth/OIDC/JWT/SAML, Conformance Suite | Cerrada |
| K3 | Clientes supabase-js, Next.js y Django; migraciones; métricas; Kubernetes; RFC | pendiente |

## Resultados

Esta sección solo se llena con salidas de corridas.

### K1 (corrida de aceptación del 2026-11-27)

| Medición | Resultado |
| --- | --- |
| `make check` | `selftest: passed=64 failed=0`, salida 0, 33,3 s |
| Criterios de salida de K1 | 12 de 12 pasan, salida 0, 356,8 s |
| Criterios de K0 tras K1 | 15 de 15 pasan |

Lo que cubren los 12 criterios de K1:

- `sello up` levanta `supabase/auth:v2.199.0`, `postgres:15.20`, `axllent/mailpit:v1.34.0` y los IdP OIDC y SAML de fixtures, y todos responden.
- `sello regress ghsa-3529` sale 1 contra v2.163.0 y 0 contra v2.163.1; el host `attacker.sello.test` aparece en el correo crudo solo en la vulnerable.
- `sello regress ant-cgr7y3j8` sale 0: en v2.193.0 algún intento tuvo más de un canje 200 del mismo código y en v2.193.1 cada intento tuvo exactamente uno.
- `sello regress ant-ct4zxp4z`: en v2.193.1 el token AAL1 presentado por el atacante tras el MFA no obtuvo un access token `aal2`.
- `refresh-race` con 8 clientes, con refresh tokens v1 y v2, tuvo al menos 4 refrescos simultáneos del mismo token, y la salida coincidió con `verdict.txt` y con `http.jsonl`.
- `sello repeat` con la misma semilla dio 5 veredictos idénticos y el mismo programa en las 5 corridas.
- Una violación de v2.193.0 se redujo a un historial con menos operaciones, y `sello repro` la reprodujo 5 de 5, también copiada a un directorio limpio; un paquete que no reproduce quedó `descartado` con salida 1.
- Tras `logout-rotation`, `db.json` coincidió con Postgres y `verdict.txt` dio `DB OK`.
- `logout-rotation`, `reuse-revoked` y `password-change` tienen fase posterior con refrescos, y la salida coincidió con la evidencia cruda.
- `sello suite email` trajo los seis casos, leyó al menos dos mensajes crudos de Mailpit y su salida coincidió con su reporte.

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
- `sello suite redirect` trae las 16 combinaciones de superficie y variante, y su salida coincide con su reporte.
- `sello conformance` corre el plan Basic OP de la OpenID Conformance Suite `release-v5.3.5`, guarda los resultados crudos por módulo, concilia al menos un caso común con sello y sale 0 si y solo si no hay DIFIERE.
- `sello suite jwt` descarga el JWKS, trae los seis casos y cada PASA de token manipulado tiene un 401 crudo de `GET /user`.
- `sello suite idtoken` juzga `iss`, `aud`, `exp`, `iat`, `nonce` y `at_hash` sobre un `id_token` presente en una respuesta cruda.
- `sello suite saml` trae los seis casos y cada PASA coincide con Postgres: sesión para el caso válido, ninguna para los manipulados.
- `sello suite saml-replay` imprime el resultado y la cláusula, y sale 1 si y solo si la segunda entrega creó sesión.
- `sello suite rp-oidc` trae los cinco casos contra un proveedor OIDC personalizado, y cada PASA coincide con que el usuario del caso no tiene sesión en Postgres.
- `sello regress ghsa-v36f` (GHSA-v36f-qvww-8w8m) reporta v2.184.0 y v2.185.0 y sale 0: en v2.184.0 el ID token del emisor del atacante obtuvo una sesión (respuesta 200 con `access_token` en la evidencia cruda).

Como en K1, los criterios exigen que la salida de sello coincida con su evidencia cruda; el veredicto de supabase/auth v2.199.0 caso por caso no forma parte de esta tabla.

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
bin/sello down
```

## Licencia

MIT. Ver [LICENSE](LICENSE).
