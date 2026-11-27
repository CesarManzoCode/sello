# sello

Verificador de conformidad y concurrencia para el servidor de Auth de Supabase ([supabase/auth](https://github.com/supabase/auth)), en local contra Postgres.

sello convierte las cláusulas MUST/MUST NOT aplicables de RFC 6749, RFC 7636, OAuth 2.1, RFC 9700, OIDC Core 1.0, RFC 7515/7519 y SAML 2.0 Web SSO en pruebas ejecutables con trazabilidad cláusula → prueba → resultado; comprueba contra un modelo las operaciones concurrentes sobre sesiones y refresh tokens; reduce cada violación a un caso mínimo que se reproduce con un comando; y reproduce los hallazgos públicos conocidos en la versión vulnerable y en la corregida.

Todo corre en una máquina, con herramientas gratuitas y sin servicios externos. Lo que sello no demuestra está en [LIMITATIONS.md](LIMITATIONS.md).

## Estado

| Fase | Contenido | Estado |
| --- | --- | --- |
| K0 | Fundación: contrato, investigación con fuentes fijadas, plan | hecho |
| K1 | Banco local, modelo de sesiones, concurrencia, reducción y regresiones de advisories | pendiente |
| K2 | Normas, trazabilidad y suites OAuth/OIDC/JWT/SAML, Conformance Suite | pendiente |
| K3 | Clientes supabase-js, Next.js y Django; migraciones; métricas; Kubernetes; RFC | pendiente |

## Resultados

Todavía no hay resultados medidos. Esta sección solo se llena con salidas de corridas.

## Uso

Requiere Go 1.27, Docker con Compose y GNU Make.

```sh
make check   # formato, vet y tests unitarios
```

Los comandos del verificador llegan con K1.

## Licencia

MIT. Ver [LICENSE](LICENSE).
