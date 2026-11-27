# ADR 0008 — Resultado esperado de los casos `redirect.lista-permitida.*`

Fecha: 2026-11-27. Mini sprint k2-05. Estado: aceptada dentro del criterio de ingeniería de `AGENTS.md`; no la aprobó nadie más.

## Contexto

La superficie `lista-permitida` de la suite `redirect` envía cada variante de `redirect_to` a `GET /verify` contra una lista de URLs permitidas con una sola entrada literal, `http://app.sello.test:53001/callback` (`GOTRUE_URI_ALLOW_LIST` en `deploy/auth.env`), en un host distinto del de `SITE_URL`. En v2.199.0, `GetReferrer` devuelve `redirect_to` si `IsRedirectURLValid` lo acepta y si no cae a `SITE_URL` (`internal/utilities/request.go:75-88`); la lista se compara con globs de `gobwas/glob` con separadores `.` y `/` (`internal/conf/configuration.go:1289-1293`), después de cortar el fragmento (`request.go:131`). Hechos en `vault/RESEARCH.md` §17.

RFC 9700 §2.1 (`rfc9700:2.1:2`) prohíbe exponer URLs que reenvíen el navegador a URIs arbitrarias tomadas de un parámetro de query. La comparación exacta de §2.1 y §4.1.3 habla de URIs de redirección de clientes registrados, no de la lista de un proyecto. La documentación de Supabase (https://supabase.com/docs/guides/auth/redirect-urls) dice que `redirectTo` «should match» la lista y define los comodines, pero no dice qué pasa si no coincide.

## Decisión

1. `puerto` y `subdominio` salen del origen de la entrada: citan `rfc9700:2.1:2` y esperan 303 a `SITE_URL`.
2. `barra-final`, `mayusculas`, `query-extra`, `codificacion` y `path-traversal` se quedan en el origen de la entrada y ninguna cláusula los cubre: son casos documentados con fuente `doc:https://supabase.com/docs/guides/auth/redirect-urls`. Como la entrada no tiene comodines, se espera que no coincidan y que la respuesta sea 303 a `SITE_URL`.
3. `fragmento` es documentado con fuente `impl:internal/utilities/request.go:131`: la implementación corta el fragmento antes de comparar y se espera 303 a la variante.

## Consecuencias

- Un FALLA en `puerto` o `subdominio` es una violación candidata de RFC 9700 §2.1 y sigue la regla 9 de `AGENTS.md`; uno en los casos documentados es una diferencia con la documentación, no con una norma.
- Si la entrada de la lista cambia a un patrón con comodines, el resultado esperado de los casos documentados cambia y este ADR debe revisarse.
