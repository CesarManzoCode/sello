# ADR 0012 — `pkce.servidor-oauth.metodo-no-permitido` es NO-APLICA ante la redirección de error

Fecha: 2026-11-27. Corrección de k2 tras 78a2786. Estado: aceptada dentro del criterio de ingeniería de `AGENTS.md`; no la aprobó nadie más.

## Contexto

Hechos observados en una corrida de `sello suite pkce` contra v2.199.0: `GET /oauth/authorize` con `code_challenge_method=S512` responde `302` con `Location: http://localhost/callback?error=invalid_request&error_description=code_challenge_method+must+be+%27S256%27+or+%27plain%27` y un cuerpo HTML `<a href=...>Found</a>`. Esa es la respuesta de error de autorización de RFC 6749 §4.1.2.1, la que pide RFC 7636 §4.4.1 (`rfc7636:4.4.1:2`).

El caso daba PASA con esa redirección. El criterio de cierre de k2 exige que todo PASA de la suite PKCE tenga una respuesta cruda con estado >= 400 y `invalid_grant` o `invalid_request` en el cuerpo. El endpoint de autorización, con un `redirect_uri` válido, no responde así: devuelve el error en la redirección.

## Decisión

Cuando el endpoint de autorización devuelve `302` a `redirect_uri` con `error=invalid_request`, el caso es NO-APLICA y el detalle registra el estado, el error y el `Location` como evidencia. Cualquier otra respuesta (redirección al consentimiento, otro error, un 4xx directo) es FALLA. El caso ya no da PASA.

## Consecuencias

- `sello suite pkce` informa `pasa=3 falla=4 no-aplica=1` en v2.199.0; antes, `pasa=4 falla=4`.
- La conformidad de supabase/auth con `rfc7636:4.4.1:2` en el servidor OAuth queda registrada como evidencia en el detalle, no como PASA.
