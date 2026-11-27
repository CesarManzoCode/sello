# ADR 0009 — Emisor de los JWT del banco

Fecha: 2026-11-27. Mini sprint k2-06. Estado: aceptada dentro del criterio de ingeniería de `AGENTS.md`; no la aprobó nadie más.

## Contexto

En supabase/auth v2.199.0 el `iss` de los access tokens y de los ID tokens, y el `issuer` del documento de discovery, salen de `JWTConfiguration.Issuer` (`internal/tokens/service.go:719` y `:804`, `internal/api/jwks.go:68-76`). Ese campo no tiene valor por defecto en `internal/conf` y el banco no lo fijaba. Con el campo vacío, el ID token no lleva `iss` (`RegisteredClaims.Issuer` es `json:"iss,omitempty"` en golang-jwt v5.3.1, `registered_claims.go:14`), el discovery anuncia `"issuer": ""` y los endpoints del discovery quedan como rutas relativas (`/oauth/authorize`). Hechos en `vault/RESEARCH.md` §18.

OIDC Core §3.1.3.7 paso 2 (`oidc-core:3.1.3.7:2`) y §16.15 (`oidc-core:16.15:1`) exigen que el `iss` del ID token sea exactamente el emisor del discovery. Sin emisor configurado, `idtoken.iss` daría FALLA por la configuración del banco y no por el servidor: todo despliegue que use el servidor OAuth como OP tiene que fijar su emisor.

## Decisión

El banco fija `GOTRUE_JWT_ISSUER=http://auth.sello.test:9999`, el mismo valor que `API_EXTERNAL_URL`, en `deploy/auth.env`. El nombre de la variable sale del campo `Issuer` sin `split_words` bajo `JWT` con el prefijo `gotrue` (`internal/conf/configuration.go:151` y `:505`, `confload.go:111`).

## Consecuencias

- `idtoken.iss` mide si el servidor pone en el ID token el emisor que publica, no si el banco tiene emisor.
- Los access tokens del banco pasan a llevar `iss`. `GET /user` no revisa `iss` (`internal/api/auth.go:109-142`), así que las suites que ya existen no cambian de resultado esperado.
- Cambiar `deploy/auth.env` cambia el hash del paquete embebido y, con él, la etiqueta de la imagen de fixtures, así que `sello up` recrea el banco.
