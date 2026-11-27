# ADR 0001 — Cómo admite el modelo v1, v2 y la subida de AAL

Fecha: 2026-11-26. Mini sprint k1-03. Estado: aceptada por la sesión del sprint dentro del criterio de ingeniería de `AGENTS.md`; no la aprobó nadie más.

## Contexto

El contrato (§7) fija un solo modelo para los dos algoritmos de refresh token y cuenta la ventana de S2 desde la revocación. El código de v2.199.0 (hechos en `vault/RESEARCH.md` §1) observa por HTTP cosas distintas:

- v1 reinicia la ventana con cada reúso aceptado (`updated_at`) y emite un hijo nuevo; v2 cuenta la ventana desde el último refresco de la sesión y devuelve el token actual.
- Fuera de la ventana, v1 revoca los tokens y conserva la fila de la sesión; v2 la borra.
- La verificación MFA deja el token AAL1 vigente como padre del token AAL2 (v1) o lo deja dos pasos atrás del contador (v2).

## Decisión

1. S2 exige éxito solo dentro de la ventana contada desde la revocación (documentado). Si el reúso no queda fuera de alguna de las referencias de implementación (último reescrito del token, último refresco de la sesión), se aceptan los dos resultados, como en la franja ambigua. Solo es obligatorio rechazar cuando las tres referencias quedan fuera.
2. Un reúso aceptado puede devolver el token activo (v2) o un token nuevo, hijo del reusado (v1). Cualquier otro token conocido es violación de S2.
3. Un rechazo por reúso termina la sesión en el modelo para ambos algoritmos (S4); un refresco posterior aceptado de esa sesión se informa como S4.
4. Un token emitido con AAL menor que el de su sesión no tiene la excepción de S3 ni la obligación de S2: se acepta su rechazo, y su éxito solo si el AAL devuelto no supera el del token (S7). Fuera de todas las ventanas debe rechazarse.
5. `mfa_verify` revoca el token vigente más antiguo de la sesión como padre del token AAL2 y termina las demás sesiones del usuario con AAL menor que aal2.

## Consecuencias

- El modelo acepta más historiales que el texto literal de S2; lo que acepta de más está acotado a lo que hace el código del tag y se mide al correr los escenarios con `--rt-version 1` y `2`.
- Con la decisión 4, la fase `posterior` de `mfa-refresh` solo exige rechazo si ocurre fuera de todas las ventanas.
