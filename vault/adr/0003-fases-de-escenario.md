# ADR 0003 — Fases de los escenarios fuera de las nombradas por el contrato

Fecha: 2026-11-26. Mini sprint k1-05. Estado: aceptada por la sesión del sprint dentro del criterio de ingeniería de `AGENTS.md`; no la aprobó nadie más.

## Contexto

El contrato (§8) fija las fases de cada escenario, pero no nombra la de los logins con que empieza cada uno, ni la de la rotación de `reuse-revoked`, y en `mfa-refresh` dice «luego `posterior` con el token AAL1 (fase `atacante`)», mientras que en todo escenario la fase `posterior` solo puede llevar refrescos que el modelo exige rechazar. El modelo no exige rechazar el token AAL1 tras el MFA: solo exige que no devuelva aal2 (S7).

## Decisión

1. Todo escenario empieza con la fase `inicio`, que contiene los logins que necesita.
2. La rotación de `reuse-revoked` es la fase `rotacion` y el reúso es `fuera-ventana`; en `password-change` el cambio de contraseña y los refrescos simultáneos forman la fase `concurrente`.
3. En `mfa-refresh` el alta del factor es la fase `alta`, la verificación TOTP con el refresco simultáneo es `concurrente` y la presentación final del token AAL1 es la fase `atacante`; ese escenario no tiene fase `posterior`.
4. Las operaciones de ruido llevan la fase del grupo con el que arrancan. El grupo de la fase `posterior` no lleva ruido, porque esa fase solo contiene refrescos que el modelo exige rechazar.

## Consecuencias

- Las fases de `refresh-race`, `logout-rotation`, `password-change` y `posterior` en general son exactamente las del contrato; los nombres agregados no cambian ningún veredicto del modelo, que no lee la fase.
- Si un K posterior exige `posterior` en `mfa-refresh`, se cambia esta ADR y no el modelo.
