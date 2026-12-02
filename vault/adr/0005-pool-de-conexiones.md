# ADR 0005 — Límite del pool de conexiones y orden de la regresión ANT-2026-CT4ZXP4Z

Fecha: 2026-11-27. Sesión fixer de k1. Estado: aceptada dentro del criterio de ingeniería de `AGENTS.md`; no la aprobó nadie más.

## Contexto

Dos resultados cambiaron al cerrar k1:

1. `sello repeat refresh-race` (C15) salía 2: con 8 refrescos concurrentes del mismo token más los clientes de ruido, el servidor respondía 500 `too many clients already` (SQLSTATE 53300). El pool de conexiones de supabase/auth es ilimitado de fábrica (`DBConfiguration.MaxPoolSize` = 0) y abría más conexiones que las 100 de `max_connections` de `postgres:15.20`.
2. La regresión ANT-2026-CT4ZXP4Z (C19), descrita por el contrato (§10) y el prompt como «la víctima completa el MFA y el atacante presenta R1», reproducía el `aal=aal2` del atacante en las dos versiones cuando se corría sin una rotación previa de R1, y con una rotación concurrente con el `verify` el resultado era inestable (la carrera a veces la ganaba el `verify`).

## Decisión

1. `deploy/auth.env` fija `GOTRUE_DB_MAX_POOL_SIZE=50`, por debajo de las 100 conexiones de Postgres, para que una ráfaga concurrente espere una conexión en vez de fallar. El valor se verificó en `internal/conf/configuration.go` de las cinco versiones del banco (`vault/RESEARCH.md`).
2. `sello regress ant-ct4zxp4z` refresca R1→R2 de forma secuencial antes de verificar el MFA, en lugar de correr ese refresco en carrera con el `verify`. Así el token viejo R1 queda revocado de forma determinista antes de que el flujo heredado del MFA lo lea, que es la condición que distingue v2.193.0 de v2.193.1. El contrato no exige que esa rotación sea concurrente, solo que el atacante presente R1 tras el MFA.

## Consecuencias

- El límite de pool aplica a todo escenario y suite; no cambia ningún veredicto del modelo, solo evita el error de infraestructura. Medido: C14, C15, C20 y las regresiones pasan.
- La regresión de C19 es estable: 3 de 3 por versión dan VULNERABLE (aal2) en v2.193.0 y CORREGIDO (400) en v2.193.1.
- El escenario `mfa-refresh` del generador sigue usando la carrera concurrente del contrato (§8); esta decisión solo cambia el driver de la regresión, no el generador.
