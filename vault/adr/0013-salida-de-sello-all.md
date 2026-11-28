# ADR 0013 — La salida de `sello all` no hereda la salida 1 de sus pasos

Fecha: 2026-11-28. Mini sprint k3-08. Estado: aceptada dentro del criterio de ingeniería de `AGENTS.md`; no la aprobó nadie más.

## Contexto

`sello all` corre `up`, las suites, los escenarios, las regresiones, la conformance, los clientes, las métricas y la migración. El contrato solo fija para `sello all` la salida 1 si el pico de memoria pasa el umbral (C31) y la salida 77 si `sudo -n nft list tables` falla (C32). Con los códigos comunes del contrato, un paso sale 1 cuando encuentra una violación o diferencia en supabase/auth, y según §2 eso es un resultado, no un criterio de salida. ADR 0012 registra `falla=4` en `sello suite pkce` contra v2.199.0. Si `sello all` saliera 1 por esos pasos, C31 y C32 no se podrían cerrar mientras supabase/auth tenga un FALLA, aunque la memoria y el modo sin red estén bien.

## Decisión

`report.txt` de `sello all` lleva una línea `<paso> SALIDA <código> [<última línea de stderr>]` por paso y `PICO <bytes> UMBRAL <B>`. La salida es 2 si algún paso salió 2 o no terminó dentro de los 60 min; si no, 77 si algún paso salió 77; si no, 1 si el pico pasa B; si no, 0. La salida 1 de un paso queda en su línea y en su directorio como resultado.

## Consecuencias

- Una salida 0 de `sello all` no dice que supabase/auth cumpla; eso se lee en las líneas de cada paso.
- Una imagen que falta en modo sin red hace fallar su paso, con la última línea de su stderr como motivo; si ese paso sale 2 o 77, `sello all` no sale 0.
