# ADR 0004 — Campo `n` en `finding.json` y candidatos de la reducción

Fecha: 2026-11-26. Mini sprint k1-08. Estado: aceptada por la sesión del sprint dentro del criterio de ingeniería de `AGENTS.md`; no la aprobó nadie más.

## Contexto

El contrato (§5) lista los campos de `finding.json` sin el número de clientes concurrentes, pero el generador sortea el programa con `--n`: la misma semilla con otro `n` da otros pasos. `sello repro` debe funcionar con solo `finding.json` y el binario, así que el paquete tiene que llevarlo. Además, el contrato (§8) no dice qué pasa con un candidato de ddmin cuyos pasos dependen de uno quitado (un refresco cuyo token salió de un login quitado, una verificación TOTP sin su alta) ni con la espera de un grupo que queda vacío.

## Decisión

1. `finding.json` lleva, además de los campos de §5, `"n"` (entero). `rt_version` y `n` se leen del comando guardado en `meta.json` de la corrida; si el comando no los nombra, valen los de fábrica (2 y 8).
2. `history_ops` y `original_ops` son listas de ids de operación del programa original; los ids no se renumeran en el programa reducido.
3. Un candidato que conserva un paso cuyo token, sesión o factor viene de un paso quitado no se ejecuta y cuenta como no reproducido.
4. Si un grupo queda vacío, su espera se suma a la del siguiente grupo conservado, para que un «fuera de ventana» siga fuera de ventana.
5. Las corridas de la reducción quedan en `<dir-hallazgo>/reduce/cand-<c>-<intento>/` y las de la validación 5 de 5 en `<dir-hallazgo>/reduce/validate-<i>/`; `attempt-<i>/` queda para `sello repro`. Si la validación no da 5 de 5, `sello reduce` escribe `"status": "descartado"` y sale 1.

## Consecuencias

- Un lector del paquete que solo conozca §5 encuentra un campo de más; ninguno de §5 cambia.
- La reducción nunca quita sin comprobar el paso que materializa la violación: toda eliminación la decide una corrida, y la regla 3 solo rechaza quitar pasos.
