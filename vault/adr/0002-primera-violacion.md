# ADR 0002 — Qué es la primera violación del historial

Fecha: 2026-11-26. Mini sprint k1-04. Estado: aceptada por la sesión del sprint dentro del criterio de ingeniería de `AGENTS.md`; no la aprobó nadie más.

## Contexto

El contrato (§8) define la primera violación como el prefijo más corto, por `t_complete`, que no admite orden válido, y pide informar la operación y la regla. No dice qué pasa con las operaciones que ya empezaron pero terminan después del corte, ni qué regla se informa si la operación se rechaza por reglas distintas según el orden.

## Decisión

1. El prefijo k son las k operaciones con menor `t_complete` (empate por id de operación). Su búsqueda exige ordenarlas todas y permite ordenar además cualquier operación que haya empezado a tiempo, con la misma regla de tiempo real: una operación se ordena solo si ninguna sin ordenar terminó antes de que ella empezara. Así un efecto todavía en curso (p. ej. un logout que termina después) puede explicar un resultado del prefijo, y no se culpa a una operación que el historial completo sí explica.
2. Con esa definición, un orden válido del prefijo k+1 cortado tras su última operación del prefijo k es un orden válido del prefijo k; los prefijos que fallan son cerrados hacia arriba y el más corto se busca por bisección.
3. Se informa la operación k (la que cierra el prefijo) y la regla con que el modelo la rechaza en los estados alcanzados con las k−1 anteriores ordenadas. Si distintos estados dan reglas distintas, se informa el id menor y el detalle nombra las demás («en otros estados S9»).
4. Claves de `args` que lee el comprobador: `refresh_token` (refresh, fijada por el contrato), `email` (login y code_exchange), `session_id` (logout, password, mfa_verify), `scope` (logout) y `code` (code_exchange). `result.aal` es `aal1` o `aal2`, como el claim del servidor.
5. El tope de trabajo es 1 000 000 pares (operaciones ordenadas, huella del estado) visitados por historial, sumando todas las búsquedas; superarlo es error interno, no veredicto.

## Consecuencias

- La regla informada puede depender del desempate de la decisión 3 cuando el historial admite varias explicaciones; la reducción compara esa misma regla en cada intento.
- El tope fija el tamaño de historial que sello puede juzgar; si una corrida lo alcanza, el resultado es salida 2 y se registra.
