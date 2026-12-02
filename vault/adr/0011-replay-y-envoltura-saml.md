# ADR 0011 — Segunda entrega del replay SAML y veredicto de la envoltura de firma

Fecha: 2026-11-27. Mini sprint k2-08. Estado: aceptada dentro del criterio de ingeniería de `AGENTS.md`; no la aprobó nadie más.

## Contexto

La decisión 10 del contrato fija que la segunda entrega de la misma aserción debe rechazarse sin crear sesión (saml-profiles §4.1.4.5, cláusula `saml-profiles:4.1.4.5:2`: el SP mantiene el conjunto de ID usados mientras la aserción sea vigente). El contrato no dice cómo se hace la segunda entrega. Hechos de `vault/RESEARCH.md` §20 que importan aquí:

- En el binding HTTP-POST, `RelayState` es un control aparte del formulario y no forma parte de la `Response` firmada (saml-bindings §3.5.3 y §3.5.4). Quien captura el formulario puede reenviarlo con su `RelayState` o sin él.
- En v2.199.0 el ACS borra el `SAMLRelayState` al usarlo, y una entrega sin `RelayState` se trata como flujo iniciado por el IdP.

Así, reenviar solo el formulario tal cual comprueba lo que hace el `RelayState`, no lo que exige §4.1.4.5, que pide una protección por ID de aserción independiente de él.

Para la envoltura de firma, crewjam/saml descarta las aserciones sin firma válida y procesa la primera que verifica. Un SP que procesa solo la aserción firmada y legítima no se apoya en la que no está firmada (saml-core §2.3.3, cláusulas `:5` y `:6`).

## Decisión

1. **Replay.** `sello suite saml-replay` hace un login válido de `saml.replay@saml.sello.test` y exige que cree una sesión; si no la crea, el replay no se puede juzgar y la suite sale 2. La segunda entrega es la misma `SAMLResponse` enviada dos veces al ACS: con el `RelayState` capturado y sin `RelayState`. El caso es FALLA si, después de esas entregas, el usuario tiene más sesiones que tras la primera, y la suite sale 1. El detalle registra el estado HTTP y el token o el `error_code` de cada entrega. La línea cita `saml-profiles:4.1.4.5:2` y `saml-profiles:4.1.4.3:2`: sin `RelayState` la respuesta llega como no solicitada pero trae `InResponseTo`, que esa cláusula prohíbe.
2. **Envoltura.** El IdP de fixtures conserva una aserción firmada y válida de `atacante@saml.sello.test` y antepone una sin firmar, con otro `ID`, para `saml.envoltura-firma@saml.sello.test`. El caso es PASA si no se emite token para el usuario del caso y Postgres no tiene ni ese usuario ni sesiones suyas. Que el SP acepte la aserción firmada del atacante no es FALLA; el detalle registra las sesiones de ese sujeto.
3. **Los demás casos de C10.** El caso válido pasa si el ACS emite un token cuyo `email` es el del usuario del caso y Postgres tiene ese usuario con una sesión. Un caso manipulado pasa si no hay token para su usuario y Postgres no tiene ni el usuario ni sesiones suyas.

## Consecuencias

- El resultado de `saml.replay` depende de que la entrega sin `RelayState` se incluya. Si el SP la acepta, el caso es FALLA y sigue el camino de §2 y §9 del contrato. No se describe en archivos versionados antes del reporte.
- `saml.envoltura-firma` cita solo las cláusulas sobre apoyarse en una aserción sin firma válida, no `saml-profiles:4.1.4.5:1`. Lo que eso deja fuera está en `LIMITATIONS.md`.
- El atacante de la envoltura es un usuario fijo de los fixtures (`fixtures.WrappedSignedEmail`). La suite lo repite como constante para no importar el paquete de fixtures.
