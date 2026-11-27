# ADR 0006 — Reglas de convención y método de extracción de cláusulas

Fecha: 2026-11-27. Mini sprint k2-01. Estado: aceptada dentro del criterio de ingeniería de `AGENTS.md`; no la aprobó nadie más.

## Contexto

El contrato (§6) fija qué es una cláusula y cómo se asigna su sección, pero no fija cómo se parte una oración ni qué secciones son texto notacional. Las dos cosas cambian el conteo y los ids de `norms/clauses.json`.

## Decisión

1. Una oración termina en `.`, `!` o `?` (seguidos o no de comillas o paréntesis de cierre) cuando después vienen un espacio y una mayúscula, un dígito o una comilla, paréntesis o corchete de apertura; una línea en blanco o una viñeta (`•`) cierra el párrafo. El pie y el encabezado de página se quitan antes de partir, para que una oración siga a través del salto. El sha256 de la cláusula es el de la oración con los espacios colapsados a uno.
2. En los RFC, un encabezado de columna 0 sin número (Abstract, Acknowledgements, Authors' Addresses) da como sección un slug de su título (`abstract`, `acknowledgements`, `authors-addresses`); el texto anterior al primer encabezado es la sección `front`, igual que en OIDC Core y SAML.
3. En los PDF de SAML, un encabezado numerado solo cuenta si sigue en numeración a la sección actual (primer hijo, o incremento de la sección o de un ancestro); así una línea de contenido como «3 March 2005 …» no abre sección.
4. Reglas `no-aplica` con motivo `convención`, por documento: la sección de convenciones de RFC 2119 (rfc6749 y oauth21 §1.9, rfc7636 §2, rfc9700 §1.2, rfc7515 y rfc7519 §1.1, oidc-core §1.1, saml-core §1.1, saml-profiles y saml-bindings §1.2), las referencias, los agradecimientos, las direcciones de autores, la portada (`front`, `abstract`, `status-of-this-memo`, `copyright-notice`, `table-of-contents`), los avisos legales de OIDC Core (Apéndice C) y de SAML (`Notices`), y el historial del borrador OAuth 2.1 (Apéndice F, «Document History»), que resume cambios entre revisiones y no es texto normativo.

## Consecuencias

- 12 de las 1149 cláusulas quedan `no-aplica` por `convención`: las diez frases de palabras clave de RFC 2119, la regla de comillas de oidc-core §1.1 y una entrada del historial de oauth21.
- Las secciones de terminología con requisitos (p. ej. oidc-core §1.2) y las listas de requisitos para autores de perfiles SAML (saml-profiles §2.1–2.2, saml-bindings §2) no son `convención`; se clasifican con los demás motivos junto con las suites.
