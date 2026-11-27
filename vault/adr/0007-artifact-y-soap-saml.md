# ADR 0007 — Aplicabilidad de los bindings SAML Artifact y SOAP

Fecha: 2026-11-27. Mini sprint k2-03. Estado: aceptada dentro del criterio de ingeniería de `AGENTS.md`; no la aprobó nadie más.

## Contexto

CONTRACT §6 pone «SAML Artifact» como ejemplo de `sin-superficie`, y el prompt de k2-03 pedía dejar Artifact y SOAP como `sin-superficie` salvo que `internal/api/samlacs.go` y `internal/api/sso.go` de v2.199.0 dijeran otra cosa. El código dice otra cosa (hechos en `vault/RESEARCH.md` §15): en el flujo iniciado por el SP, `/sso/saml/acs` acepta `SAMLart` y crewjam/saml v0.4.14 lo resuelve con `ArtifactResolve` por SOAP contra el IdP; el metadata del SP anuncia además un ACS con `HTTPArtifactBinding`. El ejemplo del contrato choca con el código de la versión fijada.

## Decisión

1. Las cláusulas que obligan al SP que recibe y resuelve un artefacto son `aplica`: saml-bindings §3.6 (lado receptor), saml-core §3.5 (lado solicitante), saml-profiles §5 (solicitante) y las del binding SOAP que obligan al solicitante (saml-bindings 3.2.2.1:1, 3.2.2.1:2, 3.2.2.1:7, 3.2.3:1).
2. Las que obligan al emisor del artefacto o al respondedor SOAP, que es el IdP, son `sin-superficie`.
3. Single Logout queda `sin-superficie` aunque el metadata anuncie `/sso/saml/slo`, porque `api.go` no enruta esa ruta.
4. Fuera del caso anterior, una cláusula que redacta una obligación del IdP pero cuyo incumplimiento el SP debe detectar y rechazar (firma, audiencia, destinatario, `InResponseTo`, vigencia) es `aplica`; la que obliga al IdP sin efecto observable en el SP es `sin-superficie`. Es el mismo criterio que k2-02 usó para las cláusulas del cliente OAuth.

## Consecuencias

- Las suites de k2-04 a k2-10 deben citar también las cláusulas de Artifact y SOAP que quedaron `aplica`; un IdP de apoyo que no ofrezca `ArtifactResolutionService` no las cubre.
- El ejemplo de CONTRACT §6 sigue escrito como está; corregirlo le toca a quien mantiene el contrato.
