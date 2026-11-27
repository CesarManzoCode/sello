# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/).

## [Unreleased]

### Añadido

- Fundación del proyecto: contrato del sistema con sus decisiones cerradas (`vault/CONTRACT.md`), investigación con fuentes y revisiones fijadas (`vault/RESEARCH.md`), comando único de chequeo (`make check`) y CI que lo corre.
- `sello suite email`: contraseña errónea, magic link y OTP de correo (primer uso, segundo uso y vencido) contra el banco, con el enlace y el código leídos del mensaje crudo de Mailpit; cada corrida deja `http.jsonl` con todos los intercambios HTTP, `report.txt` y `meta.json`.
- `sello run <escenario> --seed S [--n N] [--version vX]` y `sello repeat <escenario> --seed S --k K`: escenarios `refresh-race`, `logout-rotation`, `reuse-revoked`, `password-change` y `mfa-refresh` generados desde la semilla, con barrera de arranque y dos clientes de ruido, sobre tablas de `auth` vaciadas antes de cada corrida; cada corrida deja `http.jsonl`, `history.jsonl`, `verdict.txt` (la comparación con Postgres todavía no se evalúa) y `meta.json`.

### Decisiones

- Verificador en Go 1.27.4 contra `supabase/auth` v2.199.0; regresiones con v2.163.0/v2.163.1, v2.184.0/v2.185.0 y v2.193.0/v2.193.1.
- IdP OIDC y SAML propios y mínimos para poder emitir respuestas manipuladas.
- El veredicto sobre supabase/auth es un resultado de la corrida; un hallazgo solo cuenta si se reproduce con su paquete mínimo y uno nuevo se reporta a Supabase antes de publicarse.
