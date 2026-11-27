# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/).

## [Unreleased]

### Añadido

- Fundación del proyecto: contrato del sistema con sus decisiones cerradas (`vault/CONTRACT.md`), investigación con fuentes y revisiones fijadas (`vault/RESEARCH.md`), comando único de chequeo (`make check`) y CI que lo corre.

### Decisiones

- Verificador en Go 1.27.4 contra `supabase/auth` v2.199.0; regresiones con v2.163.0/v2.163.1, v2.184.0/v2.185.0 y v2.193.0/v2.193.1.
- IdP OIDC y SAML propios y mínimos para poder emitir respuestas manipuladas.
- El veredicto sobre supabase/auth es un resultado de la corrida; un hallazgo solo cuenta si se reproduce con su paquete mínimo y uno nuevo se reporta a Supabase antes de publicarse.
