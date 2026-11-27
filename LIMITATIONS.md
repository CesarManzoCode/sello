# Limitaciones

Fuente única de lo que sello no demuestra. Ningún otro archivo repite estos límites.

## Por diseño

- Se verifica supabase/auth en versiones fijadas (v2.199.0 y las versiones de los advisories). Un resultado no se extiende a otras versiones.
- Todo corre en una sola máquina local. No dice nada de la plataforma alojada de Supabase, de su escala, de su flota de bases ni de AWS.
- No se usan proveedores sociales reales (Apple, Google, Azure, etc.), SMS, web3 ni CAPTCHA; los IdP son fixtures locales mínimos que emiten respuestas válidas y manipuladas.
- La clasificación de cada cláusula como aplicable o no aplicable es un juicio de ingeniería con su motivo escrito; no es una interpretación oficial de las normas ni de Supabase.
- OAuth 2.1 es un borrador (revisión 17); sus cláusulas pueden cambiar.
- Pasar las pruebas de sello o el plan Basic OP de la Conformance Suite en local no es una certificación de la OpenID Foundation.
- El modelo de sesiones sigue la documentación de Supabase; donde la documentación calla, sigue el código del tag fijado y lo marca como «implementación». Una violación de una regla de implementación no es por sí sola un fallo de seguridad.
- El reloj del servidor no se controla: las decisiones que dependen de la ventana de reúso aceptan ambos resultados en una franja de 1 s alrededor del límite.
- Kubernetes se aproxima con kind en local; no equivale a un clúster de producción.
- El banco fija la expiración de OTP y enlaces de correo en 1 s (el mínimo que acepta v2.199.0) para probar `email.otp.vencido`; los casos de primer uso tienen que completarse dentro de ese segundo, y el segundo uso inmediato no distingue un código ya consumido de uno vencido, porque v2.199.0 responde `otp_expired` en ambos.
- Las carreras se observan con 8 a 10 clientes concurrentes en una máquina de 12 núcleos; no ver una carrera no prueba que no exista.

## Resultados negativos

Ninguno registrado todavía.
