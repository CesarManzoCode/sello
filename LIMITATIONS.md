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
- El banco limita el pool de conexiones de supabase/auth a 50 (`GOTRUE_DB_MAX_POOL_SIZE=50`); el valor de fábrica es ilimitado. Todo resultado de k1 en adelante es con ese límite y no dice nada del comportamiento con el pool de fábrica.
- `sello regress ant-ct4zxp4z` refresca R1→R2 en secuencia antes de verificar el MFA. Distingue v2.193.0 de v2.193.1 en ese orden; no prueba la variante en que la rotación compite con la verificación.
- Cuando las referencias de tiempo de la documentación y de la implementación no coinciden para un reúso (último reescrito del token, último refresco de la sesión), el modelo acepta tanto el éxito como el rechazo; solo exige rechazo si el reúso queda fuera de las tres (ADR 0001).
- El comprobador de historiales tiene un tope de 1 000 000 pares (operaciones ordenadas, estado) visitados por historial; un historial que lo supera da salida 2 y no veredicto (ADR 0002).
- La reducción (ddmin, cada candidato con hasta 3 intentos) da un mínimo local, no el historial más corto posible; un candidato que no reprodujo en 3 intentos se descarta aunque pudiera reproducir con más.
- `mfa-refresh` termina en la fase `atacante` y no tiene fase `posterior`, porque el modelo no exige rechazar el token AAL1 tras el MFA, solo que no devuelva aal2 (ADR 0003).
- La extracción de cláusulas parte oraciones con una regla mecánica (ADR 0006): una abreviatura seguida de mayúscula parte una oración y una enumeración sin puntos la une; el conteo es repetible, no un análisis gramatical. Una línea con MUST en la columna 0 de un RFC que no sea encabezado, o una celda de tabla de los PDF de SAML partida por un salto de página, puede quedar fuera o mal unida.
- Las suites `saml` y `saml-replay` prueban solo el flujo iniciado por el SP. El IdP de fixtures firma solo la aserción y no verifica la firma del `AuthnRequest`. Las aserciones cifradas solo se prueban con AES-128-CBC y la clave transportada con RSA-OAEP (SHA-1). El flujo iniciado por el IdP como entrada legítima no tiene caso.
- Las cláusulas cuyo cumplimiento depende del despliegue y no de una petición (TLS, límites de tasa, que el banco eleva, evaluaciones de riesgo del operador y control de los registros) están como `no-aplica` (`fuera-de-alcance`) en `norms/applicability.json`: sello no dice nada de ellas.
- `rp.private-key-jwt` corre con `GOTRUE_EXPERIMENTAL_CLIENT_ASSERTION_ENABLED=true`, una función experimental de v2.199.0 que el valor de fábrica deja apagada.
- `saml.envoltura-firma` decide si el SP se apoya en la aserción sin firmar. No mide si rechaza toda la `Response` cuando una de sus aserciones no está firmada: aceptar la aserción firmada del otro sujeto no es FALLA (ADR 0011).
- `sello conformance` concluye solo sobre los pares de la tabla `Pairs` de `internal/conformance` (módulo de la suite ↔ caso de sello de la misma pregunta). Un módulo con resultado `REVIEW`, `SKIPPED` o `UNKNOWN`, o un caso `NO-APLICA`, queda como `NO-COMPARABLE` y no cuenta; `WARNING` cuenta como pasa.
- El plan Basic OP de la Conformance Suite `release-v5.3.5` no envía PKCE y supabase/auth v2.199.0 lo exige en `/oauth/authorize` (observado en el código de ambos, vault/RESEARCH.md §21). Un `FAILED` de un módulo puede deberse a esa diferencia de perfil (OIDC Core frente a OAuth 2.1) y no a la pregunta del módulo.
- `sello conformance` sube el límite de módulos fallidos seguidos de `run-test-plan.py` para que el plan no aborte por los módulos que se interrumpen sin PKCE. En la corrida del 2026-11-28 que registra el commit `78a2786`, la conciliación encontró 2 casos comunes: la comparación con la Conformance Suite concluye sobre esos casos y nada más.
- La trazabilidad (C3) comprueba que cada cláusula aplicable está citada por al menos un caso. No comprueba que el caso ejerza todo lo que la cláusula exige: una cita prueba que hay un caso, no cobertura completa de la cláusula.
- La respuesta de error del endpoint de autorización (302 a `redirect_uri` con `error=` en la query, RFC 6749 §4.1.2.1) no cuenta como PASA en la suite `pkce`. `pkce.servidor-oauth.metodo-no-permitido` da NO-APLICA con el `Location` como evidencia, así que sello no informa PASA para `rfc7636:4.4.1:2` en el servidor OAuth (ADR 0012).
- La suite `redirect` prueba la lista permitida con una sola entrada exacta, sin comodines (`GOTRUE_URI_ALLOW_LIST=http://app.sello.test:53001/callback`). No dice nada de las entradas con comodines (ADR 0008).
- Para que el alta de proveedores OIDC personalizados acepte el IdP de fixtures, el banco usa la subred `192.0.2.0/24` (TEST-NET-1), sirve el IdP por HTTPS con un certificado propio y hace que auth confíe en él con `SSL_CERT_FILE`, que deja esa raíz como la única confiable para la salida TLS de auth (ADR 0010). Con eso el banco cumple a propósito la protección de `/admin/custom-providers` contra direcciones privadas y emisores no HTTPS, y sello no prueba esa protección.
- El banco fija `GOTRUE_JWT_ISSUER=http://auth.sello.test:9999` (ADR 0009). Los resultados de `jwt` e `idtoken` son con ese emisor configurado.
- `sello regress ghsa-v36f` usa como emisor del atacante el IdP OIDC de fixtures y el client id de Apple `sello.apple.client` configurado en el banco. Solo prueba el grant `id_token` del proveedor Apple en v2.184.0 y v2.185.0.

## Resultados negativos

- Con el pool de conexiones de fábrica (ilimitado), `sello repeat refresh-race` con 8 clientes concurrentes no se pudo completar en k1: supabase/auth v2.199.0 respondió 500 `too many clients already` (SQLSTATE 53300) al superar las 100 conexiones de `postgres:15.20`. Por eso el banco fija el límite de 50.
- En `sello regress ant-ct4zxp4z`, con la rotación R1→R2 en carrera con la verificación del MFA, el resultado fue inestable entre corridas; esa variante se abandonó por la rotación secuencial.
- `sello all --offline` descarta solo en la cadena `output`, que ve el tráfico que generan los procesos del anfitrión (sello, el demonio de Docker, `docker pull`). El tráfico que los contenedores envían fuera del anfitrión, que según la wiki de nftables pasa por `forward`, no lo descarta esa tabla (no medido); las subredes aceptadas son las de las redes `sello*` que existen al crear la tabla, y una red creada después (como `sello-dbs`) no queda en la lista.
- La memoria de `sello all` es la suma, por muestra, del uso que informa `docker stats` para los contenedores conectados a una red `sello*` y del `VmRSS` de sello y sus descendientes. `docker stats` redondea a 4 cifras significativas, `VmRSS` es inexacto según proc_pid_status(5), una muestra que falla no aporta filas de contenedores y lo que dure menos de un intervalo entre muestras no se ve.
