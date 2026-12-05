# PentaWark — Ética, legalidad y uso responsable

**Marco de autorización, protección de datos y límites operativos**  
**Jurisdicción de referencia principal:** Colombia  
**Fecha de revisión documental:** 4 de diciembre de 2026  
**Base técnica:** código y configuración del ZIP de PentaWark revisado para esta auditoría.

> **Aviso importante:** este documento ofrece orientación general para el uso responsable de una herramienta técnica. No constituye asesoría jurídica, concepto legal, autorización para evaluar un sistema ni sustituto de la revisión de un abogado o responsable de protección de datos. La legalidad depende de los hechos, el alcance, la autorización, la información tratada y la jurisdicción aplicable.

---

## 1. Propósito y principios

PentaWark integra capacidades de pentesting, OSINT, Huella Digital y análisis de seguridad de código. Estas capacidades pueden generar tráfico hacia sistemas externos, consultar proveedores de terceros, recopilar información pública o procesar datos sensibles. Por tanto, su uso exige controles éticos, técnicos y organizacionales.

Los principios mínimos son:

1. **Autorización previa:** no evaluar un activo sin permiso válido de su propietario o representante facultado.
2. **Alcance definido:** documentar dominios, IP, aplicaciones, repositorios, cuentas de prueba, ventanas y técnicas permitidas.
3. **Proporcionalidad:** utilizar el nivel menos intrusivo que permita responder la pregunta de seguridad.
4. **Mínimo privilegio:** utilizar cuentas de prueba y permisos limitados; evitar credenciales reales siempre que sea posible.
5. **No afectación:** suspender la evaluación si aparecen degradación, interrupción, pérdida de datos o impacto no previsto.
6. **Confidencialidad:** proteger hallazgos, credenciales, datos personales y reportes.
7. **Trazabilidad:** conservar autorización, parámetros, fechas, operador, resultados y acciones de remediación.
8. **Divulgación responsable:** notificar hallazgos al responsable mediante un canal acordado y dar tiempo razonable para corregirlos.
9. **Finalidad legítima:** usar la plataforma para defensa, formación, investigación autorizada y mejora de seguridad.

---

## 2. Autorización y reglas de alcance

Antes de iniciar cualquier análisis debe existir una autorización que identifique como mínimo:

- Organización o persona que autoriza y su facultad para hacerlo.
- Operador responsable y datos de contacto.
- Sistemas, dominios, IP, aplicaciones, repositorios o cuentas incluidos.
- Activos expresamente excluidos.
- Técnicas permitidas y prohibidas.
- Fechas y ventanas horarias.
- Límites de concurrencia, volumen y tasa de solicitudes.
- Condiciones para pruebas de autenticación, inyección, fuzzing y análisis activo.
- Manejo de datos, evidencia, reportes y credenciales.
- Procedimiento de parada y contacto de emergencia.
- Condiciones de retención y eliminación de información.

La autorización de un dominio no implica automáticamente autorización sobre proveedores, CDN, servicios SaaS, infraestructura compartida, redes de terceros ni sistemas conectados. Debe confirmarse que el autorizante tiene derecho a permitir las pruebas sobre cada activo.

### 2.1 Actividades que requieren aprobación expresa adicional

- Pruebas de fuerza bruta o validación de contraseñas.
- Escaneo activo y pruebas de explotación, aunque se utilicen módulos auxiliares.
- Pruebas que puedan modificar registros o datos.
- Consultas a servicios externos que transmitan identificadores, dominios, IP, correos o hashes.
- Análisis de repositorios privados, imágenes privadas o archivos que contengan secretos.
- Pruebas sobre producción o servicios de terceros.

---

## 3. Referencias legales colombianas

Las siguientes normas son referencias relevantes para evaluar el contexto colombiano. La aplicación concreta depende del hecho, el rol de cada parte, el tipo de dato y las normas reglamentarias vigentes.

### 3.1 Ley 1273 de 2009 — delitos informáticos

La Ley 1273 de 2009 incorporó al Código Penal colombiano disposiciones sobre la protección de la información y de los datos y sobre conductas que afectan sistemas de información. Entre los asuntos regulados se encuentran el acceso abusivo a un sistema informático, la obstaculización ilegítima de sistema informático o red, la interceptación de datos y otras conductas tipificadas.

La existencia de una herramienta de auditoría no elimina la necesidad de autorización ni convierte en legítimo el acceso a un sistema ajeno.

Texto oficial: [Ley 1273 de 2009 — Gestor Normativo de Función Pública](https://www1.funcionpublica.gov.co/eva/gestornormativo/norma.php?i=34492).

### 3.2 Ley 1581 de 2012 — protección de datos personales

La Ley 1581 de 2012 establece el marco general de protección de datos personales en Colombia. Cuando PentaWark o su operador trate datos personales, debe determinarse la finalidad, la base que habilita el tratamiento, la información que se comunica al titular y las obligaciones que corresponden a responsables y encargados, según el caso.

Los datos que puedan identificar directa o indirectamente a una persona requieren tratamiento cuidadoso. Que un dato sea accesible públicamente no significa que desaparezcan todas las obligaciones de protección de datos.

Texto oficial: [Ley 1581 de 2012 — Gestor Normativo de Función Pública](https://www1.funcionpublica.gov.co/eva/gestornormativo/norma.php?i=49981).

### 3.3 Decreto 1074 de 2015 y reglamentación de protección de datos

El Decreto 1074 de 2015 compila disposiciones reglamentarias del sector Comercio, Industria y Turismo, incluidas reglas relacionadas con protección de datos personales. Debe consultarse su texto vigente y las modificaciones aplicables al caso concreto; esta guía no pretende reproducir toda la reglamentación.

### 3.4 Ley 1266 de 2008 — habeas data financiero

La Ley 1266 de 2008 regula el habeas data y el manejo de información financiera, crediticia, comercial y de servicios en los supuestos que contempla. Puede ser relevante cuando un análisis involucra datos de esa naturaleza. Debe consultarse con sus modificaciones, incluida la Ley 2157 de 2021.

Texto oficial de referencia: [Ley 1266 de 2008 — Superintendencia de Industria y Comercio](https://sedeelectronica.sic.gov.co/transparencia/normativa/ley-estatutaria-1266-de-2008).

### 3.5 Normas y contratos adicionales

Según el entorno pueden aplicar normas laborales, contractuales, sectoriales, de telecomunicaciones, propiedad intelectual, secreto empresarial, confidencialidad, protección al consumidor o reglas de proveedores cloud. En evaluaciones internacionales se deben revisar las leyes del país del activo, el contrato y los términos del proveedor. No se debe asumir que una referencia internacional sustituye la legislación local.

---

## 4. Reglas de uso responsable por módulo

### 4.1 Pentesting

- Limitar el escaneo al alcance escrito.
- Confirmar que las pruebas activas, fuzzing y pruebas de autenticación están autorizadas.
- Definir ventanas y límites de carga.
- No utilizar credenciales personales o de producción salvo autorización expresa y controles adicionales.
- No intentar obtener persistencia, extraer datos o modificar sistemas si no está dentro de la autorización.
- No interpretar una detección automatizada como prueba concluyente sin validación.

### 4.2 Huella Digital

El módulo puede consultar VirusTotal, AbuseIPDB, Shodan, crt.sh, testssl.sh, dnstwist y Google Safe Browsing. Algunas fuentes requieren claves externas y pueden recibir el target consultado. Antes de utilizarlo:

- Verificar que el proveedor puede recibir los identificadores que se envían.
- Revisar condiciones de servicio, retención y límites del proveedor.
- No enviar nombres, correos o datos personales innecesarios.
- Diferenciar dato observado, reputación de tercero e inferencia.

### 4.3 OSINT

- Realizar búsquedas solo con una finalidad legítima y documentada.
- No utilizar la información para acoso, doxxing, discriminación, suplantación o vigilancia no autorizada.
- No asumir que dos perfiles con el mismo nombre de usuario pertenecen a la misma persona.
- Tratar correos asociados a brechas como información potencialmente sensible.
- No publicar resultados ni compartir reportes con personas no autorizadas.

### 4.4 Code Security

- Obtener el derecho de analizar el repositorio, archivo o imagen.
- Revisar qué información contiene el ZIP antes de subirlo.
- Evitar incluir `.env`, claves privadas, tokens reales o datos personales si no son indispensables.
- Si se detectan secretos, rotarlos/revocarlos mediante el proceso del propietario; no basta con borrar el texto del reporte.
- Proteger los resultados de Gitleaks, TruffleHog y la inspección criptográfica.
- Mantener una política de retención breve y documentada para archivos fuente y evidencia.

---

## 5. Controles técnicos observados en el código y límites reales

Esta sección distingue los controles implementados de las limitaciones detectadas. Se basa en el snapshot de código auditado; un cambio local posterior puede modificar el resultado.

### 5.1 Autenticación de API

El decorador `require_token` consulta `API_TOKEN`. Si la variable tiene valor, verifica el token en `X-API-Token` o en el parámetro `api_token`. Si está vacía, el decorador permite continuar sin autenticación.

Además, en el snapshot revisado no usan `require_token` estas rutas: `/api/health`, `/api/openapi.yaml`, `/api/config`, `/api/lab/status`, `/api/lab/<lab_id>/start`, `/api/lab/<lab_id>/stop` y `/api/metrics`.

Por tanto, **configurar `API_TOKEN` no protege automáticamente todas las rutas**. Cada endpoint debe revisarse y el acceso a los controles de laboratorio debe protegerse antes de permitir acceso desde otros equipos.

### 5.2 Token del frontend

Compose pasa el valor a una variable `NEXT_PUBLIC_API_TOKEN`. Las variables `NEXT_PUBLIC_*` se incorporan al bundle del navegador y pueden ser visibles para quien acceda a la aplicación. No debe utilizarse un valor `NEXT_PUBLIC_*` como secreto confiable ni como barrera de autorización de un backend expuesto.

### 5.3 Restricción de targets

En `docker-compose.yml` se observó:

```dotenv
RESTRICT_TO_LAB_TARGETS=false
ALLOWED_LAB_TARGETS=juice-shop:3000,dvwa:80,webgoat:8080
```

Con `RESTRICT_TO_LAB_TARGETS=false`, el validador no limita todos los objetivos a la lista de laboratorios. El código revisado bloquea loopback y ciertos patrones, pero no bloquea todas las direcciones privadas; incluso hay un comentario que explica que se retiró ese bloqueo para permitir redes domésticas/locales.

No se debe afirmar que la instalación está confinada automáticamente a los tres laboratorios. Para un entorno exclusivamente de laboratorio, se debe habilitar el modo restringido y volver a probar la resolución y validación de cada objetivo.

### 5.4 Red y puertos

- Redis y SQLMap API se publican en `127.0.0.1` en el host.
- API (5000), ZAP (8080) y laboratorios (3001–3003) se publican sin bind explícito a loopback en el Compose revisado.
- El backend y el worker se conectan a redes internas y tienen acceso al socket Docker en el Compose observado. El acceso a `/var/run/docker.sock` concede capacidades importantes sobre el host; debe considerarse de alto riesgo y revisarse en un despliegue endurecido.

La presencia de redes separadas no basta para afirmar aislamiento completo, especialmente cuando hay puertos publicados y acceso al socket Docker.

### 5.5 Secretos y reportes

- `SECRET_KEY`, contraseñas internas y claves de terceros deben ser únicas y no conservar valores de desarrollo.
- `.env` no debe subirse al repositorio ni incluirse en reportes.
- El `.env.example` revisado tiene `CODE_SCAN_REVEAL_SECRETS=true`. Se recomienda cambiarlo a `false` para operación normal.
- Limitar acceso a `scan-reports`, Redis, respaldos y volúmenes.
- Los reportes deben clasificarse como información confidencial cuando incluyan rutas internas, hosts, vulnerabilidades, datos de personas o secretos.

### 5.6 Headers de seguridad

`next.config.mjs` declara `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` y una Content Security Policy. La CSP revisada incluye `unsafe-inline` y `unsafe-eval` en `script-src`, así que no debe describirse como estricta. Los headers ayudan, pero no reemplazan autenticación, autorización, validación de entrada ni revisión del backend.

### 5.7 Persistencia

Cuando Redis está disponible, los datos de trabajos se almacenan en Redis con TTL diferenciados. Cuando Redis falla, parte del sistema recurre a memoria del proceso. Ese fallback no es almacenamiento durable y puede perder datos al reiniciar. Los reportes de archivos y las bases de laboratorios se apoyan en volúmenes Docker.

---

## 6. Protocolo operativo antes, durante y después

### 6.1 Antes de la actividad

- [ ] Autorización escrita vigente.
- [ ] Lista de objetivos y exclusiones aprobada.
- [ ] Ventana y técnicas permitidas registradas.
- [ ] Contacto de emergencia y plan de interrupción establecidos.
- [ ] Credenciales de prueba autorizadas y limitadas.
- [ ] Proveedores externos revisados cuando se utilice OSINT/Threat Intel.
- [ ] Protección de archivos y reportes configurada.
- [ ] La configuración de targets coincide con el alcance.

### 6.2 Durante la actividad

- [ ] Monitorizar disponibilidad y carga del objetivo.
- [ ] Respetar rate limits y ventanas.
- [ ] Registrar errores y limitaciones de las herramientas.
- [ ] Detener la actividad ante impacto no previsto.
- [ ] No acceder, copiar ni modificar datos fuera del alcance.

### 6.3 Después de la actividad

- [ ] Validar manualmente hallazgos críticos cuando sea posible.
- [ ] Preparar reporte con evidencia mínima necesaria.
- [ ] Comunicar resultados solo a destinatarios autorizados.
- [ ] Acordar plan de remediación y nueva verificación.
- [ ] Revocar credenciales de prueba temporales.
- [ ] Eliminar archivos y datos temporales conforme al acuerdo de retención.

---

## 7. Divulgación responsable

Cuando se identifique una vulnerabilidad fuera de un contrato formal:

1. No continuar explorando ni extraer datos.
2. Conservar solo evidencia mínima para describir el problema.
3. Identificar el canal oficial de seguridad o divulgación del propietario.
4. Enviar una notificación clara, reproducible y no destructiva.
5. Acordar un plazo razonable de respuesta y remediación.
6. No publicar detalles explotables antes de coordinar una divulgación segura, salvo que exista una obligación o marco legítimo distinto.

La divulgación responsable no convierte retroactivamente en autorizada una intrusión o prueba que se realizó sin permiso.

---

## 8. Gestión y retención de datos

Los resultados pueden incluir direcciones IP, nombres de dominio, tecnologías, puertos, rutas, correos, nombres de usuario, vulnerabilidades, versiones de software y fragmentos de secretos.

El operador debe definir:

- Qué datos se recopilan y con qué finalidad.
- Quién puede ver los resultados.
- Dónde se almacenan y por cuánto tiempo.
- Cómo se respaldan y cifran.
- Cómo se eliminan al finalizar el propósito.
- Cómo se responde a solicitudes de titulares o incidentes de privacidad, cuando correspondan.

`docker compose down -v` elimina volúmenes nombrados del proyecto y puede ser destructivo. No debe utilizarse como mecanismo improvisado de borrado sin revisar primero los datos que contiene y los respaldos requeridos.

---

## 9. Declaración de uso responsable

Quien opere PentaWark declara que utilizará la plataforma únicamente sobre activos para los que tenga autorización válida o dentro de un entorno de laboratorio propio; respetará el alcance, la privacidad, los términos aplicables y las instrucciones de parada; protegerá credenciales y hallazgos; y no utilizará los resultados para causar daño, acceder a sistemas sin permiso, acosar personas ni divulgar información confidencial.

Esta declaración orienta el uso de la herramienta y no reemplaza un contrato de servicios, autorización de pruebas, acuerdo de tratamiento de datos ni evaluación jurídica.

---

## 10. Fuentes legales y técnicas

### Legislación colombiana

- [Ley 1273 de 2009 — Gestor Normativo de Función Pública](https://www1.funcionpublica.gov.co/eva/gestornormativo/norma.php?i=34492).
- [Ley 1581 de 2012 — Gestor Normativo de Función Pública](https://www1.funcionpublica.gov.co/eva/gestornormativo/norma.php?i=49981).
- [Ley 1266 de 2008 — Superintendencia de Industria y Comercio](https://sedeelectronica.sic.gov.co/transparencia/normativa/ley-estatutaria-1266-de-2008).
- [Ley 1266 de 2008 — texto compilado en Normograma de Cancillería](https://www.cancilleria.gov.co/normograma/compilacion/docs/ley_1266_2008.htm).
- [Decreto 255 de 2022 — Gestor Normativo de Función Pública](https://www.funcionpublica.gov.co/eva/gestornormativo/norma.php?i=179087).

### Referencias técnicas

- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/).
- [OWASP Application Security Verification Standard](https://owasp.org/www-project-application-security-verification-standard/).
- [NIST SP 800-115 — Technical Guide to Information Security Testing and Assessment](https://csrc.nist.gov/pubs/sp/800/115/final).
- [PTES — Penetration Testing Execution Standard](http://www.pentest-standard.org/).
- [FIRST — CVSS](https://www.first.org/cvss/).

> Verifica siempre el texto legal vigente y el alcance de cada referencia. Los estándares técnicos son guías; no son por sí solos autorización para realizar pruebas.

---

**Fin del documento.** La guía técnica describe la implementación observada; la guía de despliegue explica cómo configurar la instalación. Ambas deben leerse junto con este marco de uso responsable.
