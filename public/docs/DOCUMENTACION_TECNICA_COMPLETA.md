# PentaWark — Documentación técnica completa

**Plataforma modular de ciberseguridad, pentesting autorizado, OSINT, huella digital y análisis de código**  
**Versión declarada del paquete:** 5.0.0  
**Fecha de revisión documental:** 4 de diciembre de 2026  
**Base de revisión:** código fuente y configuración incluidos en el ZIP de PentaWark recibido para esta auditoría. La copia local del repositorio puede contener cambios posteriores.

> **Nota de exactitud:** este documento describe lo que se pudo comprobar en el código y la configuración revisados. No presenta como implementado un control que solo esté propuesto. Las cantidades de herramientas, servicios y rutas deben volver a contrastarse cuando se integre una nueva versión del repositorio.

---

## Contenido

1. Descripción general
2. Arquitectura de la solución
3. Estructura del repositorio
4. Módulos funcionales
5. Catálogo e integración de Skills
6. Flujo de Pentesting
7. Huella Digital
8. OSINT
9. Análisis de seguridad de código
10. Hallazgos, remediación, puntuación e informes
11. API y comunicación entre componentes
12. Infraestructura Docker
13. Configuración y variables de entorno
14. Seguridad, límites conocidos y decisiones pendientes
15. Pruebas, comandos de desarrollo y mantenimiento
16. Convenciones de evolución del proyecto

---

## 1. Descripción general

PentaWark es una plataforma modular que reúne capacidades de evaluación de seguridad bajo una interfaz web y un backend de servicios. Su alcance funcional incluye:

- **Pentesting:** reconocimiento, enumeración y análisis de aplicaciones y servicios dentro de un alcance autorizado.
- **Huella Digital:** consulta de fuentes externas de reputación, exposición y superficie digital.
- **OSINT:** búsqueda de información pública asociada a correos, nombres de usuario y dominios.
- **Code Security:** análisis estático, detección de secretos, dependencias vulnerables, backdoors y material criptográfico.
- **Laboratorios:** servicios deliberadamente vulnerables para prácticas controladas.
- **Historial, comparación, programación e informes:** consulta de resultados, seguimiento de trabajos, comparación de escaneos y generación de reportes.

La plataforma integra frontend Next.js/React, backend Flask/Python, ejecución asíncrona, Redis, Celery y herramientas de seguridad desplegadas o instaladas dentro de contenedores.

### 1.1 Alcance de esta documentación

Este documento explica la arquitectura y los contratos entre los componentes. No sustituye:

- La guía de despliegue (`GUIA_DESPLIEGUE_PentaWark.md`).
- La referencia de endpoints (`api.md`).
- La guía para registrar e integrar Skills (`adding-a-skill.md`).
- Las reglas de uso responsable (`ETICA_Y_LEGALIDAD.md`).

### 1.2 Versiones declaradas y discrepancias observadas

En el snapshot revisado aparecen estos valores:

| Fuente | Valor observado |
|---|---:|
| `package.json` | `5.0.0` |
| Respuesta de `/api/health` | `5.0.0` |
| `server/openapi.yaml` (`info.version`) | `5.1.0` |
| `next.config.mjs` (`NEXT_PUBLIC_APP_VERSION`) | `3.0.0` |

Estos valores no están alineados. La versión del paquete y del endpoint de salud coincide, pero el OpenAPI y la variable pública del frontend muestran valores diferentes. Deben normalizarse en una tarea de mantenimiento; esta documentación no modifica por sí misma el código ni decide cuál será la versión de lanzamiento.

---

## 2. Arquitectura de la solución

### 2.1 Vista lógica

La solución puede entenderse en cuatro bloques:

1. **Presentación:** páginas Next.js, componentes React, navegación, internacionalización y visualización de resultados.
2. **API y orquestación:** Flask valida solicitudes, coordina módulos, crea trabajos, normaliza resultados y publica estados.
3. **Ejecución y persistencia:** Celery/threads ejecutan tareas; Redis almacena estados y facilita colas/caché; los volúmenes Docker conservan determinados archivos y bases de datos.
4. **Motores externos y laboratorios:** escáneres, fuentes de inteligencia y aplicaciones vulnerables se comunican con el backend a través de la red de contenedores o servicios externos.

```text
Navegador
   │
   ▼
Frontend Next.js / React (puerto 3000)
   │  proxy /api/* configurado en next.config.mjs
   ▼
Backend Flask (puerto 5000)
   ├── Pentesting
   ├── Huella Digital
   ├── OSINT
   ├── Code Security
   ├── Historial / remediación / reportes
   │
   ├── Redis (estado, caché y broker)
   ├── Celery Worker / Celery Beat
   └── Herramientas y laboratorios Docker
```

El diagrama es conceptual: no todas las operaciones siguen el mismo patrón de ejecución. Pentesting, Code Security y algunas tareas OSINT se ejecutan como trabajos con identificador y consulta de estado; Huella Digital tiene un endpoint síncrono que devuelve el resultado al terminar.

### 2.2 Frontend

El frontend está desarrollado con:

- Next.js 16 (`^16.2.9` declarado en `package.json`).
- React y React DOM 19 (`^19.2.7`).
- TypeScript (`^5.4.0`).
- Tailwind CSS 3 (`^3.4.17`).
- `next-intl` para internacionalización.
- Componentes de interfaz basados en Radix UI y componentes propios.
- `recharts`, `framer-motion` y Lucide React para visualización, animación e iconografía.

La navegación principal incluye las páginas de Pentesting, Huella Digital, OSINT, análisis de código, laboratorios, historial, programación, ajustes, dashboard y documentación.

### 2.3 Backend

El backend está construido con Flask y Python. Sus responsabilidades incluyen:

- Exponer rutas bajo el prefijo `/api`.
- Validar entradas y targets.
- Coordinar los orquestadores de cada módulo.
- Ejecutar trabajos en segundo plano.
- Consultar Redis y almacenar estados/resultados.
- Registrar y verificar hallazgos.
- Generar reportes HTML, JSON, PDF y CSV.
- Enviar notificaciones por correo o webhook cuando están configuradas.

### 2.4 Ejecución asíncrona

`server/job_executor.py` gestiona el despacho de trabajos. El valor `JOB_BACKEND=auto` intenta utilizar Celery cuando el broker está disponible y puede recurrir a hilos (`threading`) cuando no lo está. También se contemplan los modos `celery` y `thread`.

- **Celery Worker:** ejecuta las tareas de análisis en las colas `fast` y `heavy`.
- **Celery Beat:** programa la comprobación periódica de escaneos programados; no ejecuta los scanners por sí mismo.
- **Redis:** funciona como broker/configuración de Celery y como almacén de datos de la aplicación.

Para que la ejecución distribuida sea efectiva, API y worker deben compartir la configuración, las claves y los volúmenes requeridos por las tareas.

---

## 3. Estructura del repositorio

El árbol siguiente resume las carpetas y archivos con responsabilidad estructural comprobada en el snapshot auditado. Es intencionalmente selectivo: no enumera cada archivo interno ni incluye carpetas temporales, respaldos, artefactos locales o material académico.

```text
pentawark/
├── app/                              # Frontend Next.js App Router
│   ├── api/                          # Rutas API auxiliares del frontend
│   ├── code-scan/                    # Interfaz de análisis de código
│   ├── dashboard/                    # Dashboard
│   ├── docs/                         # Visor de documentación
│   ├── footprint/                    # Huella Digital
│   ├── history/                      # Historial y vistas relacionadas
│   ├── lab/                          # Laboratorios
│   ├── osint/                        # OSINT
│   ├── scanner/                      # Pentesting
│   ├── schedules/                    # Programación de análisis
│   └── settings/                     # Ajustes y notificaciones
│
├── components/                       # Componentes React
│   ├── code-scan/
│   ├── cyber/
│   ├── footprint/
│   ├── results/intel/
│   └── ui/
│
├── i18n/                             # Configuración de next-intl
├── lib/                              # Lógica y estado compartidos del frontend
│   ├── api-client.ts
│   ├── footprint-context.tsx
│   ├── nav-config.tsx
│   ├── scan-context.tsx
│   ├── scan-extractors.ts
│   ├── skills.ts
│   ├── tool-docs.ts
│   ├── validators.ts
│   └── utils.ts
│
├── messages/                         # Traducciones ES/EN
├── public/
│   └── docs/                         # Documentación Markdown publicada
├── scripts/
│   └── check-skills.mjs
│
├── server/                           # Backend Flask/Python
│   ├── modules/
│   │   ├── pentesting/
│   │   ├── huella_digital/
│   │   ├── osint/
│   │   ├── code_security/
│   │   └── common/
│   ├── tests/
│   ├── utils/
│   ├── app.py
│   ├── celery_app.py
│   ├── comparison.py
│   ├── findings.py
│   ├── job_executor.py
│   ├── notifications.py
│   ├── openapi.yaml
│   ├── remediation.py
│   ├── remediation_store.py
│   ├── scheduler.py
│   ├── skill_execution_registry.py
│   ├── skill_executor.py
│   ├── tasks.py
│   └── requirements.txt
│
├── .env.example
├── docker-compose.yml
├── Dockerfile.frontend
├── package.json
├── pnpm-lock.yaml
├── next.config.mjs
├── start.sh
└── verify.sh
```

> El árbol fue contrastado con el ZIP y con las modificaciones confirmadas por el usuario: se excluyen el `openapi.yaml` de la raíz, la carpeta `Documentacion/` y los PNG de `public/` retirados durante la depuración. La única especificación OpenAPI que se conserva es `server/openapi.yaml`.

### 3.1 Separación del backend

| Directorio | Responsabilidad |
|---|---|
| `server/modules/pentesting/` | Herramientas y orquestación de pruebas de seguridad web. |
| `server/modules/huella_digital/` | Fuentes de reputación, certificados, exposición y superficie digital. |
| `server/modules/osint/` | Búsquedas públicas de usuarios, correos y dominios. |
| `server/modules/code_security/` | Secretos, SAST, dependencias, backdoors, imágenes y material criptográfico. |
| `server/modules/common/` | Componentes compartidos, como circuit breaker. |
| `server/utils/` | Puntuación, reportes e internacionalización del backend. |
| `server/tests/` | Pruebas automatizadas del backend. |

### 3.2 Estado independiente del frontend

- `lib/scan-context.tsx` administra el estado del flujo de Pentesting.
- `lib/footprint-context.tsx` administra el estado de Huella Digital.
- `lib/scan-extractors.ts` adapta la respuesta del backend a los datos visualizados por los módulos.

No debe suponerse que una Skill añadida al catálogo queda conectada automáticamente a un endpoint o al pipeline. El catálogo, los extractores y los ejecutores son capas diferentes.

---

## 4. Módulos funcionales

### 4.1 Pentesting

El módulo de Pentesting ejecuta un flujo de análisis de un target autorizado. Su orquestador se encuentra en `server/modules/pentesting/orchestrator.py` y coordina herramientas especializadas.

Capacidades presentes en el código:

- Identificación de tecnologías web con Wappalyzer.
- Reconocimiento de puertos y servicios con Nmap.
- Pruebas de autenticación con Patator.
- Módulos auxiliares de Metasploit.
- Fuzzing y enumeración con ffuf y Gobuster.
- Análisis dinámico con OWASP ZAP, incluyendo spider y análisis activo.
- Detección basada en plantillas con Nuclei.
- Pruebas de inyección con Injection Scanner y fallback a SQLMap cuando el scanner propio no está disponible.
- Correlación de tecnologías, puertos y vulnerabilidades con Searchsploit.
- OAST opcional mediante Interactsh.

### 4.2 Huella Digital

Huella Digital es un módulo independiente del estado de Pentesting. Su entrada principal es `POST /api/footprint`; el backend ejecuta las fuentes habilitadas y devuelve una respuesta síncrona.

El orquestador `HuellaDigitalOrchestrator` coordina siete fuentes en paralelo:

1. VirusTotal.
2. AbuseIPDB.
3. Shodan.
4. crt.sh.
5. testssl.sh.
6. dnstwist.
7. Google Safe Browsing.

Cada fuente puede tener disponibilidad condicionada por claves API, conectividad, límites del proveedor o naturaleza del target. La ausencia de una API key no debe interpretarse como una vulnerabilidad ni como una comprobación exitosa: el resultado puede indicar que la fuente no está disponible o que se ejecutó de forma limitada.

### 4.3 OSINT

El módulo OSINT contiene cuatro Skills en el catálogo:

- **XposedOrNot / comprobación de brechas:** consulta asociada a un correo electrónico.
- **Username Search:** búsqueda de nombres de usuario en plataformas públicas; el código documenta ejecución concurrente y caché.
- **Sherlock:** búsqueda profunda de un nombre de usuario; se ejecuta como trabajo con consulta de estado.
- **theHarvester:** recopilación de correos, hosts y direcciones asociadas a un dominio.

Las rutas principales están bajo `/api/osint/`. Algunos análisis se responden de forma inmediata; Sherlock y theHarvester utilizan trabajos asíncronos.

### 4.4 Code Security

El módulo de Code Security acepta tres tipos de fuente:

- Un archivo `.zip` enviado por `multipart/form-data` con el campo `file`.
- Un repositorio Git indicado mediante `repo_url`.
- Una referencia de imagen de contenedor mediante `image_ref`.

El límite del ZIP se controla con `CODE_SCAN_MAX_ZIP_MB` (50 MB en la configuración revisada). Para ZIP y repositorios se preparan los archivos y se ejecutan siete analizadores, con un máximo de tres en paralelo:

1. Gitleaks — detección de secretos.
2. TruffleHog — detección y verificación de secretos.
3. Backdoor Scanner — búsqueda heurística de backdoors/webshells.
4. Semgrep — análisis estático de código (SAST).
5. Trivy — vulnerabilidades de dependencias y componentes.
6. OWASP Dependency-Check — análisis de dependencias.
7. CryptoKeyScanner — inspección de material criptográfico.

Cuando la fuente es una imagen de contenedor, el flujo ejecuta Trivy sobre la imagen; no ejecuta los siete analizadores de código.

La inspección de material criptográfico utiliza una custodia temporal cifrada que requiere `CODE_SCAN_VAULT_KEY`, compartida entre API y worker. El TTL se configura con `CODE_SCAN_VAULT_TTL`. La inspección privada tiene una puerta adicional de seguridad en el backend.

### 4.5 Laboratorios

El `docker-compose.yml` define tres aplicaciones de práctica vulnerables:

| Laboratorio | Servicio Docker | Puerto de host |
|---|---|---:|
| OWASP Juice Shop | `juice-shop` | 3001 |
| DVWA | `dvwa` | 3002 |
| WebGoat | `webgoat` | 3003 |

Los laboratorios son objetivos de entrenamiento. Su existencia no autoriza a probar otros sistemas ni convierte cualquier target en un entorno de laboratorio.

---

## 5. Catálogo e integración de Skills

### 5.1 Catálogo del frontend

En el snapshot revisado `lib/skills.ts` contiene **33 registros**, todos con `status: "available"`, clasificados así:

| Categoría | Cantidad | Skills registradas |
|---|---:|---|
| Pentesting | 16 | Wappalyzer, Nmap, Gobuster, ffuf, OWASP ZAP, ZAP Spider, testssl.sh, Nuclei, graphql-cop, Injection Scanner, Interactsh, Patator, jwt_tool, SQLMap, Metasploit, Searchsploit. |
| OSINT | 4 | Username Search, Sherlock, theHarvester, XposedOrNot. |
| Huella Digital | 7 | crt.sh, dnstwist, Shodan, VirusTotal, AbuseIPDB, Google Safe Browsing, testssl.sh. |
| Code Security | 6 | Gitleaks, TruffleHog, Semgrep, Backdoor Scanner, Dependency-Check, Trivy. |
| **Total** | **33** | Todos aparecen como `available` en el catálogo auditado. El total cuenta registros del catálogo, no 33 ejecutores genéricos. |

El comentario de cabecera de `lib/skills.ts` todavía dice “29 actuales” en el snapshot analizado. El array contiene 33 registros; conviene corregir ese comentario de código para evitar nuevas contradicciones.

### 5.2 Catálogo frente a ejecución individual

El catálogo visual `lib/skills.ts` es distinto de `server/skill_execution_registry.py`.

En el registro de ejecución individual se encontraron 15 entradas: `nmap`, `wappalyzer`, `patator`, `ffuf`, `nuclei`, `gobuster`, `metasploit`, `searchsploit`, `zap`, `sqlmap`, `injection_scanner`, `zap-spider`, `testssl`, `jwt-tool` y `graphql-cop`.

Esto no significa que las otras Skills no tengan integración: Huella Digital, OSINT y Code Security tienen flujos o endpoints propios. Significa que no todas se ejecutan mediante la ruta genérica `POST /api/skills/<skill_id>/run`.

### 5.3 Fuente de verdad de cada capa

| Archivo | Responsabilidad |
|---|---|
| `lib/skills.ts` | Metadatos: ID, nombre, categoría, subgrupo, estado, icono, documentación y tipos de target. |
| `lib/nav-config.tsx` | Categorías, subgrupos, rutas y organización de navegación. |
| `messages/es.json` y `messages/en.json` | Textos traducidos por ID de Skill. |
| `lib/scan-extractors.ts` | Relación entre el resultado real del backend y el modelo visual. |
| `lib/tool-docs.ts` | Documentación que usa la interfaz. |
| `components/tool-icons.tsx` | Logos SVG propios opcionales. |
| `server/skill_execution_registry.py` | Esquemas y asociación entre Skill ID y método de ejecución individual. |
| `server/skill_executor.py` | Validación y ejecución de las Skills registradas para ejecución individual. |

---

## 6. Flujo de Pentesting

### 6.1 Secuencia principal

El comentario y la implementación de `run_scan()` describen once fases principales. ZAP expone dos pasos de progreso (Spider y análisis activo), y OAST es opcional; por eso la interfaz puede mostrar más etiquetas de progreso que fases numeradas.

| Orden | Fase | Función |
|---:|---|---|
| 1 | Wappalyzer | Identifica tecnologías web. |
| 2 | Nmap | Reconoce puertos y servicios. |
| 3 | Patator | Ejecuta pruebas de autenticación configuradas. |
| 4 | Metasploit | Ejecuta módulos auxiliares de scanner según su implementación. |
| 5 | ffuf | Fuzzing de rutas y endpoints. |
| 6 | Gobuster | Enumeración de directorios/recursos. |
| 7 | ZAP Full Scan | Incluye Spider y análisis activo. |
| 8 | Nuclei | Ejecuta plantillas de detección. |
| 9 | Injection Scanner / SQLMap | Ejecuta pruebas de inyección; SQLMap es fallback si el scanner propio no está disponible. |
| 10 | Searchsploit | Correlaciona tecnologías, puertos y hallazgos con referencias de Exploit-DB. |
| 11 | Scoring | Normaliza y calcula el resultado de seguridad. |

**OAST/Interactsh** es opcional y no debe contarse como fase obligatoria de todo escaneo. En el código se relaciona con pruebas de inyección ciega y puede generar interacciones con un servicio externo. Debe habilitarse conscientemente y con autorización.

### 6.2 Sesiones de laboratorio

El flujo intenta obtener cookies o tokens de sesión para laboratorios conocidos y puede propagar información de sesión a herramientas que la necesitan. El comportamiento depende del target y del tipo de laboratorio; no debe asumirse que el inicio de sesión automático funciona con cualquier aplicación.

### 6.3 Resultados y estados

El backend persiste actualizaciones de pasos y campos de resultados mientras el trabajo está en ejecución. Los estados individuales distinguen al menos ejecución, finalización y error. El consumidor del frontend interpreta estos datos mediante `lib/scan-extractors.ts`.

---

## 7. Huella Digital

Huella Digital es un módulo funcional independiente. La interfaz utiliza `FootprintProvider`/`footprint-context.tsx` y su API propia, en lugar de reutilizar el contexto de Pentesting.

### 7.1 Flujo

1. El frontend envía el target y las opciones de validación/fuentes.
2. `POST /api/footprint` valida la entrada y, cuando corresponde, la resolución DNS y la conectividad.
3. `HuellaDigitalOrchestrator` ejecuta las fuentes seleccionadas en paralelo.
4. El backend devuelve el resultado consolidado en la misma solicitud.
5. El frontend transforma los datos para mostrar el estado de cada fuente y la exposición encontrada.

### 7.2 Fuentes y dependencias

| Fuente | Configuración externa observada |
|---|---|
| VirusTotal | `VIRUSTOTAL_API_KEY` |
| AbuseIPDB | `ABUSEIPDB_API_KEY` |
| Shodan | El wrapper revisado no requiere una variable de API key en el constructor observado. |
| crt.sh | Consulta pública de certificados. |
| testssl.sh | Herramienta de evaluación TLS/SSL. |
| dnstwist | Generación y comprobación de variantes de dominio. |
| Google Safe Browsing | `GOOGLE_SAFE_BROWSING_API_KEY` |

Los proveedores externos pueden recibir datos del target consultado. Revisa sus términos, políticas de privacidad y límites antes de utilizar el módulo con información sensible.

---

## 8. OSINT

### 8.1 Operaciones disponibles

| Operación | Ruta | Tipo de ejecución observado |
|---|---|---|
| Consulta de brechas por correo | `POST /api/osint/email-breach` | Respuesta inmediata con caché. |
| Búsqueda de username | `POST /api/osint/username-search` | Respuesta inmediata con caché. |
| Búsqueda profunda (Sherlock) | `POST /api/osint/username-deep` | Trabajo asíncrono; consulta en `/status/<scan_id>`. |
| Recolección por dominio (theHarvester) | `POST /api/osint/domain-harvest` | Trabajo asíncrono; consulta en `/status/<scan_id>`. |
| Historial OSINT | `GET /api/osint/history` | Consulta autenticada. |

### 8.2 Caché

El tiempo de vida de la caché se controla con `OSINT_CACHE_TTL_SECONDS`. En el archivo de ejemplo se establece 3600 segundos. La caché reduce consultas repetidas, pero no sustituye controles de retención, privacidad ni autorización.

### 8.3 Límites

Los resultados OSINT pueden ser incompletos, estar desactualizados o corresponder a homónimos. La presencia de una cuenta, correo o dato en una fuente pública no demuestra por sí sola la identidad de una persona ni autoriza una acción contra ella.

---

## 9. Análisis de seguridad de código

### 9.1 Fuentes compatibles

- ZIP de código fuente.
- URL de repositorio Git validada por el backend.
- Referencia de imagen de contenedor.

El límite de carga de ZIP se configura mediante `CODE_SCAN_MAX_ZIP_MB`; el valor por defecto observado es 50 MB. La app también establece un límite de tamaño de solicitud con margen adicional para el multipart.

### 9.2 Analizadores

El orquestador `CodeScanOrchestrator` ejecuta siete analizadores en paralelo limitado a tres trabajadores. Cada herramienta informa su propio estado, duración y error. Un fallo de una herramienta no debe cancelar automáticamente las demás.

| Analizador | Tipo de revisión |
|---|---|
| Gitleaks | Secretos y credenciales expuestas. |
| TruffleHog | Secretos y verificación asociada. |
| Backdoor Scanner | Patrones heurísticos de backdoors/webshells. |
| Semgrep | Análisis estático (SAST). |
| Trivy | Componentes, dependencias e imágenes. |
| Dependency-Check | Dependencias y vulnerabilidades conocidas. |
| CryptoKeyScanner | Material criptográfico detectado en el código. |

Para `image_ref`, el endpoint indica que se ejecuta Trivy sobre la imagen; no se ejecuta el conjunto completo de analizadores de archivos fuente.

### 9.3 Inspección de material criptográfico

La inspección de llaves utiliza `CODE_SCAN_VAULT_KEY` y `CODE_SCAN_VAULT_TTL`. API y worker deben compartir la misma clave para que el flujo distribuido funcione. La funcionalidad está separada de la detección general; si falta la configuración necesaria, la inspección puede estar deshabilitada aunque otros analizadores funcionen.

No se deben publicar secretos encontrados en reportes, tickets o capturas sin una razón autorizada y un canal de manejo seguro. La variable `CODE_SCAN_REVEAL_SECRETS` controla la exposición de secretos completos; el `.env.example` del snapshot auditado contiene `true`, por lo que debe revisarse antes de levantar el entorno.

---

## 10. Hallazgos, remediación, puntuación e informes

### 10.1 Normalización

`server/findings.py` centraliza la normalización y deduplicación de hallazgos procedentes de distintos módulos. Esto permite consolidar resultados en una representación común para su visualización, priorización y reporte.

### 10.2 Ciclo de remediación

El backend incorpora operaciones para modificar el estado de hallazgos y registrar verificaciones. En el código se utilizan estados como:

- `pending`
- `in_remediation`
- `fixed_pending_verification`
- `verified`
- `reopened`

La verificación debe basarse en evidencia; cambiar una etiqueta no equivale a demostrar que una vulnerabilidad desapareció. Las operaciones correspondientes están en `server/remediation.py`, `server/remediation_store.py` y las rutas de hallazgos.

### 10.3 Puntuación

`server/utils/scoring.py` calcula una puntuación y una clasificación a partir de los hallazgos normalizados y de reglas de ponderación. La puntuación es un mecanismo interno de priorización: no equivale a una certificación, auditoría formal, garantía de ausencia de vulnerabilidades ni medida universal de riesgo.

### 10.4 Reportes

`server/utils/reporter.py` soporta los formatos:

- HTML
- JSON
- PDF
- CSV

El reporte puede incluir datos de target, tecnologías, puertos, hallazgos y resumen. Los archivos se generan en el directorio de reportes configurado y se persisten en el volumen `scan-reports` en el despliegue Docker observado.

---

## 11. API y comunicación entre componentes

### 11.1 Comunicación frontend/backend

`next.config.mjs` declara una reescritura de `/api/:path*` hacia `BACKEND_URL`, cuyo valor por defecto es `http://localhost:5000`. En Docker Compose, el frontend utiliza `http://api:5000` para el backend interno.

### 11.2 Autenticación

El decorador `require_token` consulta `API_TOKEN`. Si la variable tiene valor, acepta el token mediante la cabecera `X-API-Token` o el parámetro `api_token`. Si `API_TOKEN` está vacío, el decorador no exige autenticación y deja pasar la solicitud. Esto está expresamente indicado por el código y es un riesgo para cualquier servicio expuesto.

No debe utilizarse un valor `NEXT_PUBLIC_*` como secreto: las variables con ese prefijo se incorporan al código accesible por el navegador. El token del backend no debe considerarse secreto frente al usuario que carga el frontend.

### 11.3 Especificación OpenAPI

La especificación conservada está en `server/openapi.yaml` y se publica mediante `GET /api/openapi.yaml`. El archivo es OpenAPI 3.0.3, pero el inventario de rutas del backend es más amplio que los recursos que aparecen documentados en esa especificación. `api.md` proporciona el inventario operativo observado; el YAML debe completarse y alinearse como una tarea específica.

---

## 12. Infraestructura Docker

### 12.1 Servicios

El `docker-compose.yml` revisado define doce servicios:

| Servicio | Función | Puerto publicado en el host |
|---|---|---:|
| `frontend` | Aplicación Next.js | 3000 |
| `api` | Backend Flask/Gunicorn | 5000 |
| `celery-worker` | Procesamiento asíncrono | No publicado |
| `celery-beat` | Programación de tareas | No publicado |
| `redis` | Broker, caché y datos | 127.0.0.1:6379 |
| `zap` | OWASP ZAP daemon | 8080 |
| `sqlmapapi` | API de SQLMap | 127.0.0.1:8775 |
| `juice-shop` | Laboratorio OWASP Juice Shop | 3001 |
| `dvwa` | Laboratorio DVWA | 3002 |
| `dvwa-db` | Base de datos DVWA | No publicado |
| `webgoat` | Laboratorio WebGoat | 3003 |
| `msfrpcd` | Servicio RPC de Metasploit | No publicado |

Los puertos publicados como `3000:3000`, `5000:5000`, `8080:8080` y los de laboratorios normalmente se enlazan a las interfaces del host según Docker. Redis y SQLMap API se restringen explícitamente a `127.0.0.1` en el mapeo de puertos.

### 12.2 Redes

- `pentawark-net`: red bridge para frontend, API, Redis y servicios internos relacionados.
- `lab-net`: red bridge independiente para laboratorios y componentes que deben alcanzarlos.

Las subredes definidas en el Compose revisado son `172.20.0.0/16` y `172.21.0.0/16`, respectivamente. La segmentación de redes ayuda a separar tráfico, pero no sustituye firewall del host, autenticación ni revisión de puertos publicados.

### 12.3 Volúmenes

El Compose declara `redis-data`, `scan-reports`, `dvwa-db-data`, `msf-data`, `nuclei-templates`, `dependency-check-data`, `juice-shop-data` y `webgoat-data`.

`docker compose down` detiene y elimina los contenedores/redes del proyecto sin pedir borrar los volúmenes. `docker compose down -v` también elimina volúmenes declarados y puede borrar datos persistentes; debe utilizarse solo con una decisión explícita y respaldo previo.

### 12.4 Advertencia de exposición

En el Compose observado, los puertos de API, ZAP y laboratorios están publicados sin un enlace explícito a `127.0.0.1`. Antes de usarlo en una red compartida, se debe restringir la exposición mediante firewall, cambios de bind o proxy autenticado. No se debe asumir que por estar en Docker los servicios no son accesibles desde otros equipos.

---

## 13. Configuración y variables de entorno

La plantilla de referencia está en `.env.example`. Se copia a `.env` en la raíz del proyecto y debe mantenerse fuera del control de versiones.

| Variable | Propósito |
|---|---|
| `SECRET_KEY` | Clave de Flask para funciones criptográficas/sesión. Debe ser aleatoria y privada. |
| `API_TOKEN` | Token exigido por las rutas que usan `require_token`; vacío significa que el decorador no autentica. |
| `REDIS_PASSWORD` | Contraseña de Redis. |
| `ZAP_API_KEY` | Clave de la API de ZAP. |
| `SQLMAP_API_PASSWORD` | Contraseña de SQLMap API. |
| `MSF_PASSWORD` | Contraseña de RPC Metasploit. |
| `VIRUSTOTAL_API_KEY` | Acceso a VirusTotal. |
| `ABUSEIPDB_API_KEY` | Acceso a AbuseIPDB. |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Acceso a Google Safe Browsing. |
| `NVD_API_KEY` | Acelera consultas/sincronización de NVD para Dependency-Check. |
| `JOB_BACKEND` | `auto`, `celery` o `thread`. |
| `CELERY_WORKER_CONCURRENCY` | Concurrencia del worker. |
| `SCHEDULER_POLL_SECONDS` | Intervalo del proceso programador. |
| `OSINT_CACHE_TTL_SECONDS` | TTL de caché OSINT. |
| `CODE_SCAN_MAX_ZIP_MB` | Tamaño máximo de ZIP. |
| `CODE_SCAN_VAULT_KEY` | Clave compartida API/worker para la custodia cifrada de material criptográfico. |
| `CODE_SCAN_VAULT_TTL` | Tiempo de vida de la custodia. |
| `CODE_SCAN_ALLOW_PRIVATE_WITHOUT_TOKEN` | Excepción de acceso a inspección privada de llaves; debe permanecer `false` salvo laboratorio aislado y controlado. |
| `CODE_SCAN_REVEAL_SECRETS` | Controla si los secretos completos se revelan en resultados/reportes. El `.env.example` auditado lo establece en `true`; revisar y cambiar a `false` antes de ejecutar con datos reales. |
| `RESTRICT_TO_LAB_TARGETS` | Restringe los targets a los laboratorios cuando su valor es `true`; el Compose auditado lo establece en `false`. |
| `ALLOWED_LAB_TARGETS` | Targets de laboratorio reconocidos por el backend. |
| `SMTP_*`, `NOTIFY_EMAIL_TO` | Configuración opcional de correo. |
| `WEBHOOK_URL` y variables relacionadas | Notificaciones opcionales por webhook. |

También existen variables de timeout por herramienta. Sus valores se definen en `.env.example`, `docker-compose.yml` y el backend; consultar los archivos de configuración vigentes antes de asumir un timeout uniforme.

---

## 14. Seguridad, límites conocidos y decisiones pendientes

Esta sección es deliberadamente explícita: documentar un riesgo es preferible a ocultarlo tras una afirmación general de “seguro”.

### 14.1 Controles observados

- El backend usa un decorador `require_token` en muchas rutas.
- Se implementan límites de frecuencia en endpoints de análisis.
- Redis y SQLMap API se publican en `127.0.0.1` en el host.
- El backend Docker añade opciones de seguridad, capacidades de red específicas y `no-new-privileges`.
- El frontend declara encabezados como `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` y `Permissions-Policy`.
- El generador de reportes aplica sanitización de HTML para los datos que inserta.
- Hay circuit breakers para ciertas integraciones y herramientas.

### 14.2 Riesgos y discrepancias que no deben ocultarse

1. **Autenticación condicional:** `.env.example` deja `API_TOKEN` vacío. En ese caso, `require_token` no exige token. Además, `/api/health`, `/api/openapi.yaml`, `/api/config`, las rutas de control de laboratorios y `/api/metrics` no aplican `require_token` en el snapshot revisado.
2. **Token público en frontend:** Compose pasa `API_TOKEN` a `NEXT_PUBLIC_API_TOKEN`. Los valores `NEXT_PUBLIC_*` son accesibles en el cliente; no pueden ser la única barrera de seguridad de una API expuesta.
3. **Targets no restringidos por defecto:** Compose establece `RESTRICT_TO_LAB_TARGETS=false`. La validación revisada admite targets externos y direcciones privadas; bloquea loopback y patrones concretos. No debe describirse el despliegue por defecto como “solo laboratorio”.
4. **Puertos publicados:** API, ZAP y los laboratorios tienen puertos publicados sin bind explícito a loopback en el Compose revisado.
5. **Valores de ejemplo:** `.env.example` incluye contraseñas y claves de desarrollo. Deben sustituirse por secretos aleatorios antes de compartir la red o alojar el servicio.
6. **Exposición de secretos:** `CODE_SCAN_REVEAL_SECRETS=true` aparece en `.env.example` del snapshot. Se recomienda `false` como política operativa, salvo inspección controlada con necesidad justificada.
7. **CSP:** la política de seguridad de contenido incluye `unsafe-inline` y `unsafe-eval` en `script-src`, y `unsafe-inline` en `style-src`. No debe describirse como una CSP estricta sin nonce/hash.
8. **Persistencia de fallback:** si Redis no está disponible, parte del almacenamiento puede recurrir a memoria del proceso; esa memoria no ofrece persistencia durable ante reinicios.
9. **OpenAPI incompleto/versionado diferente:** el YAML no refleja todas las rutas del backend y presenta una versión distinta de `package.json` y `/api/health`.
10. **Versión pública del frontend:** `NEXT_PUBLIC_APP_VERSION` está fijada en `3.0.0` pese al paquete/backend `5.0.0`.

### 14.3 Condición recomendada para despliegues no locales

No debe publicarse PentaWark en Internet ni en una red compartida confiando únicamente en los valores de ejemplo. Antes se requiere una revisión de seguridad de despliegue que, como mínimo, resuelva autenticación real en servidor, exposición de secretos, alcance de targets, acceso a laboratorios y puertos publicados. Las recomendaciones de este párrafo son tareas de hardening, no controles que se afirme que ya están implantados.

---

## 15. Pruebas, comandos de desarrollo y mantenimiento

### 15.1 Frontend

Requisitos declarados:

- Node.js `>=20`.
- pnpm `>=8`.
- `packageManager` declarado: `pnpm@8.15.0`.

Comandos disponibles en `package.json`:

```bash
pnpm install
pnpm dev
pnpm type-check
pnpm check:skills
pnpm build
pnpm start
pnpm format:check
```

`lint` está definido como `next lint` en el `package.json` del snapshot. Dado que la versión declarada de Next.js es 16, conviene verificar ese comando con la instalación efectiva antes de documentarlo como validación garantizada.

### 15.2 Backend

Las dependencias Python se declaran en `server/requirements.txt`. El repositorio incluye pruebas dentro de `server/tests/`. La forma de ejecutarlas puede depender del entorno y de las dependencias del contenedor; verificar el comando exacto disponible en la configuración actual antes de usarlo como criterio de release.

### 15.3 Scripts raíz

- `start.sh`: verifica Docker y Compose, crea `.env` desde `.env.example` si falta, construye API/SQLMap API y frontend, y arranca Redis, ZAP, laboratorios, Metasploit, API y frontend. **No arranca explícitamente `celery-worker` ni `celery-beat`.**
- `verify.sh`: script Bash para revisar contenedores, endpoints, laboratorios, algunas herramientas y Redis. Requiere un entorno compatible con Bash y Docker Compose.
- Para iniciar todos los servicios definidos en Compose, usar `docker compose up -d --build` y verificar con `docker compose ps`.

---

## 16. Convenciones de evolución del proyecto

1. Mantener independientes las responsabilidades de Pentesting, Huella Digital, OSINT y Code Security.
2. No mezclar los contextos de estado de Pentesting y Huella Digital.
3. Separar catálogo visual, contrato de resultados y capacidad de ejecución.
4. No marcar una Skill como disponible sin una integración real en su módulo.
5. Documentar endpoints según las rutas implementadas, no solo según el diseño del frontend.
6. Actualizar esta documentación cuando cambien `docker-compose.yml`, `server/app.py`, los orquestadores o `lib/skills.ts`.
7. Registrar claramente qué está implementado, qué es configurable y qué queda pendiente.

---

**Fin del documento.** Para instalación y operación, consultar `GUIA_DESPLIEGUE_PentaWark.md`. Para los endpoints, consultar `api.md`.
