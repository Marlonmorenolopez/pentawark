# PentaWark — Referencia de API REST

**Base de API:** `/api`  
**Backend:** Flask  
**Puerto local de referencia:** `5000`  
**Versión reportada por `/api/health` en el snapshot auditado:** `5.0.0`  
**Fecha de revisión:** 4 de diciembre de 2026

> Esta referencia se construyó contrastando las rutas declaradas en `server/app.py`. No sustituye el esquema de validación de cada handler ni el OpenAPI. Para conocer los campos aceptados, consultar además el código del endpoint y `server/openapi.yaml`, que en el snapshot auditado no incluye todavía todas las rutas existentes.

---

## 1. URL base y proxy

En despliegue Docker, la API Flask escucha en el servicio `api` en el puerto `5000`. El frontend Next.js define una reescritura de `/api/:path*` a `BACKEND_URL`.

- Frontend local: `http://localhost:3000`
- API local directa: `http://localhost:5000/api`
- URL de health: `http://localhost:5000/api/health`
- Especificación OpenAPI publicada: `http://localhost:5000/api/openapi.yaml`

La ruta externa puede utilizarse a través del proxy del frontend en `http://localhost:3000/api/...`.

---

## 2. Autenticación

Las rutas que utilizan `require_token` aceptan el token mediante:

```http
X-API-Token: <API_TOKEN>
```

El código también permite el parámetro de consulta `api_token`, pero no es recomendable porque los parámetros de URL pueden quedar registrados en historial del navegador, proxies, logs y sistemas de analítica. Prefiere la cabecera.

**Comportamiento importante:** el decorador exige el token solo cuando la variable de entorno `API_TOKEN` tiene un valor. Si está vacía, el decorador permite la solicitud sin autenticación. No supongas que todas las rutas están protegidas solo porque exista el decorador en algunas funciones.

En el frontend, `NEXT_PUBLIC_API_TOKEN` no puede considerarse secreto: cualquier variable `NEXT_PUBLIC_*` expuesta al navegador es inspeccionable por el usuario. La seguridad de una API accesible desde redes no confiables debe resolverse en el servidor y en la capa de despliegue.

---

## 3. Endpoints de salud y configuración

| Método | Ruta | Autenticación en el código revisado | Descripción |
|---|---|---|---|
| GET | `/api/health` | Sin `require_token` | Estado general, versión, backend de almacenamiento y señal de configuración de ZAP. |
| GET | `/api/openapi.yaml` | Sin `require_token` | Devuelve `server/openapi.yaml`. |
| GET | `/api/config` | Sin `require_token` | Configuración pública usada por el frontend. |
| GET | `/api/metrics` | Sin `require_token` en la ruta revisada | Métricas en formato Prometheus. |

Estas rutas deben evaluarse de forma individual antes de exponer el backend. `health` y OpenAPI pueden ser intencionalmente públicas en determinados entornos, pero configuración y métricas requieren revisión de la información que entregan.

---

## 4. Pentesting

| Método | Ruta | Autenticación | Límite configurado en la ruta | Descripción |
|---|---|---|---:|---|
| POST | `/api/scan` | `require_token` | 20/hora | Inicia un escaneo y devuelve un identificador de trabajo. |
| GET | `/api/scan/<scan_id>/status` | `require_token` | Exento del limitador de ruta | Consulta el estado y progreso. |
| GET | `/api/scan/<scan_id>/findings` | `require_token` | 60/hora | Devuelve hallazgos del escaneo. |
| GET | `/api/scan/<scan_id>/report` | `require_token` | Exento del limitador de ruta | Descarga/genera el reporte. |
| DELETE | `/api/scan/<scan_id>` | `require_token` | Sin límite de ruta declarado | Elimina un escaneo. |
| GET | `/api/history` | `require_token` | Sin límite de ruta declarado | Consulta historial general. |
| GET | `/api/scan/<scan_id>/compare/<other_scan_id>` | `require_token` | Sin límite de ruta declarado | Compara dos escaneos. |
| GET | `/api/timeline` | `require_token` | Sin límite de ruta declarado | Consulta línea temporal. |

### 4.1 Iniciar escaneo

`POST /api/scan` requiere un cuerpo JSON con `target`. El código también acepta `options` como objeto. Para compatibilidad, si `tools` o `intensity` vienen a nivel raíz y no existen en `options`, el handler los copia a `options`.

Ejemplo mínimo de estructura:

```json
{
  "target": "https://objetivo-autorizado.example",
  "options": {
    "tools": {},
    "intensity": "normal"
  }
}
```

El ejemplo muestra la forma general del payload; los nombres y valores admitidos dentro de `options` dependen de los validadores y del frontend de la versión instalada. No uses un objetivo real sin autorización.

Respuesta de aceptación: el endpoint devuelve un `jobId`/identificador para consultar el progreso. El trabajo puede ejecutarse mediante Celery o mediante threads según `JOB_BACKEND` y la disponibilidad del broker.

### 4.2 Consultar estado y reporte

- `GET /api/scan/<scan_id>/status`: devuelve el estado del trabajo.
- `GET /api/scan/<scan_id>/findings`: devuelve hallazgos normalizados.
- `GET /api/scan/<scan_id>/report?format=html`: admite formatos `html`, `json`, `pdf` y `csv` en el generador de reportes.
- `DELETE /api/scan/<scan_id>`: elimina el registro del escaneo según el flujo implementado.

---

## 5. Hallazgos y remediación

| Método | Ruta | Autenticación | Límite | Descripción |
|---|---|---|---:|---|
| POST | `/api/findings/<finding_id>/status` | `require_token` | 60/hora | Actualiza el estado de un hallazgo. |
| POST | `/api/findings/<finding_id>/verify` | `require_token` | 30/hora | Registra una verificación con evidencia y resultado. |

El backend utiliza estados como `pending`, `in_remediation`, `fixed_pending_verification`, `verified` y `reopened`. La validación de transición y los campos del cuerpo deben consultarse en `server/remediation.py`, `server/remediation_store.py` y el handler correspondiente. No marques un hallazgo como verificado sin una nueva comprobación y evidencia.

---

## 6. Huella Digital

| Método | Ruta | Autenticación | Límite | Descripción |
|---|---|---|---:|---|
| POST | `/api/footprint` | `require_token` | 20/hora | Ejecuta las fuentes de Huella Digital y devuelve respuesta síncrona. |

Cuerpo general:

```json
{
  "target": "example.com",
  "options": {
    "tools": ["virustotal", "crtsh"],
    "target_validation": {
      "check_dns": true,
      "check_reachability": true
    }
  }
}
```

El handler admite una lista o un objeto de selección de herramientas. Si no se envía selección, el orquestador puede ejecutar las siete fuentes. La respuesta consolidada incluye los resultados de cada fuente; algunas pueden estar limitadas por falta de API key o por el propio proveedor.

---

## 7. Ejecución individual de Skills

| Método | Ruta | Autenticación | Límite | Descripción |
|---|---|---|---:|---|
| POST | `/api/skills/<skill_id>/run` | `require_token` | 20/hora | Inicia ejecución individual si la Skill tiene runner registrado. |
| GET | `/api/skills/<skill_id>/status/<job_id>` | `require_token` | Exento del limitador de ruta | Consulta el estado de la ejecución individual. |

El cuerpo de `POST` admite:

```json
{
  "subject": "objetivo-o-entrada-autorizada",
  "options": {},
  "dependencies": {}
}
```

El backend valida el `subject`, `options` y `dependencies` contra el esquema de la Skill. Si la Skill no figura como disponible en `server/skill_execution_registry.py`, el endpoint responde `404`.

El registro de ejecución individual del snapshot auditado contiene estas 15 Skills:

`nmap`, `wappalyzer`, `patator`, `ffuf`, `nuclei`, `gobuster`, `metasploit`, `searchsploit`, `zap`, `sqlmap`, `injection_scanner`, `zap-spider`, `testssl`, `jwt-tool` y `graphql-cop`.

El catálogo de frontend tiene 33 registros, pero no todos se ejecutan por esta ruta genérica: Huella Digital, OSINT y Code Security disponen de flujos/endpoints propios.

---

## 8. Code Security

| Método | Ruta | Autenticación | Límite | Descripción |
|---|---|---|---:|---|
| POST | `/api/code-scan` | `require_token` | 10/hora | Inicia análisis de código, repositorio o imagen. |
| GET | `/api/code-scan/<scan_id>/status` | `require_token` | Exento del limitador de ruta | Consulta estado y resultados del trabajo. |
| GET | `/api/code-scan/history` | `require_token` | Sin límite de ruta declarado | Consulta historial de Code Security. |
| POST | `/api/code-scan/<scan_id>/crypto/<item_id>/inspect` | `require_token` + puerta privada adicional | 60/hora | Inspecciona material criptográfico custodiado. |
| POST | `/api/code-scan/<scan_id>/crypto/export` | `require_token` + puerta privada adicional | 20/hora | Exporta el reporte de inspección permitido. |

### 8.1 Fuentes aceptadas

El endpoint acepta una de estas alternativas:

- `multipart/form-data` con un campo `file` cuyo nombre termine en `.zip`.
- JSON con `repo_url`.
- JSON con `image_ref`.

El valor por defecto observado para `CODE_SCAN_MAX_ZIP_MB` es 50 MB. El límite efectivo se puede cambiar mediante la configuración de entorno.

Ejemplo para repositorio:

```json
{
  "repo_url": "https://github.com/organizacion/repositorio-autorizado"
}
```

Ejemplo para imagen:

```json
{
  "image_ref": "registro/imagen:etiqueta"
}
```

El análisis de imagen ejecuta Trivy; el flujo de ZIP/repositorio ejecuta los siete analizadores documentados en la guía técnica.

---

## 9. OSINT

| Método | Ruta | Autenticación | Límite | Campo requerido |
|---|---|---|---:|---|
| POST | `/api/osint/email-breach` | `require_token` | 20/hora | `email` |
| POST | `/api/osint/username-search` | `require_token` | 20/hora | `username` |
| POST | `/api/osint/username-deep` | `require_token` | 5/hora | `username` |
| GET | `/api/osint/username-deep/<scan_id>/status` | `require_token` | Exento del limitador de ruta | — |
| POST | `/api/osint/domain-harvest` | `require_token` | 10/hora | `domain` |
| GET | `/api/osint/domain-harvest/<scan_id>/status` | `require_token` | Exento del limitador de ruta | — |
| GET | `/api/osint/history` | `require_token` | Sin límite de ruta declarado | — |

Los handlers de correo y búsqueda simple de username devuelven resultados inmediatos y pueden indicar `cache: hit` o `cache: miss`. La búsqueda profunda y theHarvester devuelven un `jobId` para consultar estado.

---

## 10. Programación, dashboard y notificaciones

| Método | Ruta | Autenticación | Descripción |
|---|---|---|---|
| POST | `/api/schedules` | `require_token` | Crea una programación. |
| GET | `/api/schedules` | `require_token` | Lista programaciones. |
| GET | `/api/schedules/<schedule_id>` | `require_token` | Consulta una programación. |
| POST | `/api/schedules/<schedule_id>/pause` | `require_token` | Pausa una programación. |
| POST | `/api/schedules/<schedule_id>/resume` | `require_token` | Reanuda una programación. |
| DELETE | `/api/schedules/<schedule_id>` | `require_token` | Elimina una programación. |
| GET | `/api/dashboard/stats` | `require_token` | Estadísticas para dashboard. |
| GET | `/api/settings/notifications` | `require_token` | Consulta ajustes de notificación. |
| POST | `/api/settings/notifications` | `require_token` | Actualiza ajustes de notificación. |

Las tareas programadas dependen de Celery Beat y Celery Worker cuando se utiliza el backend Celery. Los esquemas exactos de programación y notificación deben contrastarse con el código de sus handlers y la versión en ejecución.

---

## 11. Control de laboratorios

| Método | Ruta | Autenticación en el código revisado | Descripción |
|---|---|---|---|
| GET | `/api/lab/status` | Sin `require_token` | Consulta estado de laboratorios. |
| POST | `/api/lab/<lab_id>/start` | Sin `require_token` | Solicita iniciar un laboratorio. |
| POST | `/api/lab/<lab_id>/stop` | Sin `require_token` | Solicita detener un laboratorio. |

Estas rutas se marcaron sin `require_token` en el snapshot analizado. Antes de permitir acceso desde redes no confiables, agrega controles de autorización apropiados y revisa el efecto de dar a un usuario acceso para iniciar/parar contenedores.

---

## 12. Resumen de autenticación y límites

El siguiente resumen refleja decoradores encontrados directamente en las rutas. Puede existir un límite global adicional configurado por Flask-Limiter; no se debe inferir que “sin límite de ruta declarado” significa ilimitado en todo contexto.

| Límite de ruta observado | Rutas principales |
|---|---|
| 20/hora | `/api/scan`, `/api/footprint`, `/api/skills/<id>/run`, `/api/osint/email-breach`, `/api/osint/username-search` |
| 10/hora | `/api/code-scan`, `/api/osint/domain-harvest` |
| 5/hora | `/api/osint/username-deep` |
| 60/hora | Hallazgos, inspección de material criptográfico |
| 30/hora | Verificación de hallazgo |
| 20/hora | Exportación de reporte criptográfico |
| Exento de limitador de ruta | Algunos endpoints de status, reportes, health, OpenAPI y laboratorios |

**Hallazgo de seguridad:** las rutas de health, OpenAPI, config, estado/control de laboratorios y métricas no muestran `require_token` en el snapshot. La configuración por defecto también deja `API_TOKEN` vacío. Revisa la sección de seguridad de `ETICA_Y_LEGALIDAD.md` antes de exponer la API.

---

## 13. Respuestas y errores

Los endpoints devuelven JSON para operaciones de API, excepto la descarga de reportes y la especificación OpenAPI. Entre los códigos que el backend utiliza se encuentran:

| Código | Significado típico |
|---:|---|
| 200 | Consulta o acción completada. |
| 400 | JSON, formato o campos de entrada inválidos. |
| 401 | Token ausente/incorrecto cuando la ruta exige token. |
| 403 | Target no permitido por la validación vigente. |
| 404 | Trabajo, recurso o Skill no encontrada/no disponible. |
| 413 | Carga ZIP supera el tamaño máximo. |
| 500 | Error interno no controlado. |

La estructura exacta del error puede variar por endpoint e idioma; el backend utiliza mensajes localizados en determinados handlers.

---

## 14. OpenAPI y mantenimiento de contratos

La especificación fuente está en `server/openapi.yaml` y se publica mediante `GET /api/openapi.yaml`. En el snapshot revisado:

- Declara OpenAPI `3.0.3`.
- Su `info.version` es `5.1.0`.
- El paquete y `/api/health` indican `5.0.0`.
- `next.config.mjs` expone `NEXT_PUBLIC_APP_VERSION=3.0.0`.
- El YAML no documenta el conjunto completo de rutas encontradas en Flask.

Por tanto, `server/openapi.yaml` debe conservarse, completarse y alinearse con la versión oficial que el equipo decida. No se debe eliminar la especificación del backend ni recrear otra copia en la raíz.

---

## 15. Referencias internas

- `server/app.py`: rutas y validación de solicitudes.
- `server/openapi.yaml`: esquema OpenAPI publicado.
- `server/skill_execution_registry.py`: Skills con ejecución individual.
- `server/skill_executor.py`: validación y despacho de ejecución individual.
- `server/modules/`: lógica de los módulos.
- `server/utils/reporter.py`: generación de reportes.
- `lib/api-client.ts`: cliente HTTP usado por el frontend.

**Fin de la referencia API.** Actualiza esta guía cada vez que cambien rutas, autenticación, límites, campos de entrada o respuestas del backend.
