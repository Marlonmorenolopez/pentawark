# PentaWark — Guía de despliegue y operación

**Instalación, configuración, ejecución y diagnóstico**  
**Versión del paquete observada:** 5.0.0  
**Fecha de revisión:** 4 de diciembre de 2026  
**Base:** `docker-compose.yml`, `Dockerfile.frontend`, `server/Dockerfile`, `.env.example`, `start.sh` y `verify.sh` del ZIP auditado.

> Esta guía describe el despliegue Docker incluido en el repositorio. La configuración de ejemplo contiene valores de desarrollo y no debe considerarse segura para una instalación expuesta a Internet.

---

## 1. Arquitectura de despliegue

PentaWark se despliega mediante Docker Compose. El stack integra el frontend Next.js, la API Flask, los procesos Celery, Redis, herramientas de análisis y tres laboratorios vulnerables.

### 1.1 Servicios definidos

| Servicio | Responsabilidad | Puerto en el host |
|---|---|---:|
| `frontend` | Interfaz web Next.js | 3000 |
| `api` | API Flask/Gunicorn | 5000 |
| `celery-worker` | Ejecución asíncrona | No publicado |
| `celery-beat` | Programación de tareas | No publicado |
| `redis` | Broker, caché y almacenamiento | 127.0.0.1:6379 |
| `zap` | OWASP ZAP daemon | 8080 |
| `sqlmapapi` | API interna de SQLMap | 127.0.0.1:8775 |
| `juice-shop` | Laboratorio OWASP Juice Shop | 3001 |
| `dvwa` | Laboratorio DVWA | 3002 |
| `dvwa-db` | Base de datos de DVWA | No publicado |
| `webgoat` | Laboratorio WebGoat | 3003 |
| `msfrpcd` | Metasploit RPC | No publicado |

### 1.2 Redes y volúmenes

Compose declara dos redes bridge:

- `pentawark-net` — red principal de aplicación.
- `lab-net` — red para laboratorios y servicios que necesitan comunicarse con ellos.

Volúmenes declarados:

`redis-data`, `scan-reports`, `dvwa-db-data`, `msf-data`, `nuclei-templates`, `dependency-check-data`, `juice-shop-data` y `webgoat-data`.

La segmentación Docker no reemplaza las reglas de firewall del equipo anfitrión. Los puertos publicados como `5000:5000`, `8080:8080` y `3001:3000` pueden ser accesibles desde otros equipos según la red y firewall del host. Redis y SQLMap API se publican expresamente en loopback (`127.0.0.1`).

---

## 2. Requisitos previos

### 2.1 Requisitos para Docker Compose

- Docker Engine o Docker Desktop en ejecución.
- Docker Compose v2 (`docker compose`, no el ejecutable antiguo `docker-compose` como requisito principal).
- Git, si se clona el repositorio.
- Memoria, almacenamiento y CPU suficientes para varios contenedores y escáneres. Las imágenes de herramientas y bases de vulnerabilidades pueden consumir bastante espacio.

El proyecto no publica un requisito único de CPU/RAM verificado para todos los análisis. La carga depende del número de trabajos concurrentes, de la intensidad seleccionada y de las herramientas activadas. Para evitar inventar un mínimo universal, empieza con concurrencia baja y monitorea recursos.

### 2.2 Windows

En Windows se recomienda Docker Desktop con virtualización/WSL 2 habilitados. Los comandos Docker siguientes se pueden ejecutar en PowerShell.

Los scripts `start.sh` y `verify.sh` son scripts Bash. Para ejecutarlos en Windows necesitas WSL o Git Bash. No son scripts PowerShell nativos.

### 2.3 Desarrollo local sin contenedores

Para trabajar sobre frontend local, `package.json` declara Node.js `>=20`, pnpm `>=8` y `pnpm@8.15.0` como package manager. El backend requiere Python y las dependencias listadas en `server/requirements.txt`, además de Redis y los servicios que el módulo vaya a necesitar. El despliegue Docker es el camino reproducible recomendado para el stack completo.

---

## 3. Obtener el código

### Opción A — Clonar Git

```powershell
git clone https://github.com/Marlonmorenolopez/pentawark.git
cd pentawark
```

Si ya tienes el repositorio local, entra en su carpeta raíz (la que contiene `docker-compose.yml` y `package.json`).

### Opción B — Descomprimir un ZIP

1. Descomprime el paquete en una carpeta de trabajo.
2. Abre PowerShell en la raíz del proyecto.
3. Comprueba que existen `docker-compose.yml`, `.env.example`, `server/`, `app/`, `components/` y `lib/`.

No ejecutes comandos destructivos de limpieza de Docker si necesitas conservar datos de otros proyectos.

---

## 4. Preparar las variables de entorno

### 4.1 Crear `.env`

Desde PowerShell, en la raíz del proyecto:

```powershell
Copy-Item .env.example .env
notepad .env
```

No compartas el `.env`, no lo incluyas en capturas y no lo subas al repositorio. `.env.example` es una plantilla; `.env` contiene los valores efectivos.

### 4.2 Variables críticas que debes cambiar

No arranques una instancia accesible desde otros equipos conservando contraseñas de ejemplo.

| Variable | Uso | Recomendación |
|---|---|---|
| `SECRET_KEY` | Clave secreta de Flask | Generar un valor aleatorio largo; no dejar `dev-key-change-in-production`. |
| `API_TOKEN` | Token de autenticación de rutas protegidas | Definir un secreto fuerte y revisar la autenticación de todas las rutas antes de exponer el servicio. |
| `REDIS_PASSWORD` | Contraseña de Redis | Sustituir `changeme-redis-password`. |
| `ZAP_API_KEY` | Acceso interno a ZAP | Cambiar la clave de desarrollo. |
| `SQLMAP_API_PASSWORD` | Acceso a SQLMap API | Cambiar el valor de ejemplo. |
| `MSF_PASSWORD` | Acceso RPC de Metasploit | Cambiar el valor de ejemplo. |
| `MYSQL_ROOT_PASSWORD` / `MYSQL_PASSWORD` | Credenciales de DVWA DB | Cambiarlas si el laboratorio va a estar en una red compartida. |

Ejemplo para generar secretos hexadecimales con OpenSSL, si está instalado:

```bash
openssl rand -hex 32
```

No reutilices la misma clave para todos los servicios.

### 4.3 API keys opcionales

Estas integraciones pueden requerir claves de proveedores externos:

- `VIRUSTOTAL_API_KEY`
- `ABUSEIPDB_API_KEY`
- `GOOGLE_SAFE_BROWSING_API_KEY`
- `NVD_API_KEY` (acelera la sincronización/consulta de NVD usada por Dependency-Check)

Si se dejan vacías, las fuentes correspondientes pueden quedar limitadas o no disponibles; el resto del stack puede arrancar.

### 4.4 Variables Code Security

- `CODE_SCAN_MAX_ZIP_MB`: límite de ZIP; valor observado por defecto: 50.
- `CODE_SCAN_VAULT_KEY`: clave Fernet compartida por API y worker para custodia temporal de material criptográfico. Si se habilita la inspección de llaves, ambas instancias deben recibir exactamente la misma clave.
- `CODE_SCAN_VAULT_TTL`: tiempo de vida de la custodia temporal.
- `CODE_SCAN_ALLOW_PRIVATE_WITHOUT_TOKEN`: mantener `false` salvo un entorno aislado y una excepción aprobada.
- `CODE_SCAN_REVEAL_SECRETS`: el `.env.example` auditado lo establece en `true`. Cambiarlo a `false` como política de operación normal; revelar secretos completos solo cuando exista necesidad autorizada y un canal seguro.

### 4.5 Restricción de targets

El `docker-compose.yml` auditado establece:

```dotenv
RESTRICT_TO_LAB_TARGETS=false
ALLOWED_LAB_TARGETS=juice-shop:3000,dvwa:80,webgoat:8080
```

Con `RESTRICT_TO_LAB_TARGETS=false`, el backend no restringe todos los escaneos exclusivamente a esos laboratorios. Antes de usar una instancia dedicada únicamente a laboratorios, configura `RESTRICT_TO_LAB_TARGETS=true` tanto en API como en worker y verifica el comportamiento de resolución/validación con tus targets autorizados. No asumas que la configuración por defecto es un sandbox cerrado.

### 4.6 Configuración de trabajos

- `JOB_BACKEND=auto`: intenta Celery y puede usar threads como fallback.
- `JOB_BACKEND=celery`: fuerza Celery; requiere `celery-worker` activo.
- `JOB_BACKEND=thread`: fuerza hilos dentro del proceso backend.
- `CELERY_WORKER_CONCURRENCY`: concurrencia del worker (valor de ejemplo: 2).
- `SCHEDULER_POLL_SECONDS`: intervalo de revisión de tareas programadas.

---

## 5. Construir y arrancar el stack

### 5.1 Arranque completo recomendado

Para construir y arrancar los doce servicios definidos en Compose:

```powershell
docker compose up -d --build
```

Este comando es el método recomendado cuando necesitas que funcionen también Celery Worker y Celery Beat.

### 5.2 Arranque parcial con `start.sh`

En Bash/WSL/Git Bash:

```bash
bash start.sh
```

El script comprueba Docker/Compose, crea `.env` desde `.env.example` si no existe, construye API y SQLMap API, construye frontend y arranca Redis, ZAP, laboratorios, Metasploit, API y frontend.

**Limitación importante:** el `start.sh` del snapshot no ejecuta explícitamente `celery-worker` ni `celery-beat`. Si necesitas procesamiento Celery y programación de tareas, inicia también esos servicios:

```powershell
docker compose up -d celery-worker celery-beat
```

O utiliza el arranque completo `docker compose up -d --build`.

### 5.3 Comprobar servicios

```powershell
docker compose ps
```

Ver logs del backend:

```powershell
docker compose logs -f api
```

Ver logs del frontend:

```powershell
docker compose logs -f frontend
```

Ver logs de Celery:

```powershell
docker compose logs -f celery-worker
```

### 5.4 Direcciones locales

| Recurso | URL |
|---|---|
| Frontend | http://localhost:3000 |
| Health del backend | http://localhost:5000/api/health |
| Especificación OpenAPI | http://localhost:5000/api/openapi.yaml |
| OWASP ZAP API | http://localhost:8080 |
| Juice Shop | http://localhost:3001 |
| DVWA | http://localhost:3002 |
| WebGoat | http://localhost:3003 |

Redis (6379) y SQLMap API (8775) se publican solo en `127.0.0.1` según el Compose revisado. No se recomienda acceder a esos servicios desde otro equipo.

---

## 6. Verificación del despliegue

### 6.1 Verificación rápida en PowerShell

```powershell
Invoke-RestMethod http://localhost:5000/api/health
```

Debe devolver un objeto JSON con estado del backend. El campo `storage` puede indicar `connected` si Redis responde o `fallback` si el backend está utilizando almacenamiento alternativo.

Comprobar frontend:

```powershell
try { (Invoke-WebRequest http://localhost:3000 -UseBasicParsing).StatusCode } catch { $_.Exception.Message }
```

Comprobar laboratorios:

```powershell
3001,3002,3003 | ForEach-Object {
    $port = $_
    $result = Test-NetConnection -ComputerName localhost -Port $port -WarningAction SilentlyContinue
    [PSCustomObject]@{ Port = $port; TcpTestSucceeded = $result.TcpTestSucceeded }
} | Format-Table -AutoSize
```

### 6.2 Script `verify.sh`

En Bash/WSL/Git Bash:

```bash
bash verify.sh
```

El script comprueba un subconjunto de contenedores, endpoints, laboratorios, herramientas dentro del backend y Redis. Un resultado correcto de `verify.sh` no sustituye una prueba funcional de cada módulo ni una auditoría de seguridad de despliegue.

### 6.3 Comprobar todos los servicios

```powershell
docker compose ps
```

Revisa que `frontend`, `api`, `redis`, `zap`, laboratorios y `celery-worker` estén en los estados esperados. Celery Beat no tiene healthcheck activo en la definición revisada; comprueba su estado y logs en lugar de esperar una marca `healthy`.

---

## 7. Operación cotidiana

### 7.1 Reiniciar un servicio

```powershell
docker compose restart api
```

Sustituye `api` por `frontend`, `celery-worker`, `celery-beat` u otro servicio definido.

### 7.2 Reconstruir después de cambios

```powershell
docker compose up -d --build
```

Para reconstruir solo un servicio y sus dependencias, usa `docker compose up -d --build <servicio>` y comprueba sus logs.

### 7.3 Detener la plataforma

```powershell
docker compose down
```

Este comando detiene y elimina contenedores y redes creados por Compose, pero conserva los volúmenes nombrados.

### 7.4 Eliminar volúmenes

```powershell
docker compose down -v
```

> **ADVERTENCIA:** `-v` elimina los volúmenes declarados por el proyecto y puede borrar historial, reportes, datos de laboratorios, bases de datos y cachés persistentes. No lo ejecutes durante una limpieza de código ni sin respaldar primero los datos necesarios.

---

## 8. Solución de problemas

### 8.1 La API no inicia

```powershell
docker compose logs --tail 200 api
```

Revisa `SECRET_KEY`, conexión a Redis, variables de entorno y disponibilidad de ZAP/Metasploit. En modo de producción, el backend valida que `SECRET_KEY` no conserve valores de desarrollo.

### 8.2 El frontend muestra errores de API

```powershell
docker compose logs --tail 200 frontend
docker compose logs --tail 200 api
```

Comprueba `BACKEND_URL` en el contenedor frontend (en Compose debe apuntar al servicio `api:5000`), y que `api` esté saludable.

### 8.3 Redis aparece desconectado

```powershell
docker compose ps redis
docker compose logs --tail 100 redis
```

Revisa que `REDIS_PASSWORD` sea igual en la configuración de Redis y en API/worker. Si Redis no está disponible, parte del almacenamiento puede recurrir a memoria de proceso y perderse al reiniciar.

### 8.4 Celery no procesa trabajos

```powershell
docker compose ps celery-worker celery-beat
docker compose logs --tail 200 celery-worker
docker compose logs --tail 200 celery-beat
```

Comprueba `JOB_BACKEND`, broker Redis, colas `fast`/`heavy`, `PYTHONPATH` y las variables compartidas entre API y worker. Para las tareas programadas, comprueba que Beat y Worker estén activos.

### 8.5 Un scanner no está disponible

Revisa los logs del servicio `api`, la disponibilidad del ejecutable dentro del contenedor y el timeout de la herramienta. Comprueba también si requiere una API key. No interpretes un estado `skipped`, `error` o `unavailable` como una comprobación limpia.

### 8.6 El análisis de código rechaza un ZIP

Verifica que el archivo tenga extensión `.zip`, que no exceda `CODE_SCAN_MAX_ZIP_MB` y que el tamaño total de la solicitud esté dentro del límite Flask. Comprueba el volumen `scan-reports` compartido cuando se utiliza Celery.

### 8.7 No se puede inspeccionar una llave criptográfica

Comprueba `CODE_SCAN_VAULT_KEY`, que API y worker tengan exactamente la misma clave, `CODE_SCAN_VAULT_TTL`, `API_TOKEN` y `CODE_SCAN_ALLOW_PRIVATE_WITHOUT_TOKEN`. No desactives controles de privacidad solo para eliminar un error sin entender la causa.

---

## 9. Seguridad del despliegue

Antes de permitir acceso desde otros equipos:

1. Cambia todas las credenciales de ejemplo y genera `SECRET_KEY` y `API_TOKEN` únicos.
2. Revisa todas las rutas sin autenticación; configurar `API_TOKEN` no protege endpoints que no usan `require_token`.
3. No uses `NEXT_PUBLIC_API_TOKEN` como secreto de autenticación del backend; cualquier valor público puede ser inspeccionado desde el navegador.
4. Decide y configura `RESTRICT_TO_LAB_TARGETS` según el alcance; el Compose auditado lo establece en `false`.
5. Restringe por firewall o proxy los puertos `5000`, `8080` y los laboratorios. Mantén Redis y SQLMap API en loopback.
6. Revisa `CODE_SCAN_REVEAL_SECRETS`; el `.env.example` auditado usa `true`.
7. Limita el acceso a reportes, historial, backups y volúmenes.
8. No escanees activos fuera de una autorización escrita y vigente.

**Estado de producción:** la configuración incluida no debe darse por endurecida para exposición pública. Requiere una revisión específica de autenticación, autorización, red, gestión de secretos y publicación de servicios.

---

## 10. Desarrollo local del frontend

En un entorno con Node.js 20 o superior y pnpm 8 o superior:

```powershell
pnpm install
pnpm dev
```

La app se ejecuta normalmente en `http://localhost:3000`. El frontend espera que el backend sea accesible en el destino configurado por la reescritura de `/api/*` (`BACKEND_URL`, por defecto `http://localhost:5000`).

Validaciones disponibles:

```powershell
pnpm check:skills
pnpm type-check
pnpm build
```

El script `lint` declarado en `package.json` usa `next lint`; comprueba su compatibilidad con Next.js 16 antes de incluirlo en un pipeline obligatorio.

---

## 11. Lista de comprobación de despliegue

- [ ] Estoy en la raíz del repositorio y existe `docker-compose.yml`.
- [ ] Docker Engine y Compose v2 están activos.
- [ ] `.env` existe y no contiene credenciales de ejemplo.
- [ ] `SECRET_KEY` y `API_TOKEN` son valores aleatorios y privados.
- [ ] `CODE_SCAN_REVEAL_SECRETS` fue revisado.
- [ ] `RESTRICT_TO_LAB_TARGETS` coincide con el alcance autorizado.
- [ ] Los puertos publicados fueron revisados y limitados.
- [ ] Los doce servicios se han iniciado cuando se requiere el stack completo.
- [ ] API, frontend, Redis y laboratorios responden.
- [ ] Celery Worker y Beat están activos si se usan trabajos programados/distribuidos.
- [ ] Se comprobó el almacenamiento y se definió una política de respaldo.
- [ ] El operador tiene autorización para cada target.

---

**Fin de la guía.** Para conocer las rutas disponibles, consultar `api.md`. Para los controles y límites éticos, consultar `ETICA_Y_LEGALIDAD.md`.
