# PentaWark — Guía para agregar e integrar una Skill

**Registro, traducciones, navegación, integración backend y validación**  
**Fecha de revisión:** 4 de diciembre de 2026  
**Fuente principal:** `lib/skills.ts`, `lib/nav-config.tsx`, `lib/scan-extractors.ts`, `lib/tool-docs.ts`, `server/skill_execution_registry.py` y `server/skill_executor.py`.

---

## 1. Objetivo y distinción fundamental

En PentaWark hay que diferenciar dos actividades:

- **Catalogar una Skill:** registrar su identidad y metadatos para que la interfaz pueda describirla y organizarla.
- **Integrar una Skill:** hacer que exista una ejecución real, que el backend pueda invocarla, que su resultado tenga un contrato definido y que el frontend lo presente correctamente.

Agregar una entrada al catálogo no implementa una herramienta, no crea un endpoint y no garantiza que el backend pueda ejecutarla.

### 1.1 Estados del catálogo

El tipo `SkillStatus` en `lib/skills.ts` contempla:

- `available`: la capacidad está integrada en el flujo funcional correspondiente.
- `planned`: está catalogada como futura, pero no debe presentarse como ejecutable.

Una Skill no debe marcarse `available` hasta tener implementación real y pruebas razonables. En el código, los helpers del registro filtran las Skills planificadas para que no aparezcan como funcionalidades disponibles.

---

## 2. Estado actual del catálogo

En el snapshot revisado, `lib/skills.ts` contiene 33 entradas, todas con `status: "available"`:

| Categoría | Cantidad | Skills |
|---|---:|---|
| Pentesting | 16 | Wappalyzer, Nmap, Gobuster, ffuf, ZAP, ZAP Spider, testssl.sh, Nuclei, graphql-cop, Injection Scanner, Interactsh, Patator, jwt_tool, SQLMap, Metasploit, Searchsploit. |
| OSINT | 4 | Username Search, Sherlock, theHarvester, XposedOrNot. |
| Huella Digital | 7 | crt.sh, dnstwist, Shodan, VirusTotal, AbuseIPDB, Google Safe Browsing, testssl.sh. |
| Code Security | 6 | Gitleaks, TruffleHog, Semgrep, Backdoor Scanner, Dependency-Check, Trivy. |
| **Total** | **33** | Registros del catálogo frontend. |

El comentario superior del archivo declara “29 actuales”, pero el array de Skills contiene 33 entradas. Actualiza ese comentario cuando modifiques el catálogo, para que el código no conserve un conteo histórico incorrecto.

### 2.1 Catálogo y ejecución individual no son lo mismo

`lib/skills.ts` es el catálogo del frontend. `server/skill_execution_registry.py` es el registro que habilita la ruta genérica de ejecución individual.

En el snapshot revisado, el registro backend contiene 15 Skills ejecutables individualmente:

`nmap`, `wappalyzer`, `patator`, `ffuf`, `nuclei`, `gobuster`, `metasploit`, `searchsploit`, `zap`, `sqlmap`, `injection_scanner`, `zap-spider`, `testssl`, `jwt-tool` y `graphql-cop`.

Las demás capacidades no deben marcarse como “no implementadas” solo por no aparecer ahí: Huella Digital, OSINT y Code Security tienen orquestadores o endpoints específicos. La clasificación debe responder al flujo real que usa cada módulo.

---

## 3. Arquitectura de registro

```text
lib/skills.ts
  Catálogo: ID, nombre, categoría, subgrupo, estado, icono y metadatos.
       │
       ├── lib/nav-config.tsx
       │     Categorías, subgrupos, rutas y orden de navegación.
       │
       ├── messages/es.json + messages/en.json
       │     Textos traducidos por ID.
       │
       ├── lib/tool-docs.ts
       │     Modelo de documentación de las Skills.
       │
       ├── lib/scan-extractors.ts
       │     Adaptación de resultados reales de backend a UI.
       │
       └── components/tool-icons.tsx
             Logos SVG opcionales.

server/skill_execution_registry.py
  Registro backend independiente de ejecución individual.
       │
       └── server/skill_executor.py
             Valida entrada y resuelve runner_attr en el orquestador.
```

La relación principal entre catálogo y ejecución es el `id` de la Skill. El frontend y backend no importan directamente sus registros entre sí; se coordinan mediante el identificador y contratos HTTP/resultados.

---

## 4. Estructura de una entrada

Ejemplo ilustrativo de una Skill planeada:

```ts
{
  id: "amass",
  name: "Amass",
  category: "osint",
  subgroup: "dominios",
  status: "planned",
  icon: Globe2,
}
```

Reglas:

- `id`: único, en kebab-case y estable. Debe utilizarse para claves i18n, extractores y enlaces internos.
- `name`: nombre propio del producto/herramienta; no se traduce.
- `category`: una de `pentesting`, `osint`, `huella-digital` o `code-security`.
- `subgroup`: debe corresponder a un grupo real definido en `lib/nav-config.tsx`.
- `status`: `planned` mientras no exista integración funcional; `available` solo cuando se haya integrado.
- `icon`: icono Lucide de respaldo.
- `svgIconKey`: opcional; debe existir en `components/tool-icons.tsx`.
- `docs`: opcional; solo incluir si uso y documentación externa están verificados.
- `targetSupport`: declarar solo tipos de entrada que el formulario real soporte.

No inventes el comando de uso, la documentación oficial, tipos de target ni capacidades para completar los campos.

---

## 5. Traducciones (i18n)

Los textos viven en `messages/es.json` y `messages/en.json`, bajo `skills.<id>`.

Ejemplo:

```json
{
  "skills": {
    "amass": {
      "short": "Descripción breve de la herramienta.",
      "description": "Descripción funcional en el idioma correspondiente.",
      "features": [
        "Capacidad confirmada 1",
        "Capacidad confirmada 2"
      ]
    }
  }
}
```

Convención observada:

- `short`: texto breve requerido para Skills disponibles.
- `description`: descripción extensa cuando la Skill tiene bloque documental.
- `features`: lista de características asociadas a documentación real.
- Mantener paridad de claves y cantidad de features entre español e inglés.
- El ID es la clave compartida; no crear namespaces numéricos alternativos.

---

## 6. Qué archivos se modifican según el tipo de integración

| Tipo de Skill | Cambios requeridos |
|---|---|
| Planeada, sin backend | Entrada en `lib/skills.ts` con `status: "planned"`; sin documentación ni botón ejecutable. |
| Pentesting integrada en Web Scan | Catálogo, traducciones, contrato del pipeline, `lib/scan-extractors.ts`, selectores/formulario y estados del pipeline; backend/orquestador y pruebas. |
| Pentesting ejecutable individualmente | Lo anterior cuando aplique, más entrada en `server/skill_execution_registry.py`, método real del orquestador, esquema de entrada y pruebas de `skill_executor`. |
| Fuente de Huella Digital | Catálogo, traducciones, `FOOTPRINT_KEYS`/modelo en `lib/scan-extractors.ts`, módulo backend, clave de resultado de `threat_intel` y panel de resultados correspondiente. |
| Función OSINT | Catálogo, traducciones, endpoint/flujo backend real, página o componente del módulo, estado/caché si corresponde y pruebas. |
| Code Security | Catálogo, traducciones, orquestador de Code Security, contrato de salida, componente de resultados y pruebas. |
| Logo propio opcional | Componente y entrada en `components/tool-icons.tsx`, además de `svgIconKey` en el registro. |
| Nuevo subgrupo | Entrada en `lib/nav-config.tsx` y sus etiquetas ES/EN en `messages`. |

---

## 7. Procedimiento recomendado

### Paso 1 — Determinar si es una herramienta nueva o una capacidad existente

Antes de codificar, comprueba si la funcionalidad ya existe bajo otro nombre o módulo. Evita duplicar scanners, endpoints, resultados o dependencias.

### Paso 2 — Definir el contrato funcional

Especifica:

- Categoría y finalidad.
- Tipo de entrada: dominio, IP, URL, username, email, repositorio, ZIP, imagen u otro tipo realmente soportado.
- Parámetros obligatorios y opcionales.
- Dependencias externas, API keys y límites.
- Tiempo de ejecución y comportamiento ante timeout.
- Estructura del resultado y errores.
- Si la ejecución será síncrona, asíncrona o individual mediante Skill Executor.
- Cómo se validará el target y la autorización.

### Paso 3 — Implementar el backend

Implementa el wrapper/scanner y conéctalo al orquestador responsable. Maneja errores y timeouts de forma aislada para no perder resultados de otras herramientas. No marques un resultado como limpio si el scanner no pudo ejecutarse.

Si es una Skill del runner genérico:

1. Define su `SkillInputSchema` en `server/skill_execution_registry.py`.
2. Asocia `skill_id` con el método real del orquestador mediante `runner_attr`.
3. Verifica que el método está disponible en la instancia de orquestador entregada al executor.
4. No introduzcas condicionales específicos por herramienta dentro del executor si el esquema declarativo puede resolver la diferencia.
5. Valida `subject`, `options` y `dependencies`.

El campo `subject_kwarg` permite mapear la entrada principal al nombre real del parámetro del método, evitando asumir que todos los runners reciben el target como primer argumento posicional.

### Paso 4 — Adaptar los resultados

Actualiza `lib/scan-extractors.ts` o el adaptador propio del módulo. Los nombres de campos deben coincidir con la respuesta real del backend. No generes hallazgos de ejemplo como si fueran resultados reales.

### Paso 5 — Registrar la Skill

Añade la entrada a `lib/skills.ts`. Solo utiliza `status: "available"` cuando la integración ya funcione desde el flujo real de la aplicación. Si solo se aprobó para futuro, utiliza `planned`.

### Paso 6 — Agregar traducciones

Incluye las claves necesarias en `messages/es.json` y `messages/en.json`. Mantén la misma estructura en ambos idiomas.

### Paso 7 — Documentar uso y procedencia

Incluye `docs` en el registro solamente cuando exista un comando de uso y una URL oficial confirmados. Documenta límites, permisos, efectos secundarios y API keys.

### Paso 8 — Integrar la UI

Verifica navegación, buscador, conteos, formularios, estados, resultados, errores, accesibilidad y comportamiento en pantallas pequeñas.

### Paso 9 — Agregar pruebas

Como mínimo:

- Validación del esquema de entrada.
- Camino exitoso con fixture o mock controlado.
- Timeout/error del scanner.
- Respuesta cuando la dependencia o API key no existe.
- Contrato del resultado que consume el frontend.
- Autorización/validación del target cuando la Skill contacte sistemas externos.
- Aislamiento: que el fallo de una herramienta no tumbe el resto del módulo.

### Paso 10 — Validar el repositorio

Desde la raíz:

```bash
pnpm check:skills
pnpm type-check
pnpm build
```

Las pruebas backend deben ejecutarse con el entorno/dependencias de `server/requirements.txt` y los servicios que requiera cada test. No declares una Skill disponible solo porque compile el frontend.

---

## 8. Qué valida `scripts/check-skills.mjs`

El script de catálogo comprueba aspectos como:

- IDs únicos y formato kebab-case.
- Estado `planned` sin documentación de uso ejecutable.
- Subgrupo presente en navegación.
- Etiquetas de navegación en ES y EN.
- `svgIconKey` existente cuando se declara.
- Traducciones requeridas en los dos idiomas.
- Paridad de estructura y de cantidad de elementos de `features`.
- Correspondencia entre Skills de Pentesting/Huella Digital y sus extractores.

Ejecutar:

```bash
pnpm check:skills
```

El chequeo de catálogo no sustituye pruebas de backend, pruebas HTTP, análisis dinámico ni validación manual del flujo.

---

## 9. Errores de integración que deben evitarse

- Marcar `available` sin que exista ejecución real.
- Suponer que todas las Skills disponibles tienen un runner en `/api/skills/<id>/run`.
- Duplicar la misma herramienta con IDs diferentes sin una justificación funcional.
- Inventar comandos, documentación oficial o campos de resultados.
- Cambiar un resultado del backend sin actualizar el extractor y las pruebas.
- Dejar traducciones diferentes o incompletas entre español e inglés.
- Añadir una herramienta de Pentesting sin reflejar su paso y selector en el flujo real cuando corresponda.
- Añadir una fuente de Huella Digital sin actualizar el modelo de resultados y su panel.
- Ocultar estados `error`, `timeout` o `skipped` como si fueran resultados limpios.
- Enviar targets externos sin validar autorización y alcance.

---

## 10. Ejemplo: registrar una Skill futura

El siguiente ejemplo solo cataloga Amass para evaluación futura; no implementa su ejecución:

```ts
{
  id: "amass",
  name: "Amass",
  category: "osint",
  subgroup: "dominios",
  status: "planned",
  icon: Globe2,
}
```

No agregues un botón que aparente ejecutar Amass ni presentes resultados simulados como reales. Cuando exista la integración backend, define entrada, salida, errores, pruebas, traducciones y flujo de UI; solo entonces cambia el estado a `available`.

---

**Fin de la guía.** Para la arquitectura general consulta `DOCUMENTACION_TECNICA_COMPLETA.md`; para los contratos HTTP consulta `api.md`.
