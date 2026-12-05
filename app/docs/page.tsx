"use client";
// app/docs/page.tsx — Visor documental de PentaWark
// Documentación técnica, arquitectura, API y desarrollo

import { useState, useMemo, useEffect, useCallback } from "react";
import {
  BookOpen,
  Code2,
  Layers,
  Search,
  FileText,
  ChevronRight,
  ExternalLink,
  Shield,
  X,
  ScrollText,
  Scale,
  Rocket,
  ChevronDown,
  ChevronUp,
  BookMarked,
  ArrowLeft,
  Loader2,
  AlertTriangle,
  List,
} from "lucide-react";
import Link from "next/link";
import { useLocale, useTranslations } from "next-intl";
import { motion, useReducedMotion, AnimatePresence } from "framer-motion";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Header } from "@/components/header";
import { CyberCard } from "@/components/cyber/CyberCard";
import { CyberPanel } from "@/components/cyber/CyberPanel";
import { CyberButton } from "@/components/cyber/CyberButton";
import { CyberBadge } from "@/components/cyber/CyberBadge";
import { cn } from "@/lib/utils";
import {
  fadeIn,
  slideInUp,
  staggerContainer,
  staggerItem,
  getVariants,
} from "@/lib/motion";
import { getToolDocs, type TFunc } from "@/lib/tool-docs";

// ─── Parser Markdown liviano (sin dependencias externas) ─────────────────────
// Convierte Markdown a HTML de forma segura para mostrar en el visor.

function parseMarkdown(md: string): string {
  let html = md
    // Escapar caracteres HTML peligrosos primero
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");

  // Bloques de código (``` ... ```)
  html = html.replace(
    /```(\w*)\n?([\s\S]*?)```/g,
    (_, lang, code) =>
      `<pre class="md-pre"><code class="md-code${lang ? ` lang-${lang}` : ""}">${code.trim()}</code></pre>`,
  );

  // Código inline (`...`)
  html = html.replace(/`([^`\n]+)`/g, '<code class="md-inline-code">$1</code>');

  // Tablas — detectar bloques de tabla completos
  html = html.replace(/((?:\|[^\n]+\|\n)+)/g, (block) => {
    const rows = block
      .trim()
      .split("\n")
      .filter((r) => r.trim());
    if (rows.length < 2) return block;
    const isSep = (r: string) => /^\|[\s\-:|]+\|/.test(r);
    let result = '<div class="md-table-wrap"><table class="md-table">';
    let inBody = false;
    rows.forEach((row, i) => {
      if (isSep(row)) {
        inBody = true;
        return;
      }
      const cells = row
        .split("|")
        .filter((_, ci) => ci > 0 && ci < row.split("|").length - 1);
      const tag = !inBody && i === 0 ? "th" : "td";
      const tr = cells
        .map((c) => `<${tag} class="md-td">${c.trim()}</${tag}>`)
        .join("");
      if (!inBody && i === 0) result += `<thead><tr>${tr}</tr></thead><tbody>`;
      else result += `<tr>${tr}</tr>`;
    });
    result += "</tbody></table></div>";
    return result;
  });

  // Separadores ---
  html = html.replace(/^---+$/gm, '<hr class="md-hr" />');

  // Encabezados (H1–H4)
  html = html.replace(/^#### (.+)$/gm, '<h4 class="md-h4">$1</h4>');
  html = html.replace(/^### (.+)$/gm, '<h3 class="md-h3">$1</h3>');
  html = html.replace(/^## (.+)$/gm, '<h2 class="md-h2">$1</h2>');
  html = html.replace(/^# (.+)$/gm, '<h1 class="md-h1">$1</h1>');

  // Blockquotes (> ...)
  html = html.replace(
    /^&gt; (.+)$/gm,
    '<blockquote class="md-blockquote">$1</blockquote>',
  );

  // Listas no ordenadas
  html = html.replace(/((?:^[-*+] .+\n?)+)/gm, (block) => {
    const items = block
      .trim()
      .split("\n")
      .map((l) => l.replace(/^[-*+] /, "").trim())
      .filter(Boolean)
      .map((l) => `<li class="md-li">${l}</li>`)
      .join("");
    return `<ul class="md-ul">${items}</ul>`;
  });

  // Listas ordenadas
  html = html.replace(/((?:^\d+\. .+\n?)+)/gm, (block) => {
    const items = block
      .trim()
      .split("\n")
      .map((l) => l.replace(/^\d+\. /, "").trim())
      .filter(Boolean)
      .map((l) => `<li class="md-li">${l}</li>`)
      .join("");
    return `<ol class="md-ol">${items}</ol>`;
  });

  // Negrita y cursiva
  html = html.replace(/\*\*\*(.+?)\*\*\*/g, "<strong><em>$1</em></strong>");
  html = html.replace(
    /\*\*(.+?)\*\*/g,
    '<strong class="md-strong">$1</strong>',
  );
  html = html.replace(/\*(.+?)\*/g, '<em class="md-em">$1</em>');

  // Links
  html = html.replace(
    /\[([^\]]+)\]\(([^)]+)\)/g,
    '<a class="md-link" href="$2" target="_blank" rel="noopener noreferrer">$1</a>',
  );

  // Emojis en bloques de notas (> ⚠️ ... y > 💡 ...)
  // ya cubiertos por blockquote arriba

  // Párrafos — líneas sueltas que no son tags
  html = html.replace(
    /^(?!<[a-z]|#{1,4} |- |\d+\. |\s*$)(.+)$/gm,
    '<p class="md-p">$1</p>',
  );

  return html;
}

// ─── Estilos CSS para el visor Markdown ──────────────────────────────────────

const MARKDOWN_STYLES = `
  .md-h1 { font-size: 1.6rem; font-weight: 800; color: var(--cyber-accent); margin: 2rem 0 1rem; font-family: monospace; line-height: 1.3; }
  .md-h2 { font-size: 1.25rem; font-weight: 700; color: hsl(var(--foreground)); margin: 1.75rem 0 0.75rem; font-family: monospace; padding-bottom: 0.4rem; border-bottom: 1px solid hsl(var(--border)); }
  .md-h3 { font-size: 1.05rem; font-weight: 700; color: var(--cyber-accent); margin: 1.5rem 0 0.5rem; font-family: monospace; }
  .md-h4 { font-size: 0.95rem; font-weight: 600; color: hsl(var(--foreground)); margin: 1.25rem 0 0.4rem; font-family: monospace; }
  .md-p  { color: hsl(var(--muted-foreground)); line-height: 1.75; margin: 0.5rem 0; font-size: 0.9rem; }
  .md-strong { color: hsl(var(--foreground)); font-weight: 700; }
  .md-em { color: hsl(var(--muted-foreground)); font-style: italic; }
  .md-hr { border: none; border-top: 1px solid hsl(var(--border)); margin: 1.5rem 0; }
  .md-pre {
    background: hsl(var(--muted) / 0.4);
    border: 1px solid hsl(var(--border));
    border-radius: 0.5rem;
    padding: 1rem;
    overflow-x: auto;
    margin: 1rem 0;
  }
  .md-code { font-family: monospace; font-size: 0.8rem; color: hsl(var(--foreground)); white-space: pre; }
  .md-inline-code {
    background: rgba(var(--cyber-accent-rgb), 0.12);
    color: var(--cyber-accent);
    font-family: monospace;
    font-size: 0.8rem;
    padding: 0.1rem 0.4rem;
    border-radius: 0.25rem;
  }
  .md-blockquote {
    border-left: 3px solid var(--cyber-accent);
    background: rgba(var(--cyber-accent-rgb), 0.05);
    color: hsl(var(--muted-foreground));
    padding: 0.6rem 1rem;
    margin: 0.75rem 0;
    border-radius: 0 0.4rem 0.4rem 0;
    font-size: 0.88rem;
    line-height: 1.6;
  }
  .md-ul { list-style: none; padding-left: 1rem; margin: 0.5rem 0; }
  .md-ol { padding-left: 1.5rem; margin: 0.5rem 0; }
  .md-li { color: hsl(var(--muted-foreground)); font-size: 0.875rem; line-height: 1.75; position: relative; padding-left: 0.5rem; }
  .md-ul .md-li::before { content: "▸"; color: var(--cyber-accent); position: absolute; left: -0.75rem; font-size: 0.7rem; top: 0.35rem; }
  .md-link { color: var(--cyber-accent); text-decoration: underline; text-underline-offset: 2px; font-size: 0.875rem; word-break: break-all; }
  .md-link:hover { opacity: 0.8; }
  .md-table-wrap { overflow-x: auto; margin: 1rem 0; border-radius: 0.5rem; border: 1px solid hsl(var(--border)); }
  .md-table { width: 100%; border-collapse: collapse; font-size: 0.8rem; }
  .md-table thead { background: rgba(var(--cyber-accent-rgb), 0.08); }
  .md-table thead th { color: var(--cyber-accent); font-family: monospace; font-weight: 700; text-transform: uppercase; font-size: 0.7rem; letter-spacing: 0.05em; }
  .md-td { padding: 0.6rem 0.85rem; border-bottom: 1px solid hsl(var(--border)); color: hsl(var(--muted-foreground)); vertical-align: top; }
  .md-table tbody tr:last-child td { border-bottom: none; }
  .md-table tbody tr:hover { background: rgba(var(--cyber-accent-rgb), 0.03); }
`;

// ─── Metadatos de los 4 documentos ──────────────────────────────────────────


// ─── Metadatos de los 5 documentos oficiales de PentaWark ───────────────

const PROJECT_DOCS = [
  {
    id: "technical",
    file: "DOCUMENTACION_TECNICA_COMPLETA.md",
    icon: BookMarked,
    color: "#00e5a0",
    badge: "Técnico",
    badgeEn: "Technical",
    title: "Documentación Técnica Completa",
    titleEn: "Complete Technical Documentation",
    subtitle: "Arquitectura · Módulos · Skills · Infraestructura",
    subtitleEn: "Architecture · Modules · Skills · Infrastructure",
    description:
      "Documentación principal de PentaWark: arquitectura, módulos funcionales, catálogo y ejecución de Skills, flujo de Pentesting, API, infraestructura Docker, configuración y mantenimiento.",
    descriptionEn:
      "PentaWark's main documentation: architecture, functional modules, Skills catalog and execution, Pentesting workflow, API, Docker infrastructure, configuration, and maintenance.",
  },
  {
    id: "deployment",
    file: "GUIA_DESPLIEGUE_PentaWark.md",
    icon: Rocket,
    color: "#ffb800",
    badge: "Despliegue",
    badgeEn: "Deployment",
    title: "Guía de Despliegue",
    titleEn: "Deployment Guide",
    subtitle: "Instalación · Configuración · Docker · Diagnóstico",
    subtitleEn: "Installation · Configuration · Docker · Troubleshooting",
    description:
      "Procedimientos de instalación y operación de PentaWark, servicios Docker, variables de entorno, puertos, configuración y solución de problemas.",
    descriptionEn:
      "Installation and operation procedures for PentaWark, Docker services, environment variables, ports, configuration, and troubleshooting.",
  },
  {
    id: "ethics",
    file: "ETICA_Y_LEGALIDAD.md",
    icon: Scale,
    color: "#3b9fff",
    badge: "Legal",
    badgeEn: "Legal",
    title: "Ética y Legalidad",
    titleEn: "Ethics and Legal Compliance",
    subtitle: "Autorización · Privacidad · Uso responsable",
    subtitleEn: "Authorization · Privacy · Responsible Use",
    description:
      "Marco de autorización, límites operativos, protección de datos, trazabilidad, divulgación responsable y consideraciones legales para Colombia.",
    descriptionEn:
      "Framework covering authorization, operational boundaries, data protection, traceability, responsible disclosure, and legal considerations for Colombia.",
  },
  {
    id: "api",
    file: "api.md",
    icon: FileText,
    color: "#a78bfa",
    badge: "API",
    badgeEn: "API",
    title: "Referencia de API REST",
    titleEn: "REST API Reference",
    subtitle: "Endpoints · Autenticación · Contratos",
    subtitleEn: "Endpoints · Authentication · Contracts",
    description:
      "Referencia de las rutas de la API Flask, URL base, autenticación y relación con la especificación OpenAPI del backend.",
    descriptionEn:
      "Reference for Flask API routes, base URL, authentication, and their relationship with the backend OpenAPI specification.",
  },
  {
    id: "adding-skill",
    file: "adding-a-skill.md",
    icon: Code2,
    color: "#22d3ee",
    badge: "Desarrollo",
    badgeEn: "Development",
    title: "Guía para agregar una Skill",
    titleEn: "Guide to Adding a Skill",
    subtitle: "Registro · Ejecución · Integración · Pruebas",
    subtitleEn: "Registration · Execution · Integration · Testing",
    description:
      "Procedimiento para incorporar nuevas capacidades, diferenciando el catálogo de Skills de su integración y ejecución real en el backend.",
    descriptionEn:
      "Procedure for adding new capabilities, distinguishing the Skills catalog from their actual backend integration and execution.",
  },
];


// ─── Visor de documento Markdown ─────────────────────────────────────────────

function MarkdownViewer({
  doc,
  onClose,
}: {
  doc: (typeof PROJECT_DOCS)[0];
  onClose: () => void;
}) {
  // Detectar el idioma seleccionado en PentaWark
  const locale = useLocale();

  // Seleccionar automáticamente el documento correspondiente
  const localizedFile =
    locale === "en"
      ? doc.file.replace(/\.md$/, ".en.md")
      : doc.file;

  const [content, setContent] = useState<string>("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showToc, setShowToc] = useState(false);
  const [toc, setToc] = useState<{ level: number; text: string; id: string }[]>(
    [],
  );
  const Icon = doc.icon;

  useEffect(() => {
    setLoading(true);
    setError(null);
    fetch(`/docs/${localizedFile}`)
      .then((r) => {
        if (!r.ok) {
          throw new Error(
            `No se pudo cargar el documento /public/docs/${localizedFile} (HTTP ${r.status})`
          );
        }
        return r.text();
      })
      .then((text) => {
        // Extraer índice de encabezados para el TOC
        const headings: typeof toc = [];
        text.split("\n").forEach((line) => {
          const m = line.match(/^(#{1,3}) (.+)$/);
          if (m) {
            const id = m[2]
              .toLowerCase()
              .replace(/[^a-z0-9áéíóúüñ ]/g, "")
              .replace(/\s+/g, "-");
            headings.push({ level: m[1].length, text: m[2], id });
          }
        });
        setToc(headings);
        setContent(text);
        setLoading(false);
      })
      .catch((e) => {
        setError(e.message);
        setLoading(false);
      });
  }, [localizedFile]);

  const html = useMemo(
    () => (content ? parseMarkdown(content) : ""),
    [content],
  );

  return (
    <motion.div
      initial={{ opacity: 0, y: 16 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, y: -16 }}
      transition={{ duration: 0.2 }}
      className="flex flex-col gap-4"
    >
      {/* Estilos del visor */}
      <style>{MARKDOWN_STYLES}</style>

      {/* Barra superior del visor */}
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-4">
        <button
          onClick={onClose}
          className="flex items-center gap-2 rounded-lg border border-[hsl(var(--border))] px-3 py-1.5 font-mono text-xs text-muted-foreground transition-colors hover:border-[var(--cyber-accent)] hover:text-[var(--cyber-accent)]"
        >
          <ArrowLeft className="h-4 w-4" />
          Volver
        </button>

        <div
          className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg"
          style={{
            background: `${doc.color}18`,
            border: `1px solid ${doc.color}40`,
          }}
        >
          <Icon className="h-5 w-5" style={{ color: doc.color }} />
        </div>

        <div className="min-w-0 flex-1">
          <h2 className="font-mono text-sm font-bold text-foreground truncate">
            {doc.title}
          </h2>
          <p className="font-mono text-[11px] text-muted-foreground">
            {doc.subtitle}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <span
            className="rounded-full px-2.5 py-0.5 font-mono text-[10px] font-bold uppercase tracking-wider"
            style={{ background: `${doc.color}18`, color: doc.color }}
          >
            {doc.badge}
          </span>

          {toc.length > 0 && (
            <button
              onClick={() => setShowToc((v) => !v)}
              className={cn(
                "flex items-center gap-1.5 rounded-lg border px-3 py-1.5 font-mono text-xs transition-colors",
                showToc
                  ? "border-[var(--cyber-accent)] bg-[rgba(var(--cyber-accent-rgb),0.08)] text-[var(--cyber-accent)]"
                  : "border-[hsl(var(--border))] text-muted-foreground hover:border-[var(--cyber-accent)] hover:text-[var(--cyber-accent)]",
              )}
            >
              <List className="h-3.5 w-3.5" />
              Índice
            </button>
          )}
        </div>
      </div>

      <div className="flex gap-4">
        {/* TOC lateral (solo desktop) */}
        <AnimatePresence>
          {showToc && toc.length > 0 && (
            <motion.aside
              initial={{ opacity: 0, width: 0 }}
              animate={{ opacity: 1, width: 240 }}
              exit={{ opacity: 0, width: 0 }}
              transition={{ duration: 0.2 }}
              className="hidden shrink-0 overflow-hidden lg:block"
            >
              <div className="sticky top-20 max-h-[80vh] overflow-y-auto rounded-xl border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-3">
                <p className="mb-2 px-2 font-mono text-[10px] uppercase tracking-widest text-muted-foreground">
                  Índice
                </p>
                {toc.map((h, i) => (
                  <a
                    key={i}
                    href={`#${h.id}`}
                    className={cn(
                      "block truncate rounded px-2 py-1 font-mono text-xs text-muted-foreground transition-colors hover:text-[var(--cyber-accent)]",
                      h.level === 1 && "font-bold text-foreground",
                      h.level === 2 && "pl-3",
                      h.level === 3 && "pl-5 text-[11px]",
                    )}
                    onClick={() => {
                      const el = document.getElementById(h.id);
                      el?.scrollIntoView({
                        behavior: "smooth",
                        block: "start",
                      });
                    }}
                  >
                    {h.level > 1 && (
                      <span className="mr-1 text-[var(--cyber-accent)]">›</span>
                    )}
                    {h.text}
                  </a>
                ))}
              </div>
            </motion.aside>
          )}
        </AnimatePresence>

        {/* Contenido del documento */}
        <div className="min-w-0 flex-1">
          {loading && (
            <div className="flex flex-col items-center justify-center gap-3 rounded-xl border border-[hsl(var(--border))] bg-[hsl(var(--card))] py-24">
              <Loader2 className="h-8 w-8 animate-spin text-[var(--cyber-accent)]" />
              <p className="font-mono text-sm text-muted-foreground">
                Cargando documento…
              </p>
            </div>
          )}

          {error && (
            <div className="flex flex-col items-center justify-center gap-3 rounded-xl border border-red-500/30 bg-red-500/5 py-16">
              <AlertTriangle className="h-8 w-8 text-red-400" />
              <p className="font-mono text-sm text-red-400">{error}</p>
              <p className="font-mono text-xs text-muted-foreground">
                Asegúrate de que el archivo{" "}
                <code className="text-[var(--cyber-accent)]">
                  /public/docs/{doc.file}
                </code>{" "}
                existe en el proyecto.
              </p>
            </div>
          )}

          {!loading && !error && (
            <div className="rounded-xl border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-6 lg:p-8">
              <div
                dangerouslySetInnerHTML={{ __html: html }}
                className="max-w-none"
              />
            </div>
          )}
        </div>
      </div>
    </motion.div>
  );
}

// ─── Tarjeta de documento (lista) ────────────────────────────────────────────

function DocCard({
  doc,
  onOpen,
  variants,
}: {
  doc: (typeof PROJECT_DOCS)[0];
  onOpen: () => void;
  variants: import("framer-motion").Variants;
}) {
  const locale = useLocale();
  const Icon = doc.icon;

  const localizedFile =
    locale === "en"
      ? doc.file.replace(/\.md$/, ".en.md")
      : doc.file;

  const badgeText = locale === "en" ? doc.badgeEn : doc.badge;
  const titleText = locale === "en" ? doc.titleEn : doc.title;
  const subtitleText = locale === "en" ? doc.subtitleEn : doc.subtitle;
  const descriptionText =
    locale === "en" ? doc.descriptionEn : doc.description;
  const openText = locale === "en" ? "Read" : "Leer";

  return (
    <motion.div variants={variants}>
      <CyberCard
        glow
        className="group flex h-full cursor-pointer flex-col overflow-hidden transition-all duration-300 hover:border-[var(--cyber-accent)]/60"
        onClick={onOpen}
      >
        {/* Barra de color */}
        <div
          className="mb-4 h-1 w-full rounded-full opacity-80"
          style={{ background: doc.color }}
        />

        {/* Encabezado */}
        <div className="flex items-start gap-3">
          <div
            className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl transition-transform duration-200 group-hover:scale-110"
            style={{
              background: `${doc.color}18`,
              border: `1px solid ${doc.color}40`,
            }}
          >
            <Icon className="h-5 w-5" style={{ color: doc.color }} />
          </div>
          <div className="min-w-0 flex-1">
            <span
              className="rounded-full px-2 py-0.5 font-mono text-[10px] font-bold uppercase tracking-widest"
              style={{ background: `${doc.color}18`, color: doc.color }}
            >
              {badgeText}
            </span>
            <h3 className="mt-1 font-mono text-[0.92rem] font-bold leading-tight text-foreground">
              {titleText}
            </h3>
            <p className="mt-0.5 font-mono text-[11px] text-muted-foreground">
              {subtitleText}
            </p>
          </div>
        </div>

        {/* Descripción */}
        <p className="mt-3 flex-1 text-sm leading-relaxed text-muted-foreground">
          {descriptionText}
        </p>

        {/* Botón abrir */}
        <div className="mt-4 flex items-center justify-between border-t border-[hsl(var(--border))] pt-3">
          <span className="flex items-center gap-1.5 font-mono text-[11px] text-muted-foreground">
            <ScrollText className="h-3.5 w-3.5" />
            <code className="text-[var(--cyber-accent)]">
              /docs/{localizedFile}
            </code>
          </span>
          <span
            className="flex items-center gap-1 rounded-lg px-3 py-1.5 font-mono text-xs font-semibold transition-colors"
            style={{ background: `${doc.color}18`, color: doc.color }}
          >
            {openText}
            <ChevronRight className="h-3.5 w-3.5" />
          </span>
        </div>
      </CyberCard>
    </motion.div>
  );
}


// ─── Datos de herramientas / API / arquitectura (sin cambios) ────────────────


type ApiEndpoint = {
  method: "GET" | "POST";
  endpoint: string;
  description: string;
  body?: string;
  response?: string;
  params?: string;
};

function getApiEndpoints(t: TFunc): ApiEndpoint[] {
  return [
    {
      method: "GET",
      endpoint: "/api/health",
      description: t("docs.endpointHealthDesc"),
    },
    {
      method: "GET",
      endpoint: "/api/openapi.yaml",
      description: t("docs.endpointOpenApiDesc"),
    },
    {
      method: "POST",
      endpoint: "/api/scan",
      description: t("docs.endpointScanDesc"),
      body: '{ "target": "http://juice-shop:3000", "options": {} }',
    },
    {
      method: "GET",
      endpoint: "/api/scan/:scan_id/status",
      description: t("docs.endpointScanStatusDesc"),
    },
    {
      method: "GET",
      endpoint: "/api/scan/:scan_id/findings",
      description: t("docs.endpointFindingsDesc"),
    },
    {
      method: "GET",
      endpoint: "/api/scan/:scan_id/report",
      description: t("docs.endpointReportDesc"),
      params: "format=html|json|pdf|csv",
    },
    {
      method: "POST",
      endpoint: "/api/footprint",
      description: t("docs.endpointFootprintDesc"),
      body: '{ "target": "example.com", "options": {} }',
    },
    {
      method: "POST",
      endpoint: "/api/code-scan",
      description: t("docs.endpointCodeScanDesc"),
      body: '{ "repo_url": "https://github.com/organizacion/repositorio" }',
    },
    {
      method: "GET",
      endpoint: "/api/code-scan/:scan_id/status",
      description: t("docs.endpointCodeStatusDesc"),
    },
    {
      method: "POST",
      endpoint: "/api/osint/email-breach",
      description: t("docs.endpointEmailBreachDesc"),
      body: '{ "email": "usuario@example.com" }',
    },
    {
      method: "POST",
      endpoint: "/api/osint/username-search",
      description: t("docs.endpointUsernameDesc"),
      body: '{ "username": "usuario" }',
    },
    {
      method: "POST",
      endpoint: "/api/osint/username-deep",
      description: t("docs.endpointUsernameDeepDesc"),
      body: '{ "username": "usuario" }',
    },
    {
      method: "POST",
      endpoint: "/api/osint/domain-harvest",
      description: t("docs.endpointDomainHarvestDesc"),
      body: '{ "domain": "example.com" }',
    },
    {
      method: "GET",
      endpoint: "/api/osint/history",
      description: t("docs.endpointOsintHistoryDesc"),
    },
    {
      method: "GET",
      endpoint: "/api/history",
      description: t("docs.endpointHistoryDesc"),
    },
    {
      method: "GET",
      endpoint: "/api/schedules",
      description: t("docs.endpointSchedulesDesc"),
    },
    {
      method: "GET",
      endpoint: "/api/dashboard/stats",
      description: t("docs.endpointDashboardDesc"),
    },
    {
      method: "GET",
      endpoint: "/api/lab/status",
      description: t("docs.endpointLabStatusDesc"),
    },
  ];
}



function getArchSteps(t: TFunc) {
  return [
    {
      step: 1,
      name: t("docs.archLayer1"),
      desc: t("docs.archLayer1Desc"),
    },
    {
      step: 2,
      name: t("docs.archLayer2"),
      desc: t("docs.archLayer2Desc"),
    },
    {
      step: 3,
      name: t("docs.archLayer3"),
      desc: t("docs.archLayer3Desc"),
    },
    {
      step: 4,
      name: t("docs.archLayer4"),
      desc: t("docs.archLayer4Desc"),
    },
    {
      step: 5,
      name: t("docs.archLayer5"),
      desc: t("docs.archLayer5Desc"),
    },
    {
      step: 6,
      name: t("docs.archLayer6"),
      desc: t("docs.archLayer6Desc"),
    },
  ];
}


// ─── Página principal ─────────────────────────────────────────────────────────

export default function DocsPage() {
  const t = useTranslations();
  const tools = getToolDocs(t);
  const apiEndpoints = getApiEndpoints(t);
  const archSteps = getArchSteps(t);
  const prefersReduced = useReducedMotion() ?? false;
  const sv = (v: Parameters<typeof getVariants>[0]) =>
    getVariants(v, prefersReduced);

  const [search, setSearch] = useState("");
  const [activeDoc, setActiveDoc] = useState<(typeof PROJECT_DOCS)[0] | null>(
    null,
  );

  const filteredTools = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return tools;
    return tools.filter(
      (t) =>
        t.name.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q) ||
        t.features.some((f) => f.toLowerCase().includes(q)),
    );
  }, [tools, search]);

  // Cerrar visor al presionar ESC
  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.key === "Escape") setActiveDoc(null);
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, []);

  return (
    <div className="flex min-h-screen flex-col bg-background">
      <Header />

      <main className="flex-1 py-8">
        <div className="container mx-auto space-y-8 px-4">
          <motion.div
            variants={sv(slideInUp)}
            initial="hidden"
            animate="visible"
          >
            <h1 className="flex items-center gap-2 text-2xl font-bold tracking-tight">
              <BookOpen className="h-6 w-6 text-[var(--cyber-accent)]" />
              {t("docs.pageTitle")}
            </h1>
            <p className="mt-1 font-mono text-sm text-muted-foreground">
              {t("docs.pageSubtitle")}
            </p>
          </motion.div>

          <Tabs defaultValue="tools" className="space-y-6">
            <TabsList className="h-auto flex-wrap gap-2 bg-transparent p-0">
              {[
                { value: "tools", icon: Code2, label: t("docs.tabTools") },
                { value: "api", icon: FileText, label: t("docs.tabApi") },
                {
                  value: "architecture",
                  icon: Layers,
                  label: t("docs.tabArchitecture"),
                },
                {
                  value: "project",
                  icon: ScrollText,
                  label: "Documentación",
                },
              ].map((tab) => (
                <TabsTrigger
                  key={tab.value}
                  value={tab.value}
                  className="flex items-center gap-2 rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--card))] px-4 py-2 font-mono text-sm data-[state=active]:border-[var(--cyber-accent)] data-[state=active]:bg-[rgba(var(--cyber-accent-rgb),0.08)] data-[state=active]:text-[var(--cyber-accent)] data-[state=active]:shadow-cyber-sm"
                >
                  <tab.icon className="h-4 w-4" />
                  {tab.label}
                </TabsTrigger>
              ))}
            </TabsList>

            {/* ── TAB: Herramientas ─────────────────────────────────────── */}
            <TabsContent value="tools" className="space-y-6">
              <div className="grid grid-cols-1 gap-6 lg:grid-cols-[220px_1fr]">
                <motion.aside
                  variants={sv(fadeIn)}
                  initial="hidden"
                  animate="visible"
                  className="hidden lg:block"
                >
                  <div className="sticky top-20 space-y-1 rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-3">
                    <p className="mb-2 px-2 font-mono text-[10px] uppercase tracking-widest text-muted-foreground">
                      Índice
                    </p>
                    {tools.map((tool) => (
                      <a
                        key={tool.id}
                        href={`#${tool.id}`}
                        className="flex items-center gap-2 rounded-md px-2 py-1.5 font-mono text-xs text-muted-foreground transition-colors hover:bg-[rgba(var(--cyber-accent-rgb),0.08)] hover:text-[var(--cyber-accent)]"
                      >
                        <tool.icon className="h-3.5 w-3.5 shrink-0" />
                        <span className="truncate">{tool.name}</span>
                      </a>
                    ))}
                  </div>
                </motion.aside>

                <div className="space-y-6">
                  <motion.div
                    variants={sv(fadeIn)}
                    initial="hidden"
                    animate="visible"
                    className="relative"
                  >
                    <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                    <Input
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                      placeholder={t("docs.searchPlaceholder")}
                      className="border-[hsl(var(--border))] bg-[hsl(var(--card))] pl-9 pr-9 font-mono text-sm"
                    />
                    {search && (
                      <button
                        onClick={() => setSearch("")}
                        className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                      >
                        <X className="h-4 w-4" />
                      </button>
                    )}
                    {search && (
                      <p className="mt-2 font-mono text-xs text-muted-foreground">
                        {filteredTools.length} de {tools.length} herramientas
                      </p>
                    )}
                  </motion.div>

                  {filteredTools.length === 0 ? (
                    <div className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--card))] py-12 text-center">
                      <Search className="mx-auto mb-3 h-8 w-8 text-muted-foreground/40" />
                      <p className="text-sm text-muted-foreground">
                        {t("docs.searchNoResults", { query: search })}
                      </p>
                    </div>
                  ) : (
                    <motion.div
                      className="space-y-6"
                      variants={sv(staggerContainer)}
                      initial="hidden"
                      animate="visible"
                    >
                      {filteredTools.map((tool) => (
                        <motion.div key={tool.id} variants={sv(staggerItem)}>
                          <CyberCard glow id={tool.id} className="scroll-mt-20">
                            <div className="flex flex-wrap items-start justify-between gap-3">
                              <div className="flex items-center gap-3">
                                <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-[rgba(var(--cyber-accent-rgb),0.10)]">
                                  <tool.icon className="h-5 w-5 text-[var(--cyber-accent)]" />
                                </div>
                                <div>
                                  <p className="font-mono text-base font-bold text-foreground">
                                    {tool.name}
                                  </p>
                                  <p className="text-sm text-muted-foreground">
                                    {tool.description}
                                  </p>
                                </div>
                              </div>
                              <CyberButton variant="ghost" size="sm" asChild>
                                <a
                                  href={tool.documentation}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                >
                                  <ExternalLink className="h-4 w-4" />
                                </a>
                              </CyberButton>
                            </div>
                            <div className="mt-4 space-y-4">
                              <div>
                                <h4 className="mb-2 font-mono text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                                  {t("docs.featuresLabel")}
                                </h4>
                                <ul className="space-y-1">
                                  {tool.features.map((f, i) => (
                                    <li
                                      key={i}
                                      className="flex items-center gap-2 text-sm text-muted-foreground"
                                    >
                                      <ChevronRight className="h-3 w-3 shrink-0 text-[var(--cyber-accent)]" />
                                      {f}
                                    </li>
                                  ))}
                                </ul>
                              </div>
                              <div>
                                <h4 className="mb-2 font-mono text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                                  {t("docs.usageLabel")}
                                </h4>
                                <pre className="overflow-x-auto rounded-lg bg-[hsl(var(--muted))]/40 p-4 font-mono text-sm text-foreground">
                                  {tool.usage}
                                </pre>
                              </div>
                            </div>
                          </CyberCard>
                        </motion.div>
                      ))}
                    </motion.div>
                  )}
                </div>
              </div>
            </TabsContent>

            {/* ── TAB: API ─────────────────────────────────────────────── */}
            <TabsContent value="api" className="space-y-6">
              <motion.div
                variants={sv(fadeIn)}
                initial="hidden"
                animate="visible"
              >
                <CyberPanel
                  title={t("docs.apiTitle")}
                  subtitle={t("docs.apiSubtitle")}
                >
                  <div className="space-y-4">
                    {apiEndpoints.map((ep, i) => (
                      <div
                        key={i}
                        className="rounded-lg border border-[hsl(var(--border))] p-4"
                      >
                        <div className="flex items-center gap-2">
                          <span
                            className={cn(
                              "rounded px-2 py-0.5 font-mono text-[10px] font-bold uppercase tracking-wide",
                              ep.method === "POST"
                                ? "bg-[rgba(var(--cyber-accent-rgb),0.15)] text-[var(--cyber-accent)]"
                                : "bg-[hsl(var(--muted))]/60 text-muted-foreground",
                            )}
                          >
                            {ep.method}
                          </span>
                          <code className="font-mono text-sm text-foreground">
                            {ep.endpoint}
                          </code>
                        </div>
                        <p className="mt-2 text-sm text-muted-foreground">
                          {ep.description}
                        </p>
                        {ep.body && (
                          <pre className="mt-2 overflow-x-auto rounded bg-[hsl(var(--muted))]/40 p-2 font-mono text-xs text-muted-foreground">
                            {t("docs.bodyLabel")}: {ep.body}
                          </pre>
                        )}
                        {ep.response && (
                          <pre className="mt-2 overflow-x-auto rounded bg-[hsl(var(--muted))]/40 p-2 font-mono text-xs text-muted-foreground">
                            {t("docs.responseLabel")}: {ep.response}
                          </pre>
                        )}
                        {ep.params && (
                          <pre className="mt-2 overflow-x-auto rounded bg-[hsl(var(--muted))]/40 p-2 font-mono text-xs text-muted-foreground">
                            {t("docs.paramsLabel")}: {ep.params}
                          </pre>
                        )}
                      </div>
                    ))}
                  </div>
                </CyberPanel>
              </motion.div>
              <motion.div
                variants={sv(fadeIn)}
                initial="hidden"
                animate="visible"
              >
                <CyberPanel
                  title={t("docs.exampleTitle")}
                  subtitle={t("docs.exampleSubtitle")}
                >
                  <pre className="overflow-x-auto rounded-lg bg-[hsl(var(--muted))]/40 p-4 font-mono text-sm text-foreground">
                    {`const response = await fetch('/api/scan', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    target: 'https://example.com',
    options: { tools: { wappalyzer: true, nmap: true, zap: true, nuclei: true } }
  })
});
const { jobId } = await response.json();

// Polling cada 2 segundos
const poll = async () => {
  const res = await fetch(\`/api/scan/\${jobId}/status\`);
  return res.json();
};`}
                  </pre>
                </CyberPanel>
              </motion.div>
            </TabsContent>

            {/* ── TAB: Arquitectura ────────────────────────────────────── */}
            <TabsContent value="architecture" className="space-y-6">
              <motion.div
                variants={sv(fadeIn)}
                initial="hidden"
                animate="visible"
              >
                <CyberPanel
                  title={t("docs.archTitle")}
                  subtitle={t("docs.archSubtitle")}
                >
                  <div className="space-y-4">
                    <div className="flex flex-wrap items-center justify-center gap-2">
                      {archSteps.map((item, index, arr) => (
                        <div
                          key={item.step}
                          className="flex items-center gap-2"
                        >
                          <div className="flex flex-col items-center rounded-lg border border-[hsl(var(--border))] p-4 text-center">
                            <div className="flex h-8 w-8 items-center justify-center rounded-full bg-[rgba(var(--cyber-accent-rgb),0.15)] font-mono text-sm font-bold text-[var(--cyber-accent)]">
                              {item.step}
                            </div>
                            <span className="mt-2 font-mono text-sm font-medium text-foreground">
                              {item.name}
                            </span>
                            <span className="text-xs text-muted-foreground">
                              {item.desc}
                            </span>
                          </div>
                          {index < arr.length - 1 && (
                            <ChevronRight className="hidden h-5 w-5 text-muted-foreground lg:block" />
                          )}
                        </div>
                      ))}
                    </div>
                    <div className="rounded-lg border border-[hsl(var(--border))] p-4">
                      <h4 className="mb-3 font-mono text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                        {t("docs.stackTitle")}
                      </h4>
                      <div className="grid gap-4 sm:grid-cols-2">
                        <div>
                          <span className="font-mono text-sm font-medium text-foreground">
                            {t("docs.stackFrontend")}
                          </span>
                          <ul className="mt-1 space-y-1 text-sm text-muted-foreground">
                            <li>Next.js 16 + TypeScript 5.4</li>
                            <li>Tailwind CSS + shadcn/ui</li>
                            <li>React 19 + TanStack Query</li>
                          </ul>
                        </div>
                        <div>
                          <span className="font-mono text-sm font-medium text-foreground">
                            {t("docs.stackBackend")}
                          </span>
                          <ul className="mt-1 space-y-1 text-sm text-muted-foreground">
                            <li>Python 3.11 + Flask + Gunicorn</li>
                            <li>Redis 7 para resultados</li>
                            <li>12 servicios Docker configurados en Compose</li>
                          </ul>
                        </div>
                      </div>
                    </div>
                  </div>
                </CyberPanel>
              </motion.div>
              <motion.div
                variants={sv(fadeIn)}
                initial="hidden"
                animate="visible"
              >
                <CyberPanel title={t("docs.fileStructureTitle")}>
                  <pre className="overflow-x-auto rounded-lg bg-[hsl(var(--muted))]/40 p-4 font-mono text-sm text-foreground">
                    
{`pentawark/
│
├── .vscode/                          # Configuración de desarrollo
│
├── app/                              # Frontend Next.js 16 / React 19
│   ├── api/
│   │   └── docs/
│   │       └── [slug]/
│   │           └── route.ts          # API documental
│   │
│   ├── code-scan/                    # Seguridad de código
│   ├── dashboard/                    # Panel principal
│   ├── docs/                         # Visor de documentación
│   ├── footprint/                    # Huella Digital
│   ├── history/
│   │   ├── compare/                  # Comparación de análisis
│   │   ├── timeline/                 # Línea de tiempo
│   │   └── page.tsx
│   ├── lab/                          # Laboratorios de seguridad
│   ├── osint/                        # Inteligencia de fuentes abiertas
│   ├── scanner/                      # Pentesting
│   ├── schedules/                    # Análisis programados
│   ├── settings/
│   │   ├── notifications/            # Notificaciones
│   │   └── page.tsx
│   ├── api/                          # Rutas API adicionales
│   ├── globals.css
│   ├── layout.tsx
│   ├── not-found.tsx
│   └── page.tsx
│
├── components/                       # Componentes React reutilizables
│   ├── code-scan/                    # Componentes de seguridad de código
│   ├── cyber/                        # Componentes visuales de ciberseguridad
│   ├── footprint/                    # Componentes de Huella Digital
│   ├── results/
│   │   └── intel/                    # Paneles de inteligencia
│   ├── ui/                           # Componentes de interfaz
│   ├── header.tsx
│   ├── language-switcher.tsx
│   ├── page-transition.tsx
│   ├── report-download-modal.tsx
│   ├── results-dashboard.tsx
│   ├── scan-form.tsx
│   └── scan-progress.tsx
│
├── i18n/                             # Internacionalización
│   ├── request.ts
│   └── routing.ts
│
├── lib/                              # Lógica compartida del frontend
│   ├── api-client.ts
│   ├── crypto-format.ts
│   ├── footprint-context.tsx
│   ├── home-mock-data.ts
│   ├── motion.ts
│   ├── nav-config.tsx
│   ├── nav-i18n.ts
│   ├── scan-context.tsx
│   ├── scan-extractors.ts
│   ├── skills.ts                     # Catálogo de Skills
│   ├── tool-docs.ts                  # Documentación de herramientas
│   ├── utils.ts
│   └── validators.ts
│
├── logs/                             # Registros de validación
│
├── messages/                         # Traducciones
│   ├── en.json
│   └── es.json
│
├── public/                           # Recursos estáticos
│   └── docs/                         # Documentación oficial
│       ├── DOCUMENTACION_TECNICA_COMPLETA.md
│       ├── GUIA_DESPLIEGUE_PentaWark.md
│       ├── ETICA_Y_LEGALIDAD.md
│       ├── api.md
│       └── adding-a-skill.md
│
├── scripts/                          # Scripts auxiliares
│   └── check-skills.mjs
│
├── server/                           # Backend Python / Flask
│   │
│   ├── modules/                      # Módulos funcionales independientes
│   │   │
│   │   ├── pentesting/               # Pruebas de penetración
│   │   │   ├── ffuf.py
│   │   │   ├── gobuster.py
│   │   │   ├── graphql_cop_scanner.py
│   │   │   ├── injection_scanner.py
│   │   │   ├── interactsh_client.py
│   │   │   ├── jwt_tool_scanner.py
│   │   │   ├── metasploit.py
│   │   │   ├── nmap_scanner.py
│   │   │   ├── nuclei.py
│   │   │   ├── orchestrator.py
│   │   │   ├── patator.py
│   │   │   ├── searchsploit.py
│   │   │   ├── sqlmap.py
│   │   │   ├── testssl_scanner.py
│   │   │   ├── wappalyzer.py
│   │   │   └── zap_scanner.py
│   │   │
│   │   ├── huella_digital/           # Análisis de exposición digital
│   │   │   ├── abuseipdb.py
│   │   │   ├── crtsh.py
│   │   │   ├── dnstwist.py
│   │   │   ├── intel_common.py
│   │   │   ├── orchestrator.py
│   │   │   ├── safebrowsing.py
│   │   │   ├── shodan.py
│   │   │   ├── testssl.py
│   │   │   └── virustotal.py
│   │   │
│   │   ├── osint/                    # Inteligencia de fuentes abiertas
│   │   │   ├── breach_checker.py
│   │   │   ├── sherlock_runner.py
│   │   │   ├── theharvester_runner.py
│   │   │   └── username_search.py
│   │   │
│   │   ├── code_security/            # Análisis de seguridad del código
│   │   │   ├── crypto_inspector/
│   │   │   ├── backdoor_scanner.py
│   │   │   ├── dependency_check.py
│   │   │   ├── dependency_scanner.py
│   │   │   ├── gitleaks_scanner.py
│   │   │   ├── orchestrator.py
│   │   │   ├── secret_utils.py
│   │   │   ├── secrets_scanner.py
│   │   │   ├── semgrep_scanner.py
│   │   │   ├── source_fetcher.py
│   │   │   ├── trivy_scanner.py
│   │   │   └── trufflehog_scanner.py
│   │   │
│   │   └── common/                   # Funcionalidades compartidas
│   │       └── circuit_breaker.py
│   │
│   ├── locales/                      # Traducciones del backend
│   │   ├── en.json
│   │   └── es.json
│   │
│   ├── scripts/                      # Scripts del backend
│   ├── tests/                        # Pruebas automatizadas
│   ├── utils/                        # Utilidades y reportes
│   │   ├── i18n_backend.py
│   │   ├── reporter.py
│   │   └── scoring.py
│   │
│   ├── wordlists/                    # Listas para laboratorios
│   │   ├── dvwa_wordlist.txt
│   │   └── webgoat_wordlist.txt
│   │
│   ├── app.py                        # Punto de entrada Flask
│   ├── celery_app.py                 # Configuración Celery
│   ├── comparison.py                 # Comparación de resultados
│   ├── findings.py                   # Gestión de hallazgos
│   ├── job_executor.py               # Ejecución de trabajos
│   ├── notifications.py              # Notificaciones
│   ├── openapi.yaml                  # Especificación API
│   ├── osint_cache.py                # Caché OSINT
│   ├── remediation.py                # Remediación
│   ├── remediation_store.py          # Almacenamiento de remediaciones
│   ├── scheduler.py                  # Programación de tareas
│   ├── skill_execution_registry.py   # Registro de ejecución
│   ├── skill_executor.py             # Ejecutor de Skills
│   ├── tasks.py                      # Tareas asíncronas
│   ├── requirements.txt              # Dependencias Python
│   └── Dockerfile                    # Imagen del backend
│
├── .dockerignore
├── .env.example                      # Variables de entorno de ejemplo
├── .gitignore
├── AUDIT.md                          # Auditoría general
├── AUDIT_PENTESTING.md               # Auditoría de Pentesting
├── components.json                   # Configuración de componentes
├── docker-compose.yml                # Orquestación de servicios
├── Dockerfile.frontend               # Imagen del frontend
├── global.d.ts                       # Tipos globales
├── next-env.d.ts                     # Tipos Next.js
├── next.config.mjs                   # Configuración Next.js
├── package.json                      # Dependencias Node.js
├── package-lock.json
├── pnpm-lock.yaml
├── postcss.config.js
├── proxy.ts
├── requirements.txt
├── start.sh                          # Inicio del proyecto
├── tailwind.config.ts
├── tsconfig.json                     # Configuración TypeScript
├── verify.sh                         # Verificación
└── verify_Pentawark.sh               # Verificación PentaWark`}
                  </pre>
                </CyberPanel>
              </motion.div>
            </TabsContent>

            {/* ── TAB: Documentación oficial de PentaWark ─────────────── */}
            <TabsContent value="project" className="space-y-6">
              <AnimatePresence mode="wait">
                {activeDoc ? (
                  /* Visor de documento abierto */
                  <MarkdownViewer
                    key={activeDoc.id}
                    doc={activeDoc}
                    onClose={() => setActiveDoc(null)}
                  />
                ) : (
                  /* Lista de documentos */
                  <motion.div
                    key="list"
                    initial={{ opacity: 0 }}
                    animate={{ opacity: 1 }}
                    exit={{ opacity: 0 }}
                    className="space-y-6"
                  >
                    
                    {/* Banner de documentación oficial */}
                    <div className="relative overflow-hidden rounded-xl border border-[var(--cyber-accent)]/30 bg-[rgba(var(--cyber-accent-rgb),0.05)] p-6">
                      <div
                        className="pointer-events-none absolute -right-16 -top-16 h-48 w-48 rounded-full opacity-10"
                        style={{
                          background: "radial-gradient(circle, #00e5a0, transparent)",
                        }}
                      />

                      <div className="relative flex flex-wrap items-center gap-4">
                        <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded-xl bg-[rgba(var(--cyber-accent-rgb),0.15)]">
                          <BookOpen className="h-7 w-7 text-[var(--cyber-accent)]" />
                        </div>

                        <div className="min-w-0 flex-1">
                          <h2 className="font-mono text-lg font-bold text-foreground">
                            Documentación oficial de PentaWark
                          </h2>
                          <p className="mt-1 text-sm text-muted-foreground">
                            Arquitectura técnica · Despliegue · API REST ·
                            Ética y legalidad · Desarrollo de Skills
                          </p>
                        </div>

                        <div className="flex flex-wrap gap-2">
                          <CyberBadge
                            type="info"
                            label="5 documentos oficiales"
                            size="sm"
                          />
                          <CyberBadge
                            type="low"
                            label="Markdown"
                            size="sm"
                          />
                        </div>
                      </div>
                    </div>


                    {/* Nota sobre los archivos */}
                    <div className="flex items-start gap-3 rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-4">
                      <ScrollText className="mt-0.5 h-5 w-5 shrink-0 text-[var(--cyber-accent)]" />
                      <div>
                        <p className="font-mono text-sm font-medium text-foreground">
                          Documentos disponibles en el repositorio
                        </p>
                        <p className="mt-1 text-sm text-muted-foreground">
                          Haz clic en cualquier tarjeta para leer el documento
                          completo aquí mismo. Los archivos Markdown se sirven
                          desde{" "}
                          <code className="rounded bg-[hsl(var(--muted))]/60 px-1.5 py-0.5 font-mono text-xs text-[var(--cyber-accent)]">
                            /public/docs/
                          </code>
                        </p>
                      </div>
                    </div>

                    {/* Tarjetas de documentos */}
                    <motion.div
                      className="grid grid-cols-1 gap-6 lg:grid-cols-2"
                      variants={sv(staggerContainer)}
                      initial="hidden"
                      animate="visible"
                    >
                      {PROJECT_DOCS.map((doc) => (
                        <DocCard
                          key={doc.id}
                          doc={doc}
                          onOpen={() => setActiveDoc(doc)}
                          variants={sv(staggerItem)}
                        />
                      ))}
                    </motion.div>
                  </motion.div>
                )}
              </AnimatePresence>
            </TabsContent>
          </Tabs>

          <motion.div
            className="flex items-center justify-center gap-4 py-8"
            variants={sv(fadeIn)}
            initial="hidden"
            animate="visible"
          >
            <CyberButton
              variant="primary"
              asChild
              icon={<Shield className="h-4 w-4" />}
            >
              <Link href="/scanner">{t("docs.goToScanner")}</Link>
            </CyberButton>
            <CyberButton variant="outline" asChild>
              <Link href="/lab">{t("docs.configureLab")}</Link>
            </CyberButton>
          </motion.div>
        </div>
      </main>
    </div>
  );
}
