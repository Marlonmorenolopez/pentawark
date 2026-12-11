#!/usr/bin/env python3
"""Moderniza el parser JSONL de Nuclei en PentaWark y valida los cambios.

Uso desde PowerShell 7.7.1, con el directorio actual en la raíz del repo:
    py -3 .\fase1_corregir_parser_nuclei.py

El script:
- exige la rama fase1/nuclei-3.11.1;
- crea copias de seguridad fuera del repositorio;
- modifica únicamente nuclei.py y test_nuclei_scanner.py;
- compila ambos archivos y ejecuta las pruebas dentro del contenedor API;
- si las validaciones fallan, restaura automáticamente ambos archivos;
- si sigue disponible el JSONL temporal del escaneo anterior, comprueba que
  el parser conserve las 12 coincidencias de Juice Shop.

No modifica Dockerfile, docker-compose.yml, volúmenes ni el frontend.
"""
from __future__ import annotations

import argparse
import datetime as dt
import shutil
import subprocess
import sys
from pathlib import Path

EXPECTED_BRANCH = "fase1/nuclei-3.11.1"
API_SERVICE = "api"
NUCLEI_REL = Path("server/modules/pentesting/nuclei.py")
TEST_REL = Path("server/tests/test_nuclei_scanner.py")
JSONL_IN_CONTAINER = "/tmp/nuclei_phase1_uabhs108.jsonl"

NEW_PARSER = '''    def _parse_jsonl(self, text: str) -> List[Dict[str, Any]]:
        """
        Parsea resultados JSONL de Nuclei conservando cada matcher
        y su evidencia. Solo elimina coincidencias realmente idénticas.
        """
        findings = []
        seen: set = set()

        for line in text.splitlines():
            line = line.strip()
            if not line or not line.startswith('{'):
                continue

            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue

            template_id = data.get('template-id') or data.get('templateID', '')
            if not template_id:
                continue

            info = data.get('info', {})
            matched = data.get('matched-at') or data.get('matched', '')
            matcher_name = str(data.get('matcher-name') or '')

            extracted_raw = data.get('extracted-results') or []
            if isinstance(extracted_raw, list):
                extracted_results = [
                    value for value in extracted_raw
                    if value is not None
                ]
            else:
                extracted_results = [extracted_raw]

            # Diferencia matchers y evidencias distintas de una misma plantilla/URL.
            evidence_key = json.dumps(
                extracted_results,
                sort_keys=True,
                ensure_ascii=False,
            )
            key = (template_id, matched, matcher_name, evidence_key)

            if key in seen:
                continue
            seen.add(key)

            tags_raw = info.get('tags', [])
            if isinstance(tags_raw, str):
                tags_raw = [t.strip() for t in tags_raw.split(',')]

            refs = info.get('reference', [])
            if isinstance(refs, str):
                refs = [refs]
            refs = [r for r in refs if r][:3]

            findings.append({
                'template_id': template_id,
                'name': info.get('name', template_id),
                'description': info.get(
                    'description', f'Detectado: {template_id}'
                ),
                'severity': info.get('severity', 'info').lower(),
                'url': matched,
                'tags': tags_raw[:8],
                'references': refs,
                'tool': 'nuclei',
                'simulated': False,
                'matcher_name': matcher_name,
                'extracted_results': extracted_results,
                'curl_command': data.get('curl-command', ''),
                'request': (data.get('request', '') or '')[:300],
                'response': (data.get('response', '') or '')[:300],
            })

        findings.sort(
            key=lambda f: _SEVERITY_ORDER.get(f['severity'], 5)
        )
        return findings

'''

NEW_TEST_CLASS = '''

class TestParseJsonlMatcherDeduplication(unittest.TestCase):
    """Comprueba que Nuclei conserve matchers y evidencias distintas."""

    def setUp(self):
        self.scanner = _scanner()

    def _record(self, matcher_name=None, extracted_results=None):
        data = {
            'template-id': 'http-missing-security-headers',
            'info': {
                'name': 'Missing Security Headers',
                'severity': 'info',
                'tags': ['misconfig'],
            },
            'matched-at': 'http://juice-shop:3000',
        }
        if matcher_name is not None:
            data['matcher-name'] = matcher_name
        if extracted_results is not None:
            data['extracted-results'] = extracted_results
        return json.dumps(data)

    def test_eight_different_matchers_are_preserved(self):
        matchers = [
            'content-security-policy',
            'permissions-policy',
            'x-permitted-cross-domain-policies',
            'referrer-policy',
            'cross-origin-embedder-policy',
            'cross-origin-opener-policy',
            'cross-origin-resource-policy',
            'strict-transport-security',
        ]
        raw = '\\n'.join(self._record(m) for m in matchers)
        findings = self.scanner._parse_jsonl(raw)

        self.assertEqual(len(findings), 8)
        self.assertEqual(
            {f['matcher_name'] for f in findings},
            set(matchers),
        )
        self.assertTrue(all(
            f['template_id'] == 'http-missing-security-headers'
            for f in findings
        ))

    def test_exact_duplicate_is_removed(self):
        record = self._record(
            'content-security-policy', ['Content-Security-Policy']
        )
        findings = self.scanner._parse_jsonl(record + '\\n' + record)
        self.assertEqual(len(findings), 1)

    def test_different_extracted_results_are_preserved(self):
        first = self._record(
            'header-check', ['Content-Security-Policy']
        )
        second = self._record(
            'header-check', ['Strict-Transport-Security']
        )
        findings = self.scanner._parse_jsonl(first + '\\n' + second)

        self.assertEqual(len(findings), 2)
        self.assertEqual(
            {tuple(f['extracted_results']) for f in findings},
            {
                ('Content-Security-Policy',),
                ('Strict-Transport-Security',),
            },
        )

    def test_legacy_jsonl_without_matcher_remains_compatible(self):
        findings = self.scanner._parse_jsonl(self._record())
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]['matcher_name'], '')
        self.assertEqual(findings[0]['extracted_results'], [])
'''


def find_repo_root() -> Path:
    candidates = [Path.cwd(), Path(__file__).resolve().parent]
    for candidate in list(candidates):
        candidates.extend(candidate.parents)
    seen = set()
    for candidate in candidates:
        candidate = candidate.resolve()
        if candidate in seen:
            continue
        seen.add(candidate)
        if (candidate / NUCLEI_REL).is_file() and (candidate / TEST_REL).is_file():
            return candidate
    raise RuntimeError(
        "No encuentro la raíz de PentaWark. Ejecuta el script desde "
        "C:\\proyectos\\pentawark o coloca el script allí."
    )


def run_command(command: list[str], cwd: Path, description: str) -> subprocess.CompletedProcess:
    print(f"\n=== {description} ===", flush=True)
    result = subprocess.run(command, cwd=str(cwd), text=True, capture_output=True)
    if result.stdout:
        print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
    if result.stderr:
        print(result.stderr, end="" if result.stderr.endswith("\n") else "\n", file=sys.stderr)
    if result.returncode != 0:
        raise RuntimeError(f"Falló: {description} (código {result.returncode})")
    return result


def build_updated_sources(nuclei_text: str, tests_text: str) -> tuple[str, str]:
    parser_start = nuclei_text.find("    def _parse_jsonl(")
    parser_end_marker = "    # ── Simulación fallback"
    parser_end = nuclei_text.find(parser_end_marker, parser_start)
    if parser_start < 0 or parser_end < 0:
        raise RuntimeError("No pude localizar de forma segura el método _parse_jsonl.")

    old_parser = nuclei_text[parser_start:parser_end]
    if "'matcher_name': matcher_name" in old_parser and "evidence_key" in old_parser:
        raise RuntimeError("El parser ya parece contener la corrección; no haré cambios duplicados.")

    updated_nuclei = nuclei_text[:parser_start] + NEW_PARSER + nuclei_text[parser_end:]

    if "import json" not in updated_nuclei.splitlines():
        raise RuntimeError("nuclei.py no contiene 'import json'; se aborta para evitar un parser incompleto.")

    updated_tests = tests_text
    if "class TestParseJsonlMatcherDeduplication" in updated_tests:
        raise RuntimeError("Las pruebas nuevas ya existen; no las duplicaré.")

    import_block = "import subprocess\nimport sys\nimport unittest"
    if "import json" not in updated_tests.splitlines():
        if import_block not in updated_tests:
            raise RuntimeError("No pude localizar el bloque de imports de test_nuclei_scanner.py.")
        updated_tests = updated_tests.replace(
            import_block,
            "import json\nimport subprocess\nimport sys\nimport unittest",
            1,
        )

    old_version = "s._nuclei_ver = '3.2.4'"
    if updated_tests.count(old_version) != 1:
        raise RuntimeError("No encontré exactamente una asignación de prueba _nuclei_ver = '3.2.4'.")
    updated_tests = updated_tests.replace(old_version, "s._nuclei_ver = '3.11.1'", 1)

    main_guard = "if __name__ == '__main__':"
    if updated_tests.count(main_guard) != 1:
        raise RuntimeError("No encontré de forma inequívoca el bloque principal de unittest.")
    updated_tests = updated_tests.replace(main_guard, NEW_TEST_CLASS + "\n\n" + main_guard, 1)

    return updated_nuclei, updated_tests


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-docker-tests", action="store_true", help="No ejecutar py_compile/unittest en el contenedor API.")
    args = parser.parse_args()

    root = find_repo_root()
    nuclei_path = root / NUCLEI_REL
    tests_path = root / TEST_REL

    print(f"Raíz del proyecto: {root}")
    branch = run_command(["git", "branch", "--show-current"], root, "Verificar rama Git").stdout.strip()
    if branch != EXPECTED_BRANCH:
        raise RuntimeError(
            f"Estás en la rama '{branch}', no en '{EXPECTED_BRANCH}'. "
            "No se modificó ningún archivo. Cambia a la rama de Fase 1 y vuelve a ejecutar."
        )
    print(f"Rama confirmada: {branch}")

    if not args.skip_docker_tests:
        run_command(
            ["docker", "compose", "exec", "-T", API_SERVICE, "python3", "-c", "print('API disponible')"],
            root,
            "Comprobar contenedor API",
        )

    nuclei_original = nuclei_path.read_text(encoding="utf-8")
    tests_original = tests_path.read_text(encoding="utf-8")
    nuclei_updated, tests_updated = build_updated_sources(nuclei_original, tests_original)

    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_dir = Path.home() / "pentawark-backups" / f"fase1-parser-{stamp}"
    backup_dir.mkdir(parents=True, exist_ok=False)
    shutil.copy2(nuclei_path, backup_dir / "nuclei.py")
    shutil.copy2(tests_path, backup_dir / "test_nuclei_scanner.py")
    print(f"\nRespaldo de código creado en: {backup_dir}")

    try:
        nuclei_path.write_text(nuclei_updated, encoding="utf-8", newline="\n")
        tests_path.write_text(tests_updated, encoding="utf-8", newline="\n")
        print("\nArchivos modificados:")
        print(f" - {NUCLEI_REL}")
        print(f" - {TEST_REL}")

        if not args.skip_docker_tests:
            run_command(
                ["docker", "compose", "exec", "-T", API_SERVICE, "python3", "-m", "py_compile",
                 "/app/modules/pentesting/nuclei.py", "/app/tests/test_nuclei_scanner.py"],
                root,
                "Compilar sintácticamente los dos archivos dentro del contenedor",
            )
            run_command(
                ["docker", "compose", "exec", "-T", API_SERVICE, "python3", "-m", "unittest",
                 "tests.test_nuclei_scanner", "-v"],
                root,
                "Ejecutar pruebas unitarias de Nuclei",
            )

            integration_code = (
                "from pathlib import Path; "
                "from modules.pentesting.nuclei import NucleiScanner; "
                f"p=Path('{JSONL_IN_CONTAINER}'); "
                "print('JSONL temporal no disponible; se omite la comprobación de 12 coincidencias') if not p.exists() else None; "
                "s=NucleiScanner.__new__(NucleiScanner); "
                "raw=p.read_text(errors='replace') if p.exists() else ''; "
                "items=s._parse_jsonl(raw) if raw else []; "
                "print(f'Coincidencias JSONL: {len([x for x in raw.splitlines() if x.strip()])}; hallazgos parseados: {len(items)}') if raw else None; "
                "assert not raw or len(items)==12, f'Se esperaban 12 hallazgos y se obtuvieron {len(items)}'"
            )
            run_command(
                ["docker", "compose", "exec", "-T", API_SERVICE, "python3", "-c", integration_code],
                root,
                "Comprobar conservación de las 12 coincidencias del escaneo previo (si el JSONL existe)",
            )

    except Exception:
        print("\nVALIDACIÓN FALLIDA: restaurando automáticamente los archivos originales.", file=sys.stderr)
        shutil.copy2(backup_dir / "nuclei.py", nuclei_path)
        shutil.copy2(backup_dir / "test_nuclei_scanner.py", tests_path)
        print("Restauración completada.", file=sys.stderr)
        raise

    print("\nPROCESO COMPLETADO.")
    print("Próximo paso: verificar el diff y después actualizar el panel visual por separado.")
    print("No se modificaron Dockerfile, docker-compose.yml, volúmenes ni frontend.")
    print(f"Respaldo: {backup_dir}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
