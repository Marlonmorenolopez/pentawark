from pathlib import Path

p = Path("server/modules/pentesting/orchestrator.py")
text = p.read_text(encoding="utf-8")

old = """_SKIP_EXPLOIT_TERMS = {
    'country', 'ip', 'title', 'html5', 'script', 'httponly', 'cookies',
    'redirectlocation', 'x-powered-by', 'x-frame-options', 'httpserver',
    'passwordfield', 'emailfield', 'uncommonheaders', 'html-meta-author',
    'meta-generator', 'via-proxy', 'dvwa', 'email', 'bootstrap',
    'jquery', 'google-analytics', 'font-awesome',
    'java', 'python', 'ruby', 'javascript', 'typescript', 'css',
    'html', 'xml', 'json', 'http', 'https', 'tcp', 'udp', 'ssl',
    'tls', 'unix', 'linux', 'windows', 'macos',
    'debian', 'ubuntu', 'centos', 'redhat', 'fedora',
}"""

new = """_SKIP_EXPLOIT_TERMS = {
    'country', 'ip', 'title', 'html5', 'script', 'httponly', 'cookies',
    'redirectlocation', 'x-powered-by', 'x-frame-options', 'httpserver',
    'passwordfield', 'emailfield', 'uncommonheaders', 'html-meta-author',
    'meta-generator', 'via-proxy', 'dvwa', 'email', 'bootstrap',
    'jquery', 'google-analytics', 'font-awesome',
    'java', 'python', 'ruby', 'javascript', 'typescript', 'css',
    'html', 'xml', 'json', 'http', 'https', 'tcp', 'udp', 'ssl',
    'tls', 'unix', 'linux', 'windows', 'macos',
    'debian', 'ubuntu', 'centos', 'redhat', 'fedora',
    'ppp', 'unknown', 'tcpwrapped', 'ident', 'exec', 'login', 'shell',
    'rfe', 'rexec', 'printer', 'finger', 'status', 'unknown-service',
}"""

count = text.count(old)
if count == 1:
    text = text.replace(old, new)
    p.write_text(text, encoding="utf-8")
    print("[OK] B3a - Searchsploit: nombres genericos de Nmap filtrados")
elif count == 0:
    print("[OMITIDO] texto no encontrado")
else:
    print(f"[OMITIDO] aparece {count} veces")