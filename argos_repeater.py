#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ARGOS Repeater — motor "estilo Burp" para ARGOS. Solo stdlib.

Tres piezas:

1. GRABADORA — record_request() la llama argos.py desde el handler CDP
   (Network.requestWillBeSent, ANTES del filtro de dominio): cada request
   vista por el navegador se apenda a repeater_queue.jsonl. Así el Repeater
   tiene material aunque proxy/mitm esté apagado (CDP lo ve todo igual).

2. REENVÍO — send_raw() toma la request cruda tal como la edita el usuario
   en el GUI ("METHOD URL" + headers + línea en blanco + body) y la reenvía
   con http.client (sin sorpresas: ni redirects automáticos ni
   normalizaciones; los redirects se siguen solo si se piden).

3. DECODER — utilidades base64/URL/hex/JSON/hashes para la pestaña Decoder.

No importa argos (argos importa a argos_repeater, no al revés).
"""
import base64
import hashlib
import http.client
import json
import difflib
import re
import ssl
import threading
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse, urljoin, quote, unquote, unquote_plus

ARGOS_DIR = Path(__file__).resolve().parent
QUEUE     = ARGOS_DIR / "repeater_queue.jsonl"
MNR_RULES = ARGOS_DIR / "mnr_rules.json"

_LOCK = threading.Lock()
_MAX_LINES = 3000        # la cola no crece sin límite
_writes = [0]            # contador para el recorte periódico

# Extensiones de contenido estático: no tienen valor en un Repeater
# y ahogarían la lista (igual criterio que el _NOISE_EXT del addon proxy).
_NOISE_EXT = {".svg", ".css", ".png", ".jpg", ".jpeg", ".gif", ".webp",
              ".woff", ".woff2", ".ttf", ".eot", ".ico", ".mp4", ".mp3",
              ".webm", ".pdf"}


def _is_noise(url: str) -> bool:
    try:
        path = urlparse(url).path.lower()
        return any(path.endswith(ext) for ext in _NOISE_EXT)
    except Exception:
        return False


# ── GRABADORA ────────────────────────────────────────────────────────────────

def reset_queue():
    """Vacía la cola de requests. argos.py la llama al empezar una sesión."""
    QUEUE.write_text("", encoding="utf-8")


def record_request(method, url, headers, post_data):
    """Apenda una request del navegador a la cola del Repeater (thread-safe)."""
    if not url or not url.lower().startswith(("http://", "https://")):
        return
    if _is_noise(url):
        return
    try:
        entry = json.dumps({
            "method": (method or "GET").upper(),
            "url": url[:2000],
            "headers": dict(headers or {}),
            "postData": (post_data or "")[:100_000],
            "ts": datetime.now().strftime("%H:%M:%S"),
        })
        with _LOCK:
            with open(QUEUE, "a", encoding="utf-8") as fh:
                fh.write(entry + "\n")
            _writes[0] += 1
            if _writes[0] >= 50:
                _writes[0] = 0
                _trim_locked()
    except OSError:
        pass


def _trim_locked():
    """Si la cola desborda, conserva solo las últimas _MAX_LINES//3 líneas."""
    try:
        lines = QUEUE.read_text(encoding="utf-8").splitlines()
        if len(lines) > _MAX_LINES:
            keep = lines[-(_MAX_LINES // 3):]
            QUEUE.write_text("\n".join(keep) + "\n", encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        pass


def load_requests(limit=1000):
    """Devuelve las requests grabadas, las más recientes primero."""
    if not QUEUE.exists():
        return []
    try:
        lines = QUEUE.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return []
    out = []
    for ln in reversed(lines):
        ln = ln.strip()
        if not ln:
            continue
        try:
            out.append(json.loads(ln))
        except json.JSONDecodeError:
            continue
        if len(out) >= limit:
            break
    return out


# ── FORMATO (GUI ↔ motor) ───────────────────────────────────────────────────

def format_request(entry: dict) -> str:
    """Request grabada → texto crudo editable del Repeater."""
    lines = [f"{entry.get('method', 'GET')} {entry.get('url', '')}"]
    for k, v in (entry.get("headers") or {}).items():
        lines.append(f"{k}: {v}")
    if entry.get("postData"):
        lines += ["", entry["postData"]]
    return "\n".join(lines)


def format_response(res: dict) -> str:
    """Resultado de send_raw → texto para el panel de response."""
    if "error" in res:
        return f"[ERROR] {res['error']}"
    out = [f"HTTP {res['status']} {res['reason']}"]
    out.append(f"# {res['elapsed_ms']} ms · {len(res['body_bytes'])} bytes · GET final: {res['url']}")
    for k, v in res["headers"].items():
        out.append(f"{k}: {v}")
    body = res["body_bytes"][:400_000].decode("utf-8", errors="replace")
    out += ["", body]
    return "\n".join(out)


# ── REENVÍO (estilo Repeater de Burp) ───────────────────────────────────────

def parse_raw(raw: str):
    """
    Parsea el texto crudo del editor:
        METHOD URL
        Header-Name: value
        ...
        (línea en blanco)
        body
    """
    raw = raw.replace("\r\n", "\n")
    lines = raw.split("\n")
    while lines and not lines[0].strip():
        lines.pop(0)
    if not lines:
        raise ValueError("request vacía")
    parts = lines[0].strip().split()
    if len(parts) < 2:
        raise ValueError("la primera línea debe ser: METHOD URL")
    method, url = parts[0].upper(), parts[1]
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError("la URL debe ser absoluta (http:// o https://)")
    headers = {}
    body_start = None
    for i, ln in enumerate(lines[1:], start=1):
        if not ln.strip():
            body_start = i + 1
            break
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip()] = v.strip()
    body = "\n".join(lines[body_start:]) if body_start is not None else ""
    return method, url, headers, body


def send_raw(raw: str, follow=False, timeout=15) -> dict:
    """
    Reenvía una request cruda. Sin follow: un 30x se muestra tal cual
    (comportamiento Repeater). Con follow: sigue Location hasta 5 saltos.
    """
    method, url, headers, body = parse_raw(raw)
    t0 = time.time()
    hops = 0
    cur = url
    cur_method, cur_body = method, body
    while True:
        parsed = urlparse(cur)
        scheme = parsed.scheme or "http"
        host = parsed.hostname
        if not host:
            raise ValueError(f"URL sin host: {cur}")
        port = parsed.port or (443 if scheme == "https" else 80)
        path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        ctx = ssl._create_unverified_context() if scheme == "https" else None
        conn = (http.client.HTTPSConnection(host, port, context=ctx, timeout=timeout)
                if scheme == "https"
                else http.client.HTTPConnection(host, port, timeout=timeout))
        try:
            data = cur_body.encode("utf-8") if cur_body else None
            conn.request(cur_method, path, body=data, headers=headers)
            r = conn.getresponse()
            body_bytes = r.read()
            resp_headers = dict(r.getheaders())
        except (OSError, http.client.HTTPException) as e:
            raise ValueError(f"{type(e).__name__}: {e}") from e
        finally:
            conn.close()

        loc = next((v for k, v in resp_headers.items() if k.lower() == "location"), None)
        if follow and r.status in (301, 302, 303, 307, 308) and loc and hops < 5:
            cur = urljoin(cur, loc)
            if r.status == 303:          # 303 → el hop se hace en GET sin body
                cur_method, cur_body = "GET", ""
            hops += 1
            continue
        return {
            "status": r.status,
            "reason": r.reason or "",
            "headers": resp_headers,
            "body_bytes": body_bytes,
            "url": cur,
            "elapsed_ms": int((time.time() - t0) * 1000),
        }


# ── DIFF (Comparer) ──────────────────────────────────────────────────────────

def diff_texts(a: str, b: str, name_a="anterior", name_b="nueva") -> str:
    diff = difflib.unified_diff(
        a.splitlines(), b.splitlines(),
        fromfile=name_a, tofile=name_b, lineterm="")
    out = list(diff)
    return "\n".join(out) if out else "(sin diferencias)"


# ── DECODER ──────────────────────────────────────────────────────────────────

def b64_encode(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def b64_decode(text: str) -> str:
    text = text.strip()
    for dec in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            pad = "=" * (-len(text) % 4)
            return dec(text + pad).decode("utf-8", errors="replace")
        except Exception:
            continue
    raise ValueError("no es base64 válido")


def url_encode(text: str) -> str:
    return quote(text, safe="")


def url_decode(text: str) -> str:
    return unquote_plus(text.strip())


def hex_decode(text: str) -> str:
    clean = text.strip().replace(" ", "").replace(":", "")
    return bytes.fromhex(clean).decode("utf-8", errors="replace")


def hex_encode(text: str) -> str:
    return text.encode("utf-8").hex()


def json_pretty(text: str) -> str:
    return json.dumps(json.loads(text.strip()), indent=2, ensure_ascii=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def md5_hex(text: str) -> str:
    return hashlib.md5(text.encode("utf-8")).hexdigest()


# ═════════════════════════════════════════════════════════════════════════════
#  INTRUDER (lite) — marcado §valor§, modo sniper, auto-§, wordlist sesión
# ═════════════════════════════════════════════════════════════════════════════

_MARK_RE = re.compile("§([^§]*)§")
_METHODS = ("GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ", "TRACE ")


def find_marks(raw: str) -> list:
    """Valores dentro de §…§, en orden de aparición."""
    return [m.group(1) for m in _MARK_RE.finditer(raw)]


def apply_payload(raw: str, payload: str, active=None) -> str:
    """
    Sustituye las marcas §…§.
    active=None  → TODAS las marcas reciben el payload (fuzz simple).
    active=<i>   → solo la marca i recibe el payload; las demás vuelven a
                   su valor original (modo sniper de Burp: se ataca una
                   posición por pasada, el resto queda como estaba).
    """
    out, idx, pos = [], -1, 0
    for m in _MARK_RE.finditer(raw):
        idx += 1
        out.append(raw[pos:m.start()])
        out.append(payload if (active is None or idx == active) else m.group(1))
        pos = m.end()
    out.append(raw[pos:])
    return "".join(out)


# ── auto-§: marcado heurístico de posiciones atacables ──────────────────────

def _value_is_interesting(v: str) -> bool:
    v = v.strip().strip('"')
    if not v:
        return False
    if v.isdigit() and 2 <= len(v) <= 12:                      # IDs numéricos (2+: un dígito suelto es un flag, no un ID)
        return True
    if re.fullmatch(r"[0-9a-fA-F]{8,}(?:-[0-9a-fA-F]{4})?", v):   # hex / UUID
        return True
    if v.startswith("eyJ"):                                   # JWT
        return True
    if re.fullmatch(r"[A-Za-z0-9_\-\+/=]{16,}", v):            # token-ish
        return True
    return False


def _mark_query(line: str) -> str:
    """METHOD path?k=v&k2=v2 [HTTP/1.1] → envuelve los valores interesantes en §…§."""
    head, _, qs = line.partition("?")
    if not qs:
        return line
    # el trailing " HTTP/1.1" (si viene) NO es parte de ningún valor
    m = re.search(r"\s+HTTP/\S+\s*$", qs)
    tail = ""
    if m:
        tail, qs = m.group(0), qs[:m.start()]
    parts = qs.split("&")
    for i, kv in enumerate(parts):
        if "=" not in kv:
            continue
        k, _, v = kv.partition("=")
        if _value_is_interesting(v):
            parts[i] = f"{k}=§{v}§"
    return head + "?" + "&".join(parts) + tail


def _mark_body_line(ln: str) -> str:
    def form_sub(m):
        v = m.group(2)
        return m.group(1) + (f"§{v}§" if _value_is_interesting(v) and "§" not in v else v)
    # form-urlencoded: k=v (separado por &)
    ln = re.sub(r"(=)([^&\s§]+)", form_sub, ln)
    # JSON: "key": "value"
    ln = re.sub(r'(:\s*")([^"§]+)(")',
                lambda m: m.group(1) + (f"§{m.group(2)}§" if _value_is_interesting(m.group(2)) else m.group(2)) + m.group(3),
                ln)
    # JSON: "key": 12345 (números sin comillas — IDs de APIs REST; el lookahead
    # exige delimitador JSON para no partir floats como 43.26)
    ln = re.sub(r'(:\s*)(-?\d+)(?=\s*[,}\]])',
                lambda m: m.group(1) + (f"§{m.group(2)}§" if _value_is_interesting(m.group(2)) else m.group(2)),
                ln)
    return ln


def auto_mark(raw: str) -> str:
    """
    Marca con §…§ las posiciones atacables de una request cruda:
    valores de query-string, el token de Authorization y los valores de
    body (form-urlencoded o JSON) que parezcan ID / token / JWT.
    """
    raw = raw.replace("\r\n", "\n")
    lines = raw.split("\n")
    out = []
    for ln in lines:
        if ln.startswith(_METHODS) and "?" in ln:
            ln = _mark_query(ln)
        elif ln.lower().startswith("authorization:") and "§" not in ln:
            k, _, v = ln.partition(":")
            v = v.strip()
            if v.lower().startswith("bearer ") and _value_is_interesting(v[7:]):
                ln = f"{k}: Bearer §{v[7:]}§"
            elif _value_is_interesting(v):
                ln = f"{k}: §{v}§"
        elif "§" not in ln and (":" in ln or "=" in ln):
            ln = _mark_body_line(ln)
        out.append(ln)
    return "\n".join(out)


# ── wordlist de la sesión: lo que la captura vio pasar ───────────────────────

_TRIVIAL = {"true", "false", "null", "none", "undefined", "0", "1"}


def session_wordlist(reqs: list, findings=(), limit=500) -> list:
    """
    Extrae una wordlist de las requests capturadas y (si el GUI las pasa)
    de los hallazgos: valores de query-strings, bodies form-urlencoded y
    valores de hallazgos (usernames, emails, IDs...). Es lo que Burp NO
    puede hacer: no vio tu sesión.
    """
    vals, seen, out = [], set(), []

    def _add(v):
        v = v.strip()
        if v and v.lower() not in _TRIVIAL and v not in seen and len(v) <= 100:
            seen.add(v)
            out.append(v)

    for e in reqs:
        url = e.get("url", "")
        if "?" in url:
            for kv in url.split("?", 1)[1].split("&"):
                if "=" in kv:
                    _add(unquote_plus(kv.partition("=")[2]))
        pd = e.get("postData") or ""
        if pd and "=" in pd and not pd.lstrip().startswith(("{", "[")):
            for kv in pd.split("&"):
                if "=" in kv:
                    _add(unquote_plus(kv.partition("=")[2]))
    for f in findings:
        _add(str(f.get("value", "")).strip())
    return out[:limit]