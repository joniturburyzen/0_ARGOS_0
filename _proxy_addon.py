# Auto-generado por ARGOS — no editar manualmente
import json, os, re, threading
from mitmproxy import http
from urllib.parse import urlparse

# Rutas portables: APPDATA\ARGOS. ARGOS reescribe este addon al arrancar una
# captura con proxy con las rutas reales de la instancia; esta versión genérica
# sirve para uso standalone (p.ej. proxy móvil de argos_gui.py).
_ARGOS_DIR = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "ARGOS")
_QUEUE   = os.path.join(_ARGOS_DIR, "proxy_queue.jsonl")
_FILTER  = ""             # scope de dominio; vacío = captura sin filtro
_MNR     = os.path.join(_ARGOS_DIR, "mnr_rules.json")      # reglas Match&Replace (JSON, editables desde el GUI)
_MNR_ST  = [-1.0]             # mtime de la última carga (recarga en caliente)
_MNR_R   = []                 # reglas activas
_LOCK    = threading.Lock()
_REQ_H   = {"cookie","authorization","x-auth-token","x-api-key",
              "x-access-token","x-session-token","x-csrf-token"}
_RESP_H  = {"set-cookie","x-auth-token","x-access-token"}
_NOISE_EXT = {".svg", ".css", ".png", ".jpg", ".jpeg", ".gif",
               ".woff", ".woff2", ".ttf", ".eot", ".ico", ".webp",
               ".mp4", ".mp3", ".webm", ".pdf", ".zip", ".gz"}
# .map quitado (v3.2): los source maps de producción exponen el fuente original.

def _is_noise(url):
    """Salta URLs con extensiones de contenido no escaneable (imágenes, CSS, fonts...)."""
    try:
        path = urlparse(url).path.lower()
        return any(path.endswith(ext) for ext in _NOISE_EXT)
    except Exception:
        return False

def _push(source, text, url, is_resp, content_type=""):
    entry = json.dumps({"source": source, "text": text[:8192],
                          "url": url, "is_response": is_resp,
                          "content_type": content_type})
    with _LOCK:
        with open(_QUEUE, "a", encoding="utf-8") as fh:
            fh.write(entry + "\n")

def _mnr_load():
    """Carga mnr_rules.json si cambió (el GUI lo edita en caliente)."""
    try:
        mt = os.path.getmtime(_MNR)
    except OSError:
        _MNR_R[:] = []
        return
    if mt == _MNR_ST[0]:
        return
    _MNR_ST[0] = mt
    try:
        with open(_MNR, encoding="utf-8") as fh:
            data = json.load(fh)
        _MNR_R[:] = [r for r in (data or []) if r.get("enabled", True)
                     and r.get("match")]
    except Exception:
        _MNR_R[:] = []

def _mnr_sub(text, pattern, repl):
    try:
        return re.sub(pattern, repl, text)
    except re.error:
        return text

def _mnr_apply_headers(hdrs, rules):
    """Reglas de cabecera: match regex sobre el VALOR de cada header."""
    n = 0
    for r in rules:
        for k in list(hdrs.keys()):
            v = hdrs[k]
            v2 = _mnr_sub(v, r.get("match", ""), r.get("replace", ""))
            if v2 != v:
                hdrs[k] = v2
                n += 1
    return n

def _mnr_apply_body(content, rules):
    """Reglas de body: devuelve el nuevo body (str) o None si no cambia."""
    if not content:
        return None
    text = content.decode("utf-8", errors="ignore")
    out = text
    for r in rules:
        out = _mnr_sub(out, r.get("match", ""), r.get("replace", ""))
    return out if out != text else None

class ArgosAddon:
    def request(self, flow: http.HTTPFlow):
        # ── Match&Replace (fase request) — solo tráfico en scope ──
        url = flow.request.pretty_url
        if _FILTER and _FILTER.lower() not in url.lower():
            return
        _mnr_load()
        if not _MNR_R:
            return
        _mnr_apply_headers(flow.request.headers, [r for r in _MNR_R if r.get("loc") == "req_header"])
        new_body = _mnr_apply_body(flow.request.content, [r for r in _MNR_R if r.get("loc") == "req_body"])
        if new_body is not None:
            flow.request.text = new_body

    def response(self, flow: http.HTTPFlow):
        url = flow.request.pretty_url
        if _FILTER and _FILTER.lower() not in url.lower():
            return
        # ── Match&Replace (fase response) — se aplica ANTES de capturar,
        # así la cola refleja el tráfico modificado (igual que Burp) ──
        _mnr_load()
        if _MNR_R:
            _mnr_apply_headers(flow.response.headers, [r for r in _MNR_R if r.get("loc") == "resp_header"])
            new_body = _mnr_apply_body(flow.response.content, [r for r in _MNR_R if r.get("loc") == "resp_body"])
            if new_body is not None:
                flow.response.text = new_body
        ct = flow.response.headers.get("content-type", "")
        for k, v in flow.request.headers.items():
            if k.lower() in _REQ_H:
                _push(f"PROXY REQ [{k}]", f"{k}: {v}", url, False)
        if flow.request.content:
            body = flow.request.content.decode("utf-8", errors="ignore")
            if body:
                _push("PROXY POST body", body, url, False)
        for k, v in flow.response.headers.items():
            if k.lower() in _RESP_H:
                _push(f"PROXY RESP [{k}]", f"{k}: {v}", url, True, content_type=ct)
        # Body: solo si la URL no es ruido (SVG, CSS, imágenes...)
        if flow.response.content and not _is_noise(url):
            body = flow.response.content.decode("utf-8", errors="ignore")
            if body:
                _push("PROXY RESP body", body, url, True, content_type=ct)

    def websocket_message(self, flow: http.HTTPFlow):
        # Frames de WebSocket — Discord, Slack, Teams, etc.
        if not hasattr(flow, "websocket") or not flow.websocket:
            return
        url = flow.request.pretty_url
        if _FILTER and _FILTER.lower() not in url.lower():
            return
        msg = flow.websocket.messages[-1] if flow.websocket.messages else None
        if not msg:
            return
        try:
            # mitmproxy 10+: msg.text (str) o msg.content (bytes)
            if hasattr(msg, "text") and msg.is_text:
                text = msg.text
            elif hasattr(msg, "content"):
                content = msg.content
                text = content if isinstance(content, str) else content.decode("utf-8", errors="ignore")
            else:
                return
            if len(text) < 5:
                return
            source = "WS PROXY send" if msg.from_client else "WS PROXY recv"
            _push(source, text, url, not msg.from_client)
        except Exception:
            pass

addons = [ArgosAddon()]
