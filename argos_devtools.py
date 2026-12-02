"""
argos_devtools.py — ARGOS DevTools Expert Module
=================================================
Extracción total, edición y deofuscación vía Chrome DevTools Protocol.

Secciones:
  1. CDPSession          — conexión y comandos
  2. EXTRACTORES         — todo lo que hay en el navegador
  3. EDITORES            — modificar estado del navegador
  4. INTERCEPTOR         — capturar y modificar peticiones en vuelo
  5. DEOFUSCADOR         — análisis y decodificación de JS ofuscado

Uso standalone:
  python argos_devtools.py [--url URL] [--mode full|extract|deobfuscate]
  python argos_devtools.py --deobfuscate archivo.js
  python argos_devtools.py --hook-eval --url https://target.com

Docs completos: docs/ARGOS_DEVTOOLS.md
Backup argos.py: argos_backup_2026-06-23_22-38.py
"""

import json, sys, re, os, base64, time, argparse, threading, hashlib
import urllib.request, urllib.parse
from pathlib import Path
from datetime import datetime

try:
    import websocket as ws_module
except ImportError:
    ws_module = None

# ── Colores ANSI (compatibles con argos.py) ──
R = "\033[91m"; G = "\033[92m"; Y = "\033[93m"; C = "\033[96m"
B = "\033[1m";  X = "\033[0m";  GR = "\033[90m"

ARGOS_DIR  = Path(__file__).resolve().parent
OUTPUT_DIR = ARGOS_DIR / "output"

# ────────────────────────────────────────────────────────────
# SECCIÓN 1 — CDPSession
# Gestión de la conexión WebSocket CDP con envío/recepción
# sincronizados y tracking de IDs de comando.
# ────────────────────────────────────────────────────────────

class CDPSession:
    """
    Wrapper sobre la conexión WebSocket CDP de argos.py.
    Acepta un ws ya conectado (modo integrado) O abre uno nuevo (standalone).

    send(method, params, timeout) → resultado del comando o {}
    listen(timeout)               → próximo evento recibido o None
    """

    def __init__(self, ws_or_port=None, port=9222):
        self._ws   = None
        self._port = port
        self._cmd_id = 5000  # IDs altos para no chocar con argos.py (usa 1-4999)
        self._lock = threading.Lock()

        # Si nos pasan un ws ya conectado (modo integrado), lo reutilizamos
        if ws_or_port is not None and not isinstance(ws_or_port, int):
            self._ws = ws_or_port
            self._external_ws = True
        else:
            if isinstance(ws_or_port, int):
                self._port = ws_or_port
            self._external_ws = False

    def connect(self, tab_index=0):
        """Abre una conexión WebSocket nueva al tab indicado."""
        if ws_module is None:
            raise RuntimeError("websocket-client no instalado. pip install websocket-client")
        tabs_raw = urllib.request.urlopen(
            f"http://127.0.0.1:{self._port}/json/list", timeout=5
        ).read()
        tabs = [t for t in json.loads(tabs_raw) if t.get("type") == "page"]
        if not tabs:
            raise RuntimeError("No hay tabs de página disponibles en CDP")
        ws_url = tabs[tab_index]["webSocketDebuggerUrl"]
        self._ws = ws_module.create_connection(ws_url, timeout=15)
        return self

    def _next_id(self):
        with self._lock:
            self._cmd_id += 1
            return self._cmd_id

    def send(self, method, params=None, timeout=8):
        """
        Envía un comando CDP y espera la respuesta con el mismo id.
        Descarta eventos (sin 'id') hasta recibir la respuesta o agotar timeout.
        Devuelve result={} si la respuesta no tiene 'result'.
        """
        cmd_id = self._next_id()
        payload = json.dumps({"id": cmd_id, "method": method, "params": params or {}})
        self._ws.send(payload)
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                self._ws.settimeout(0.4)
                msg = json.loads(self._ws.recv())
                if msg.get("id") == cmd_id:
                    return msg.get("result", {})
                # evento sin id → descartar y seguir
            except ws_module.WebSocketTimeoutException:
                continue
            except Exception:
                break
        return {}

    def listen(self, timeout=2):
        """Recibe el próximo mensaje (evento o respuesta) o None si timeout."""
        try:
            self._ws.settimeout(timeout)
            return json.loads(self._ws.recv())
        except Exception:
            return None

    def listen_events(self, method_filter, duration=5):
        """Escucha eventos de un tipo específico durante `duration` segundos."""
        events = []
        deadline = time.time() + duration
        while time.time() < deadline:
            msg = self.listen(timeout=min(0.5, deadline - time.time()))
            if msg and msg.get("method") == method_filter:
                events.append(msg.get("params", {}))
        return events

    def close(self):
        if self._ws and not self._external_ws:
            try:
                self._ws.close()
            except Exception:
                pass


# ────────────────────────────────────────────────────────────
# SECCIÓN 2 — EXTRACTORES
# Cada función extrae una capa del estado del navegador.
# Todas devuelven estructuras Python serializables (JSON-safe).
# ────────────────────────────────────────────────────────────

def extract_all_cookies(session: CDPSession) -> list:
    """
    Network.getAllCookies — devuelve TODAS las cookies incluyendo HttpOnly.
    Las HttpOnly no son accesibles con document.cookie desde JS pero CDP sí las expone.
    """
    result = session.send("Network.getAllCookies", timeout=10)
    cookies = result.get("cookies", [])

    output = []
    for c in cookies:
        expires = c.get("expires", -1)
        days_left = (expires - time.time()) / 86400 if expires and expires > 0 else None

        entry = {
            "name":      c.get("name", ""),
            "value":     c.get("value", ""),
            "domain":    c.get("domain", ""),
            "path":      c.get("path", "/"),
            "expires":   expires,
            "days_left": round(days_left, 1) if days_left else None,
            "session":   c.get("session", True),
            "httpOnly":  c.get("httpOnly", False),
            "secure":    c.get("secure", False),
            "sameSite":  c.get("sameSite", ""),
            "priority":  c.get("priority", "Medium"),
            # Análisis de seguridad
            "flags": _analyze_cookie_flags(c),
            # Clasificación
            "class": _classify_cookie(c),
        }
        output.append(entry)

    print(f"  {G}[DT] Cookies: {len(output)} extraídas "
          f"({sum(1 for c in output if c['httpOnly'])} HttpOnly){X}")
    return output


def _analyze_cookie_flags(c):
    flags = []
    if not c.get("secure"):    flags.append("NO_SECURE — viaja en HTTP")
    if not c.get("httpOnly"):  flags.append("NO_HTTPONLY — accesible por JS/XSS")
    ss = c.get("sameSite", "").lower()
    if ss not in ("strict", "lax"):
        flags.append(f"SAMESITE={ss or 'none'} — vulnerable a CSRF")
    expires = c.get("expires", -1)
    if expires and expires > 0 and (expires - time.time()) > 86400 * 365:
        flags.append(f"PERSISTENTE >1 año — ventana de secuestro amplia")
    return flags


def _classify_cookie(c):
    name = c.get("name", "").lower()
    AUTH_EXACT = {"sessionid","auth_token","access_token","refresh_token","sid",
                  "session","token","jwt","jsessionid","phpsessid","connect.sid"}
    AUTH_SUB   = ("session","token","auth","jwt","login","refresh","access","id_token")
    ANA_PRE    = ("_ga","_gid","_fb","hotjar","amplitude","mixpanel","segment","_fbp")
    if name in AUTH_EXACT or any(s in name for s in AUTH_SUB):
        return "SESSION_AUTH"
    if any(name.startswith(p) for p in ANA_PRE):
        return "ANALYTICS"
    if "csrf" in name or "xsrf" in name:
        return "CSRF"
    return "OTHER"


def extract_web_storage(session: CDPSession) -> dict:
    """
    Extrae localStorage y sessionStorage completos via Runtime.evaluate.
    Analiza los valores buscando tokens, JWTs y datos sensibles.
    """
    result = {}
    for label in ("localStorage", "sessionStorage"):
        js = f"JSON.stringify(Object.entries({label}).map(([k,v])=>{{return {{key:k,value:v}}}}))"
        r  = session.send("Runtime.evaluate", {"expression": js, "returnByValue": True})
        raw = r.get("result", {}).get("value", "[]")
        try:
            items = json.loads(raw) if isinstance(raw, str) else []
        except Exception:
            items = []

        entries = []
        for item in items:
            key = item.get("key", "")
            val = str(item.get("value", ""))
            entries.append({
                "key":   key,
                "value": val,
                "size":  len(val),
                "hints": _analyze_storage_value(key, val),
            })
        result[label] = entries

    ls_count = len(result.get("localStorage", []))
    ss_count = len(result.get("sessionStorage", []))
    print(f"  {G}[DT] Web Storage: {ls_count} localStorage + {ss_count} sessionStorage{X}")
    return result


def _analyze_storage_value(key, val):
    """Devuelve pistas sobre el tipo de dato almacenado."""
    hints = []
    kl = key.lower()
    if any(k in kl for k in ("token","jwt","auth","session","bearer")):
        hints.append("probable_token")
    if re.match(r'^eyJ[A-Za-z0-9+/=_-]{10,}\.[A-Za-z0-9+/=_-]{10,}\.[A-Za-z0-9+/=_-]{10,}$', val):
        hints.append("JWT")
    try:
        parsed = json.loads(val)
        if isinstance(parsed, dict):
            hints.append("JSON_object")
            if any(k in parsed for k in ("token","access_token","refresh_token","password")):
                hints.append("contains_credentials")
    except Exception:
        pass
    if re.search(r'(?:AKIA|sk_live|SG\.)[A-Za-z0-9]{16,}', val):
        hints.append("API_KEY")
    return hints


def extract_indexed_db(session: CDPSession, origin: str) -> dict:
    """
    Extrae todas las bases de datos IndexedDB del origen dado.
    Usa el dominio CDP IndexedDB que requiere securityOrigin (ej: 'https://app.com').
    """
    session.send("IndexedDB.enable")
    r = session.send("IndexedDB.requestDatabaseNames", {"securityOrigin": origin}, timeout=10)
    db_names = r.get("databaseNames", [])

    all_dbs = {}
    for db_name in db_names:
        db_info = session.send("IndexedDB.requestDatabase",
                               {"securityOrigin": origin, "databaseName": db_name}, timeout=10)
        db_meta = db_info.get("databaseWithObjectStores", {})
        stores  = db_meta.get("objectStores", [])

        db_data = {"version": db_meta.get("version"), "stores": {}}
        for store in stores:
            sname = store.get("name", "")
            rdata = session.send("IndexedDB.requestData", {
                "securityOrigin": origin,
                "databaseName":   db_name,
                "objectStoreName": sname,
                "indexName":      "",
                "skipCount":      0,
                "pageSize":       200,
            }, timeout=15)
            records = []
            for item in rdata.get("objectStoreDataEntries", []):
                val = item.get("value", {})
                records.append(_cdp_remote_object_to_python(val))
            db_data["stores"][sname] = {
                "record_count": rdata.get("count", len(records)),
                "records":      records,
            }
        all_dbs[db_name] = db_data

    total_records = sum(
        sum(s["record_count"] for s in db["stores"].values())
        for db in all_dbs.values()
    )
    print(f"  {G}[DT] IndexedDB: {len(all_dbs)} DBs, {total_records} registros{X}")
    return all_dbs


def _cdp_remote_object_to_python(obj):
    """Convierte un RemoteObject CDP a un valor Python serializable."""
    t = obj.get("type", "")
    if t == "string":  return obj.get("value", "")
    if t in ("number","boolean"): return obj.get("value")
    if t == "object":
        preview = obj.get("preview", {})
        props   = preview.get("properties", [])
        return {p.get("name"): p.get("value") for p in props}
    return obj.get("description", str(obj))


def extract_cache_storage(session: CDPSession, origin: str) -> dict:
    """
    Extrae el contenido del caché del Service Worker (CacheStorage API).
    A veces incluye respuestas de API cacheadas con datos de usuario.
    """
    r = session.send("CacheStorage.requestCacheNames", {"securityOrigin": origin}, timeout=10)
    caches = r.get("caches", [])

    result = {}
    for cache in caches:
        cache_id   = cache.get("cacheId", "")
        cache_name = cache.get("cacheName", "")
        entries_r  = session.send("CacheStorage.requestEntries",
                                  {"cacheId": cache_id, "skipCount": 0, "pageSize": 200},
                                  timeout=10)
        entries = []
        for e in entries_r.get("cacheDataEntries", []):
            entries.append({
                "url":           e.get("requestURL", ""),
                "status":        e.get("responseStatus", 0),
                "content_type":  e.get("responseType", ""),
                "request_time":  e.get("requestTime", 0),
                "response_size": e.get("responseSize", 0),
            })
        result[cache_name] = entries

    total = sum(len(v) for v in result.values())
    print(f"  {G}[DT] Cache Storage: {len(caches)} cachés, {total} entradas{X}")
    return result


def extract_dom_snapshot(session: CDPSession) -> dict:
    """
    Captura el DOM completo incluyendo shadow DOM, elementos ocultos y comentarios.
    Usa DOMSnapshot.captureSnapshot (más eficiente que recorrer nodo a nodo).
    Extrae también los comentarios HTML que pueden contener info sensible.
    """
    # Activar dominio DOM
    session.send("DOM.enable")
    session.send("DOMSnapshot.enable", timeout=5)

    # Snapshot compacto del DOM completo
    r = session.send("DOMSnapshot.captureSnapshot", {
        "computedStyles":    [],
        "includeDOMRects":   False,
        "includePaintOrder": False,
    }, timeout=15)

    # Extraer comentarios HTML (frecuentemente contienen tokens, rutas, versiones)
    comments = _extract_dom_comments(session)

    # Contar nodos por tipo
    strings = r.get("strings", [])
    nodes   = r.get("documents", [{}])[0] if r.get("documents") else {}
    node_types = nodes.get("nodeType", [])
    type_counts = {}
    for nt in node_types:
        type_counts[str(nt)] = type_counts.get(str(nt), 0) + 1

    print(f"  {G}[DT] DOM: {len(strings)} strings, {len(node_types)} nodos, "
          f"{len(comments)} comentarios HTML{X}")
    return {
        "snapshot": r,
        "comments": comments,
        "stats":    {"node_count": len(node_types), "type_distribution": type_counts},
    }


def _extract_dom_comments(session: CDPSession) -> list:
    """Extrae todos los comentarios HTML vía JS."""
    js = """
    (function() {
        const comments = [];
        const walker = document.createTreeWalker(
            document.documentElement,
            NodeFilter.SHOW_COMMENT,
            null, false
        );
        let node;
        while (node = walker.nextNode()) {
            const text = node.textContent.trim();
            if (text.length > 3) comments.push(text);
        }
        return JSON.stringify(comments);
    })()
    """
    r = session.send("Runtime.evaluate", {"expression": js, "returnByValue": True})
    raw = r.get("result", {}).get("value", "[]")
    try:
        return json.loads(raw) if isinstance(raw, str) else []
    except Exception:
        return []


def extract_js_globals(session: CDPSession) -> dict:
    """
    Extrae variables globales definidas por la aplicación (window.*).
    Filtra las propiedades nativas del navegador.
    """
    # Propiedades de window no nativas
    js_keys = """
    JSON.stringify(Object.getOwnPropertyNames(window).filter(k => {
        try {
            return !Object.getOwnPropertyDescriptor(Window.prototype, k)
                && !Object.getOwnPropertyDescriptor(Object.prototype, k)
                && typeof window[k] !== 'undefined';
        } catch(e) { return false; }
    }))
    """
    r    = session.send("Runtime.evaluate", {"expression": js_keys, "returnByValue": True})
    keys_raw = r.get("result", {}).get("value", "[]")
    try:
        all_keys = json.loads(keys_raw) if isinstance(keys_raw, str) else []
    except Exception:
        all_keys = []

    # Extraer valores de keys interesantes (no funciones gigantes)
    globals_found = {}
    INTERESTING = {
        "__REDUX_STORE__", "__NEXT_DATA__", "__NEXT_REDUX_STORE__",
        "__nuxt__", "__vue__", "App", "APP_CONFIG", "AppConfig",
        "_app", "angular", "__APP__", "__INITIAL_STATE__", "__store__",
        "CONFIG", "config", "ENV", "env", "appSettings", "settings",
        "__SSR_DATA__", "__PRELOADED_STATE__", "Meteor", "Ember",
    }

    for key in all_keys:
        is_interesting = key in INTERESTING or any(
            k.lower() in key.lower()
            for k in ("config","token","api","auth","secret","key","user","session")
        )
        js_val = f"""
        (function() {{
            try {{
                var v = JSON.stringify(window['{key}'] && typeof window['{key}'] === 'object'
                    ? Object.fromEntries(Object.entries(window['{key}']).slice(0,20))
                    : window['{key}']);
                return v ? v.substring(0,500) : typeof window['{key}'];
            }} catch(e) {{ return typeof window['{key}']; }}
        }})()
        """
        rv = session.send("Runtime.evaluate", {"expression": js_val, "returnByValue": True})
        val = rv.get("result", {}).get("value", "")
        globals_found[key] = {"value": val, "interesting": is_interesting}

    interesting_count = sum(1 for v in globals_found.values() if v["interesting"])
    print(f"  {G}[DT] JS Globals: {len(globals_found)} variables "
          f"({interesting_count} marcadas como interesantes){X}")
    return globals_found


def extract_source_files(session: CDPSession, output_dir: Path = None) -> list:
    """
    Descarga todos los archivos JS y CSS cargados por la página.
    Guarda en output_dir/source_files/ si se especifica.
    Esencial para el pipeline de deofuscación.
    """
    # Obtener árbol de recursos del frame principal
    r = session.send("Page.getResourceTree", timeout=10)
    frame_tree  = r.get("frameTree", {})
    resources   = _collect_resources(frame_tree)

    js_files  = [r for r in resources if r.get("type") in ("Script", "script")]
    css_files = [r for r in resources if r.get("type") in ("Stylesheet", "stylesheet")]

    if output_dir:
        (output_dir / "source_files").mkdir(parents=True, exist_ok=True)

    downloaded = []
    for res in js_files + css_files:
        url      = res.get("url", "")
        frame_id = res.get("frameId", "")
        if not url or url.startswith("data:"):
            continue
        try:
            content_r = session.send("Page.getResourceContent",
                                     {"frameId": frame_id, "url": url}, timeout=8)
            content = content_r.get("content", "")
            if content_r.get("base64Encoded"):
                content = base64.b64decode(content).decode("utf-8", errors="replace")
        except Exception:
            content = ""

        filename = _url_to_filename(url)
        entry = {
            "url":      url,
            "type":     res.get("type", ""),
            "size":     len(content),
            "filename": filename,
            "content":  content[:500] + ("..." if len(content) > 500 else ""),
        }

        if output_dir and content:
            fpath = output_dir / "source_files" / filename
            try:
                # errors="replace" por si el source original trae surrogates:
                # sin esto write_text tiraba UnicodeEncodeError y el .js no se guardaba.
                fpath.write_text(content, encoding="utf-8", errors="replace")
                entry["saved_to"] = str(fpath)
            except Exception:
                pass

        downloaded.append(entry)

    print(f"  {G}[DT] Fuentes: {len(js_files)} JS + {len(css_files)} CSS descargados{X}")
    return downloaded


def _collect_resources(frame_tree, frame_id=None):
    """Recorre el árbol de frames y devuelve todos los recursos."""
    result = []
    fid    = frame_tree.get("frame", {}).get("id", frame_id or "")
    for r in frame_tree.get("resources", []):
        r["frameId"] = fid
        result.append(r)
    for child in frame_tree.get("childFrames", []):
        result.extend(_collect_resources(child, fid))
    return result


def _url_to_filename(url):
    """Convierte una URL en un nombre de archivo seguro."""
    name = re.sub(r'[^\w\-_.]', '_', url.split("//")[-1].replace("/", "_"))[:80]
    ext  = ".js" if "." not in name[-5:] else ""
    return name + ext


def extract_event_listeners_all(session: CDPSession) -> list:
    """
    Extrae todos los event listeners registrados en el documento, window y body.
    Usa DOMDebugger.getEventListeners por objectId de cada nodo relevante.
    Detecta keyloggers, mouse trackers y form listeners ocultos.
    """
    # Obtener document, window, body como RemoteObjects
    targets = [
        ("document", "document"),
        ("window",   "window"),
        ("body",     "document.body"),
        ("inputs",   None),  # tratamiento especial
    ]

    all_listeners = []
    for label, expr in targets:
        if expr is None:
            continue
        r = session.send("Runtime.evaluate",
                         {"expression": expr, "returnByValue": False})
        obj_id = r.get("result", {}).get("objectId")
        if not obj_id:
            continue

        lr = session.send("DOMDebugger.getEventListeners",
                          {"objectId": obj_id, "depth": 2, "pierce": True}, timeout=6)
        for lst in lr.get("listeners", []):
            all_listeners.append({
                "target":     label,
                "type":       lst.get("type", ""),
                "handler":    lst.get("scriptId", ""),
                "line":       lst.get("lineNumber", 0),
                "passive":    lst.get("passive", False),
                "once":       lst.get("once", False),
                "url":        lst.get("location", {}).get("url", ""),
                "suspicious": lst.get("type") in ("keydown","keyup","keypress","mousemove","deviceorientation"),
            })

    suspicious = [l for l in all_listeners if l["suspicious"]]
    print(f"  {G}[DT] Event Listeners: {len(all_listeners)} total, "
          f"{Y}{len(suspicious)} sospechosos{X} (keyloggers/trackers)")
    return all_listeners


def extract_console_messages(session: CDPSession, duration: float = 5.0) -> list:
    """
    Activa el dominio Console y escucha todos los mensajes durante `duration` segundos.
    Los mensajes de debug de apps suelen contener tokens, estados de sesión y errores internos.
    """
    session.send("Console.enable")
    messages = []
    deadline = time.time() + duration
    print(f"  {C}[DT] Escuchando consola {duration}s...{X}", end="", flush=True)
    while time.time() < deadline:
        msg = session.listen(timeout=0.4)
        if msg and msg.get("method") == "Console.messageAdded":
            p = msg["params"].get("message", {})
            messages.append({
                "level":  p.get("level", ""),
                "text":   p.get("text", ""),
                "url":    p.get("url", ""),
                "line":   p.get("line", 0),
                "ts":     datetime.now().isoformat(),
            })
    print(f" {len(messages)} mensajes")
    return messages


def take_screenshot(session: CDPSession, output_path: Path = None) -> bytes:
    """
    Captura un screenshot JPEG de la página completa (incluyendo parte no visible).
    Devuelve los bytes JPEG y los guarda en output_path si se especifica.
    """
    r = session.send("Page.captureScreenshot", {
        "format":                "jpeg",
        "quality":               85,
        "captureBeyondViewport": True,
    }, timeout=15)
    data_b64 = r.get("data", "")
    if not data_b64:
        print(f"  {Y}[DT] Screenshot: sin datos{X}")
        return b""

    img_bytes = base64.b64decode(data_b64)
    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(img_bytes)
        print(f"  {G}[DT] Screenshot: {len(img_bytes)//1024} KB → {output_path}{X}")
    else:
        print(f"  {G}[DT] Screenshot: {len(img_bytes)//1024} KB{X}")
    return img_bytes


def extract_code_coverage(session: CDPSession, duration: float = 8.0) -> list:
    """
    Graba qué funciones JS se ejecutan durante `duration` segundos.
    Revela código muerto, rutas ocultas y funciones que se activan en arranque.
    """
    session.send("Profiler.enable")
    session.send("Profiler.startPreciseCoverage", {
        "callCount": False, "detailed": True
    })
    print(f"  {C}[DT] Coverage: grabando {duration}s...{X}", end="", flush=True)
    time.sleep(duration)
    r = session.send("Profiler.takePreciseCoverage", timeout=10)
    session.send("Profiler.stopPreciseCoverage")
    session.send("Profiler.disable")

    results = r.get("result", [])
    covered = []
    for script in results:
        url = script.get("url", "")
        if not url or "extensions" in url or url.startswith("chrome-"):
            continue
        funcs = script.get("functions", [])
        used  = sum(1 for f in funcs if any(r.get("count", 0) > 0 for r in f.get("ranges", [])))
        total = len(funcs)
        if total > 0:
            covered.append({
                "url":       url,
                "functions": total,
                "executed":  used,
                "coverage":  round(used / total * 100, 1),
            })

    total_fn = sum(c["functions"] for c in covered)
    exec_fn  = sum(c["executed"]  for c in covered)
    print(f" {exec_fn}/{total_fn} funciones ejecutadas en {len(covered)} scripts")
    return covered


def extract_full(session: CDPSession, output_dir: Path, origin: str, url: str = None) -> dict:
    """
    EXTRACCIÓN COMPLETA — corre todos los extractores y guarda en output_dir/devtools/.
    Devuelve un dict con todos los resultados y una lista de hallazgos sensibles.
    """
    dt_dir = output_dir / "devtools"
    dt_dir.mkdir(parents=True, exist_ok=True)

    print(f"\n  {B}{C}═══ ARGOS DEVTOOLS — EXTRACCIÓN COMPLETA ═══{X}")

    results   = {}
    sensitive = []

    def save(name, data):
        path = dt_dir / name
        try:
            path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str),
                            encoding="utf-8")
        except Exception as e:
            print(f"  {Y}[DT] Error guardando {name}: {e}{X}")

    # ── 1. Cookies ──
    try:
        results["cookies"] = extract_all_cookies(session)
        save("cookies.json", results["cookies"])
        for c in results["cookies"]:
            if c["class"] == "SESSION_AUTH":
                sensitive.append({
                    "type":    "devtools_cookie",
                    "label":   f"Cookie sesión: {c['name']} @ {c['domain']}",
                    "value":   c["value"][:80],
                    "flags":   c["flags"],
                    "class":   c["class"],
                    "httpOnly": c["httpOnly"],
                })
    except Exception as e:
        print(f"  {Y}[DT] Cookies error: {e}{X}")

    # ── 2. Web Storage ──
    try:
        results["web_storage"] = extract_web_storage(session)
        save("web_storage.json", results["web_storage"])
        for store_name, items in results["web_storage"].items():
            for item in items:
                if "JWT" in item.get("hints", []) or "API_KEY" in item.get("hints", []):
                    sensitive.append({
                        "type":  "devtools_storage",
                        "label": f"{store_name}: {item['key']}",
                        "value": item["value"][:80],
                        "hints": item["hints"],
                    })
    except Exception as e:
        print(f"  {Y}[DT] Web Storage error: {e}{X}")

    # ── 3. IndexedDB ──
    try:
        results["indexed_db"] = extract_indexed_db(session, origin)
        save("indexed_db.json", results["indexed_db"])
    except Exception as e:
        print(f"  {Y}[DT] IndexedDB error: {e}{X}")

    # ── 4. Cache Storage ──
    try:
        results["cache_storage"] = extract_cache_storage(session, origin)
        save("cache_storage.json", results["cache_storage"])
    except Exception as e:
        print(f"  {Y}[DT] Cache Storage error: {e}{X}")

    # ── 5. DOM Snapshot ──
    try:
        results["dom"] = extract_dom_snapshot(session)
        save("dom_snapshot.json", results["dom"])
        for comment in results["dom"].get("comments", []):
            if any(k in comment.lower() for k in ("token","key","secret","password","api")):
                sensitive.append({
                    "type":    "devtools_dom_comment",
                    "label":   "Comentario HTML con info sensible",
                    "value":   comment[:200],
                })
    except Exception as e:
        print(f"  {Y}[DT] DOM Snapshot error: {e}{X}")

    # ── 6. JS Globals ──
    try:
        results["js_globals"] = extract_js_globals(session)
        save("js_globals.json", results["js_globals"])
    except Exception as e:
        print(f"  {Y}[DT] JS Globals error: {e}{X}")

    # ── 7. Source Files ──
    try:
        results["source_files"] = extract_source_files(session, output_dir=dt_dir)
        save("source_files_index.json", results["source_files"])
        # Deofuscar los scripts descargados
        deobf = []
        for sf in results["source_files"]:
            content_path = dt_dir / "source_files" / sf.get("filename", "")
            if content_path.exists():
                src = content_path.read_text(encoding="utf-8", errors="replace")
                analysis = analyze_script_obfuscation(src)
                if analysis["obfuscation_level"] != "none":
                    deobf.append({"file": sf["url"], "analysis": analysis})
        if deobf:
            save("deobfuscation.json", deobf)
            print(f"  {Y}[DT] Deofuscación: {len(deobf)} scripts con ofuscación detectada{X}")
    except Exception as e:
        print(f"  {Y}[DT] Source Files error: {e}{X}")

    # ── 8. Event Listeners ──
    try:
        results["event_listeners"] = extract_event_listeners_all(session)
        save("event_listeners.json", results["event_listeners"])
    except Exception as e:
        print(f"  {Y}[DT] Event Listeners error: {e}{X}")

    # ── 9. Console Messages ──
    try:
        results["console"] = extract_console_messages(session, duration=3.0)
        save("console_messages.json", results["console"])
    except Exception as e:
        print(f"  {Y}[DT] Console error: {e}{X}")

    # ── 10. Screenshot ──
    try:
        take_screenshot(session, output_path=dt_dir / "screenshot.jpg")
    except Exception as e:
        print(f"  {Y}[DT] Screenshot error: {e}{X}")

    # ── 11. Code Coverage ──
    try:
        results["code_coverage"] = extract_code_coverage(session, duration=5.0)
        save("code_coverage.json", results["code_coverage"])
    except Exception as e:
        print(f"  {Y}[DT] Code Coverage error: {e}{X}")

    results["sensitive_findings"] = sensitive
    save("sensitive_findings.json", sensitive)
    save("devtools_index.json", {
        "extraction_time": datetime.now().isoformat(),
        "origin":          origin,
        "url":             url,
        "totals": {k: len(v) if isinstance(v, (list, dict)) else 0 for k, v in results.items()},
    })

    print(f"\n  {G}{B}[DT] Extracción completa. "
          f"{len(sensitive)} hallazgos sensibles → {dt_dir}{X}")
    return results


# ────────────────────────────────────────────────────────────
# SECCIÓN 3 — EDITORES
# Modificar el estado del navegador vía CDP.
# ────────────────────────────────────────────────────────────

def cookie_set(session: CDPSession, name: str, value: str, domain: str,
               path: str = "/", http_only: bool = False, secure: bool = False,
               same_site: str = "Lax", expires: float = None) -> bool:
    """
    Crea o sobreescribe una cookie.
    Network.setCookie — incluye todos los atributos de seguridad.
    """
    params = {
        "name":     name,
        "value":    value,
        "domain":   domain,
        "path":     path,
        "httpOnly": http_only,
        "secure":   secure,
        "sameSite": same_site,
    }
    if expires:
        params["expires"] = expires

    r = session.send("Network.setCookie", params)
    success = r.get("success", False)
    status  = f"{G}OK{X}" if success else f"{R}FAIL{X}"
    print(f"  [DT] cookie_set {name}@{domain} → {status}")
    return success


def cookie_delete(session: CDPSession, name: str, domain: str, path: str = "/") -> None:
    """Elimina una cookie por nombre + dominio + path."""
    session.send("Network.deleteCookies", {"name": name, "domain": domain, "path": path})
    print(f"  [DT] cookie_delete {name}@{domain}")


def storage_set(session: CDPSession, storage_type: str, key: str, value: str) -> None:
    """
    Establece una clave en localStorage o sessionStorage via Runtime.evaluate.
    storage_type: 'localStorage' | 'sessionStorage'
    """
    safe_key = key.replace("'", "\\'")
    safe_val = value.replace("'", "\\'")
    js = f"{storage_type}.setItem('{safe_key}', '{safe_val}')"
    session.send("Runtime.evaluate", {"expression": js})
    print(f"  [DT] storage_set [{storage_type}] {key} = {value[:40]}...")


def storage_delete(session: CDPSession, storage_type: str, key: str) -> None:
    """Elimina una clave del storage."""
    safe_key = key.replace("'", "\\'")
    session.send("Runtime.evaluate", {"expression": f"{storage_type}.removeItem('{safe_key}')"})


def storage_clear(session: CDPSession, origin: str) -> None:
    """
    Limpia TODOS los datos de almacenamiento de un origen:
    cookies, localStorage, sessionStorage, IndexedDB, cache.
    """
    session.send("Storage.clearDataForOrigin", {
        "origin":       origin,
        "storageTypes": "all",
    })
    print(f"  {Y}[DT] storage_clear: todo eliminado para {origin}{X}")


def inject_js(session: CDPSession, code: str, return_value: bool = True):
    """
    Ejecuta código JS arbitrario en el contexto de la página.
    Tiene acceso completo a window, DOM y todas las APIs.
    """
    r = session.send("Runtime.evaluate", {
        "expression":   code,
        "returnByValue": return_value,
        "awaitPromise": True,
    }, timeout=10)
    result = r.get("result", {})
    if r.get("exceptionDetails"):
        print(f"  {Y}[DT] inject_js error: {r['exceptionDetails'].get('text','?')}{X}")
        return None
    return result.get("value") if return_value else result


def inject_js_persistent(session: CDPSession, code: str) -> str:
    """
    Inyecta código que se ejecuta ANTES de cualquier script de la página en cada carga.
    Persiste entre navegaciones. Devuelve el scriptId para poder cancelarlo.
    Clave para: hookear eval(), interceptar fetch(), parchear anti-debug.
    """
    r = session.send("Page.addScriptToEvaluateOnNewDocument", {"source": code})
    script_id = r.get("identifier", "")
    print(f"  {G}[DT] Script persistente inyectado (id={script_id}){X}")
    return script_id


def remove_persistent_script(session: CDPSession, script_id: str) -> None:
    """Elimina un script persistente previamente inyectado."""
    session.send("Page.removeScriptToEvaluateOnNewDocument", {"identifier": script_id})


def block_urls(session: CDPSession, patterns: list) -> None:
    """
    Bloquea peticiones de red que coincidan con los patrones (wildcards soportados).
    Útil para deshabilitar analytics, anti-debug scripts, o waf checks.
    """
    session.send("Network.setBlockedURLs", {"urls": patterns})
    print(f"  [DT] Bloqueadas {len(patterns)} URLs: {patterns[:3]}")


def navigate_to(session: CDPSession, url: str, wait: float = 2.0) -> None:
    """Navega a una URL y espera que cargue."""
    session.send("Page.navigate", {"url": url})
    time.sleep(wait)
    print(f"  [DT] Navegando a {url}")


def emulate_mobile(session: CDPSession, device: str = "iphone") -> None:
    """
    Emula un dispositivo móvil cambiando UA, viewport y touch.
    Algunas apps exponen endpoints o datos diferentes en móvil.
    """
    DEVICES = {
        "iphone": {
            "ua":     "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15",
            "width":  390, "height": 844, "scale": 3.0, "mobile": True,
        },
        "android": {
            "ua":     "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/124.0 Mobile",
            "width":  393, "height": 851, "scale": 2.75, "mobile": True,
        },
        "ipad": {
            "ua":     "Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) AppleWebKit/605.1.15",
            "width":  820, "height": 1180, "scale": 2.0, "mobile": False,
        },
    }
    d = DEVICES.get(device, DEVICES["iphone"])
    session.send("Emulation.setUserAgentOverride", {"userAgent": d["ua"]})
    session.send("Emulation.setDeviceMetricsOverride", {
        "width": d["width"], "height": d["height"],
        "deviceScaleFactor": d["scale"], "mobile": d["mobile"],
    })
    session.send("Emulation.setTouchEmulationEnabled", {"enabled": d["mobile"]})
    print(f"  [DT] Emulando {device} ({d['width']}x{d['height']})")


# ────────────────────────────────────────────────────────────
# SECCIÓN 4 — INTERCEPTOR DE PETICIONES
# Fetch.enable permite capturar y modificar peticiones ANTES
# de que lleguen al servidor — a diferencia de Network que es
# solo observación pasiva.
# ────────────────────────────────────────────────────────────

class RequestInterceptor:
    """
    Intercepta peticiones de red con capacidad de modificar/cancelar.
    Usa el dominio Fetch (no Network) de CDP.

    Uso:
        ic = RequestInterceptor(session)
        ic.start(patterns=[{'urlPattern': '*api*'}])
        time.sleep(10)
        captured = ic.get_captured()
        ic.stop()
    """

    def __init__(self, session: CDPSession):
        self._session   = session
        self._captured  = []
        self._running   = False
        self._thread    = None
        self._modify_fn = None

    def start(self, patterns=None, modify_fn=None):
        """
        patterns: lista de {'urlPattern': '*', 'requestStage': 'Request'|'Response'}
        modify_fn: función (request_paused_params) → dict con tipo de acción
                   {'type': 'continue'} | {'type': 'fail'} | {'type': 'fulfill', 'body': '...', 'status': 200}
        """
        self._modify_fn = modify_fn
        all_patterns = patterns or [{"urlPattern": "*", "requestStage": "Request"}]
        self._session.send("Fetch.enable", {"patterns": all_patterns})
        self._running = True
        self._thread  = threading.Thread(target=self._listen_loop, daemon=True)
        self._thread.start()
        print(f"  {G}[DT] Interceptor activo: {len(all_patterns)} patrones{X}")

    def _listen_loop(self):
        while self._running:
            msg = self._session.listen(timeout=0.5)
            if not msg:
                continue
            if msg.get("method") != "Fetch.requestPaused":
                continue

            params     = msg.get("params", {})
            request_id = params.get("requestId", "")
            req        = params.get("request", {})
            url        = req.get("url", "")

            self._captured.append({
                "requestId":    request_id,
                "url":          url,
                "method":       req.get("method", ""),
                "headers":      req.get("headers", {}),
                "post_data":    req.get("postData", ""),
                "resource_type": params.get("resourceType", ""),
                "ts":           datetime.now().isoformat(),
            })

            # Determinar acción
            action = {"type": "continue"}
            if self._modify_fn:
                try:
                    action = self._modify_fn(params) or {"type": "continue"}
                except Exception:
                    action = {"type": "continue"}

            self._dispatch_action(request_id, action)

    def _dispatch_action(self, request_id, action):
        t = action.get("type", "continue")
        if t == "continue":
            extra = {}
            if "headers" in action:
                extra["headers"] = [{"name": k, "value": v}
                                    for k, v in action["headers"].items()]
            self._session.send("Fetch.continueRequest", {"requestId": request_id, **extra})
        elif t == "fail":
            self._session.send("Fetch.failRequest",
                               {"requestId": request_id, "errorReason": "BlockedByClient"})
        elif t == "fulfill":
            body_b64 = base64.b64encode(action.get("body", "").encode()).decode()
            self._session.send("Fetch.fulfillRequest", {
                "requestId":    request_id,
                "responseCode": action.get("status", 200),
                "responseHeaders": [{"name": "content-type", "value": "application/json"}],
                "body":         body_b64,
            })

    def get_captured(self):
        return list(self._captured)

    def stop(self):
        self._running = False
        if self._thread:
            self._thread.join(timeout=2)
        self._session.send("Fetch.disable")
        print(f"  [DT] Interceptor detenido. {len(self._captured)} peticiones capturadas.")


# ────────────────────────────────────────────────────────────
# SECCIÓN 5 — DEOFUSCADOR
# Análisis estático y dinámico de JavaScript ofuscado.
# No depende de la conexión CDP — trabaja sobre strings de código.
# ────────────────────────────────────────────────────────────

# Firmas de empaquetadores conocidos
_PACKER_SIGS = {
    "eval_packer_dean_edwards": re.compile(
        r"eval\(function\(p,a,c,k,e,(?:d|r)\)"
    ),
    "obfuscator_io": re.compile(
        r"var\s+_0x[0-9a-f]{4,6}\s*=\s*\["
    ),
    "jsfuck": re.compile(
        r"(?:\[!\+\[\]|\+\[\]|\+!\+\[\]){5,}"
    ),
    "webpack": re.compile(
        r"__webpack_require__|webpackBootstrap"
    ),
    "rollup": re.compile(
        r"'use strict';.*?Object\.defineProperty\(exports"
    ),
    "base64_eval": re.compile(
        r"eval\(atob\(|eval\(Buffer\.from\("
    ),
}

_HEX_STR    = re.compile(r"\\x([0-9a-fA-F]{2})")
_UNICODE_STR = re.compile(r"\\u([0-9a-fA-F]{4})")
_ATOB_STR   = re.compile(r'atob\("([A-Za-z0-9+/=]{8,})"\)')

# Patrones de strings de credenciales en JS minificado
_SECRET_PATTERNS = [
    ("aws_key",        re.compile(r'(?:AKIA|ASIA|AROA)[A-Z0-9]{16}')),
    ("gcp_key",        re.compile(r'\bAIza[0-9A-Za-z\-_]{35}\b')),
    ("stripe_key",     re.compile(r'\b(?:sk|pk)_(?:test|live)_[0-9a-zA-Z]{24,}\b')),
    ("sendgrid",       re.compile(r'\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b')),
    ("jwt",            re.compile(r'eyJ[A-Za-z0-9+/=_-]{10,}\.[A-Za-z0-9+/=_-]{10,}\.[A-Za-z0-9+/=_-]{10,}')),
    ("private_key",    re.compile(r'-----BEGIN (?:RSA |EC )?PRIVATE KEY-----')),
    ("bearer_token",   re.compile(r'[Bb]earer\s+[A-Za-z0-9\-._~+/]{20,}')),
    ("api_key_param",  re.compile(r'(?i)(?:api.?key|apikey|api.?secret)\s*[:=]\s*["\']([A-Za-z0-9\-_]{16,})["\']')),
]

# Patrón de arrays de strings obfuscator.io
_STRING_ARRAY = re.compile(
    r"var\s+(_0x[0-9a-f]{4,6})\s*=\s*\[((?:\"[^\"]*\"|'[^']*')(?:\s*,\s*(?:\"[^\"]*\"|'[^']*'))*)\]"
)

# Referencias al array: _0xNNNN[0x0] o _0xNNNN('0x0')
_ARRAY_REF = re.compile(r"_0x[0-9a-f]{4,6}\s*[(\[]\s*['\"]?0x([0-9a-f]+)['\"]?\s*[)\]]")


def detect_packer_type(source_code: str) -> list:
    """Identifica empaquetadores/ofuscadores usados en el código."""
    found = []
    for name, pattern in _PACKER_SIGS.items():
        if pattern.search(source_code):
            found.append(name)
    return found


def extract_string_arrays(source_code: str) -> dict:
    """
    Extrae y decodifica los arrays de strings de obfuscator.io.
    Devuelve {nombre_array: [string1, string2, ...]} y un mapa de índices.
    """
    result = {}
    for m in _STRING_ARRAY.finditer(source_code):
        arr_name = m.group(1)
        raw_list = m.group(2)
        # Parsear los strings del array
        strings  = re.findall(r'"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\'', raw_list)
        values   = [a or b for a, b in strings]
        result[arr_name] = values
    return result


def decode_encoded_strings(source_code: str) -> str:
    """
    Decodifica in-place todas las secuencias encoded en el código JS:
    - \\xNN → carácter ASCII
    - \\uNNNN → carácter Unicode
    - atob("...") → contenido decodificado en comentario
    """
    # Hex escape sequences
    def replace_hex(m):
        try:
            return chr(int(m.group(1), 16))
        except Exception:
            return m.group(0)

    # Unicode escape sequences
    def replace_unicode(m):
        try:
            return chr(int(m.group(1), 16))
        except Exception:
            return m.group(0)

    # atob() calls — reemplazar por /* decoded: valor */
    def replace_atob(m):
        try:
            decoded = base64.b64decode(m.group(1)).decode("utf-8", errors="replace")
            return f'/* atob decoded: {decoded[:100]} */'
        except Exception:
            return m.group(0)

    code = _HEX_STR.sub(replace_hex, source_code)
    code = _UNICODE_STR.sub(replace_unicode, code)
    code = _ATOB_STR.sub(replace_atob, code)
    return code


def deobfuscate_eval_packer(source_code: str) -> str:
    """
    Desempaqueta código ofuscado con el Dean Edwards eval packer.
    Reimplementa el decodificador en Python para no ejecutar código externo.

    Formato: eval(function(p,a,c,k,e,d){...}('código',base,count,'palabras',0,{}))
    """
    m = re.search(
        r"eval\(function\(p,a,c,k,e,(?:d|r)\)\{.*?\}\('(.*?)',(\d+),(\d+),'(.*?)'\.split\('\|'\)",
        source_code, re.DOTALL
    )
    if not m:
        return source_code  # No es eval packer o tiene formato diferente

    packed  = m.group(1)
    base    = int(m.group(2))
    count   = int(m.group(3))
    words   = m.group(4).split("|")

    def base_decode(n, base):
        digits = "0123456789abcdefghijklmnopqrstuvwxyz"
        result = 0
        for ch in n:
            result = result * base + digits.index(ch)
        return result

    # Reemplazar referencias del tipo \b(\w+)\b con las palabras decodificadas
    def replace_word(wm):
        word = wm.group(0)
        try:
            idx = base_decode(word, base)
            if 0 <= idx < len(words) and words[idx]:
                return words[idx]
        except Exception:
            pass
        return word

    unpacked = re.sub(r'\b([0-9a-z]+)\b', replace_word, packed)
    return unpacked


def extract_bundled_secrets(source_code: str, source_url: str = "") -> list:
    """
    Busca credenciales hardcodeadas en archivos JS descargados.
    Aplica los mismos patrones que argos.py pero sobre código fuente estático.
    """
    findings = []
    seen     = set()

    for pat_name, pattern in _SECRET_PATTERNS:
        for m in pattern.finditer(source_code):
            val = m.group(1) if m.lastindex else m.group(0)
            val = val.strip()
            sig = f"{pat_name}:{val[:40]}"
            if sig in seen:
                continue
            seen.add(sig)
            line = source_code[:m.start()].count("\n") + 1
            ctx  = source_code[max(0, m.start()-60):m.end()+60].replace("\n", " ")
            findings.append({
                "type":     pat_name,
                "value":    val,
                "line":     line,
                "context":  ctx,
                "url":      source_url,
            })

    return findings


def analyze_script_obfuscation(source_code: str) -> dict:
    """
    Análisis completo de ofuscación de un script JS.
    Devuelve nivel (none/low/medium/high), técnicas detectadas y hallazgos.
    """
    if not source_code or len(source_code) < 50:
        return {"obfuscation_level": "none", "techniques": [], "indicators": {}}

    # ── Indicadores numéricos ──
    hex_count     = len(_HEX_STR.findall(source_code))
    uni_count     = len(_UNICODE_STR.findall(source_code))
    eval_count    = len(re.findall(r'\beval\s*\(', source_code))
    ox_count      = len(re.findall(r'_0x[0-9a-f]{4,6}', source_code))

    # Entropía de identificadores (identificadores cortos = más ofuscado)
    idents        = re.findall(r'\b[a-zA-Z_$][a-zA-Z0-9_$]*\b', source_code)
    avg_len       = (sum(len(i) for i in idents) / len(idents)) if idents else 0
    # Entropía de Shannon de los identificadores cortos (≤3 chars)
    short_ratio   = sum(1 for i in idents if len(i) <= 3) / len(idents) if idents else 0

    # ── Detección de técnicas ──
    packers  = detect_packer_type(source_code)
    str_arrs = extract_string_arrays(source_code)
    secrets  = extract_bundled_secrets(source_code)

    techniques = list(packers)
    if str_arrs:             techniques.append("string_array_rotation")
    if hex_count > 10:       techniques.append("hex_string_encoding")
    if uni_count > 10:       techniques.append("unicode_escape_encoding")
    if eval_count > 2:       techniques.append("dynamic_eval")
    if short_ratio > 0.6:    techniques.append("identifier_mangling")

    # ── Nivel de ofuscación ──
    score = (
        len(packers) * 3 +
        (1 if str_arrs else 0) * 3 +
        min(hex_count // 20, 2) +
        min(uni_count // 20, 2) +
        (1 if eval_count > 2 else 0) +
        (2 if short_ratio > 0.7 else 1 if short_ratio > 0.5 else 0)
    )
    level = "none" if score == 0 else "low" if score <= 2 else "medium" if score <= 5 else "high"

    return {
        "obfuscation_level": level,
        "techniques":        techniques,
        "indicators": {
            "hex_string_count":   hex_count,
            "unicode_count":      uni_count,
            "eval_calls":         eval_count,
            "obfuscator_io_vars": ox_count,
            "avg_identifier_len": round(avg_len, 2),
            "short_id_ratio":     round(short_ratio, 2),
        },
        "string_arrays":    {k: v[:10] for k, v in str_arrs.items()},  # primeros 10 valores
        "secrets_found":    secrets,
    }


def hook_eval(session: CDPSession) -> str:
    """
    Inyecta un hook en eval() que captura todo el código generado dinámicamente.
    Devuelve el scriptId para poder cancelarlo con remove_persistent_script().

    Para leer lo capturado después de que la página cargue:
        captured = inject_js(session, "JSON.stringify(window._argos_eval_captures || [])")
    """
    hook_code = """
    (function() {
        if (window._argos_eval_hooked) return;
        window._argos_eval_hooked = true;
        window._argos_eval_captures = [];
        const _orig_eval = eval;
        eval = function(code) {
            try {
                const entry = {
                    code_preview: String(code).substring(0, 300),
                    length:       String(code).length,
                    ts:           Date.now(),
                    stack:        (new Error()).stack.split('\\n')[2] || ''
                };
                window._argos_eval_captures.push(entry);
            } catch(e) {}
            return _orig_eval.call(this, code);
        };
        eval.toString = function() { return _orig_eval.toString(); };
        // También hookear Function constructor
        const _orig_Function = Function;
        Function = function(...args) {
            const body = args[args.length - 1] || '';
            if (typeof body === 'string' && body.length > 20) {
                window._argos_eval_captures.push({
                    code_preview: String(body).substring(0, 300),
                    length:       String(body).length,
                    ts:           Date.now(),
                    via:          'Function_constructor'
                });
            }
            return new _orig_Function(...args);
        };
        Object.setPrototypeOf(Function, _orig_Function);
    })();
    """
    script_id = inject_js_persistent(session, hook_code)
    print(f"  {G}[DT] eval() hooked — usar inject_js(session, \"JSON.stringify(window._argos_eval_captures)\") para leer{X}")
    return script_id


def read_eval_captures(session: CDPSession) -> list:
    """Lee el contenido capturado por hook_eval() después de que la página cargue."""
    raw = inject_js(session, "JSON.stringify(window._argos_eval_captures || [])")
    if not raw:
        return []
    try:
        return json.loads(raw) if isinstance(raw, str) else []
    except Exception:
        return []


def deobfuscate_file(filepath: str) -> dict:
    """
    Deofusca un archivo JS local. Pipeline completo:
    1. Detectar tipo de ofuscación
    2. Decodificar strings
    3. Desempaquetar eval packer si aplica
    4. Extraer arrays de strings obfuscator.io
    5. Buscar secretos
    6. Guardar resultado
    """
    src_path = Path(filepath)
    if not src_path.exists():
        print(f"  {R}Archivo no encontrado: {filepath}{X}")
        return {}

    source = src_path.read_text(encoding="utf-8", errors="replace")
    print(f"\n  {C}[DEOBF] Analizando {src_path.name} ({len(source)//1024} KB){X}")

    analysis = analyze_script_obfuscation(source)
    print(f"  Nivel: {B}{analysis['obfuscation_level'].upper()}{X} | "
          f"Técnicas: {', '.join(analysis['techniques']) or 'ninguna'}")

    result_code = source
    steps = []

    # Paso 1: decodificar strings
    decoded = decode_encoded_strings(source)
    if decoded != source:
        steps.append("decoded_hex_unicode")
        result_code = decoded

    # Paso 2: desempaquetar eval packer
    if "eval_packer_dean_edwards" in analysis["techniques"]:
        unpacked = deobfuscate_eval_packer(result_code)
        if unpacked != result_code:
            steps.append("unpacked_eval_packer")
            result_code = unpacked
            print(f"  {G}[DEOBF] Eval packer desempaquetado{X}")

    # Paso 3: strings de obfuscator.io
    if analysis["string_arrays"]:
        total_strings = sum(len(v) for v in analysis["string_arrays"].values())
        steps.append(f"extracted_{total_strings}_string_array_values")
        print(f"  {G}[DEOBF] {total_strings} strings del array extraídos{X}")

    # Paso 4: secretos encontrados
    secrets = analysis.get("secrets_found", [])
    if secrets:
        print(f"  {R}{B}[DEOBF] {len(secrets)} secretos encontrados en el código:{X}")
        for s in secrets[:5]:
            print(f"    {R}[{s['type']}] línea {s['line']}: {s['value'][:60]}{X}")

    # Guardar resultado
    out_path = src_path.parent / (src_path.stem + "_deobf" + src_path.suffix)
    # errors="replace": si el deofuscador convirtió escapes \uXXXX de JS a
    # caracteres reales, pueden quedar surrogates sueltos (U+D800–U+DFFF) que
    # UTF-8 no puede codificar. Sin esto, un único surrogate tiraaba toda la
    # escritura y el _deobf.js NO se guardaba (perdimos main.js con un api_key).
    out_path.write_text(result_code, encoding="utf-8", errors="replace")
    print(f"  {G}[DEOBF] Guardado: {out_path}{X}")

    return {
        "original_file":   str(src_path),
        "output_file":     str(out_path),
        "steps_applied":   steps,
        "analysis":        analysis,
        "secrets_found":   secrets,
    }


# ────────────────────────────────────────────────────────────
# CLI STANDALONE
# ────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(description="ARGOS DevTools Expert — extracción y deofuscación")
    ap.add_argument("--port",         type=int, default=9222, help="Puerto CDP (default 9222)")
    ap.add_argument("--url",          type=str, help="Navegar a esta URL antes de extraer")
    ap.add_argument("--mode",         choices=["full","extract","deobfuscate","intercept"], default="full")
    ap.add_argument("--output",       default="devtools_output", help="Directorio de salida")
    ap.add_argument("--deobfuscate",  help="Deofuscar este archivo JS (local o 'auto' para los descargados)")
    ap.add_argument("--hook-eval",    action="store_true", help="Hookear eval() y mostrar código generado")
    ap.add_argument("--screenshot",   action="store_true", help="Solo capturar screenshot")
    ap.add_argument("--inject",       help="Ejecutar código JS en la página y mostrar resultado")
    ap.add_argument("--mobile",       choices=["iphone","android","ipad"], help="Emular dispositivo móvil")
    ap.add_argument("--block",        nargs="+", help="Bloquear URLs (wildcards)")
    ap.add_argument("--set-cookie",   nargs=3, metavar=("NAME","VALUE","DOMAIN"), help="Establecer cookie")
    args = ap.parse_args()

    # ── Modo deofuscación sin CDP ──
    if args.deobfuscate and args.deobfuscate != "auto":
        deobfuscate_file(args.deobfuscate)
        return

    # ── Modo CDP ──
    print(f"\n  {B}{C}ARGOS DevTools Expert{X}")
    print(f"  CDP puerto: {args.port}")

    session = CDPSession(port=args.port)
    try:
        session.connect()
        print(f"  {G}Conectado al navegador{X}")
    except Exception as e:
        print(f"  {R}Error de conexión: {e}{X}")
        print(f"  Asegúrate de que Chrome está corriendo con: --remote-debugging-port={args.port}")
        return

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Activar dominios básicos
    session.send("Network.enable")
    session.send("Page.enable")
    session.send("DOM.enable")

    # Navegar si se especificó URL
    if args.url:
        navigate_to(session, args.url, wait=3.0)

    # Emulación de dispositivo
    if args.mobile:
        emulate_mobile(session, args.mobile)

    # Bloquear URLs
    if args.block:
        block_urls(session, args.block)

    # Establecer cookie
    if args.set_cookie:
        name, value, domain = args.set_cookie
        cookie_set(session, name, value, domain)

    # Inyectar JS
    if args.inject:
        result = inject_js(session, args.inject)
        print(f"\n  {G}Resultado:{X} {result}")

    # Solo screenshot
    if args.screenshot:
        take_screenshot(session, output_dir / "screenshot.jpg")
        session.close()
        return

    # Hook eval
    hook_script_id = None
    if args.hook_eval:
        hook_script_id = hook_eval(session)
        if args.url:
            navigate_to(session, args.url, wait=4.0)

    # Modo extracción completa
    origin = ""
    if args.url:
        parsed = urllib.parse.urlparse(args.url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
    else:
        # Intentar detectar el origen de la pestaña actual
        r = session.send("Runtime.evaluate", {"expression": "location.origin", "returnByValue": True})
        origin = r.get("result", {}).get("value", "")

    if args.mode == "full":
        results = extract_full(session, output_dir, origin, args.url)
        if hook_script_id:
            captures = read_eval_captures(session)
            print(f"\n  {Y}eval() capturas: {len(captures)}{X}")
            for cap in captures[:5]:
                print(f"    [{cap.get('ts','')}] {cap.get('code_preview','')[:100]}")
            (output_dir / "eval_captures.json").write_text(
                json.dumps(captures, indent=2), encoding="utf-8")

    elif args.mode == "extract":
        extract_full(session, output_dir, origin, args.url)

    elif args.mode == "deobfuscate":
        # Descargar fuentes y deofuscar
        src_files = extract_source_files(session, output_dir)
        for sf in src_files:
            fname = output_dir / "source_files" / sf.get("filename", "")
            if fname.exists():
                deobfuscate_file(str(fname))

    elif args.mode == "intercept":
        ic = RequestInterceptor(session)
        ic.start()
        print(f"  {C}Interceptando peticiones... (Ctrl+C para parar){X}")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        captured = ic.get_captured()
        ic.stop()
        out_file = output_dir / "intercepted_requests.json"
        out_file.write_text(json.dumps(captured, indent=2), encoding="utf-8")
        print(f"  {G}Guardado: {out_file}{X}")

    session.close()
    print(f"\n  {G}Listo. Resultados en: {output_dir.resolve()}{X}")


if __name__ == "__main__":
    main()
