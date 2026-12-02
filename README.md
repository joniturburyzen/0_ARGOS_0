# ARGOS

**El ojo que ve tu sesión como el navegador la ve.**

ARGOS audita aplicaciones web desde **dos posiciones simultáneas**: un proxy de red (mitmproxy) que captura el tráfico como Burp, y CDP dentro del propio navegador para ver lo que ningún proxy puede ver — localStorage, IndexedDB, credenciales pre-submit, código desofuscado en runtime, IP real vía WebRTC. Diferencia automáticamente **tu data** de **la del objetivo**, y convierte todo en un checklist de ataque accionable con los valores reales de la sesión.

Y lleva dentro la suite Burp-lite completa: **Repeater, Intruder, Decoder, Match & Replace y Scan** — con una ventaja que Burp no puede tener: *ARGOS vio tu sesión entera; su Intruder usa los tokens reales que capturó, no una wordlist genérica*.

> Herramienta educativa para formación en ciberseguridad y análisis forense web en entornos controlados y autorizados.

---

## Lo que hace en 30 segundos

1. Escribe una URL → ARGOS abre un Chrome instrumentado
2. Navegas con normalidad → ARGOS captura todo lo que la página expone
3. Cada hallazgo aparece **en vivo**, puntuado y con severidad
4. Al detener: checklist de ataque auto-generado, informe HTML, y todos los artefactos forenses en disco

```
Hallazgos: 23 (propios=4, expuestos=19)  Storage: 31
┌─────┬──────────────────┬──────────┬────────────────────────────────┐
│score│tipo              │sev       │valor                           │
├─────┼──────────────────┼──────────┼────────────────────────────────┤
│ 0.97│session_cookie    │critical  │sess=eyJhbGciOiJIUzI1NiJ9...    │
│ 0.91│password          │critical  │P@ssw0rd123 (formulario login) │
│ 0.88│storage_sensitive │high      │authToken → localStorage        │
│ 0.71│ws_frame          │high      │{"user":914,"lat":43.26} (WS)   │
│ 0.54│jwt_token         │medium    │exp:24h · alg:HS256 · no aud    │
└─────┴──────────────────┴──────────┴────────────────────────────────┘
```

---

## El self-filter: deja de subrayarte tu propia contraseña

ARGOS sabe distinguir **tu data** (contraseñas guardadas, tus sesiones, tus tokens) de la data **del objetivo**, y la oculta por defecto. Lo tuyo aparece gris y etiquetado `[PROPIA]` solo si lo pides.

Sin esto, cualquier herramienta de captura te llena la pantalla de tu propio ruido. ARGOS lo filtra — y ese mismo conocimiento alimenta al Intruder (ver abajo).

---

## ARGOS vs Burp Suite

| Capacidades | Burp Suite | ARGOS |
|---|:---:|:---:|
| Ver el interior del navegador (localStorage, IndexedDB, JS globals) | ✗ | ✅ |
| Diferenciar tu data de la del objetivo | ✗ | ✅ `[PROPIA]` |
| Captura pasiva mientras navegas (sin configurar nada) | parcial | ✅ |
| Checklist de ataque puntuado + dependencias | ✗ | ✅ |
| Hookear `eval()` para capturar código desofuscado en runtime | ✗ | ✅ |
| Emulación móvil integrada | ✗ | ✅ iphone / android / ipad |
| Repeater (editar y reenviar crudo) | ✅ | ✅ |
| Intruder (fuzzing sniper) | ✅ | ✅ |
| Decoder / Match & Replace | ✅ | ✅ |
| Scanner / Crawler | ✅ | ✅ nuclei + katana (vía Kali) |
| **Wordlist construida con lo que vio pasar en TU sesión** | ✗ | ✅ 🧠 |
| **Baseline automática + flag de respuestas con TU data** | ✗ | ✅ |

La jugada no es sustituir a Burp en lo suyo: es **encadenar** — ARGOS mapea la sesión y encuentra el material; las pestañas activas lo explotan.

---

## Módulos de captura

| Toggle | Qué hace |
|---|---|
| `--clean` | Chrome con perfil limpio y desechable — no toca tu Chrome real |
| `proxy/mitm` | mitmproxy intercepta HTTPS: bodies y headers que CDP no ve, frames de WebSocket |
| `--devtools` | Extracción profunda al final: DOM, IndexedDB, Cache Storage, JS globals, event listeners, screenshot, code coverage |
| `--hook-eval` | Hookea `eval()` — captura el código que la página genera dinámicamente (páginas ofuscadas) |
| `--deobfuscate` | Deofusca todos los `.js` descargados al cerrar la sesión |
| `--mobile` | Emula iPhone / Android / iPad (UA + viewport + touch) |

Cada sesión genera ~15 artefactos forenses en `output/sessions/<timestamp>/devtools/`.

---

## Las 5 pestañas estilo Burp

### 🎯 Repeater
La grabadora guarda **toda** request que pasa por el navegador (sin necesidad de proxy). Selecciona una en la lista, edítala cruda (`METHOD URL` + headers + body), reenvíala sin sorpresas — sin redirects automáticos, sin normalizaciones — o síguelas hasta 5 saltos. **Diff** contra la response anterior. Un clic → mandarla al Intruder.

### ⚡ Intruder
Fuzzing en modo **sniper** con las cuatro piezas que solo ARGOS puede tener:

| Pieza | Por qué Burp no la tiene |
|---|---|
| **🧠 Wordlist de la sesión** | Params, bodies y hallazgos (usernames, emails, IDs) de lo que la captura vio pasar. Contexto gratis. |
| **auto-§** | Marca solo posiciones atacables: IDs, hex/UUID, JWT `eyJ…`, tokens, Bearer. |
| **Baseline auto** | Envía primero la request original; cada response se compara y las desviaciones (`≠status`, `≠bytes`) saltan solas. |
| **Filtro [PROPIA]** | Respuestas que contienen tu data → fila gris. Tu ruido, apartado. |

Grep marcador, ⏹ parar, confirmación si pasas de 1500 envíos, doble clic → response completo.

### 🔐 Decoder
Input a la izquierda, output a la derecha. Base64 (urlsafe con padding auto), URL, hex, JSON pretty, SHA-256, MD5. Si seleccionas texto, decodifica solo la selección. **output → input** para encadenar.

### ✂️ Match & Replace
Reglas regex de reescritura al vuelo sobre el tráfico del filtro (request/response, header/body). Recarga **en caliente** — cambia una regla sin reiniciar la captura. Se aplican antes de capturar: la cola refleja el tráfico ya modificado.

### 🛰️ Scan *(requiere Kali-WSL)*
El Scanner y el Crawler de Burp, con herramientas de verdad:

- **⚡ nuclei** — 10.000+ templates de vulnerabilidades, filtro de severidad
- **🕷 katana** — crawler de JS y endpoints ocultos
- **nikto** / **whatweb** — escáner clásico y fingerprint de servidor

Target autocompletado (o "usar URL de la sesión"), output en vivo, ⏹ Parar que mata el proceso dentro del Kali, y cada resultado guardado en `output/scans/`.

> ⚠ **nuclei es ruidoso**: un run completo son miles de requests contra el objetivo. Para discreción: filtra severidad, o katana primero y nuclei solo contra endpoints concretos.

---

## Flujo de trabajo recomendado

```
   capturar          entender            explotar
 ────────────────  ────────────────  ──────────────────
 ▶ Iniciar            Hallazgos          Repeater → editar
 navegar por la  →  Cookies/Storage  →  Intruder → auto-§
 página            Relacionar         🧠 wordlist sesión
 (login, forms)     checklist            ↓
                    devtools/          Scan → nuclei/katana
                                       contra lo que importa
```

**Relacionar** correlaciona on-demand cualquier hallazgo seleccionado con todo lo demás que comparte eTLD+1, cookies, emails o tokens — para responder a "¿qué más hay de este usuario/este dominio?".

---

## Instalación

### Requisitos

- Python 3.10+
- Google Chrome
- Windows o macOS *(el módulo de contraseñas guardadas de Chrome solo funciona en Windows)*
- *(opcional)* Kali-WSL con `nuclei`, `katana`, `nikto`, `whatweb` para la pestaña Scan

### Windows

```bash
git clone https://github.com/joniturburyzen/0_ARGOS_0.git
cd 0_ARGOS_0
pip install -r requirements.txt
python argos_eye.py
```

### macOS

```bash
brew install python
git clone https://github.com/joniturburyzen/0_ARGOS_0.git
cd 0_ARGOS_0
pip3 install -r requirements.txt
# si da "externally managed environment":
pip3 install --break-system-packages -r requirements.txt
python3 argos_eye.py
```

**Certificado mitmproxy** (solo si usas `proxy/mitm`): la primera vez, entra en `http://mitm.it` desde el navegador instrumentado e instala el certificado. Una sola vez.

### Kali-WSL para la pestaña Scan (Windows)

```powershell
wsl --install -d kali-linux
wsl -d kali-linux -- sudo apt install -y nuclei katana nikto whatweb
```

---

## Uso

1. Arranca ARGOS Eye (`ARGOS.bat` o el botón flotante del launcher)
2. Escribe la **URL objetivo** (deja el filtro de dominio vacío: se autorrellena)
3. Marca los módulos que quieras y pulsa **▶ Iniciar**
4. Navega por el objetivo — login, dashboards, formularios: cuanto más navegues, más hallazgos
5. **■ Detener** → se genera el checklist y se abre en tu navegador

Los flows A–J con combos de módulos y troubleshooting están documentados en el dossier del proyecto.

---

## Salidas

```
output/
├── sessions/<timestamp>/
│   ├── report.html                # informe de la sesión
│   ├── findings.json              # todos los hallazgos en JSON
│   ├── attack_checklist.html     # checklist puntuado (se abre solo)
│   ├── analysis.txt
│   └── devtools/                  # ~15 artefactos forenses:
│       ├── screenshot.jpg         #   captura de la página
│       ├── cookies.json           #   todas las cookies (incl. HttpOnly)
│       ├── web_storage.json       #   localStorage + sessionStorage
│       ├── source_files/          #   .js deofuscados
│       └── …                      #   DOM, IndexedDB, globals, coverage…
├── scans/                         # resultados nuclei/katana/nikto/whatweb
└── attack_checklist.html
```

La cola cruda del Repeater (`repeater_queue.jsonl`) y las reglas Match & Replace (`mnr_rules.json`) viven en la raíz del proyecto.

---

## Arquitectura

| Fichero | Rol |
|---|---|
| `argos.py` | Motor: CDP, captura, análisis, self-filter, checklist, informes |
| `argos_devtools.py` | Extracción DevTools profunda (storage, DOM, JS, coverage) |
| `argos_repeater.py` | Motor Burp-lite: grabadora de requests, reenvío crudo http.client, decoder, Intruder (`§…§`, auto-§, wordlist de sesión) — **solo stdlib** |
| `argos_eye.py` | GUI Tkinter: hallazgos en vivo, storage, Relacionar, y las 5 pestañas activas |
| `_proxy_addon.py` | Addon mitmproxy generado al vuelo (filtrado + Match & Replace) |
| `xss_receptor.py` | Servidor receptor para demos XSS |
| `demos/` | Escenarios de ataque para clase (XSS, evil extension, CDP exploit) |

`argos_repeater.py` no depende de nada fuera de la stdlib — el motor Burp-lite funciona aunque el resto no.

---

## Uso ético

Herramienta diseñada para formación en ciberseguridad, demostraciones y análisis en entornos controlados. **Úsala únicamente sobre sistemas para los que tengas autorización explícita.** El self-filter `[PROPIA]` existe para protegerte a ti; el resto de capacidades son para proteger a quien auditas.

---

## Licencia

**Todos los derechos reservados** — ver [LICENSE](LICENSE). Puedes descargar, ejecutar y estudiar el código; queda prohibido redistribuirlo, volver a subirlo o usarlo comercialmente sin autorización escrita del autor.