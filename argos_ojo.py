#!/usr/bin/env python3
# argos_ojo.py — botón flotante ARGOS
#
# Click izq : si CDP activo en :9222 → lanza argos_eye conectado al Chrome existente
#             si no hay CDP         → abre Chrome ARGOS + espera + lanza argos_eye
# Click der : cierra el ojo
# Arrastrar : mover
# 2ª instancia (hotkey repetido): toggle mostrar/ocultar (via socket :19222)

import os, sys, time, json, socket, threading, subprocess, urllib.request
import tkinter as tk

ARGOS_DIR     = os.path.dirname(os.path.abspath(__file__))
CDP_PORT      = 9222
CTRL_PORT     = 19222
CHROME        = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
CHROME_PROFILE = os.path.join(ARGOS_DIR, "chrome-profile")

BG = "#123456"
W = H = 68

# ── Utilidades CDP ────────────────────────────────────────────────────────────

def _cdp_alive():
    try:
        r = urllib.request.urlopen(f"http://127.0.0.1:{CDP_PORT}/json/version", timeout=2)
        json.loads(r.read())
        return True
    except Exception:
        return False

# ── Single-instance via socket ────────────────────────────────────────────────

def _try_notify_existing():
    try:
        s = socket.create_connection(("127.0.0.1", CTRL_PORT), timeout=1)
        s.sendall(b"toggle")
        s.close()
        return True
    except Exception:
        return False

def _start_ctrl_server(on_toggle):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind(("127.0.0.1", CTRL_PORT))
    except OSError:
        return
    srv.listen(5)
    def _loop():
        while True:
            try:
                conn, _ = srv.accept()
                data = conn.recv(64)
                conn.close()
                if data == b"toggle":
                    on_toggle()
            except Exception:
                break
    threading.Thread(target=_loop, daemon=True).start()

# ── Lanzadores ────────────────────────────────────────────────────────────────

def _launch_argos_eye():
    py = sys.executable
    if py.lower().endswith("python.exe"):
        py = py[:-10] + "pythonw.exe"
    subprocess.Popen(
        [py, os.path.join(ARGOS_DIR, "argos_eye.py"),
         "--no-fresh-chrome", "--preset-all",
         "--url", "about:blank",
         "--autostart"],
        cwd=ARGOS_DIR,
    )

def _launch_chrome():
    for name in ("SingletonLock", "SingletonSocket", "SingletonCookie"):
        for sub in ("", "Default"):
            p = os.path.join(CHROME_PROFILE, sub, name) if sub else os.path.join(CHROME_PROFILE, name)
            try:
                os.remove(p)
            except Exception:
                pass
    subprocess.Popen([
        CHROME,
        f"--remote-debugging-port={CDP_PORT}",
        "--remote-allow-origins=*",
        f"--user-data-dir={CHROME_PROFILE}",
        "--profile-directory=Default",
        "--no-first-run",
        "--no-default-browser-check",
    ])

def _do_action():
    if _cdp_alive():
        _launch_argos_eye()
        return True
    _launch_chrome()
    alive = False
    for _ in range(15):
        time.sleep(1)
        if _cdp_alive():
            alive = True
            break
    _launch_argos_eye()
    return alive

# ── Main: si ya hay instancia, toggle y salir ─────────────────────────────────

if _try_notify_existing():
    sys.exit(0)

# ── GUI ───────────────────────────────────────────────────────────────────────

root = tk.Tk()
root.overrideredirect(True)
root.attributes("-topmost", True)
root.attributes("-transparentcolor", BG)
root.configure(bg=BG)

sw = root.winfo_screenwidth()
root.geometry(f"{W}x{H}+{sw - W - 24}+{100}")

cv = tk.Canvas(root, width=W, height=H, bg=BG, highlightthickness=0, bd=0)
cv.pack()

cv.create_oval(3, 3, W-3, H-3, fill="#080820", outline="#2244bb", width=2)
_ojo = cv.create_text(W//2, H//2, text="👁", font=("Segoe UI Emoji", 28), fill="#4477ee")

_d = {"x": 0, "y": 0, "moved": False, "busy": False}

def _press(e):
    _d["x"] = e.x; _d["y"] = e.y; _d["moved"] = False

def _drag(e):
    dx = e.x - _d["x"]; dy = e.y - _d["y"]
    if abs(dx) > 2 or abs(dy) > 2:
        _d["moved"] = True
        root.geometry(f"+{root.winfo_x()+dx}+{root.winfo_y()+dy}")

def _release(e):
    if _d["moved"] or _d["busy"]:
        return
    _d["busy"] = True
    cv.itemconfig(_ojo, fill="#99ccff")
    def _work():
        ok = True
        try:
            ok = _do_action()
        finally:
            _d["busy"] = False
            if ok:
                root.after(300, lambda: cv.itemconfig(_ojo, fill="#4477ee"))
            else:
                # CDP no respondió en 15 s: ojo en rojo 2.5 s como aviso
                root.after(0, lambda: cv.itemconfig(_ojo, fill="#ff5a5a"))
                root.after(2500, lambda: cv.itemconfig(_ojo, fill="#4477ee"))
    threading.Thread(target=_work, daemon=True).start()

def _toggle():
    if root.state() == "withdrawn":
        root.deiconify()
        root.attributes("-topmost", True)
    else:
        root.withdraw()

cv.bind("<Button-1>", _press)
cv.bind("<B1-Motion>", _drag)
cv.bind("<ButtonRelease-1>", _release)
cv.bind("<Button-3>", lambda e: root.destroy())

_start_ctrl_server(lambda: root.after(0, _toggle))

root.mainloop()
