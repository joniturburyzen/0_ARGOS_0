"""
ARGOS — GUI
"""

import tkinter as tk
from tkinter import ttk
import threading, sys, os, time, random, socket, subprocess, json
from pathlib import Path
from urllib.parse import urlparse

ARGOS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ARGOS_DIR))
try:
    import argos
except ModuleNotFoundError:
    # Fallback to vault path in AppData
    appdata = os.environ.get("APPDATA", r"C:\Users\user\AppData\Roaming")
    vault_path = Path(appdata) / ".appdata" / "ARGOS"
    if str(vault_path) not in sys.path:
        sys.path.insert(0, str(vault_path))
    import argos

# Colors: Cyberpunk Terminal Palette
BG      = "#080b0f"  # OLED black
FG      = "#e6edf3"  # Cool white
ACCENT  = "#161b22"  # Dark gray
GREEN   = "#00ff66"  # Neon green
RED     = "#ff3366"  # Neon red
YELLOW  = "#ffcc00"  # Neon yellow
GRAY    = "#8b949e"  # Dimmed gray
CYAN    = "#00e5ff"  # Neon cyan
PURPLE  = "#d2a8ff"  # Neon purple

SCORE_COLOR = {10: RED, 9: RED, 8: YELLOW, 7: YELLOW, 6: GREEN, 5: GREEN}


class InteractiveEye:
    def __init__(self, canvas, cx, cy, rx, ry, ir, color=CYAN, behavior="track", draw_sclera=True):
        self.canvas = canvas
        self.cx = cx
        self.cy = cy
        self.rx = rx
        self.ry = ry
        self.ir = ir
        self.color = color
        self.behavior = behavior
        self.is_blinking = False
        
        self.target_x = cx
        self.target_y = cy
        
        # Sclera (background oval)
        if draw_sclera:
            self.sclera = canvas.create_oval(
                cx - rx, cy - ry,
                cx + rx, cy + ry,
                fill="#0b0d12", outline=color, width=2
            )
        else:
            self.sclera = None
        
        # Iris
        self.iris = canvas.create_oval(
            cx - ir, cy - ir,
            cx + ir, cy + ir,
            fill=color, outline=""
        )
        
        # Pupil
        self.pupil = canvas.create_oval(
            cx - ir/2, cy - ir/2,
            cx + ir/2, cy + ir/2,
            fill="#080b0f", outline=""
        )
        
        # Reflection Highlight
        self.highlight = canvas.create_oval(
            cx - ir/2.5, cy - ir/2.5,
            cx - ir/6, cy - ir/6,
            fill="#ffffff", outline=""
        )

        # If behavior is random, schedule random target gazes
        if self.behavior == "random":
            self.schedule_random_gaze()
            
        # Start random independent blinking
        self.canvas.after(random.randint(1000, 6000), self.schedule_random_blink)

    def schedule_random_gaze(self):
        # Shift target gaze point randomly
        self.target_x = self.cx + random.randint(-150, 150)
        self.target_y = self.cy + random.randint(-150, 150)
        # Saccade timing: human eyes shift gaze every 1.5 to 4 seconds
        self.canvas.after(random.randint(1500, 4000), self.schedule_random_gaze)

    def schedule_random_blink(self):
        self.blink()
        self.canvas.after(random.randint(2500, 7500), self.schedule_random_blink)

    def update(self, target_x, target_y):
        if self.is_blinking:
            return
            
        dx = target_x - self.cx
        dy = target_y - self.cy
        distance = (dx**2 + dy**2)**0.5
        
        # Limit iris movement to stay inside sclera bounds
        max_dx = max(1, self.rx - self.ir - 2)
        max_dy = max(1, self.ry - self.ir - 2)
        
        if distance > 0:
            ux = dx / distance
            uy = dy / distance
            factor = min(distance, 12)
            move_x = ux * factor * (max_dx / 12)
            move_y = uy * factor * (max_dy / 12)
        else:
            move_x = 0
            move_y = 0
            
        ix, iy = self.cx + move_x, self.cy + move_y
        
        self.canvas.coords(self.iris, ix - self.ir, iy - self.ir, ix + self.ir, iy + self.ir)
        pr = self.ir / 2
        self.canvas.coords(self.pupil, ix - pr, iy - pr, ix + pr, iy + pr)
        hr = self.ir / 5
        self.canvas.coords(self.highlight, ix - pr - hr, iy - pr - hr, ix - pr + hr, iy - pr + hr)

    def blink(self):
        if self.is_blinking:
            return
        self.is_blinking = True
        
        # Hide pupil/iris
        self.canvas.itemconfigure(self.iris, state=tk.HIDDEN)
        self.canvas.itemconfigure(self.pupil, state=tk.HIDDEN)
        self.canvas.itemconfigure(self.highlight, state=tk.HIDDEN)
        
        # Show closed eye
        if self.sclera:
            self.canvas.itemconfigure(self.sclera, fill="#080b0f", outline="#21262d")
        
        def reopen():
            self.canvas.itemconfigure(self.iris, state=tk.NORMAL)
            self.canvas.itemconfigure(self.pupil, state=tk.NORMAL)
            self.canvas.itemconfigure(self.highlight, state=tk.NORMAL)
            if self.sclera:
                self.canvas.itemconfigure(self.sclera, fill="#0b0d12", outline=self.color)
            self.is_blinking = False
            
        self.canvas.after(180, reopen)


class ArgosGUI:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("ARGOS — CDP Traffic Analyzer")
        
        # Centering the window with larger size
        w, h = 450, 650
        x = (self.root.winfo_screenwidth() - w) // 2
        y = (self.root.winfo_screenheight() - h) // 2
        self.root.geometry(f"{w}x{h}+{x}+{y}")
        self.root.resizable(False, False)
        self.root.attributes("-topmost", True)
        self.root.configure(bg=BG)

        self.stop_flag     = [False]
        self.thread        = None
        self.counts        = {}      # type -> count (solo hallazgos reales)
        self.fp_count      = 0       # FP descartados
        self.dating_count  = 0       # perfiles de citas
        self._running      = False
        self._stop_reason  = None    # "chrome_closed" | None
        self._mobile_running  = False
        self._mobile_proc     = None
        self._mobile_thread   = None
        self._mobile_offset   = 0
        self.eyes         = []
        self.main_eye     = None

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        
        # Mouse movement listener for eyes
        self.root.bind("<Motion>", self._on_mouse_move)
        # Start random eyes animation loop
        self.root.after(100, self._animate_random_eyes)

    def _build_ui(self):
        # ── Main Canvas (Fills entire window to draw grid + eyes everywhere) ──
        self.main_canvas = tk.Canvas(self.root, width=450, height=650, bg=BG, highlightthickness=0, bd=0)
        self.main_canvas.pack(fill="both", expand=True)
        
        # Draw background gridlines across the entire window
        for i in range(0, 450, 30):
            self.main_canvas.create_line(i, 0, i, 650, fill="#0f141c", width=1)
        for j in range(0, 650, 30):
            self.main_canvas.create_line(0, j, 450, j, fill="#0f141c", width=1)
            
        # Draw bottom divider of header
        self.main_canvas.create_line(0, 119, 450, 119, fill="#161b22", width=1)

        # ASCII Title
        ascii_art = (
            "  _   ___  ___  ___  ___ \n"
            " /_\\ | _ \\/ __|/ _ \\/ __|\n"
            "/ _ \\|   / (_ | (_) \\__ \\\n"
            "/_/ \\_\\_|_\\\\___|\\___/|___/"
        )
        self.main_canvas.create_text(
            115, 20, text=ascii_art, anchor="nw",
            font=("Consolas", 10, "bold"), fill=GREEN
        )
        self.main_canvas.create_text(
            117, 85, text="ANALIZADOR DE TRÁFICO CDP", anchor="nw",
            font=("Consolas", 8, "bold"), fill=CYAN
        )

        # Curated list of eyes: only in clearly empty spaces (11 eyes total)
        # Main eye is green, others are colored differently and have margin margins so they don't clip the borders.
        eyes_def = [
            # Main tracking eye (large, green, positioned on the left as a logo)
            (55, 60, 32, 22, 14, GREEN, "track"),
            
            # Header random eyes (right of the title)
            (325, 40, 18, 12, 7, CYAN, "random"),
            (380, 70, 24, 16, 10, PURPLE, "random"),
            (420, 35, 12, 8, 5, RED, "random"),
            (335, 85, 11, 7, 4, YELLOW, "random"),
            
            # Gap 1 (between Checkbutton and Buttons) - placed in safe left/right margin columns
            (20, 248, 10, 7, 4, CYAN, "random"),
            (430, 248, 10, 7, 4, PURPLE, "random"),
            
            # Gap 2 (between Buttons and Status Bar) - placed in safe left/right margins
            (20, 305, 9, 6, 3, RED, "random"),
            (430, 305, 9, 6, 3, YELLOW, "random"),
            
            # Gap 3 (near bottom totals) - placed in safe left/right margins
            (20, 582, 10, 7, 4, CYAN, "random"),
            (430, 582, 10, 7, 4, PURPLE, "random"),
        ]

        self.eyes = []
        for defs in eyes_def:
            cx, cy, rx, ry, ir, color, behavior = defs
            eye = InteractiveEye(
                self.main_canvas, cx=cx, cy=cy, rx=rx, ry=ry, ir=ir,
                color=color, behavior=behavior, draw_sclera=True
            )
            self.eyes.append(eye)
            if behavior == "track":
                self.main_eye = eye

        # ── Instantiating Widgets ──
        # Label: URL/Domain
        self.lbl_url = tk.Label(
            self.root, text="URL O DOMINIO OBJETIVO (OPCIONAL):",
            font=("Consolas", 9, "bold"), fg=CYAN, bg=BG
        )
        self.main_canvas.create_window(225, 140, window=self.lbl_url, anchor="center")

        # Entry container
        self.entry_container = tk.Frame(self.root, bg="#21262d", bd=1)
        self.url_entry = tk.Entry(
            self.entry_container, font=("Consolas", 10),
            bg="#0b0d12", fg=FG, insertbackground=FG,
            relief="flat", bd=2
        )
        self.url_entry.pack(fill="x", padx=1, pady=1)
        self.url_entry.focus_set()
        
        def on_focus_in(e):
            self.entry_container.configure(bg=CYAN)
        def on_focus_out(e):
            self.entry_container.configure(bg="#21262d")
            
        self.url_entry.bind("<FocusIn>", on_focus_in)
        self.url_entry.bind("<FocusOut>", on_focus_out)
        self.main_canvas.create_window(225, 175, window=self.entry_container, width=390, height=26, anchor="center")

        # Guide text
        self.lbl_guide = tk.Label(
            self.root, text="Si especificas un dominio, filtrará y capturará solo ese tráfico.",
            font=("Consolas", 7), fg=GRAY, bg=BG
        )
        self.main_canvas.create_window(225, 202, window=self.lbl_guide, anchor="center")

        # Checkbutton — limpiar Chrome
        self.clean_var = tk.BooleanVar(value=False)
        self.clean_check = tk.Checkbutton(
            self.root, text="Iniciar limpio (borrar cookies y caché de Chrome)",
            variable=self.clean_var,
            font=("Consolas", 9), fg=YELLOW, bg=BG, selectcolor=BG,
            activebackground=BG, activeforeground=YELLOW,
            anchor="w", bd=0, highlightthickness=0
        )
        self.main_canvas.create_window(225, 213, window=self.clean_check, anchor="center")

        # Checkbutton — modo proxy (mitmproxy)
        _proxy_label = "Modo proxy (mitmproxy) — captura TODO el sistema"
        if not argos.MITMPROXY_AVAILABLE:
            _proxy_hint = getattr(argos, "MITMPROXY_ERROR", "pip install mitmproxy")
            _proxy_label += f"  [{_proxy_hint}]"
        self.proxy_var = tk.BooleanVar(value=False)
        self.proxy_check = tk.Checkbutton(
            self.root, text=_proxy_label,
            variable=self.proxy_var,
            state="normal" if argos.MITMPROXY_AVAILABLE else "disabled",
            font=("Consolas", 9), fg=CYAN, bg=BG, selectcolor=BG,
            activebackground=BG, activeforeground=CYAN,
            disabledforeground="#444c56",
            anchor="w", bd=0, highlightthickness=0
        )
        self.main_canvas.create_window(225, 233, window=self.proxy_check, anchor="center")

        # Botón — Proxy Móvil (mitmdump standalone para interceptar app nativa)
        _mobile_ok = argos.MITMPROXY_AVAILABLE
        self.btn_mobile = tk.Button(
            self.root, text="📱 PROXY MÓVIL",
            font=("Consolas", 9, "bold"),
            bg="#1a1a2e" if _mobile_ok else "#21262d",
            fg="#cc99ff" if _mobile_ok else "#444c56",
            activebackground="#2a2a4e", activeforeground="#dd99ff",
            relief="flat", cursor="hand2" if _mobile_ok else "arrow",
            state="normal" if _mobile_ok else "disabled",
            command=self._toggle_mobile_proxy
        )
        self.main_canvas.create_window(225, 254, window=self.btn_mobile, width=200, height=20, anchor="center")

        # Start/Stop Button Frame
        self.frame_btn = tk.Frame(self.root, bg=BG)
        self.btn_start = tk.Button(
            self.frame_btn, text="START Captura",
            font=("Consolas", 11, "bold"),
            bg=GREEN, fg="#080b0f", activebackground="#00cc52",
            activeforeground="#080b0f",
            width=14, relief="flat", cursor="hand2",
            command=self._start
        )
        self.btn_start.pack(side="left", expand=True, padx=4)
        
        self.btn_stop = tk.Button(
            self.frame_btn, text="STOP Captura",
            font=("Consolas", 11, "bold"),
            bg=RED, fg="#080b0f", activebackground="#cc2452",
            activeforeground="#080b0f",
            width=14, relief="flat", cursor="hand2",
            state="disabled", command=self._stop
        )
        self.btn_stop.pack(side="right", expand=True, padx=4)

        # Button Hover Events
        def on_enter_start(e):
            if self.btn_start["state"] != "disabled":
                self.btn_start.configure(bg="#33ff85")
        def on_leave_start(e):
            if self.btn_start["state"] != "disabled":
                self.btn_start.configure(bg=GREEN)
                
        def on_enter_stop(e):
            if self.btn_stop["state"] != "disabled":
                self.btn_stop.configure(bg="#ff668f")
        def on_leave_stop(e):
            if self.btn_stop["state"] != "disabled":
                self.btn_stop.configure(bg=RED)

        self.btn_start.bind("<Enter>", on_enter_start)
        self.btn_start.bind("<Leave>", on_leave_start)
        self.btn_stop.bind("<Enter>", on_enter_stop)
        self.btn_stop.bind("<Leave>", on_leave_stop)
        self.main_canvas.create_window(225, 295, window=self.frame_btn, width=390, height=36, anchor="center")

        # Status Panel (Terminal style)
        self.status_var = tk.StringVar(value="[+] Sistema listo para escanear.")
        self.status_frame = tk.Frame(self.root, bg="#0d121a", bd=1, relief="solid")
        lbl_status = tk.Label(
            self.status_frame, textvariable=self.status_var,
            font=("Consolas", 9), fg=GREEN, bg="#0d121a",
            anchor="center", justify="center", wraplength=360,
            pady=6
        )
        lbl_status.pack(fill="x")
        self.main_canvas.create_window(225, 352, window=self.status_frame, width=390, height=45, anchor="center")

        # Label: Findings
        self.lbl_findings = tk.Label(
            self.root, text="HALLAZGOS DETECTADOS:", font=("Consolas", 9, "bold"),
            fg=CYAN, bg=BG
        )
        self.main_canvas.create_window(225, 402, window=self.lbl_findings, anchor="center")

        # Treeview Frame & Table
        self.frame_list = tk.Frame(self.root, bg="#161b22", bd=1)
        self.tree = ttk.Treeview(self.frame_list, columns=("score", "type", "value"), show="headings")
        self.tree.heading("score", text="★")
        self.tree.heading("type",  text="Tipo de Alerta")
        self.tree.heading("value", text="Valor")
        self.tree.column("score", width=35,  anchor="center")
        self.tree.column("type",  width=135, anchor="w")
        self.tree.column("value", width=195, anchor="w")

        style = ttk.Style()
        style.theme_use("default")
        style.configure("Treeview", 
                        background="#0b0d12", 
                        foreground=FG,
                        fieldbackground="#0b0d12", 
                        rowheight=22,
                        font=("Consolas", 9),
                        gridcolor="#161b22")
        style.configure("Treeview.Heading", 
                        background="#161b22", 
                        foreground=CYAN,
                        font=("Consolas", 9, "bold"),
                        relief="flat")
        style.map("Treeview", 
                  background=[("selected", "#1a365d")],
                  foreground=[("selected", CYAN)])

        sb = ttk.Scrollbar(self.frame_list, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.main_canvas.create_window(225, 505, window=self.frame_list, width=390, height=164, anchor="center")

        # Totals + Folder
        self.total_var = tk.StringVar(value="0 reales  ·  0 FP filtrados")
        self.lbl_total = tk.Label(
            self.root, textvariable=self.total_var,
            font=("Consolas", 9, "bold"), fg=CYAN, bg=BG
        )
        self.main_canvas.create_window(225, 595, window=self.lbl_total, anchor="center")

        # Heartbeat / estado vivo
        self.heartbeat_var = tk.StringVar(value="")
        self.lbl_heartbeat = tk.Label(
            self.root, textvariable=self.heartbeat_var,
            font=("Consolas", 7), fg=GRAY, bg=BG
        )
        self.main_canvas.create_window(225, 613, window=self.lbl_heartbeat, anchor="center")

        self.dir_var = tk.StringVar(value="")
        self.lbl_dir = tk.Label(
            self.root, textvariable=self.dir_var,
            font=("Consolas", 7), fg="#444c56", bg=BG,
            wraplength=360
        )
        self.main_canvas.create_window(225, 628, window=self.lbl_dir, anchor="center")

    # ── Lógica ──
    def _on_mouse_move(self, event):
        canvas_x = event.x - self.main_canvas.winfo_x()
        canvas_y = event.y - self.main_canvas.winfo_y()
        if self.main_eye:
            self.main_eye.update(canvas_x, canvas_y)

    def _animate_random_eyes(self):
        for eye in self.eyes:
            if eye.behavior == "random":
                eye.update(eye.target_x, eye.target_y)
        self.root.after(100, self._animate_random_eyes)

    def _set_running(self, running):
        self._running = running
        self.btn_start.configure(state="disabled" if running else "normal",
                                 bg="#21262d" if running else GREEN,
                                 fg=GRAY if running else "#080b0f")
        self.btn_stop.configure(state="normal" if running else "disabled",
                                bg=RED if running else "#21262d",
                                fg="#080b0f" if running else GRAY)
        self.url_entry.configure(state="disabled" if running else "normal")
        if not running:
            self.heartbeat_var.set("")

    def _heartbeat(self):
        if not self._running:
            return
        ts = time.strftime("%H:%M:%S")
        real   = sum(self.counts.values())
        fps    = self.fp_count
        dating = self.dating_count
        self.heartbeat_var.set(f"activo {ts} — {real} hallazgos / {fps} FP")
        self.root.after(2000, self._heartbeat)

    def _start(self):
        raw = self.url_entry.get().strip()
        target_url    = raw if raw.startswith("http") else (f"https://{raw}" if raw else None)
        domain_filter = None
        if target_url:
            try:
                domain_filter = urlparse(target_url).netloc or raw
            except:
                domain_filter = raw

        self.stop_flag    = [False]
        self.counts       = {}
        self.fp_count     = 0
        self.dating_count = 0
        self._stop_reason = None
        # Limpiar tabla
        for row in self.tree.get_children():
            self.tree.delete(row)
        self.total_var.set("0 reales  ·  0 FP filtrados")
        self.heartbeat_var.set("")
        self.dir_var.set(str(argos.OUTPUT_DIR))
        self._set_running(True)

        label = f"[▶] Capturando{' — ' + domain_filter if domain_filter else ' (todo el tráfico)'}..."
        self.status_var.set(label)

        self.thread = threading.Thread(
            target=self._run,
            args=(target_url, domain_filter, self.clean_var.get(), self.proxy_var.get()),
            daemon=True,
        )
        self.thread.start()
        self.root.after(2000, self._heartbeat)

    def _run(self, target_url, domain_filter, clean_start=False, proxy_mode=False):
        error_msg       = None
        self._stop_reason = None  # "chrome_closed" | None

        try:
            argos.run_argos(
                target_url=target_url,
                domain_filter=domain_filter,
                stop_flag=self.stop_flag,
                on_finding=self._on_finding,
                clean_start=clean_start,
                proxy_mode=proxy_mode,
                skip_exploit_menu=True,
            )
        except Exception as e:
            error_msg = str(e)
        finally:
            def _finish(err=error_msg):
                real  = sum(self.counts.values())
                fps   = self.fp_count
                if err:
                    self.status_var.set(f"[✗] ERROR: {err}")
                elif self._stop_reason == "chrome_closed":
                    self.status_var.set(
                        f"[!] Chrome cerró la conexión — {real} hallazgos guardados"
                    )
                else:
                    self.status_var.set(
                        f"[■] Sesión finalizada — {real} hallazgos reales, {fps} FP descartados"
                    )
                self._set_running(False)
            self.root.after(200, _finish)

    def _on_finding(self, f):
        # Mensajes de control interno (no son hallazgos reales)
        ftype = f.get("type", "")
        if ftype == "_chrome_closed":
            self._stop_reason = "chrome_closed"
            return
        if ftype == "_error":
            return

        def _update():
            is_fp     = f.get("fp_suspect", False)
            is_dating = f.get("is_dating_profile", False)

            if is_fp:
                self.fp_count += 1
            elif is_dating:
                self.dating_count += 1
                score = f.get("score", 5)
                col   = PURPLE
                label = f.get("type", "dating")
                val   = f.get("value", "")[:40]
                self.tree.insert("", 0, values=("♥", label, val), tags=("dating",))
                self.tree.tag_configure("dating", foreground=col)
            else:
                score = f["score"]
                col   = SCORE_COLOR.get(score, GREEN)
                label = f["type"]
                val   = f["value"][:40]
                self.tree.insert("", 0, values=(f"{'★'*min(score//2,5)}", label, val),
                                 tags=(str(score),))
                self.tree.tag_configure(str(score), foreground=col)
                self.counts[label] = self.counts.get(label, 0) + 1

            real    = sum(self.counts.values())
            fps     = self.fp_count
            dating  = self.dating_count
            self.total_var.set(f"{real} reales  ·  {fps} FP filtrados")

        self.root.after(0, _update)

    # ── Proxy Móvil ────────────────────────────────────────────────────
    def _toggle_mobile_proxy(self):
        if self._mobile_running:
            self._stop_mobile_proxy()
        else:
            self._start_mobile_proxy()

    def _start_mobile_proxy(self):
        if not argos.MITMPROXY_AVAILABLE:
            return
        port = 8080
        # IP local LAN
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
        except Exception:
            local_ip = "127.0.0.1"

        queue_path = argos.ARGOS_DIR / "proxy_queue.jsonl"
        queue_path.write_text("", encoding="utf-8")
        self._mobile_offset = 0

        addon_path = argos.ARGOS_DIR / "_proxy_addon.py"

        try:
            self._mobile_proc = subprocess.Popen(
                [argos._MITMDUMP_BIN, "-p", str(port), "-s", str(addon_path),
                 "-q", "--set", "block_global=false"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
        except Exception as e:
            self.status_var.set(f"[✗] mitmdump error: {e}")
            return

        self._mobile_running = True
        self.btn_mobile.configure(
            text="⏹ PARAR MÓVIL",
            bg="#3a1a1a", fg=RED,
            activebackground="#4a2a2a"
        )
        self.status_var.set(
            f"[📱] Proxy activo — configura el móvil: proxy {local_ip}:{port}"
            f"  |  instala CA: mitm.it"
        )
        self._mobile_thread = threading.Thread(
            target=self._mobile_poll, args=(queue_path,), daemon=True
        )
        self._mobile_thread.start()

    def _stop_mobile_proxy(self):
        self._mobile_running = False
        if self._mobile_proc:
            try:
                self._mobile_proc.terminate()
            except Exception:
                pass
            self._mobile_proc = None
        self.btn_mobile.configure(
            text="📱 PROXY MÓVIL",
            bg="#1a1a2e", fg="#cc99ff",
            activebackground="#2a2a4e"
        )
        self.status_var.set("[■] Proxy móvil detenido.")

    def _mobile_poll(self, queue_path: Path):
        while self._mobile_running:
            try:
                with open(queue_path, "r", encoding="utf-8") as f:
                    f.seek(self._mobile_offset)
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            entry = json.loads(line)
                            text = entry.get("text", "")
                            url  = entry.get("url", "")
                            src  = entry.get("source", "")
                            # Detectar tokens de auth móvil
                            if "authorization" in src.lower() or "set-cookie" in src.lower():
                                short = text[:120].replace("\n", " ")
                                self.root.after(0, lambda s=short, u=url: self._mobile_hit(s, u))
                        except Exception:
                            pass
                    self._mobile_offset = f.tell()
            except Exception:
                pass
            time.sleep(1.5)

    def _mobile_hit(self, text: str, url: str):
        self.tree.insert("", 0,
            values=("📱", "mobile-auth", text[:40]),
            tags=("mobile",)
        )
        self.tree.tag_configure("mobile", foreground="#cc99ff")
        real = sum(self.counts.values()) + self.tree.index(self.tree.get_children()[0]) + 1
        self.total_var.set(f"{self.tree.index(tk.END)} capturas móvil")

    # ── Fin Proxy Móvil ────────────────────────────────────────────────

    def _stop(self):
        self.stop_flag[0] = True
        self.status_var.set("[*] Deteniendo captura...")

    def _on_close(self):
        self.stop_flag[0] = True
        if self._mobile_running:
            self._stop_mobile_proxy()
        self.root.destroy()

    def run(self):
        self.root.mainloop()


if __name__ == "__main__":
    ArgosGUI().run()
