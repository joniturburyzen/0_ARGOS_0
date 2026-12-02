#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ARGOS Eye — interfaz Tkinter para ARGOS. Sin terminal, sin instalar nada.

Lanza ARGOS desde una ventana, muestra hallazgos en vivo con self-filter
(tu propia data oculta por defecto — deja de subrayarte tu contraseña),
cookies/storage, "Relacionar" on-demand por dominio, log interno (captura
el stdout de ARGOS) y abre el checklist de ataque al terminar.

No es un producto nuevo: cablea lo que ARGOS ya sabe hacer
(run_argos + on_finding + on_storage + generate_attack_checklist).

Uso:  python argos_eye.py
"""
import json
import os
import re
import sys
import queue
import threading
import webbrowser
from urllib.parse import urlparse
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import argos
import argos_repeater as arep
from argos import OUTPUT_DIR

_ANSI = re.compile(r'\x1b\[[0-9;]*m')

# ── eTLD+1 naive (sin dependencia) ───────────────────────────────────────────
_CCTLD = {"uk", "jp", "au", "nz", "br", "mx", "ar", "kr", "cn", "tw", "za",
          "il", "in", "id", "th", "sg", "hk", "tr", "ru", "pl", "se", "no", "fi"}


def registrable_domain(host: str) -> str:
    if not host:
        return ""
    h = host.lower().lstrip(".")
    parts = h.split("/")[0].split(":")[0].split(".")
    parts = [p for p in parts if p]
    if len(parts) >= 3 and len(parts[-2]) == 2 and parts[-1] in _CCTLD:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return h


def host_of(url: str) -> str:
    try:
        return urlparse(url).netloc.lower()
    except Exception:
        return ""


# ── Stream que captura stdout y lo pasa a la cola (thread-safe) ───────────────
class QStream:
    def __init__(self, q, kind="log"):
        self.q = q
        self.kind = kind
        self.buf = ""

    def write(self, s):
        self.buf += s
        while "\n" in self.buf:
            line, self.buf = self.buf.split("\n", 1)
            line = _ANSI.sub("", line).rstrip()
            if line:
                self.q.put((self.kind, line))

    def flush(self):
        pass


# ── Worker: ejecuta run_argos en un hilo ─────────────────────────────────────
class ArgosWorker(threading.Thread):
    def __init__(self, target_url, domain_filter, opts, stop_flag, q):
        super().__init__(daemon=True)
        self.target_url = target_url or None
        self.domain_filter = domain_filter or None
        self.opts = opts
        self.stop = stop_flag
        self.q = q

    def _on_finding(self, f):
        self.q.put(("finding", f))

    def _on_storage(self, sfs):
        self.q.put(("storage", list(sfs)))

    def run(self):
        self.q.put(("status", "Capturando…"))
        old_out, old_err = sys.stdout, sys.stderr
        cap = QStream(self.q, "log")
        sys.stdout = cap
        sys.stderr = cap
        try:
            argos.run_argos(
                self.target_url,
                domain_filter=self.domain_filter,
                stop_flag=self.stop,
                on_finding=self._on_finding,
                on_storage=self._on_storage,
                skip_exploit_menu=True,   # evita input() que colgaría la GUI
                fresh_chrome="--no-fresh-chrome" not in sys.argv,  # False si viene del ojo flotante
                **self.opts,
            )
            self.q.put(("done", (True, "Sesión completada.")))
        except Exception as e:
            self.q.put(("done", (False, f"Error: {e}")))
        finally:
            sys.stdout, sys.stderr = old_out, old_err


# ── colores por severidad ────────────────────────────────────────────────────
SEV_FG = {
    "critical": "#ff5a5a", "high": "#ff9650", "medium": "#ffc850",
    "low": "#78b4ff", "own_session": "#909090", "exposed": "#ffc850",
    "info": "#b4b4b4",
}


def sev_fg(sev):
    return SEV_FG.get((sev or "").lower(), "#c8c8c8")


class ArgosEye(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("ARGOS Eye — espejo con evidencia")
        self.geometry("1280x760")

        self.findings = []
        self.storage = []
        self.worker = None
        self.stop_flag = [False]
        self.q = queue.Queue()
        self._rep_prev = None          # última response formateada (para diff)
        self._rep_reqs = []            # requests cargadas del repeater_queue
        self._mnr_rules = []           # reglas Match&Replace en el GUI

        self._build_ui()
        self.after(100, self._drain)
        if "--preset-all" in sys.argv:
            self.chk_proxy.set(1)
            self.chk_devtools.set(1)
            self.chk_hook.set(1)
            self.chk_deobf.set(1)
        if "--url" in sys.argv:
            idx = sys.argv.index("--url")
            if idx + 1 < len(sys.argv):
                self.url_var.set(sys.argv[idx + 1])
        if "--autostart" in sys.argv:
            self.after(600, self.start)

    # ── UI ──────────────────────────────────────────────────────────────────
    def _build_ui(self):
        # ── Barra de control ──
        top = ttk.Frame(self, padding=6)
        top.pack(fill=tk.X)

        ttk.Label(top, text="URL objetivo:").grid(row=0, column=0, sticky=tk.W)
        self.url_var = tk.StringVar()
        e = ttk.Entry(top, textvariable=self.url_var, width=52)
        e.grid(row=0, column=1, sticky=tk.EW)
        e.bind("<Return>", lambda _ev: self.start())

        ttk.Label(top, text="Filtro dominio:").grid(row=0, column=2, sticky=tk.W, padx=(8, 0))
        self.domain_var = tk.StringVar()
        self.domain_edit = ttk.Entry(top, textvariable=self.domain_var, width=22)
        self.domain_edit.grid(row=0, column=3, sticky=tk.W)

        self.btn_start = ttk.Button(top, text="▶  Iniciar", command=self.start)
        self.btn_start.grid(row=0, column=4, padx=(8, 0))
        self.btn_stop = ttk.Button(top, text="■  Detener", command=self.stop, state=tk.DISABLED)
        self.btn_stop.grid(row=0, column=5)

        # opciones
        self.chk_clean = tk.IntVar()
        self.chk_proxy = tk.IntVar()
        self.chk_devtools = tk.IntVar()
        self.chk_hook = tk.IntVar()
        self.chk_deobf = tk.IntVar()
        opts = ttk.Frame(top)
        opts.grid(row=1, column=0, columnspan=6, sticky=tk.EW, pady=(4, 0))
        for i, (txt, var) in enumerate([
            ("--clean", self.chk_clean), ("proxy/mitm", self.chk_proxy),
            ("--devtools", self.chk_devtools), ("--hook-eval", self.chk_hook),
            ("--deobfuscate", self.chk_deobf)]):
            ttk.Checkbutton(opts, text=txt, variable=var).grid(row=0, column=i, sticky=tk.W, padx=(0, 8))
        ttk.Label(opts, text="--mobile:").grid(row=0, column=5, sticky=tk.W, padx=(8, 0))
        self.mobile_var = tk.StringVar(value="(no)")
        ttk.Combobox(opts, textvariable=self.mobile_var, values=["(no)", "iphone", "android", "ipad"],
                     width=8, state="readonly").grid(row=0, column=6)
        top.columnconfigure(1, weight=1)

        # ── Self-filter + acciones ──
        bar = ttk.Frame(self, padding=(6, 0, 6, 4))
        bar.pack(fill=tk.X)
        self.chk_self = tk.IntVar(value=0)
        ttk.Checkbutton(bar, text="Mostrar mi propia data [PROPIA]",
                        variable=self.chk_self, command=self.refresh_filters).grid(row=0, column=0, sticky=tk.W)
        self.btn_relate = ttk.Button(bar, text="🔗  Relacionar seleccionado", command=self.relate_selected)
        self.btn_relate.grid(row=0, column=2, sticky=tk.E, padx=4)
        self.btn_checklist = ttk.Button(bar, text="📋  Ver checklist de ataque",
                                        command=self.open_checklist, state=tk.DISABLED)
        self.btn_checklist.grid(row=0, column=3, padx=4)
        self.btn_output = ttk.Button(bar, text="📂  Abrir output", command=self.open_output)
        self.btn_output.grid(row=0, column=4)
        bar.columnconfigure(1, weight=1)

        # ── Notebook ──
        nb = ttk.Notebook(self)
        self.nb = nb
        nb.pack(fill=tk.BOTH, expand=True, padx=6, pady=4)

        # Hallazgos
        f1 = ttk.Frame(nb); nb.add(f1, text="Hallazgos")
        self.tbl_find = self._make_tree(f1,
            ["score", "tipo", "sev", "valor", "fuente", "url", "hora"],
            [50, 200, 90, 320, 140, 300, 70])
        self.tbl_find.bind("<<TreeviewSelect>>", lambda _e: None)

        # Cookies / Storage
        f2 = ttk.Frame(nb); nb.add(f2, text="Cookies / Storage")
        self.tbl_store = self._make_tree(f2,
            ["tipo", "label", "dominio", "valor", "flags", "triage"],
            [120, 220, 200, 280, 120, 300])

        # Relacionar
        f3 = ttk.Frame(nb); nb.add(f3, text="Relacionar")
        self.txt_relate = tk.Text(f3, wrap=tk.NONE, bg="#1e1e1e", fg="#d4d4d4",
                                  insertbackground="#d4d4d4", font=("Consolas", 10))
        self.txt_relate.pack(fill=tk.BOTH, expand=True)

        # Repeater / Intruder / Decoder / M&R
        self._build_repeater(nb)
        self._build_intruder(nb)
        self._build_decoder(nb)
        self._build_mnr(nb)
        self._build_scan(nb)
        nb.bind("<<NotebookTabChanged>>", self._on_tab_changed)

        # Log
        f4 = ttk.Frame(nb); nb.add(f4, text="Log")
        self.txt_log = tk.Text(f4, wrap=tk.NONE, bg="#1a1a1a", fg="#b8b8b8",
                               insertbackground="#b8b8b8", font=("Consolas", 9))
        self.txt_log.pack(fill=tk.BOTH, expand=True)

        self.var_status = tk.StringVar(value="Listo.")
        ttk.Label(self, textvariable=self.var_status, relief=tk.SUNKEN,
                  anchor=tk.W).pack(fill=tk.X, side=tk.BOTTOM)

    def _make_tree(self, parent, cols, widths):
        tree = ttk.Treeview(parent, columns=cols, show="headings", selectmode="browse")
        for c, w in zip(cols, widths):
            tree.heading(c, text=c)
            tree.column(c, width=w, stretch=True)
        vsb = ttk.Scrollbar(parent, orient=tk.VERTICAL, command=tree.yview)
        hsb = ttk.Scrollbar(parent, orient=tk.HORIZONTAL, command=tree.xview)
        tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        tree.grid(row=0, column=0, sticky=tk.NSEW)
        vsb.grid(row=0, column=1, sticky=tk.NS)
        hsb.grid(row=1, column=0, sticky=tk.EW)
        parent.rowconfigure(0, weight=1)
        parent.columnconfigure(0, weight=1)
        # tags de severidad
        for sev, fg in SEV_FG.items():
            tree.tag_configure(f"sev_{sev}", foreground=fg)
        tree.tag_configure("own", foreground="#909090")
        return tree

    # ── self-detección ───────────────────────────────────────────────────────
    @staticmethod
    def _finding_is_self(f):
        return f.get("ownership") == "own"

    @staticmethod
    def _storage_is_self(s):
        return s.get("severity") == "own_session" or str(s.get("label", "")).startswith("TU sesión")

    # ── captura ──────────────────────────────────────────────────────────────
    def _opts(self):
        mobile = self.mobile_var.get()
        return {
            "clean_start": bool(self.chk_clean.get()),
            "proxy_mode": bool(self.chk_proxy.get()),
            "devtools_mode": bool(self.chk_devtools.get()),
            "hook_eval": bool(self.chk_hook.get()),
            "deobfuscate": bool(self.chk_deobf.get()),
            "mobile": None if mobile == "(no)" else mobile,
        }

    def start(self):
        url = self.url_var.get().strip()
        df = self.domain_var.get().strip()
        if not df and url:
            df = urlparse(url).netloc or ""
            self.domain_var.set(df)
        self.stop_flag = [False]
        self.findings = []
        self.storage = []
        self.tbl_find.delete(*self.tbl_find.get_children())
        self.tbl_store.delete(*self.tbl_store.get_children())
        self.txt_relate.delete("1.0", tk.END)
        self.txt_log.delete("1.0", tk.END)
        self.btn_checklist.config(state=tk.DISABLED)
        self.btn_start.config(state=tk.DISABLED)
        self.btn_stop.config(state=tk.NORMAL)
        self._log(f"Iniciando ARGOS: url={url or '( ninguna )'}  filtro={df or '( todo )'}")
        self.worker = ArgosWorker(url, df, self._opts(), self.stop_flag, self.q)
        self.worker.start()

    def stop(self):
        self.stop_flag[0] = True
        self.var_status.set("Deteniendo…")
        self._log("Stop solicitado.")

    # ── drenaje de la cola (main thread) ─────────────────────────────────────
    def _drain(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "finding":
                    self._on_finding(payload)
                elif kind == "storage":
                    self._on_storage(payload)
                elif kind == "log":
                    self._log(payload)
                elif kind == "status":
                    self.var_status.set(payload)
                elif kind == "rep_ok":
                    self._rep_show(res=payload)
                elif kind == "rep_err":
                    self._rep_show(res=None, err=payload)
                elif kind == "intr_row":
                    self._intr_on_row(*payload)
                elif kind == "intr_done":
                    self._intr_on_done(*payload)
                elif kind == "scan_line":
                    self._scan_on_line(*payload)
                elif kind == "scan_done":
                    self._scan_on_done(*payload)
                elif kind == "done":
                    self._on_done(*payload)
        except queue.Empty:
            pass
        self.after(100, self._drain)

    def _on_finding(self, f):
        self.findings.append(f)
        if not self.chk_self.get() and self._finding_is_self(f):
            return
        self._add_finding_row(f)
        self.var_status.set(f"Hallazgos: {len(self.findings)}  Storage: {len(self.storage)}")

    def _on_storage(self, sfs):
        self.storage = list(sfs)
        self.tbl_store.delete(*self.tbl_store.get_children())
        n_cookies = sum(1 for s in sfs if s.get("type") == "cookie")
        n_sensitive = sum(1 for s in sfs if s.get("type") == "storage_sensitive")
        self._log(f"Storage extraído: {n_cookies} cookies, {n_sensitive} items sensibles.")
        for s in sfs:
            if not self.chk_self.get() and self._storage_is_self(s):
                continue
            self._add_storage_row(s)
        self.var_status.set(
            f"Cookies: {n_cookies}  Storage sensible: {n_sensitive}  Hallazgos: {len(self.findings)}")

    def _add_finding_row(self, f):
        sev = (f.get("severity") or "").lower()
        own = self._finding_is_self(f)
        own_tag = " [PROPIA]" if own else ""
        tags = ()
        if own:
            tags = ("own",)
        elif sev in SEV_FG:
            tags = (f"sev_{sev}",)
        self.tbl_find.insert("", tk.END,
            values=(f.get("score", ""), f.get("type", "") + own_tag, sev,
                    f.get("value_display", f.get("value", "")), f.get("source", ""),
                    f.get("url_display", f.get("url", "")), f.get("timestamp", "")),
            tags=tags)

    def _add_storage_row(self, s):
        flags = s.get("flags", [])
        flags_txt = " ".join(flags) if isinstance(flags, list) else str(flags)
        triage = s.get("cookie_triage") or s.get("explain") or ""
        own = self._storage_is_self(s)
        own_tag = " [PROPIA]" if own else ""
        tags = ("own",) if own else ()
        self.tbl_store.insert("", tk.END,
            values=(s.get("type", "") + own_tag, s.get("label", ""),
                    s.get("domain", "") or s.get("origin", ""),
                    s.get("value_preview", s.get("value", "")), flags_txt, triage),
            tags=tags)

    def refresh_filters(self):
        show_self = bool(self.chk_self.get())
        self.tbl_find.delete(*self.tbl_find.get_children())
        for f in self.findings:
            if not show_self and self._finding_is_self(f):
                continue
            self._add_finding_row(f)
        self.tbl_store.delete(*self.tbl_store.get_children())
        for s in self.storage:
            if not show_self and self._storage_is_self(s):
                continue
            self._add_storage_row(s)

    # ── Relacionar ───────────────────────────────────────────────────────────
    def relate_selected(self):
        # detectar tabla con foco/selección
        focus = self.focus_get()
        tbl = None
        kind = None
        if focus is self.tbl_find:
            tbl, kind = self.tbl_find, "finding"
        elif focus is self.tbl_store:
            tbl, kind = self.tbl_store, "storage"
        if tbl is None:
            tbl, kind = self.tbl_find, "finding"
        sel = tbl.selection()
        if not sel:
            messagebox.showinfo("Relacionar", "Selecciona una fila primero (clica en ella).")
            return
        iid = sel[0]
        idx = tbl.index(iid)
        if kind == "finding":
            if idx >= len(self.findings):
                return
            item = self.findings[idx]
            host = host_of(item.get("url", ""))
            label = item.get("type", "")
            val = item.get("value_display", item.get("value", ""))
        else:
            if idx >= len(self.storage):
                return
            item = self.storage[idx]
            host = (item.get("domain", "") or "").lower().lstrip(".")
            label = item.get("label", "")
            val = item.get("value_preview", item.get("value", ""))
        dom = registrable_domain(host)
        out = []
        out.append("=== RELACIONAR ===")
        out.append(f"Seleccionado: [{label}] {val}")
        out.append(f"Dominio host : {host or '(sin host)'}")
        out.append(f"eTLD+1       : {dom or '(no resuelto)'}")
        out.append("")
        out.append("— Hallazgos en el mismo dominio —")
        fhits = [f for f in self.findings if dom and registrable_domain(host_of(f.get("url", ""))) == dom]
        if fhits:
            for f in fhits:
                tag = " [PROPIA]" if self._finding_is_self(f) else ""
                out.append(f"  [{f.get('score','?')}/10] {f.get('type','')}{tag}")
                out.append(f"     {f.get('value_display', f.get('value',''))}")
                out.append(f"     src={f.get('source','')}  url={f.get('url_display', f.get('url',''))}")
                if f.get("explain"):
                    out.append(f"     → {f['explain']}")
        else:
            out.append("  (sin hallazgos en ese dominio)")
        out.append("")
        out.append("— Cookies/Storage en el mismo dominio —")
        shits = [s for s in self.storage if dom and registrable_domain((s.get("domain", "") or "").lower().lstrip(".")) == dom]
        if shits:
            for s in shits:
                tag = " [PROPIA]" if self._storage_is_self(s) else ""
                out.append(f"  {s.get('type','')}{tag}: {s.get('label','')}")
                out.append(f"     dominio={s.get('domain','')}  valor={s.get('value_preview', s.get('value',''))}")
                if s.get("cookie_triage"):
                    out.append(f"     triage: {s['cookie_triage']}")
        else:
            out.append("  (sin cookies/storage en ese dominio)")
        out.append("")
        out.append("Nota: relación por eTLD+1 sobre datos en vivo. El checklist completo")
        out.append("(cross-dominio con headers + escenario de escalado) se genera al final → botón 'Ver checklist'.")
        self.txt_relate.delete("1.0", tk.END)
        self.txt_relate.insert("1.0", "\n".join(out))
        self.var_status.set(f"Relacionar: {len(fhits)} hallazgos + {len(shits)} cookies en {dom or '(?)'}")

    # ══════════════════════════════════════════════════════════════════════
    #  REPEATER (reenvío de requests, estilo Burp)
    # ══════════════════════════════════════════════════════════════════════

    def _build_repeater(self, nb):
        f = ttk.Frame(nb); nb.add(f, text="Repeater")
        self._rep_frame = f

        paned = ttk.PanedWindow(f, orient=tk.HORIZONTAL)
        paned.pack(fill=tk.BOTH, expand=True)

        # ── izquierda: lista de requests capturadas ──
        left = ttk.Frame(paned, padding=(4, 4, 2, 4))
        paned.add(left, weight=1)
        bar = ttk.Frame(left); bar.pack(fill=tk.X)
        ttk.Button(bar, text="🔄  Recargar", command=self._rep_reload).pack(side=tk.LEFT)
        self.lbl_rep_count = ttk.Label(bar, text="0 requests")
        self.lbl_rep_count.pack(side=tk.LEFT, padx=(8, 0))
        tblfr = ttk.Frame(left); tblfr.pack(fill=tk.BOTH, expand=True)
        self.tbl_rep = self._make_tree(tblfr,
            ["método", "url", "hora"], [70, 420, 70])
        self.tbl_rep.bind("<<TreeviewSelect>>", self._rep_on_select)

        # ── derecha: editor + response ──
        right = ttk.Frame(paned, padding=(2, 4, 4, 4))
        paned.add(right, weight=2)
        ttk.Label(right, text="Request (editable): METHOD URL · headers · línea en blanco · body").pack(anchor=tk.W)
        self.txt_rep_req = tk.Text(right, wrap=tk.NONE, bg="#1e1e1e", fg="#d4d4d4",
                                    insertbackground="#d4d4d4", font=("Consolas", 10), height=12)
        self.txt_rep_req.pack(fill=tk.BOTH, expand=True)

        rbar = ttk.Frame(right, padding=(0, 4)); rbar.pack(fill=tk.X)
        self.btn_rep_send = ttk.Button(rbar, text="▶  Enviar", command=self._rep_send)
        self.btn_rep_send.pack(side=tk.LEFT)
        self.chk_rep_follow = tk.IntVar()
        ttk.Checkbutton(rbar, text="seguir redirects", variable=self.chk_rep_follow).pack(side=tk.LEFT, padx=(10, 0))
        self.btn_rep_diff = ttk.Button(rbar, text=" ⇄  Diff vs anterior", command=self._rep_diff, state=tk.DISABLED)
        self.btn_rep_diff.pack(side=tk.LEFT, padx=(10, 0))
        ttk.Button(rbar, text="→ Intruder ⚡", command=self._rep_to_intruder).pack(side=tk.LEFT, padx=(10, 0))
        self.lbl_rep_status = ttk.Label(rbar, text="")
        self.lbl_rep_status.pack(side=tk.LEFT, padx=(10, 0))

        ttk.Label(right, text="Response:").pack(anchor=tk.W)
        self.txt_rep_resp = tk.Text(right, wrap=tk.NONE, bg="#191919", fg="#9ecb9e",
                                    insertbackground="#9ecb9e", font=("Consolas", 10), height=14)
        self.txt_rep_resp.pack(fill=tk.BOTH, expand=True)

    def _rep_reload(self):
        self._rep_reqs = arep.load_requests()
        self.tbl_rep.delete(*self.tbl_rep.get_children())
        for e in self._rep_reqs:
            url = e.get("url", "")
            # recorta la URL a host+path corto para que la tabla respire
            short = url.split("//", 1)[-1]
            if len(short) > 90:
                short = short[:87] + "…"
            self.tbl_rep.insert("", tk.END,
                values=(e.get("method", "GET"), short, e.get("ts", "")))
        self.lbl_rep_count.config(text=f"{len(self._rep_reqs)} requests")

    def _rep_on_select(self, _ev=None):
        sel = self.tbl_rep.selection()
        if not sel:
            return
        idx = self.tbl_rep.index(sel[0])
        if idx >= len(self._rep_reqs):
            return
        self.txt_rep_req.delete("1.0", tk.END)
        self.txt_rep_req.insert("1.0", arep.format_request(self._rep_reqs[idx]))

    def _rep_send(self):
        raw = self.txt_rep_req.get("1.0", tk.END)
        if not raw.strip():
            messagebox.showinfo("Repeater", "No hay request: selecciona una de la lista o pégala.")
            return
        follow = bool(self.chk_rep_follow.get())
        self.btn_rep_send.config(state=tk.DISABLED)
        self.lbl_rep_status.config(text="enviando…")

        def work():
            try:
                res = arep.send_raw(raw, follow=follow)
                payload = ("rep_ok", res)
            except Exception as e:
                payload = ("rep_err", str(e))
            self.q.put(payload)

        threading.Thread(target=work, daemon=True).start()

    def _rep_show(self, res, err=None):
        self.btn_rep_send.config(state=tk.NORMAL)
        if err:
            self.lbl_rep_status.config(text=f"ERROR: {err[:80]}")
            self.txt_rep_resp.delete("1.0", tk.END)
            self.txt_rep_resp.insert("1.0", f"[ERROR] {err}")
            return
        formatted = arep.format_response(res)
        # lo que estaba en pantalla hasta ahora pasa a ser "anterior" para el diff
        self._rep_prev = self.txt_rep_resp.get("1.0", tk.END).rstrip("\n")
        self.txt_rep_resp.delete("1.0", tk.END)
        self.txt_rep_resp.insert("1.0", formatted)
        self.lbl_rep_status.config(
            text=f"HTTP {res.get('status', '?')} · {res.get('elapsed_ms', '?')} ms · {len(res.get('body_bytes', b''))} B")
        self.btn_rep_diff.config(state=tk.NORMAL)

    def _rep_diff(self):
        cur = self.txt_rep_resp.get("1.0", tk.END)
        if self._rep_prev is None:
            messagebox.showinfo("Diff", "Envía al menos una request antes de comparar.")
            return
        d = arep.diff_texts(self._rep_prev, cur)
        self.txt_rep_resp.delete("1.0", tk.END)
        self.txt_rep_resp.insert("1.0", d)

    def _rep_to_intruder(self):
        """Copia la request actual del Repeater al Intruder y salta a su tab."""
        raw = self.txt_rep_req.get("1.0", tk.END).rstrip("\n")
        if not raw.strip():
            messagebox.showinfo("Intruder", "No hay request en el editor del Repeater.")
            return
        self.txt_intr_req.delete("1.0", tk.END)
        self.txt_intr_req.insert("1.0", raw)
        self.nb.select(self._intr_frame)
        self._intr_update_counts()

    # ══════════════════════════════════════════════════════════════════════
    #  INTRUDER (fuzzing sniper alimentado por la sesión)
    # ══════════════════════════════════════════════════════════════════════

    def _build_intruder(self, nb):
        f = ttk.Frame(nb); nb.add(f, text="Intruder")
        self._intr_frame = f
        self._intr_stop = [False]
        self._intr_rows = []

        # ── request con marcas ──
        top = ttk.Frame(f, padding=(6, 4, 6, 2)); top.pack(fill=tk.X)
        ttk.Label(top, text="Request con posiciones §marcadas§  (auto-§ las encuentra solo: IDs, tokens, JWT)").pack(anchor=tk.W)
        bar = ttk.Frame(top); bar.pack(fill=tk.X, pady=(2, 2))
        ttk.Button(bar, text="auto-§", command=self._intr_automark).pack(side=tk.LEFT)
        ttk.Button(bar, text="quitar §", command=self._intr_unmark).pack(side=tk.LEFT, padx=(6, 0))
        self.btn_intr_run = ttk.Button(bar, text="⚡  Lanzar", command=self._intr_launch)
        self.btn_intr_run.pack(side=tk.LEFT, padx=(12, 0))
        ttk.Button(bar, text="⏹  Parar", command=self._intr_halt).pack(side=tk.LEFT, padx=(6, 0))
        self.lbl_intr_counts = ttk.Label(bar, text="0 marcas · 0 payloads")
        self.lbl_intr_counts.pack(side=tk.LEFT, padx=(12, 0))
        self.lbl_intr_status = ttk.Label(bar, text="")
        self.lbl_intr_status.pack(side=tk.RIGHT)

        self.txt_intr_req = tk.Text(top, wrap=tk.NONE, bg="#1e1e1e", fg="#d4d4d4",
                                    insertbackground="#d4d4d4", font=("Consolas", 10), height=8)
        self.txt_intr_req.pack(fill=tk.X)
        self.txt_intr_req.bind("<KeyRelease>", lambda _e: self._intr_update_counts())

        # ── fila media: wordlist | opciones ──
        mid = ttk.Frame(f, padding=(6, 2, 6, 2)); mid.pack(fill=tk.X)
        wlfr = ttk.Labelframe(mid, text="Wordlist (una por línea)"); wlfr.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.txt_intr_wl = tk.Text(wlfr, wrap=tk.NONE, bg="#1a1a1a", fg="#d4d4d4",
                                   insertbackground="#d4d4d4", font=("Consolas", 9), height=7)
        self.txt_intr_wl.pack(fill=tk.BOTH, expand=True)
        wlbar = ttk.Frame(wlfr); wlbar.pack(fill=tk.X)
        ttk.Button(wlbar, text="📂  fichero", command=self._intr_wl_file).pack(side=tk.LEFT)
        ttk.Button(wlbar, text="🧠  wordlist de la sesión",
                   command=self._intr_wl_session).pack(side=tk.LEFT, padx=(6, 0))

        optfr = ttk.Labelframe(mid, text="Comparación"); optfr.pack(side=tk.LEFT, fill=tk.Y, padx=(8, 0))
        self.chk_intr_base = tk.IntVar(value=1)
        ttk.Checkbutton(optfr, text="baseline auto (envía original primero)",
                        variable=self.chk_intr_base).grid(row=0, column=0, sticky=tk.W)
        ttk.Label(optfr, text="grep marcador:").grid(row=1, column=0, sticky=tk.W, pady=(4, 0))
        self.ent_intr_grep = ttk.Entry(optfr); self.ent_intr_grep.grid(row=2, column=0, sticky=tk.EW)
        self.chk_intr_own = tk.IntVar(value=1)
        ttk.Checkbutton(optfr, text="marcar [PROPIA] en responses (self-filter)",
                        variable=self.chk_intr_own).grid(row=3, column=0, sticky=tk.W, pady=(4, 0))
        optfr.columnconfigure(0, weight=1)

        # ── resultados ──
        ttk.Label(f, text="Resultados (doble clic → response):", padding=(6, 4, 0, 0)).pack(anchor=tk.W)
        tblfr = ttk.Frame(f); tblfr.pack(fill=tk.BOTH, expand=True, padx=6, pady=(2, 2))
        self.tbl_intr = self._make_tree(tblfr,
            ["nº", "payload", "pos", "status", "bytes", "ms", "flags"], [40, 200, 60, 60, 70, 60, 300])
        self.tbl_intr.bind("<Double-1>", self._intr_on_dclick)

        self.txt_intr_resp = tk.Text(f, wrap=tk.NONE, bg="#191919", fg="#9ecb9e",
                                    insertbackground="#9ecb9e", font=("Consolas", 9), height=8)
        self.txt_intr_resp.pack(fill=tk.X, padx=6, pady=(0, 4))

    def _intr_raw(self):
        return self.txt_intr_req.get("1.0", tk.END).rstrip("\n")

    def _intr_payloads(self):
        seen, out = set(), []
        for ln in self.txt_intr_wl.get("1.0", tk.END).splitlines():
            ln = ln.strip()
            if ln and ln not in seen:
                seen.add(ln)
                out.append(ln)
        return out

    def _intr_update_counts(self):
        marks = arep.find_marks(self._intr_raw())
        pays = self._intr_payloads()
        self.lbl_intr_counts.config(text=f"{len(marks)} marcas · {len(pays)} payloads")

    def _intr_automark(self):
        raw = self._intr_raw()
        if not raw.strip():
            messagebox.showinfo("Intruder", "No hay request: tráela del Repeater (→ Intruder ⚡) o pégala.")
            return
        marked = arep.auto_mark(raw)
        if marked == raw:
            messagebox.showinfo("auto-§", "No encontró valores atacables (IDs, tokens, JWT).\nMarca las posiciones a mano con §valor§.")
            return
        self.txt_intr_req.delete("1.0", tk.END)
        self.txt_intr_req.insert("1.0", marked)
        self._intr_update_counts()

    def _intr_unmark(self):
        raw = self._intr_raw().replace("§", "")
        self.txt_intr_req.delete("1.0", tk.END)
        self.txt_intr_req.insert("1.0", raw)
        self._intr_update_counts()

    def _intr_wl_file(self):
        path = filedialog.askopenfilename(title="Wordlist",
            filetypes=[("Wordlists", "*.txt"), ("Todos", "*.*")])
        if not path:
            return
        try:
            data = open(path, "r", encoding="utf-8", errors="replace").read()
        except OSError as e:
            messagebox.showerror("Wordlist", f"No se pudo leer: {e}")
            return
        self.txt_intr_wl.delete("1.0", tk.END)
        self.txt_intr_wl.insert("1.0", data)
        self._intr_update_counts()

    def _intr_wl_session(self):
        """Lo que la sesión vio pasar → wordlist (params, bodies, hallazgos)."""
        if not self._rep_reqs:
            self._rep_reqs = arep.load_requests()
        findings = self.findings if self.findings else []
        vals = arep.session_wordlist(self._rep_reqs, findings)
        if not vals:
            messagebox.showinfo("Wordlist sesión",
                "Nada capturado aún. Lanza una captura primero y vuelve.")
            return
        self.txt_intr_wl.delete("1.0", tk.END)
        self.txt_intr_wl.insert("1.0", "\n".join(vals))
        self._intr_update_counts()
        self._log(f"Intruder: wordlist de sesión con {len(vals)} valores")

    def _intr_own_values(self):
        """Valores [PROPIA] para el self-filter del Intruder."""
        out = []
        for f in self.findings:
            if f.get("ownership") == "own":
                v = str(f.get("value", "")).strip()
                if len(v) >= 4:
                    out.append(v)
        return out[:50]

    def _intr_launch(self):
        raw = self._intr_raw()
        marks = arep.find_marks(raw)
        payloads = self._intr_payloads()
        if not raw.strip():
            messagebox.showinfo("Intruder", "No hay request.")
            return
        if not marks:
            messagebox.showinfo("Intruder",
                "No hay posiciones marcadas. Usa auto-§ o envuelve valores con §valor§.")
            return
        if not payloads:
            messagebox.showinfo("Intruder", "Wordlist vacía (fichero, sesión o pega valores).")
            return
        base = bool(self.chk_intr_base.get())
        total = len(marks) * len(payloads) + (1 if base else 0)
        if total > 1500 and not messagebox.askyesno(
                "Intruder", f"Serán {total} envíos (modo sniper: {len(marks)} posiciones × "
                            f"{len(payloads)} payloads).\n¿Seguir?"):
            return

        self._intr_stop = [False]
        self._intr_rows = []
        self.tbl_intr.delete(*self.tbl_intr.get_children())
        self.txt_intr_resp.delete("1.0", tk.END)
        self.btn_intr_run.config(state=tk.DISABLED)
        grep = self.ent_intr_grep.get().strip()
        own_vals = self._intr_own_values() if self.chk_intr_own.get() else []

        def work():
            n = [0]
            base_row = {}

            def send(cur_raw, payload, pos_label, is_base=False):
                try:
                    r = arep.send_raw(cur_raw, follow=False, timeout=12)
                    formatted = arep.format_response(r)
                    body = r["body_bytes"][:200_000].decode("utf-8", errors="replace")
                    row = {"n": n[0], "payload": payload, "pos": pos_label,
                           "status": r.get("status", 0), "bytes": len(r.get("body_bytes", b"")),
                           "ms": r.get("elapsed_ms", 0), "resp": formatted, "body": body}
                except Exception as e:
                    row = {"n": n[0], "payload": payload, "pos": pos_label,
                           "status": 0, "bytes": 0, "ms": 0,
                           "resp": f"[ERROR] {e}", "body": ""}
                n[0] += 1
                self.q.put(("intr_row", (row, base_row, grep, own_vals, is_base)))
                if is_base:
                    base_row.update({"status": row["status"], "bytes": row["bytes"]})
                return row

            if base:
                # baseline = valores originales de las marcas (quitar solo los §)
                send(raw.replace("§", ""), "(original)", "base", is_base=True)
            for pi in range(len(marks)):
                if self._intr_stop[0]:
                    break
                for pay in payloads:
                    if self._intr_stop[0]:
                        break
                    send(arep.apply_payload(raw, pay, active=pi), pay, f"pos{pi + 1}")
            self.q.put(("intr_done", (n[0], bool(self._intr_stop[0]))))

        threading.Thread(target=work, daemon=True).start()

    def _intr_halt(self):
        self._intr_stop[0] = True
        self.lbl_intr_status.config(text="parando…")

    def _intr_on_row(self, row, base_row, grep, own_vals, is_base):
        flags = []
        if is_base:
            row["flags_str"] = "BASELINE"
            self.tbl_intr.insert("", tk.END, iid=str(row["n"]),
                values=(row["n"], row["payload"], row["pos"], row["status"],
                        row["bytes"], row["ms"], "BASELINE"))
        else:
            if base_row and row["status"] != base_row.get("status"):
                flags.append(f"≠status({base_row['status']})")
            if base_row and row["bytes"] != base_row.get("bytes"):
                flags.append(f"≠bytes({base_row['bytes']})")
            if grep:
                try:
                    import re as _re
                    if _re.search(grep, row["body"]):
                        flags.append("grep✓")
                except _re.error:
                    pass
            tags = []
            if own_vals and any(v in row["body"] for v in own_vals):
                flags.append("[PROPIA]")
                tags.append("own")
            row["flags_str"] = " ".join(flags)
            self.tbl_intr.insert("", tk.END, iid=str(row["n"]), tags=tags,
                values=(row["n"], row["payload"], row["pos"], row["status"],
                        row["bytes"], row["ms"], row["flags_str"]))
        self._intr_rows.append(row)
        if row["flags_str"] and row["flags_str"] != "BASELINE" and "[PROPIA]" not in row["flags_str"]:
            self.lbl_intr_status.config(text=f"último: {row['payload'][:30]} → {row['flags_str']}")

    def _intr_on_done(self, count, stopped):
        self.btn_intr_run.config(state=tk.NORMAL)
        n_diff = sum(1 for r in self._intr_rows if "≠" in r.get("flags_str", ""))
        self.lbl_intr_status.config(
            text=f"{'⏹ PARADO · ' if stopped else ''}{count} envíos · {n_diff} se desvían de baseline")
        self._log(f"Intruder: {count} envíos, {n_diff} con desviación")

    def _intr_on_dclick(self, _ev):
        sel = self.tbl_intr.selection()
        if not sel:
            return
        idx = int(sel[0])
        for row in self._intr_rows:
            if row["n"] == idx:
                self.txt_intr_resp.delete("1.0", tk.END)
                self.txt_intr_resp.insert("1.0", row["resp"])
                break

    # ══════════════════════════════════════════════════════════════════════
    #  DECODER (base64/URL/hex/JSON/hashes + swap)
    # ══════════════════════════════════════════════════════════════════════

    def _build_decoder(self, nb):
        f = ttk.Frame(nb); nb.add(f, text="Decoder")
        paned = ttk.PanedWindow(f, orient=tk.HORIZONTAL)
        paned.pack(fill=tk.BOTH, expand=True)

        left = ttk.Frame(paned, padding=(4, 4, 2, 4)); paned.add(left, weight=1)
        ttk.Label(left, text="Input:").pack(anchor=tk.W)
        self.txt_dec_in = tk.Text(left, wrap=tk.NONE, bg="#1e1e1e", fg="#d4d4d4",
                                  insertbackground="#d4d4d4", font=("Consolas", 10))
        self.txt_dec_in.pack(fill=tk.BOTH, expand=True)

        right = ttk.Frame(paned, padding=(2, 4, 4, 4)); paned.add(right, weight=1)
        ttk.Label(right, text="Output:").pack(anchor=tk.W)
        self.txt_dec_out = tk.Text(right, wrap=tk.NONE, bg="#191919", fg="#9ecb9e",
                                   insertbackground="#9ecb9e", font=("Consolas", 10))
        self.txt_dec_out.pack(fill=tk.BOTH, expand=True)

        bar = ttk.Frame(f, padding=(4, 0, 4, 4)); bar.pack(fill=tk.X)
        ops = [
            ("b64 +",      lambda: arep.b64_encode(self._dec_in())),
            ("b64 −",      lambda: arep.b64_decode(self._dec_in())),
            ("URL +",      lambda: arep.url_encode(self._dec_in())),
            ("URL −",      lambda: arep.url_decode(self._dec_in())),
            ("hex → txt",  lambda: arep.hex_decode(self._dec_in())),
            ("txt → hex",  lambda: arep.hex_encode(self._dec_in())),
            ("JSON ♻",     lambda: arep.json_pretty(self._dec_in())),
            ("sha256",     lambda: arep.sha256_hex(self._dec_in())),
            ("md5",        lambda: arep.md5_hex(self._dec_in())),
        ]
        for label, fn in ops:
            ttk.Button(bar, text=label, command=lambda f=fn: self._dec_run(f)).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(bar, text="output → input", command=self._dec_swap).pack(side=tk.RIGHT)

    def _dec_in(self):
        # si hay selección la decodifica; si no, todo el cuadro
        try:
            sel = self.txt_dec_in.get(tk.SEL_FIRST, tk.SEL_LAST)
            if sel.strip():
                return sel
        except tk.TclError:
            pass
        return self.txt_dec_in.get("1.0", tk.END).rstrip("\n")

    def _dec_run(self, fn):
        try:
            out = fn()
        except Exception as e:
            out = f"[ERROR] {e}"
        self.txt_dec_out.delete("1.0", tk.END)
        self.txt_dec_out.insert("1.0", str(out))

    def _dec_swap(self):
        out = self.txt_dec_out.get("1.0", tk.END).rstrip("\n")
        self.txt_dec_in.delete("1.0", tk.END)
        self.txt_dec_in.insert("1.0", out)

    # ══════════════════════════════════════════════════════════════════════
    #  MATCH & REPLACE (reglas de reescritura al vuelo — modo proxy/mitm)
    # ══════════════════════════════════════════════════════════════════════

    def _build_mnr(self, nb):
        f = ttk.Frame(nb); nb.add(f, text="Match & Replace")
        paned = ttk.PanedWindow(f, orient=tk.HORIZONTAL)
        paned.pack(fill=tk.BOTH, expand=True)

        left = ttk.Frame(paned, padding=(4, 4, 2, 4)); paned.add(left, weight=2)
        bar = ttk.Frame(left, padding=(0, 4)); bar.pack(fill=tk.X)
        ttk.Button(bar, text="＋  Añadir / actualizar", command=self._mnr_save).pack(side=tk.LEFT)
        ttk.Button(bar, text="🗑  Borrar selección", command=self._mnr_delete).pack(side=tk.LEFT, padx=(8, 0))
        ttk.Label(bar, text="(se aplican en modo proxy/mitm, sobre el tráfico del filtro; recarga en caliente)").pack(side=tk.LEFT, padx=(10, 0))
        tblfr = ttk.Frame(left); tblfr.pack(fill=tk.BOTH, expand=True)
        self.tbl_mnr = self._make_tree(tblfr,
            ["on", "dónde", "match (regex)", "reemplazo", "nota"], [30, 110, 300, 200, 200])

        right = ttk.Frame(paned, padding=(2, 4, 4, 4)); paned.add(right, weight=1)
        form = ttk.Frame(right); form.pack(fill=tk.X)
        self.chk_mnr_on = tk.IntVar(value=1)
        ttk.Checkbutton(form, text="activada", variable=self.chk_mnr_on).grid(row=0, column=0, sticky=tk.W)
        ttk.Label(form, text="dónde:").grid(row=1, column=0, sticky=tk.W, pady=2)
        self.mnr_loc = tk.StringVar(value="req_header")
        ttk.Combobox(form, textvariable=self.mnr_loc, state="readonly",
                     values=["req_header", "req_body", "resp_header", "resp_body"]).grid(row=1, column=1, sticky=tk.EW, pady=2)
        ttk.Label(form, text="match (regex):").grid(row=2, column=0, sticky=tk.W, pady=2)
        self.ent_mnr_match = ttk.Entry(form); self.ent_mnr_match.grid(row=2, column=1, sticky=tk.EW, pady=2)
        ttk.Label(form, text="reemplazo:").grid(row=3, column=0, sticky=tk.W, pady=2)
        self.ent_mnr_repl = ttk.Entry(form); self.ent_mnr_repl.grid(row=3, column=1, sticky=tk.EW, pady=2)
        ttk.Label(form, text="nota:").grid(row=4, column=0, sticky=tk.W, pady=2)
        self.ent_mnr_note = ttk.Entry(form); self.ent_mnr_note.grid(row=4, column=1, sticky=tk.EW, pady=2)
        form.columnconfigure(1, weight=1)
        ttk.Label(right, text=("Headers: regex sobre el VALOR de cada header.\n"
                               "Body: regex sobre el body (UTF-8).\n"
                               "Ej.: dónde=req_header · match=(?i)^(.*)$ · reemplazo=… reescribe todo header."),
                  foreground="#888").pack(anchor=tk.W, pady=(8, 0))
        self.tbl_mnr.bind("<<TreeviewSelect>>", self._mnr_on_select)
        self._mnr_load()

    def _mnr_load(self):
        try:
            self._mnr_rules = json.loads(arep.MNR_RULES.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, ValueError):
            self._mnr_rules = []
        self._mnr_refresh()

    def _mnr_refresh(self):
        self.tbl_mnr.delete(*self.tbl_mnr.get_children())
        for i, r in enumerate(self._mnr_rules):
            self.tbl_mnr.insert("", tk.END, iid=str(i),
                values=("✓" if r.get("enabled", True) else "✗",
                        r.get("loc", ""), r.get("match", ""),
                        r.get("replace", ""), r.get("comment", "")))

    def _mnr_on_select(self, _ev=None):
        sel = self.tbl_mnr.selection()
        if not sel:
            return
        idx = int(sel[0])
        if idx >= len(self._mnr_rules):
            return
        r = self._mnr_rules[idx]
        self.chk_mnr_on.set(1 if r.get("enabled", True) else 0)
        self.mnr_loc.set(r.get("loc", "req_header"))
        self.ent_mnr_match.delete(0, tk.END); self.ent_mnr_match.insert(0, r.get("match", ""))
        self.ent_mnr_repl.delete(0, tk.END);  self.ent_mnr_repl.insert(0, r.get("replace", ""))
        self.ent_mnr_note.delete(0, tk.END);  self.ent_mnr_note.insert(0, r.get("comment", ""))

    def _mnr_save(self):
        rule = {
            "enabled": bool(self.chk_mnr_on.get()),
            "loc": self.mnr_loc.get(),
            "match": self.ent_mnr_match.get().strip(),
            "replace": self.ent_mnr_repl.get(),
            "comment": self.ent_mnr_note.get(),
        }
        if not rule["match"]:
            messagebox.showinfo("Match & Replace", "El campo 'match' no puede estar vacío (es una regex).")
            return
        try:
            import re as _re
            _re.compile(rule["match"])
        except _re.error as e:
            messagebox.showerror("Match & Replace", f"Regex inválida: {e}")
            return
        # si hay una regla seleccionada, la actualiza; si no, añade
        sel = self.tbl_mnr.selection()
        if sel and int(sel[0]) < len(self._mnr_rules):
            self._mnr_rules[int(sel[0])] = rule
        else:
            self._mnr_rules.append(rule)
        arep.MNR_RULES.write_text(json.dumps(self._mnr_rules, indent=2, ensure_ascii=False),
                                  encoding="utf-8")
        self._mnr_refresh()
        self._log(f"M&R guardada: [{rule['loc']}] {rule['match'][:60]}")

    def _mnr_delete(self):
        sel = self.tbl_mnr.selection()
        if not sel:
            return
        idx = int(sel[0])
        if idx < len(self._mnr_rules):
            del self._mnr_rules[idx]
            arep.MNR_RULES.write_text(json.dumps(self._mnr_rules, indent=2, ensure_ascii=False),
                                      encoding="utf-8")
            self._mnr_refresh()

    # ══════════════════════════════════════════════════════════════════════
    #  SCAN (Fase 4) — nuclei / katana / nikto / whatweb vía Kali-WSL
    # ══════════════════════════════════════════════════════════════════════

    _WSL = ["wsl.exe", "-d", "kali-linux", "--", "bash", "-c"]

    def _build_scan(self, nb):
        import subprocess
        f = ttk.Frame(nb); nb.add(f, text="Scan")
        self._scan_proc = [None]
        self._scan_out = []

        top = ttk.Frame(f, padding=(6, 6, 6, 2)); top.pack(fill=tk.X)
        ttk.Label(top, text="Target:").pack(side=tk.LEFT)
        self.ent_scan_url = ttk.Entry(top)
        self.ent_scan_url.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(4, 4))
        ttk.Button(top, text="usar URL de la sesión", command=self._scan_from_session
                   ).pack(side=tk.LEFT)

        bar = ttk.Frame(f, padding=(6, 2, 6, 4)); bar.pack(fill=tk.X)
        self._scan_btns = []
        for label, tool in (("⚡ nuclei", "nuclei"), ("🕷 katana", "katana"),
                            ("nikto", "nikto"), ("whatweb", "whatweb")):
            b = ttk.Button(bar, text=label, command=lambda t=tool: self._scan_run(t))
            b.pack(side=tk.LEFT, padx=(0 if not self._scan_btns else 6, 0))
            self._scan_btns.append(b)
        ttk.Button(bar, text="⏹ Parar", command=self._scan_halt
                   ).pack(side=tk.LEFT, padx=(12, 0))
        self.lbl_scan_status = ttk.Label(bar, text="")
        self.lbl_scan_status.pack(side=tk.RIGHT)

        # opciones nuclei / katana
        optfr = ttk.Frame(f, padding=(6, 0, 6, 3)); optfr.pack(fill=tk.X)
        ttk.Label(optfr, text="nuclei severidad:").pack(side=tk.LEFT)
        self.cmb_scan_sev = ttk.Combobox(optfr, width=9, state="readonly",
                                         values=["", "critical", "high", "medium", "low"])
        self.cmb_scan_sev.pack(side=tk.LEFT, padx=(3, 12))
        ttk.Label(optfr, text="katana depth:").pack(side=tk.LEFT)
        self.spn_scan_depth = ttk.Spinbox(optfr, from_=1, to=5, width=3)
        self.spn_scan_depth.set(2)
        self.spn_scan_depth.pack(side=tk.LEFT, padx=(3, 0))
        ttk.Label(optfr, text="(reemplaza al Scanner/Crawler de Burp; corre en el Kali-WSL)"
                   ).pack(side=tk.LEFT, padx=(12, 0))

        self.txt_scan = tk.Text(f, wrap=tk.NONE, bg="#121212", fg="#c8d3c8",
                                 insertbackground="#c8d3c8", font=("Consolas", 9))
        self.txt_scan.pack(fill=tk.BOTH, expand=True, padx=6, pady=(2, 6))

    def _scan_from_session(self):
        """Target = lo que ARGOS ya sabe: la URL de la captura en curso."""
        url = (self.url_var.get() or "").strip() or f"https://{self.domain_var.get().strip()}"
        if not url or url == "https://":
            messagebox.showinfo("Scan", "No hay sesión activa: escribe el target a mano.")
            return
        self.ent_scan_url.delete(0, tk.END)
        self.ent_scan_url.insert(0, url)
        self._log(f"Scan: target desde sesión → {url}")

    def _scan_target(self):
        t = self.ent_scan_url.get().strip()
        if not t:
            messagebox.showinfo("Scan", "Pon un target (URL o host).")
            return None
        if "://" not in t:
            t = "http://" + t
        return t

    def _scan_cmd(self, tool, target):
        import shlex
        q = shlex.quote
        if tool == "nuclei":
            sev = self.cmb_scan_sev.get().strip()
            # -silent: solo hallazgos; -stats pinta progreso periódico
            return f"nuclei -u {q(target)} -silent -nc -stats {'-severity ' + q(sev) if sev else ''}".strip()
        if tool == "katana":
            d = self.spn_scan_depth.get() or "2"
            return f"katana -u {q(target)} -d {q(d)} -silent"
        if tool == "nikto":
            return f"nikto -h {q(target)} -nointeractive -Format txt 2>&1"
        if tool == "whatweb":
            return f"whatweb {q(target)} -a 3 2>&1"
        return None

    def _scan_run(self, tool):
        import subprocess
        target = self._scan_target()
        if not target:
            return
        if self._scan_proc[0] and self._scan_proc[0].poll() is None:
            messagebox.showinfo("Scan", "Ya hay un scan corriendo: ⏹ Parar primero.")
            return
        cmd = self._scan_cmd(tool, target)
        if not cmd:
            return
        host = host_of(target) or target
        self.txt_scan.delete("1.0", tk.END)
        self._scan_out = [f"# {tool} → {target}  ({self._now()})"]
        self.txt_scan.insert("1.0", self._scan_out[0] + "\n")
        for b in self._scan_btns:
            b.config(state=tk.DISABLED)
        self.lbl_scan_status.config(text=f"{tool} corriendo…")
        self._log(f"Scan: lanzando {tool} en Kali-WSL → {target}")

        proc = subprocess.Popen(
            self._WSL + [cmd],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        self._scan_proc[0] = proc

        def work():
            n = 0
            try:
                for ln in proc.stdout:
                    clean = _ANSI.sub("", ln.rstrip())
                    if clean:
                        self.q.put(("scan_line", (tool, clean)))
                        n += 1
                rc = proc.wait()
            except Exception as e:
                rc, n = f"error: {e}", n
            self.q.put(("scan_done", (tool, host, rc, n)))

        threading.Thread(target=work, daemon=True).start()

    def _scan_halt(self):
        import subprocess
        proc = self._scan_proc[0]
        if not proc or proc.poll() is not None:
            return
        self.lbl_scan_status.config(text="parando…")
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        # wsl.exe puede morir sin matar al proceso dentro de Kali → pkill del tool
        try:
            subprocess.run(self._WSL + ["pkill -f nuclei; pkill -f katana; pkill -f nikto; pkill -f whatweb"],
                           timeout=10, capture_output=True,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except Exception:
            pass
        self._scan_on_done("scan", "", "parado", 0)

    @staticmethod
    def _now():
        from datetime import datetime
        return datetime.now().strftime("%H:%M:%S")

    def _scan_on_line(self, tool, line):
        self._scan_out.append(line)
        self.txt_scan.insert(tk.END, line + "\n")
        self.txt_scan.see(tk.END)
        # nuclei -stats mezcla progreso y hallazgos: solo el progreso va al status
        if "it/s]" in line or "pps]" in line:
            self.lbl_scan_status.config(text=line[:60])
            self._scan_out.pop()  # el progreso no se guarda en disco

    def _scan_on_done(self, tool, host, rc, n):
        for b in self._scan_btns:
            b.config(state=tk.NORMAL)
        stopped = rc == "parado"
        self.lbl_scan_status.config(
            text=f"{'⏹ parado · ' if stopped else ''}rc={rc} · {n} líneas")
        if not stopped:
            self._log(f"Scan: {tool} terminó (rc={rc}, {n} líneas)")
        # guardar resultado en disco (scans/<tool>_<host>_<ts>.txt)
        if len(self._scan_out) > 1 and host:
            try:
                from datetime import datetime
                scans = OUTPUT_DIR / "scans"
                scans.mkdir(parents=True, exist_ok=True)
                safe = "".join(c if c.isalnum() or c in ".-" else "_" for c in host)[:60]
                p = scans / f"{tool}_{safe}_{datetime.now():%Y%m%d_%H%M%S}.txt"
                p.write_text("\n".join(self._scan_out) + "\n", encoding="utf-8")
                self._scan_out.append(f"# guardado: {p}")
                self.txt_scan.insert(tk.END, f"\n# guardado: {p}\n")
                self._log(f"Scan: resultado guardado → {p}")
            except OSError as e:
                self._log(f"Scan: no pude guardar ({e})")

    # ── eventos de pestaña ─────────────────────────────────────────────────
    def _on_tab_changed(self, _ev=None):
        try:
            widget = self.nametowidget(self.nb.select())
        except KeyError:
            return
        if widget is getattr(self, "_rep_frame", None):
            self._rep_reload()

    # ── fin de sesión ────────────────────────────────────────────────────────
    def _on_done(self, ok, msg):
        self.btn_start.config(state=tk.NORMAL)
        self.btn_stop.config(state=tk.DISABLED)
        self.var_status.set(msg)
        self._log(msg)
        own = sum(1 for f in self.findings if self._finding_is_self(f))
        exposed = len(self.findings) - own
        self._log(f"Totales: hallazgos={len(self.findings)} (propios={own}, expuestos={exposed})  storage={len(self.storage)}")
        if ok:
            ck = OUTPUT_DIR / "attack_checklist.html"
            if ck.exists():
                self.btn_checklist.config(state=tk.NORMAL)
                try:
                    webbrowser.open(ck.as_uri())
                    self._log(f"Checklist abierto: {ck}")
                except Exception as e:
                    self._log(f"No se pudo abrir el checklist: {e}")
            else:
                self._log(f"(no se encontró {ck} — quizá la captura fue muy corta)")

    def open_checklist(self):
        ck = OUTPUT_DIR / "attack_checklist.html"
        if ck.exists():
            webbrowser.open(ck.as_uri())
        else:
            messagebox.showinfo("Checklist", f"No existe aún:\n{ck}")

    def open_output(self):
        try:
            if sys.platform == "win32":
                os.startfile(str(OUTPUT_DIR))
            else:
                webbrowser.open(OUTPUT_DIR.as_uri())
        except Exception as e:
            self._log(f"No se pudo abrir output: {e}")

    def _log(self, s):
        self.txt_log.insert(tk.END, s + "\n")
        self.txt_log.see(tk.END)


def main():
    app = ArgosEye()
    app.mainloop()


if __name__ == "__main__":
    main()