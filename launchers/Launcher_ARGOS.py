import tkinter as tk
from PIL import Image, ImageTk
import os, subprocess, traceback

LOG = os.path.join(os.environ.get("TEMP") or os.path.expanduser("~"), "argos_launcher_debug.log")

def log(msg):
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(msg + "\n")

log("=== Launcher_ARGOS iniciado ===")

# ── CONFIG ──────────────────────────────────────────────────────
IMG_FILE      = "btn_argos.jpg"
IMG_FILE_MINI = "mini_argos.jpg"
_ARGOS_DIR  = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "ARGOS")
TARGET      = os.path.join(_ARGOS_DIR, "ARGOS.bat")
MINI_TARGET = os.path.join(_ARGOS_DIR, "output")

W, H    = 110, 110
MW, MH  = 11, 11
GAP     = 20
TASKBAR = 50

# ── VENTANA ────────────────────────────────────────────────────
root = tk.Tk()
root.overrideredirect(True)
root.attributes("-topmost", True)
root.attributes("-transparentcolor", "#123456")
root.configure(bg="#123456")

WIN_W = W + 4
WIN_H = H + 4

screen_w = root.winfo_screenwidth()
screen_h = root.winfo_screenheight()

quinteto_w = 5 * W + 4 * GAP
start_x    = (screen_w - quinteto_w) // 2

# Tercera posicion (donde estaba ITURBOT V2)
pos_x = start_x + 2 * (W + GAP)
pos_y = screen_h - WIN_H - TASKBAR

root.geometry(f"{WIN_W}x{WIN_H}+{pos_x}+{pos_y}")

cv = tk.Canvas(root, width=W, height=H, bg="#123456", highlightthickness=0, bd=0)
cv.place(x=2, y=2)

# ── MINIBOTÓN OJO (esquina superior izquierda, DENTRO) ────────
mini_cv = tk.Canvas(root, width=MW, height=MH, bg="#123456", highlightthickness=0, bd=0)
mini_x = 2
mini_y = 2
mini_cv.place(x=mini_x, y=mini_y)

img_dir      = os.path.dirname(os.path.abspath(__file__))
mini_img_obj = None
mini_path    = os.path.join(img_dir, IMG_FILE_MINI)

if os.path.exists(mini_path):
    try:
        mini_img = Image.open(mini_path).convert("RGBA")
        mini_img = mini_img.resize((MW, MH), Image.LANCZOS)
        mini_img_obj = ImageTk.PhotoImage(mini_img)
        mini_cv.create_image(MW // 2, MH // 2, image=mini_img_obj)
    except:
        mini_cv.create_text(MW // 2, MH // 2, text="👁", fill="#00bfff", font=("Segoe UI Emoji", 12))
else:
    mini_cv.create_text(MW // 2, MH // 2, text="👁", fill="#00bfff", font=("Segoe UI Emoji", 12))

# ── IMAGEN PRINCIPAL ────────────────────────────────────────────
img_path = os.path.join(img_dir, IMG_FILE)

log(f"img_path={img_path} exists={os.path.exists(img_path)}")
log(f"target={TARGET} exists={os.path.exists(TARGET)}")
log(f"mini_target={MINI_TARGET} exists={os.path.exists(MINI_TARGET)}")

img_obj = None
if os.path.exists(img_path):
    try:
        img = Image.open(img_path).convert("RGBA")
        img = img.resize((W, H), Image.LANCZOS)
        img_obj = ImageTk.PhotoImage(img)
        cv.create_image(W // 2, H // 2, image=img_obj)
        log("Imagen cargada OK")
    except Exception as ex:
        log(f"ERROR cargando imagen: {ex}")
        traceback.print_exc()
else:
    log("IMAGEN NO ENCONTRADA")
    cv.create_text(W // 2, H // 2, text="ARGOS", fill="#c0392b", font=("Consolas", 13, "bold"))

# ── DRAG & CLICK ────────────────────────────────────────────────
drag = {"ox": 0, "oy": 0, "moved": False}

def on_press(e):
    drag["ox"] = e.x
    drag["oy"] = e.y
    drag["moved"] = False

def on_drag(e):
    dx = e.x - drag["ox"]
    dy = e.y - drag["oy"]
    if abs(dx) > 2 or abs(dy) > 2:
        drag["moved"] = True
        root.geometry(f"+{root.winfo_x() + dx}+{root.winfo_y() + dy}")

def on_release(e):
    log(f"RELEASE moved={drag['moved']}")
    if not drag["moved"]:
        if os.path.exists(TARGET):
            try:
                subprocess.Popen(
                    f'cmd /c "{TARGET}"',
                    cwd=os.path.dirname(TARGET),
                    creationflags=subprocess.CREATE_NEW_CONSOLE
                )
                log("ARGOS.bat ejecutado OK")
            except Exception as ex:
                log(f"ERROR ejecutando: {ex}")
                traceback.print_exc()
        else:
            log("TARGET NO EXISTE")

def on_mini_release(e):
    log("MINI RELEASE - abriendo output ARGOS")
    if os.path.exists(MINI_TARGET):
        try:
            os.startfile(MINI_TARGET)
            log(f"Carpeta output abierta OK: {MINI_TARGET}")
        except Exception as ex:
            log(f"ERROR abriendo carpeta: {ex}")
            traceback.print_exc()
    else:
        log(f"MINI_TARGET NO EXISTE: {MINI_TARGET}")

cv.bind("<Button-1>", on_press)
cv.bind("<B1-Motion>", on_drag)
cv.bind("<ButtonRelease-1>", on_release)
cv.bind("<Button-3>", lambda e: root.destroy())

mini_cv.bind("<Button-1>", lambda e: None)
mini_cv.bind("<ButtonRelease-1>", on_mini_release)
mini_cv.bind("<Button-3>", lambda e: root.destroy())

log("Loop iniciado")
root.mainloop()


