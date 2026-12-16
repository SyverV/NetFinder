"""Dark (default) and light look, and the saved choice."""
import ctypes
import json
import os
from tkinter import ttk

DATA_DIR = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "NetFinder")
SETTINGS = os.path.join(DATA_DIR, "settings.json")

DARK = {
    "bg": "#1e1f22", "panel": "#2b2d31", "field": "#26282c", "fg": "#e3e5e8",
    "muted": "#9aa0a8", "border": "#3d4047", "hover": "#383b41", "pressed": "#43464d",
    "select": "#0f766e", "accent": "#2dd4bf", "warn": "#f5a524", "disabled": "#6b6f76",
    "heading": "#33363c",
}


def load_dark():
    try:
        with open(SETTINGS, encoding="utf-8") as f:
            return bool(json.load(f).get("dark", True))
    except (OSError, ValueError, AttributeError):
        return True


def save_dark(dark):
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        data = {}
        if os.path.exists(SETTINGS):
            with open(SETTINGS, encoding="utf-8") as f:
                data = json.load(f)
        data["dark"] = bool(dark)
        with open(SETTINGS, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    except (OSError, ValueError):
        pass


def _title_bar(root, dark):
    """Ask Windows to draw the title bar dark or light."""
    try:
        root.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
        value = ctypes.c_int(1 if dark else 0)
        for attr in (20, 19):  # DWMWA_USE_IMMERSIVE_DARK_MODE (new, old Windows 10)
            if ctypes.windll.dwmapi.DwmSetWindowAttribute(
                    hwnd, attr, ctypes.byref(value), ctypes.sizeof(value)) == 0:
                break
        # Nudge Windows to repaint the frame now.
        root.withdraw()
        root.deiconify()
    except (AttributeError, OSError):
        pass


def apply(root, dark, accent_light):
    style = ttk.Style(root)
    if not dark:
        style.theme_use("vista" if "vista" in style.theme_names() else "default")
        style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"))
        style.configure("Hint.TLabel", foreground="#555555")
        style.configure("Warn.TLabel", foreground="#b45309")
        root.configure(bg=style.lookup(".", "background") or "SystemButtonFace")
        for opt in ("background", "foreground", "selectBackground", "selectForeground"):
            root.option_add(f"*TCombobox*Listbox.{opt}", "")
        _title_bar(root, False)
        return

    c = DARK
    style.theme_use("clam")
    style.configure(".", background=c["bg"], foreground=c["fg"], fieldbackground=c["field"],
                    bordercolor=c["border"], lightcolor=c["panel"], darkcolor=c["panel"],
                    troughcolor=c["field"], focuscolor=c["accent"], selectbackground=c["select"],
                    selectforeground="#ffffff", insertcolor=c["fg"], arrowcolor=c["fg"],
                    font=("Segoe UI", 9))
    style.map(".", foreground=[("disabled", c["disabled"])])

    style.configure("TButton", background=c["panel"], padding=(10, 4))
    style.map("TButton", background=[("disabled", c["bg"]), ("pressed", c["pressed"]),
                                     ("active", c["hover"])],
              bordercolor=[("focus", c["accent"])])
    style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"), background=c["select"],
                    foreground="#ffffff", bordercolor=c["select"])
    style.map("Accent.TButton", background=[("disabled", c["bg"]), ("pressed", "#0b5e58"),
                                            ("active", "#138a80")])

    for widget in ("TEntry", "TCombobox", "TSpinbox"):
        style.configure(widget, fieldbackground=c["field"], foreground=c["fg"],
                        background=c["panel"], arrowcolor=c["fg"], insertcolor=c["fg"])
        style.map(widget, fieldbackground=[("readonly", c["field"]), ("disabled", c["bg"])],
                  foreground=[("readonly", c["fg"]), ("disabled", c["disabled"])],
                  bordercolor=[("focus", c["accent"])],
                  background=[("active", c["hover"]), ("pressed", c["pressed"])])
    style.map("TCombobox", selectbackground=[("readonly", c["field"])],
              selectforeground=[("readonly", c["fg"])])
    # The drop-down list of a combobox is a classic Tk listbox.
    root.option_add("*TCombobox*Listbox.background", c["field"])
    root.option_add("*TCombobox*Listbox.foreground", c["fg"])
    root.option_add("*TCombobox*Listbox.selectBackground", c["select"])
    root.option_add("*TCombobox*Listbox.selectForeground", "#ffffff")

    style.configure("TCheckbutton", indicatorbackground=c["field"],
                    indicatorforeground=c["accent"])
    style.map("TCheckbutton", background=[("active", c["bg"])],
              indicatorbackground=[("pressed", c["hover"])])

    style.configure("TNotebook", background=c["bg"], bordercolor=c["border"])
    style.configure("TNotebook.Tab", background=c["panel"], foreground=c["muted"],
                    padding=(12, 5), bordercolor=c["border"], lightcolor=c["border"])
    style.map("TNotebook.Tab", background=[("selected", c["bg"]), ("active", c["hover"])],
              foreground=[("selected", c["fg"])], expand=[("selected", (1, 1, 1, 0))])

    style.configure("Treeview", background=c["panel"], fieldbackground=c["panel"],
                    foreground=c["fg"], bordercolor=c["border"], rowheight=22)
    style.map("Treeview", background=[("selected", c["select"])],
              foreground=[("selected", "#ffffff")])
    style.configure("Treeview.Heading", background=c["heading"], foreground=c["fg"],
                    bordercolor=c["border"], relief="flat")
    style.map("Treeview.Heading", background=[("active", c["hover"])])

    style.configure("TScrollbar", background=c["panel"], troughcolor=c["bg"],
                    bordercolor=c["bg"], arrowcolor=c["muted"])
    style.map("TScrollbar", background=[("active", c["hover"])])
    style.configure("TProgressbar", background=accent_light, troughcolor=c["field"],
                    bordercolor=c["border"])

    style.configure("Hint.TLabel", foreground=c["muted"])
    style.configure("Warn.TLabel", foreground=c["warn"])
    root.configure(bg=c["bg"])
    _title_bar(root, True)
