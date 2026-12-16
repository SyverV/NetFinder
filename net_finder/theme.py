"""Dark (default) and light look, and the saved choice."""
import ctypes
from tkinter import ttk

from . import settings

DARK = {
    "bg": "#1e1f22", "panel": "#2b2d31", "field": "#26282c", "fg": "#e3e5e8",
    "muted": "#9aa0a8", "border": "#3d4047", "hover": "#383b41", "pressed": "#43464d",
    "select": "#0f766e", "accent": "#2dd4bf", "warn": "#f5a524", "disabled": "#6b6f76",
    "heading": "#33363c",
}


# Dark-mode sizes matching light mode, in pixels at 100 % scaling.
SIZES = {"button_pad": (2, 2), "tab_pad": (4, 0), "tab_margins": (2, 2, 2, 0),
         "row_height": 20, "progress": 22,
         "spin_arrow": 9, "spin_pad": (2, 0), "heading_pad": (3, 1)}


# Colour of the lines between table columns.
GRID = {True: "#4a4e56", False: "#d0d4da"}
_dark_now = [True]


def grid_colour():
    return GRID[_dark_now[0]]


def load_dark():
    return bool(settings.get("dark"))


def save_dark(dark):
    settings.set("dark", bool(dark))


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
        # Make Windows redraw the frame now, without changing the window's size,
        # position or maximised state (hiding and showing it again un-maximised it).
        SWP_NOSIZE, SWP_NOMOVE, SWP_NOZORDER, SWP_NOACTIVATE, SWP_FRAMECHANGED = (
            0x0001, 0x0002, 0x0004, 0x0010, 0x0020)
        ctypes.windll.user32.SetWindowPos(
            hwnd, None, 0, 0, 0, 0,
            SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED)
    except (AttributeError, OSError):
        pass


def apply(root, dark, accent_light):
    _dark_now[0] = bool(dark)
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
                    font="TkDefaultFont")
    style.map(".", foreground=[("disabled", c["disabled"])])

    # Sizes and padding follow light mode (Windows "vista" theme) so the layout is
    # the same in both modes; only the colours differ. Checked by measuring both.
    style.configure("TButton", background=c["panel"], padding=SIZES["button_pad"])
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
    style.configure("TSpinbox", arrowsize=SIZES["spin_arrow"], padding=SIZES["spin_pad"])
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

    style.configure("TNotebook", background=c["bg"], bordercolor=c["border"],
                    tabmargins=SIZES["tab_margins"])
    style.configure("TNotebook.Tab", background=c["panel"], foreground=c["muted"],
                    padding=SIZES["tab_pad"], bordercolor=c["border"], lightcolor=c["border"])
    # clam gives the selected tab its own padding and a light edge through a
    # state map, which wins over configure(); replace both.
    style.map("TNotebook.Tab", background=[("selected", c["bg"]), ("active", c["hover"])],
              foreground=[("selected", c["fg"])],
              padding=[("selected", SIZES["tab_pad"])],
              lightcolor=[("selected", c["border"]), ("", c["border"])])

    style.configure("Treeview", background=c["panel"], fieldbackground=c["panel"],
                    foreground=c["fg"], bordercolor=c["border"], rowheight=SIZES["row_height"])
    style.map("Treeview", background=[("selected", c["select"])],
              foreground=[("selected", "#ffffff")])
    style.configure("Treeview.Heading", background=c["heading"], foreground=c["fg"],
                    bordercolor=c["border"], relief="flat", padding=SIZES["heading_pad"])
    style.map("Treeview.Heading", background=[("active", c["hover"])])

    style.configure("TScrollbar", background=c["panel"], troughcolor=c["bg"],
                    bordercolor=c["bg"], arrowcolor=c["muted"])
    style.map("TScrollbar", background=[("active", c["hover"])])
    for bar in ("TProgressbar", "Horizontal.TProgressbar"):
        style.configure(bar, background=accent_light, troughcolor=c["field"],
                        bordercolor=c["border"], lightcolor=accent_light, darkcolor=accent_light,
                        arrowsize=SIZES["progress"] - 4)  # clam: bar height = arrowsize + 4

    style.configure("Hint.TLabel", foreground=c["muted"])
    style.configure("Warn.TLabel", foreground=c["warn"])
    root.configure(bg=c["bg"])
    _title_bar(root, True)
