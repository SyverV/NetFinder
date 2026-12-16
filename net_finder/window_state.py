"""Remember the window's size, position and maximised state between sessions."""
import ctypes
import re

from . import settings

DEFAULT_SIZE = "980x620"
# Tk writes positions as "+x+y"; on a monitor left of/above the main one x or y
# is negative: "+-1500+40". (A leading "-" alone would mean "from the right edge".)
_GEOMETRY = re.compile(r"^(\d+)x(\d+)\+(-?\d+)\+(-?\d+)$")


def _virtual_screen():
    """(left, top, width, height) of all monitors together, or None."""
    try:
        m = ctypes.windll.user32.GetSystemMetrics
        return m(76), m(77), m(78), m(79)  # SM_X/YVIRTUALSCREEN, SM_CX/CYVIRTUALSCREEN
    except (AttributeError, OSError):
        return None


def valid_geometry(text, screen, min_w=760, min_h=460):
    """The saved geometry if it is sane and its title bar is on a screen, else None."""
    m = _GEOMETRY.match(text or "")
    if not m:
        return None
    w, h, x, y = int(m[1]), int(m[2]), int(m[3]), int(m[4])
    if w < min_w or h < min_h:
        return None
    if screen:
        left, top, sw, sh = screen
        # Need at least 100 px of the title bar visible to be able to grab it.
        if x + w < left + 100 or x > left + sw - 100 or y < top - 10 or y > top + sh - 60:
            return None
    return f"{w}x{h}+{x}+{y}"


class WindowState:
    def __init__(self, root):
        self.root = root
        self.normal = None  # last geometry while not maximised

    def restore(self):
        geo = valid_geometry(settings.get("window_geometry"), _virtual_screen())
        self.root.geometry(geo or DEFAULT_SIZE)
        if settings.get("window_zoomed"):
            self.root.after(50, lambda: self.root.state("zoomed"))
        self.root.bind("<Configure>", self._on_configure, add="+")

    def _on_configure(self, event):
        if event.widget is self.root and self.root.state() == "normal":
            self.normal = self.root.wm_geometry()

    def save(self):
        try:
            zoomed = self.root.state() == "zoomed"
            if not zoomed:
                self.normal = self.root.wm_geometry()
            if self.normal:
                settings.set("window_geometry", self.normal)
            settings.set("window_zoomed", zoomed)
        except Exception:  # noqa: BLE001 - never block closing the window
            pass
