"""Keep a 'NetFinder' shortcut (with the program icon) in the program folder.

A shortcut holds absolute paths, so it cannot come from GitHub. The program
makes it on start-up when it is missing or points somewhere else (e.g. after
the folder was moved).
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LINK = os.path.join(ROOT, "NetFinder.lnk")
OLD_LINKS = [os.path.join(ROOT, "Net Finder.lnk")]  # name used before version 1.4
_NO_WINDOW = 0x08000000


def _pythonw():
    exe = sys.executable
    pyw = os.path.join(os.path.dirname(exe), "pythonw.exe")
    return pyw if os.path.exists(pyw) else exe


def _ps_quote(text):
    return "'" + text.replace("'", "''") + "'"


def _run(script):
    return subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                          capture_output=True, text=True, timeout=30, creationflags=_NO_WINDOW)


def current_target():
    """(target, working folder) of the existing shortcut, or None."""
    if not os.path.exists(LINK):
        return None
    out = _run("$s = (New-Object -ComObject WScript.Shell).CreateShortcut(" + _ps_quote(LINK)
               + "); $s.TargetPath; $s.WorkingDirectory")
    lines = out.stdout.splitlines()
    return (lines[0].strip(), lines[1].strip()) if len(lines) >= 2 else None


def ensure_folder_shortcut():
    for old in OLD_LINKS:
        try:
            os.remove(old)
        except OSError:
            pass
    try:
        target = _pythonw()
        existing = current_target()
        if existing and os.path.normcase(existing[1]) == os.path.normcase(ROOT) \
                and os.path.exists(existing[0]):
            return
        script = "; ".join([
            "$s = (New-Object -ComObject WScript.Shell).CreateShortcut(" + _ps_quote(LINK) + ")",
            "$s.TargetPath = " + _ps_quote(target),
            "$s.Arguments = '-m net_finder'",
            "$s.WorkingDirectory = " + _ps_quote(ROOT),
            "$s.Description = 'NetFinder: find device IPs and scan IP ranges'",
            "$s.IconLocation = " + _ps_quote(os.path.join(ROOT, "icon.ico") + ",0"),
            "$s.Save()",
        ])
        _run(script)
    except (OSError, subprocess.SubprocessError):
        pass  # a missing shortcut is not worth bothering the user about
