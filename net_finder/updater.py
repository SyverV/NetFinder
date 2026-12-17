"""Update the program in place from its GitHub repository.

The program runs straight from its folder, so updating only means replacing
the files there with the newest ones from GitHub. Nothing is installed.

A git checkout (a folder with .git) is updated with git instead: fetch, then a
fast-forward only, and never while it has uncommitted changes.

The repository is public, so downloads need no login. If a login is
available it is used (higher rate limits; needed if the repo is ever private):
  1. a token in %LOCALAPPDATA%\\NetFinder\\github_token.txt (read-only
     "Contents" access to this repository), or
  2. the GitHub CLI's sign-in on this PC (`gh auth login`); the token is
     asked from gh each time and never saved by this program.
"""
import io
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
import zipfile

from . import REPO, BRANCH, __version__

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(os.environ.get("LOCALAPPDATA", ROOT), "NetFinder")
STAMP = os.path.join(ROOT, "installed_commit.txt")
# Only these are replaced by an update; anything else in the folder is left alone.
MANAGED = ("net_finder", "tests", "tools", "README.md", ".gitignore", "icon.ico", "icon.png",
           "NetFinder.pyw",
           "Start NetFinder.bat", "Create Desktop Shortcut.bat",
           "Create Desktop Shortcut.ps1", "Run Tests.bat")
# Files an older version had under another name; an update deletes them.
RENAMED_AWAY = ("Start Net Finder.bat", "Net Finder.lnk")


class UpdateError(Exception):
    pass


_NO_WINDOW = 0x08000000


def _find_exe(name, *fallbacks):
    found = shutil.which(name)
    if found:
        return found
    for path in fallbacks:
        if os.path.isfile(path):
            return path
    return None


def _gh():
    return _find_exe("gh", os.path.join(os.environ.get("ProgramFiles", ""), "GitHub CLI", "gh.exe"))


def _git():
    return _find_exe("git", os.path.join(os.environ.get("ProgramFiles", ""), "Git", "cmd", "git.exe"))


def _token():
    try:
        with open(os.path.join(DATA_DIR, "github_token.txt"), encoding="utf-8") as f:
            token = f.read().strip()
            if token:
                return token
    except OSError:
        pass
    gh = _gh()
    if gh:
        try:
            out = subprocess.run([gh, "auth", "token"], capture_output=True, text=True,
                                 timeout=15, creationflags=_NO_WINDOW)
            if out.returncode == 0:
                return out.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
    return ""


def _get(url, timeout=15):
    req = urllib.request.Request(url, headers={
        "User-Agent": "NetFinder-updater", "Accept": "application/vnd.github+json"})
    token = _token()
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise UpdateError("The repository was not found on GitHub (renamed, deleted "
                              "or made private?).") from None
        raise UpdateError(f"GitHub answered {e.code} {e.reason}") from None
    except (urllib.error.URLError, OSError) as e:
        raise UpdateError(f"No connection to GitHub ({getattr(e, 'reason', e)})") from None


def is_git_checkout():
    return os.path.isdir(os.path.join(ROOT, ".git"))


def installed_commit():
    try:
        with open(STAMP, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def latest_commit():
    if not REPO:
        raise UpdateError("No GitHub repository is set for updates.")
    data = json.loads(_get(f"https://api.github.com/repos/{REPO}/commits/{BRANCH}"))
    return data["sha"], data["commit"]["message"].splitlines()[0]


def _run_git(*args, timeout=60):
    git = _git()
    if not git:
        raise UpdateError("This copy is a git folder, but git is not installed.")
    try:
        out = subprocess.run([git, *args], cwd=ROOT, capture_output=True, text=True,
                             timeout=timeout, creationflags=_NO_WINDOW)
    except (OSError, subprocess.SubprocessError) as e:
        raise UpdateError(f"git failed: {e}") from None
    if out.returncode != 0:
        raise UpdateError(f"git {args[0]} failed: {(out.stderr or out.stdout).strip()[:300]}")
    return out.stdout.strip()


def _git_check():
    _run_git("fetch", "--quiet", "origin", BRANCH)
    head = _run_git("rev-parse", "HEAD")
    latest = _run_git("rev-parse", f"origin/{BRANCH}")
    if head == latest or _run_git("merge-base", head, latest) == latest:
        return False, latest, ""  # up to date, or this copy is ahead
    return True, latest, _run_git("log", "-1", "--format=%s", latest)


def _git_install(sha):
    if _run_git("status", "--porcelain", "--untracked-files=no"):
        raise UpdateError("This git copy has uncommitted changes; commit or undo them first.")
    _run_git("merge", "--ff-only", sha)


def check():
    """Returns (update_available, latest_sha, message)."""
    if is_git_checkout():
        return _git_check()
    sha, message = latest_commit()
    return sha != installed_commit(), sha, message


def install(sha):
    """Download commit `sha` and replace the program files with it."""
    if is_git_checkout():
        _git_install(sha)
        return
    blob = _get(f"https://api.github.com/repos/{REPO}/zipball/{sha}", timeout=60)
    staging = os.path.join(ROOT, "_update_new")
    old = os.path.join(ROOT, "_update_old")
    for d in (staging, old):
        shutil.rmtree(d, ignore_errors=True)
    os.makedirs(staging)
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        top = z.namelist()[0].split("/")[0]
        for member in z.infolist():
            rel = member.filename[len(top) + 1:]
            if not rel or member.is_dir():
                continue
            target = os.path.normpath(os.path.join(staging, rel))
            if not target.startswith(staging + os.sep):
                raise UpdateError("The download contains an unsafe path.")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(member) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
    if not os.path.isfile(os.path.join(staging, "net_finder", "__init__.py")):
        shutil.rmtree(staging, ignore_errors=True)
        raise UpdateError("The download does not look like this program.")

    # Swap: move the current files aside, move the new ones in, undo on failure.
    os.makedirs(old)
    moved = []
    try:
        for name in MANAGED:
            cur = os.path.join(ROOT, name)
            if os.path.exists(cur):
                shutil.move(cur, os.path.join(old, name))
                moved.append(name)
            new = os.path.join(staging, name)
            if os.path.exists(new):
                shutil.move(new, cur)
    except OSError as e:
        for name in MANAGED:
            cur = os.path.join(ROOT, name)
            if name in moved:
                if os.path.isdir(cur):
                    shutil.rmtree(cur, ignore_errors=True)
                elif os.path.exists(cur):
                    os.remove(cur)
                shutil.move(os.path.join(old, name), cur)
        raise UpdateError(f"Could not replace the files ({e}); the old version is kept.") from None
    for name in RENAMED_AWAY:
        try:
            os.remove(os.path.join(ROOT, name))
        except OSError:
            pass
    with open(STAMP, "w", encoding="utf-8") as f:
        f.write(sha)
    shutil.rmtree(staging, ignore_errors=True)
    shutil.rmtree(old, ignore_errors=True)


def restart():
    exe = sys.executable
    pyw = os.path.join(os.path.dirname(exe), "pythonw.exe")
    if os.path.exists(pyw):
        exe = pyw
    subprocess.Popen([exe, "-m", "net_finder"], cwd=ROOT, close_fds=True)


__all__ = ["check", "install", "restart", "is_git_checkout", "UpdateError", "__version__"]
