"""Saved choices, in %LOCALAPPDATA%\\NetFinder\\settings.json."""
import json
import os

DATA_DIR = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "NetFinder")
PATH = os.path.join(DATA_DIR, "settings.json")

DEFAULTS = {
    "dark": True,          # dark mode
    "always_admin": True,  # ask for administrator rights at every start
}


def _load():
    try:
        with open(PATH, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def get(key):
    return _load().get(key, DEFAULTS.get(key))


def set(key, value):  # noqa: A001 - module-level setter, reads well as settings.set
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        data = _load()
        data[key] = value
        with open(PATH, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    except OSError:
        pass
