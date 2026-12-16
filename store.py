"""Accounts, sessions and sign-in history, kept in one JSON file.

The file lives in CONFIG_DIR (default /app/config) so it survives container
updates. Every change is written atomically, and once a day a copy goes into
CONFIG_DIR/backups (the last 7 are kept).
"""
import hashlib
import hmac
import json
import os
import secrets
import shutil
import threading
import time
from pathlib import Path

CONFIG_DIR = Path(os.environ.get("CONFIG_DIR", "/app/config"))
DATA_FILE = CONFIG_DIR / "data.json"
BACKUP_DIR = CONFIG_DIR / "backups"
ROLES = ("admin", "mod", "user")
SESSION_DAYS = 30
SIGNIN_KEEP = 30

_lock = threading.RLock()


def _now() -> int:
    return int(time.time())


def _empty() -> dict:
    return {"users": [], "nextUserId": 1, "sessions": {}, "signIns": [], "settings": {}}


def _read() -> dict:
    if not DATA_FILE.exists():
        return _empty()
    with open(DATA_FILE, encoding="utf-8") as f:
        data = json.load(f)  # a broken file raises instead of silently starting fresh
    for k, v in _empty().items():
        data.setdefault(k, v)
    return data


def _write(data: dict) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    tmp = DATA_FILE.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, DATA_FILE)
    _daily_backup()


def _daily_backup() -> None:
    BACKUP_DIR.mkdir(exist_ok=True)
    today = BACKUP_DIR / f"data-{time.strftime('%Y-%m-%d')}.json"
    if not today.exists():
        shutil.copy2(DATA_FILE, today)
        for old in sorted(BACKUP_DIR.glob("data-*.json"))[:-7]:
            old.unlink()


# ---------------------------------------------------------------- passwords

def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${h.hex()}"


def check_password(pw: str, stored: str) -> bool:
    try:
        _, salt, h = stored.split("$")
        got = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(got.hex(), h)
    except Exception:
        return False


def password_problem(pw: str) -> str | None:
    if len(pw) < 6:
        return "Password must be at least 6 characters."
    if len(pw) > 200:
        return "Password is too long."
    return None


def username_problem(name: str) -> str | None:
    if not 1 <= len(name) <= 32 or not all(c.isalnum() or c in "._-" for c in name):
        return "Username: 1–32 letters, numbers, dots, dashes or underscores."
    return None


# ---------------------------------------------------------------- users

def public(u: dict) -> dict:
    return {k: u[k] for k in ("id", "username", "role", "created_at")}


def has_users() -> bool:
    with _lock:
        return bool(_read()["users"])


def list_users() -> list[dict]:
    with _lock:
        return [public(u) for u in _read()["users"]]


def get_user(uid: int) -> dict | None:
    with _lock:
        return next((u for u in _read()["users"] if u["id"] == uid), None)


def find_user(username: str) -> dict | None:
    with _lock:
        name = username.strip().lower()
        return next((u for u in _read()["users"] if u["username"].lower() == name), None)


def create_user(username: str, password: str, role: str) -> dict:
    username = username.strip()
    if p := username_problem(username) or password_problem(password):
        raise ValueError(p)
    if role not in ROLES:
        raise ValueError("Unknown role.")
    with _lock:
        data = _read()
        if any(u["username"].lower() == username.lower() for u in data["users"]):
            raise ValueError("That username is taken.")
        u = {"id": data["nextUserId"], "username": username, "password": hash_password(password),
             "role": role, "created_at": time.strftime("%Y-%m-%d %H:%M")}
        data["nextUserId"] += 1
        data["users"].append(u)
        _write(data)
        return public(u)


def update_user(uid: int, username: str | None = None, password: str | None = None,
                role: str | None = None) -> dict:
    with _lock:
        data = _read()
        u = next((x for x in data["users"] if x["id"] == uid), None)
        if not u:
            raise ValueError("No such user.")
        if username is not None and username.strip() != u["username"]:
            username = username.strip()
            if p := username_problem(username):
                raise ValueError(p)
            if any(x["username"].lower() == username.lower() and x["id"] != uid for x in data["users"]):
                raise ValueError("That username is taken.")
            u["username"] = username
        if password:
            if p := password_problem(password):
                raise ValueError(p)
            u["password"] = hash_password(password)
        if role is not None and role != u["role"]:
            if role not in ROLES:
                raise ValueError("Unknown role.")
            if u["role"] == "admin" and not _other_admin(data, uid):
                raise ValueError("You can't remove the last admin.")
            u["role"] = role
            # So a role set in Amethyst earlier doesn't undo this at their next Amethyst sign-in.
            u["role_at"] = int(time.time() * 1000)
        _write(data)
        return public(u)


def delete_user(uid: int) -> None:
    with _lock:
        data = _read()
        u = next((x for x in data["users"] if x["id"] == uid), None)
        if not u:
            raise ValueError("No such user.")
        if u["role"] == "admin" and not _other_admin(data, uid):
            raise ValueError("You can't delete the last admin.")
        data["users"].remove(u)
        data["sessions"] = {k: s for k, s in data["sessions"].items() if s["uid"] != uid}
        _write(data)


def transact(fn):
    """Reads everything, lets fn change it, writes it back (only if fn returns without raising)."""
    with _lock:
        data = _read()
        out = fn(data)
        _write(data)
        return out


def _other_admin(data: dict, uid: int) -> bool:
    return any(x["role"] == "admin" and x["id"] != uid for x in data["users"])


# ---------------------------------------------------------------- settings

def get_setting(key: str):
    with _lock:
        return _read()["settings"].get(key)


def set_settings(**values) -> None:
    """None removes a setting."""
    with _lock:
        data = _read()
        for k, v in values.items():
            if v is None:
                data["settings"].pop(k, None)
            else:
                data["settings"][k] = v
        _write(data)


# ---------------------------------------------------------------- sessions

def _sid_key(token: str) -> str:
    # Only a hash of the cookie is stored, so data.json can't be used to sign in.
    return hashlib.sha256(token.encode()).hexdigest()


def new_session(uid: int, ip: str, agent: str) -> str:
    token = secrets.token_urlsafe(32)
    with _lock:
        data = _read()
        now = _now()
        data["sessions"] = {k: s for k, s in data["sessions"].items() if s["exp"] > now}
        data["sessions"][_sid_key(token)] = {"uid": uid, "exp": now + SESSION_DAYS * 86400,
                                             "created": now, "ip": ip, "agent": agent[:200]}
        _write(data)
    return token


def session_user(token: str | None) -> tuple[dict, str] | None:
    if not token:
        return None
    key = _sid_key(token)
    with _lock:
        data = _read()
        s = data["sessions"].get(key)
        if not s or s["exp"] < _now():
            return None
        u = next((x for x in data["users"] if x["id"] == s["uid"]), None)
        return (u, key) if u else None


def end_session(token: str | None) -> None:
    if not token:
        return
    with _lock:
        data = _read()
        if data["sessions"].pop(_sid_key(token), None):
            _write(data)


def end_sessions(uid: int, keep_key: str | None = None) -> int:
    with _lock:
        data = _read()
        before = len(data["sessions"])
        data["sessions"] = {k: s for k, s in data["sessions"].items()
                            if s["uid"] != uid or k == keep_key}
        _write(data)
        return before - len(data["sessions"])


def session_count(uid: int) -> int:
    with _lock:
        now = _now()
        return sum(1 for s in _read()["sessions"].values() if s["uid"] == uid and s["exp"] > now)


# ---------------------------------------------------------------- sign-in history

def record_signin(username: str, uid: int | None, ok: bool, ip: str, agent: str) -> None:
    with _lock:
        data = _read()
        data["signIns"].append({"username": username[:40], "uid": uid, "ok": ok, "ip": ip,
                                "agent": agent[:200], "at": _now()})
        # keep the newest SIGNIN_KEEP per account (and per unknown name)
        seen: dict = {}
        kept = []
        for r in reversed(data["signIns"]):
            k = r["uid"] if r["uid"] is not None else "?" + r["username"].lower()
            seen[k] = seen.get(k, 0) + 1
            if seen[k] <= SIGNIN_KEEP:
                kept.append(r)
        data["signIns"] = list(reversed(kept))
        _write(data)


def signins_for(uid: int) -> list[dict]:
    with _lock:
        return [r for r in reversed(_read()["signIns"]) if r["uid"] == uid]
