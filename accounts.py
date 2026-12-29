"""Amethyst manages VoidBox's accounts through one signed address, POST /api/amethyst: it lists them, and
makes, changes, signs out and deletes them. This is a Python copy of the accountsCore.ts that the other
apps share, so the signature and the requests must stay the same.

Each request is signed with the secret "Sign in with Amethyst" already uses. The signature covers the
app's name, the time and the exact body, is good for a minute, and works once.
"""
import base64
import hashlib
import hmac
import json
import re
import secrets
import time

import sso
import store

APP_NAME = "VoidBox"
FRESH_MS = 60_000
MAX_BODY = 64_000
# VoidBox keeps scrypt hashes, unlike the other apps. Amethyst makes one of these for it.
HASH = re.compile(r"scrypt\$[0-9a-f]{32}\$[0-9a-f]{64}")
EXT = re.compile(r"[\w-]{1,64}:\d{1,12}", re.A)

_used: dict[str, float] = {}


class Refused(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def _mac(secret: str, t: int, raw: bytes) -> str:
    m = hmac.new(secret.encode(), f"accounts:{sso.APP}:{t}:".encode() + raw, hashlib.sha256)
    return base64.urlsafe_b64encode(m.digest()).decode().rstrip("=")


def check(secret: str | None, header, raw: bytes, now_ms: float | None = None) -> dict:
    """The body, if Amethyst really sent it, just now, to VoidBox."""
    now = now_ms if now_ms is not None else time.time() * 1000
    if not secret:
        raise Refused(403, "Sign in with Amethyst is off here.")
    ts, _, sig = (header if isinstance(header, str) else "").partition(".")
    if not re.fullmatch(r"\d{1,16}", ts, re.A) or not hmac.compare_digest(sig.encode(), _mac(secret, int(ts), raw).encode()):
        raise Refused(403, "This app and Amethyst have different shared secrets.")
    if abs(now - int(ts)) > FRESH_MS:
        raise Refused(403, "That request is too old. Check that both clocks are right.")
    for k in [k for k, at in _used.items() if now - at > 2 * FRESH_MS]:
        del _used[k]
    if sig in _used:
        raise Refused(403, "That request was already used.")
    _used[sig] = now
    try:
        body = json.loads(raw)
    except Exception:
        body = None
    if not isinstance(body, dict):
        raise Refused(400, "Invalid JSON")
    return body


def _shown(u: dict) -> dict:
    return {"id": u["id"], "username": u["username"], "role": u["role"], "ext": u.get("amethyst"),
            "roleAt": u.get("role_at") or 0, "hasPassword": not str(u.get("password", "")).startswith("!sso-")}


def _text(v) -> str:
    return v.strip() if isinstance(v, str) else ""


def run(b: dict) -> dict:
    """Does what a checked request asks. store.transact only saves if nothing was refused."""
    def ext_of() -> str:
        if not isinstance(b.get("ext"), str) or not EXT.fullmatch(b["ext"]):
            raise Refused(400, "Invalid Amethyst user")
        return b["ext"]

    def role_of():
        if "role" not in b:
            return None
        if b["role"] not in store.ROLES:
            raise Refused(400, f'VoidBox has no role "{b["role"]}".')
        return b["role"]

    def hash_of():
        if "hash" not in b:
            return None
        if not isinstance(b["hash"], str) or not HASH.fullmatch(b["hash"]):
            raise Refused(400, "Invalid password hash")
        return b["hash"]

    ra = b.get("roleAt")
    role_at = int(ra) if isinstance(ra, (int, float)) and not isinstance(ra, bool) and ra >= 0 else int(time.time() * 1000)

    def named(data, name):
        return next((u for u in data["users"] if u["username"].lower() == name.lower()), None)

    def target(data) -> dict:
        if "id" in b:
            u = next((x for x in data["users"] if x["id"] == b["id"] and x["username"].lower() == _text(b.get("was")).lower()), None)
        else:
            ext = ext_of()
            u = next((x for x in data["users"] if x.get("amethyst") == ext), None)
        if not u:
            raise Refused(404, "That account isn't in VoidBox any more.")
        return u

    def keep_an_admin(data, u):
        if u["role"] == "admin" and not store._other_admin(data, u["id"]):
            raise Refused(400, f"{u['username']} is VoidBox's only admin, so it was left alone there. Make someone else an admin first.")

    def sign_out(data, uid):
        data["sessions"] = {k: s for k, s in data["sessions"].items() if s["uid"] != uid}

    def good_name(name):
        if p := store.username_problem(name):
            raise Refused(400, p)

    def link(data, u, ext):
        for x in data["users"]:
            if ext and x is not u and x.get("amethyst") == ext:
                x.pop("amethyst")
        if ext:
            u["amethyst"] = ext
        else:
            u.pop("amethyst", None)

    def create(data):
        ext, role, h, name = ext_of(), role_of() or "user", hash_of(), _text(b.get("username"))
        mine = next((x for x in data["users"] if x.get("amethyst") == ext), None)
        if mine:
            return {"account": _shown(mine)}
        good_name(name)
        if named(data, name):
            raise Refused(409, f'VoidBox already has an account named "{name}". Link it instead, or pick another username there.')
        u = {"id": data["nextUserId"], "username": name, "password": h or "!sso-" + secrets.token_urlsafe(18),
             "role": role, "role_at": role_at, "created_at": time.strftime("%Y-%m-%d %H:%M")}
        data["nextUserId"] += 1
        data["users"].append(u)
        link(data, u, ext)
        return {"account": _shown(u)}

    def update(data):
        u, role, h = target(data), role_of(), hash_of()
        if "link" in b:
            want = b["link"]
            if want is not None and (not isinstance(want, str) or not EXT.fullmatch(want)):
                raise Refused(400, "Invalid Amethyst user")
            if want and u.get("amethyst") and u["amethyst"] != want and b.get("relink") is not True:
                raise Refused(409, f'"{u["username"]}" is linked to someone else in Amethyst.')
            link(data, u, want)
        name = _text(b.get("username"))
        if name and name != u["username"] and ("ifName" not in b or u["username"].lower() == _text(b["ifName"]).lower()):
            good_name(name)
            taken = named(data, name)
            if taken and taken is not u:
                raise Refused(409, f'VoidBox already has an account named "{name}".')
            u["username"] = name
        if role and role != u["role"]:
            keep_an_admin(data, u)
            u["role"], u["role_at"] = role, role_at
        if h:
            u["password"] = h
        if h or b.get("signOut") is True:
            sign_out(data, u["id"])
        return {"account": _shown(u)}

    def delete(data):
        u = target(data)
        keep_an_admin(data, u)
        data["users"].remove(u)
        sign_out(data, u["id"])
        return {"deleted": u["username"]}

    action = b.get("action")
    if action == "list":
        with store._lock:
            return {"app": APP_NAME, "roles": ["user", "mod", "admin"], "accounts": [_shown(u) for u in store._read()["users"]]}
    if action == "hash":
        # Amethyst can't check scrypt hashes, so it asks for a new password instead.
        with store._lock:
            target(store._read())
        return {"hash": None}
    fn = {"create": create, "update": update, "delete": delete}.get(action)
    if not fn:
        raise Refused(400, "Unknown action")
    return store.transact(fn)


def answer(header, raw: bytes) -> tuple[int, dict]:
    """The whole request: status and JSON to answer with."""
    try:
        cfg = sso.config()
        return 200, run(check(cfg["secret"] if cfg else None, header, raw))
    except Refused as e:
        return e.status, {"message": str(e), "amethyst": True}
