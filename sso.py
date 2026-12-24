"""Sign in with Amethyst: Amethyst vouches for who you are with a short-lived signed pass,
and VoidBox checks it with the secret both were given. This is a Python copy of the
ssoCore.ts that the other apps share, so the pass format must stay the same.

The pass says: this username, for this app at this address, for this one sign-in
attempt (nonce), for two minutes. VoidBox also checks the nonce against a cookie it
set when you clicked the button, so nobody can slip someone else a pass.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from urllib.parse import urlsplit

import store

APP = "voidbox"
TTL_S = 120


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _mac(secret: str, data: str) -> bytes:
    return hmac.new(secret.encode(), data.encode(), hashlib.sha256).digest()


def is_good_secret(s) -> bool:
    return isinstance(s, str) and 32 <= len(s.strip()) <= 200


def verify_pass(secret: str, token, aud: str, nonce: str, now: float | None = None) -> dict:
    """The pass, if it's genuine, unexpired and meant for this address and attempt.
    Raises ValueError with a readable message otherwise."""
    if not isinstance(token, str) or not token or len(token) > 4000:
        raise ValueError("The sign-in pass is missing.")
    body, _, sig = token.partition(".")
    if not body or not sig:
        raise ValueError("The sign-in pass is damaged.")
    try:
        got = _b64d(sig)
    except Exception:
        got = b""
    if not hmac.compare_digest(got, _mac(secret, body)):
        raise ValueError("The sign-in pass didn't check out. Make sure VoidBox and Amethyst "
                         "have the same shared secret.")
    try:
        p = json.loads(_b64d(body))
    except Exception:
        raise ValueError("The sign-in pass is damaged.")
    t = int(now if now is not None else time.time())
    if not isinstance(p, dict) or p.get("v") != 1 or not isinstance(p.get("sub"), str) or not p["sub"]:
        raise ValueError("The sign-in pass is damaged.")
    if not isinstance(p.get("exp"), int) or not isinstance(p.get("iat"), int):
        raise ValueError("The sign-in pass is damaged.")
    if p["exp"] < t or p["iat"] > t + 60:
        raise ValueError("The sign-in pass expired. Try again.")
    if p.get("app") != APP:
        raise ValueError("That sign-in pass was for a different app.")
    if p.get("aud") != aud:
        raise ValueError("That sign-in pass was for a different address.")
    if not nonce or p.get("nonce") != nonce:
        raise ValueError("That sign-in didn't start here. Try again.")
    # The newer, optional parts: anything odd is dropped rather than trusted.
    if not isinstance(p.get("ext"), str) or not re.fullmatch(r"[\w-]{1,64}:\d{1,12}", p["ext"], re.A):
        p.pop("ext", None)
    for k in ("create", "exact"):
        if p.get(k) is not True:
            p.pop(k, None)
    if not isinstance(p.get("role"), str) or not re.fullmatch(r"[a-z]{1,20}", p["role"]):
        p.pop("role", None)
    ra = p.get("roleAt")
    p["roleAt"] = ra if isinstance(ra, (int, float)) and not isinstance(ra, bool) and ra >= 0 else 0
    if not isinstance(p.get("iss"), str) or amethyst_origin(p["iss"]) != p["iss"]:
        p.pop("iss", None)
    return p


def checked_via(secret: str, via, vsig, now: float | None = None) -> str | None:
    """Amethyst's address from a Hub link (?via=…&vsig=…), if it's signed with the shared secret and under a
    week old. VoidBox follows Amethyst to a new address this way, so nobody has to type it in again."""
    origin = amethyst_origin(via)
    if not origin or origin != via or not isinstance(vsig, str) or len(vsig) > 200:
        return None
    ts, _, sig = vsig.partition(".")
    try:
        t = int(ts)
        got = _b64d(sig)
    except Exception:
        return None
    if not sig or abs((now if now is not None else time.time()) - t) > 7 * 86400:
        return None
    return origin if hmac.compare_digest(got, _mac(secret, f"via:{origin}:{t}")) else None


def follow(cfg: dict, url: str | None) -> None:
    """Remember Amethyst's new address (not when it comes from the container's settings)."""
    if url and url != cfg["url"] and not cfg["from_env"]:
        store.set_settings(sso_url=url)


def account_for_pass(p: dict) -> dict:
    """The VoidBox account a checked pass signs in to. Same rules as accountForPass in the
    other apps' ssoCore.ts:
    1. the one already linked to this Amethyst user (moved to the account an admin named in
       Amethyst, if that one is free);
    2. else the one with the same name, which gets linked (unless it's linked to someone else);
    3. else a new one, if Amethyst allows it (no password: an admin can set one).
    Then Amethyst's role is applied if it was set after the last change made in VoidBox.
    Raises ValueError with a readable message when there's no account to use."""
    ext, sub = p.get("ext"), p["sub"]
    role_at = p.get("roleAt") or 0

    def run(data):
        users = data["users"]
        by_name = lambda n: next((u for u in users if u["username"].lower() == n.strip().lower()), None)
        u = next((x for x in users if ext and x.get("amethyst") == ext), None)
        if u and p.get("exact") and u["username"].lower() != sub.lower():
            named = by_name(sub)
            if named and not named.get("amethyst"):
                u.pop("amethyst", None)
                u = named
                u["amethyst"] = ext
        if not u:
            u = by_name(sub)
            if u and u.get("amethyst") and ext and u["amethyst"] != ext:
                raise ValueError(f'The VoidBox account "{u["username"]}" belongs to a different Amethyst '
                                 "user. An admin can set which VoidBox account to use in Amethyst under Users → Apps.")
            if not u:
                if not p.get("create"):
                    raise ValueError(f'There\'s no VoidBox account named "{sub}". An admin can make one, '
                                     "or let Amethyst make it (Amethyst → Users → Apps).")
                name = sub.strip()
                if problem := store.username_problem(name):
                    raise ValueError(f'"{name}" won\'t work as a VoidBox username. {problem}')
                role = p.get("role") if p.get("role") in store.ROLES else "user"
                u = {"id": data["nextUserId"], "username": name,
                     "password": "!sso-" + secrets.token_urlsafe(18), "role": role,
                     "role_at": role_at if p.get("role") == role else 0,
                     "created_at": time.strftime("%Y-%m-%d %H:%M")}
                data["nextUserId"] += 1
                users.append(u)
            if ext:
                for x in users:
                    if x is not u and x.get("amethyst") == ext:
                        x.pop("amethyst", None)
                u["amethyst"] = ext
        want = p.get("role")
        if want in store.ROLES and role_at > (u.get("role_at") or 0) and want != u["role"]:
            # Never leave VoidBox without an admin.
            if u["role"] != "admin" or any(x["role"] == "admin" and x["id"] != u["id"] for x in users):
                u["role"] = want
                u["role_at"] = role_at
        return dict(u)

    return store.transact(run)


def amethyst_origin(value) -> str | None:
    """Amethyst's address as typed: "example.com", "https://example.com/",
    "http://192.168.1.5:3000/dashboard" all work. No scheme means https."""
    s = value.strip() if isinstance(value, str) else ""
    if not s or len(s) > 500:
        return None
    if s.startswith("//"):
        s = "https:" + s
    elif not re.match(r"^[a-z][a-z0-9+.-]*://", s, re.I):
        s = "https://" + s
    try:
        u = urlsplit(s)
        port = u.port
    except ValueError:
        return None
    if u.scheme.lower() not in ("http", "https") or not u.hostname or u.username or u.password:
        return None
    host = u.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    scheme = u.scheme.lower()
    default = 443 if scheme == "https" else 80
    return f"{scheme}://{host}" + (f":{port}" if port and port != default else "")


def origin_from(req) -> str:
    """The address the browser used to reach VoidBox. Tunnels and proxies are taken into account."""
    first = lambda n: req.headers.get(n, "").split(",")[0].strip()
    proto = first("X-Forwarded-Proto") or ("https" if req.secure else "http")
    host = first("X-Forwarded-Host") or req.host
    return f"{'https' if proto == 'https' else 'http'}://{host}"


def config() -> dict | None:
    """{url, secret, from_env}, or None when it's off. The container's AMETHYST_URL and
    AMETHYST_SSO_SECRET win over what was saved on the admin page."""
    env_url = amethyst_origin(os.environ.get("AMETHYST_URL"))
    env_secret = os.environ.get("AMETHYST_SSO_SECRET", "")
    if env_url and is_good_secret(env_secret):
        return {"url": env_url, "secret": env_secret.strip(), "from_env": True}
    url, secret = store.get_setting("sso_url"), store.get_setting("sso_secret")
    if url and is_good_secret(secret):
        return {"url": url, "secret": secret.strip(), "from_env": False}
    return None


def status() -> dict:
    c = config()
    return {"enabled": bool(c), "url": c["url"] if c else None,
            "hint": c["secret"][-4:] if c else None, "from_env": bool(c and c["from_env"])}
