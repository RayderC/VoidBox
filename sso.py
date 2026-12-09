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
    return p


def amethyst_origin(value) -> str | None:
    """Amethyst's address as typed: "rayder.xyz", "https://rayder.xyz/",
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
