"""VoidBox: a self-hosted web manager for KVM virtual machines.

Each VM is a dockurr/windows or qemux/qemu container on the private Docker
network VM_NETWORK. VMs publish no ports; their screens are reached only
through VoidBox's /vm/<name>/console/ proxy, behind sign-in.
"""
import asyncio
import ipaddress
import json
import os
import re
import secrets
import shutil
import sys
import time
from pathlib import Path
from urllib.parse import quote, urlencode

from aiohttp import ClientSession, ClientTimeout, UnixConnector, WSMsgType, web

import accounts
import sso
import store

VERSION = "1.0.0"
PORT = int(os.environ.get("PORT", "8080"))
NETWORK = os.environ.get("VM_NETWORK", "vmnet")
STORAGE_HOST = os.environ.get("VM_STORAGE_HOST", "/opt/vms").rstrip("/")
STORAGE_LOCAL = Path(os.environ.get("VM_STORAGE", "/vms"))
SITE_NAME = os.environ.get("SITE_NAME", "VoidBox")
# A gluetun container whose VPN settings each VM's own VPN copies. Empty = VMs use the
# normal network. See "VPN" below.
VPN_FROM = os.environ.get("VM_VPN_FROM", "").strip()
VPN_PREFIX = "vmvpn-"
# Optional: VPN server regions for the VMs, instead of the template's SERVER_REGIONS.
VPN_REGIONS = os.environ.get("VM_VPN_REGIONS", "").strip()
STATIC = Path(__file__).parent / "static"
COOKIE = "voidbox"
LABEL = "voidbox"
PREFIX = "vm-"
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")

WIN = "dockurr/windows"
QEMU = "qemux/qemu"
CATALOG = {
    "win11": ("Windows 11", WIN, {"VERSION": "11"}),
    "win11l": ("Windows 11 LTSC", WIN, {"VERSION": "11l"}),
    "win10": ("Windows 10", WIN, {"VERSION": "10"}),
    "ubuntu": ("Ubuntu Desktop", QEMU, {"BOOT": "ubuntu"}),
    "ubuntus": ("Ubuntu Server", QEMU, {"BOOT": "ubuntus"}),
    "debian": ("Debian", QEMU, {"BOOT": "debian"}),
    "mint": ("Linux Mint", QEMU, {"BOOT": "mint"}),
    "fedora": ("Fedora", QEMU, {"BOOT": "fedora"}),
    "kali": ("Kali Linux", QEMU, {"BOOT": "kali"}),
    "zorin": ("Zorin OS", QEMU, {"BOOT": "zorin"}),
    "arch": ("Arch Linux", QEMU, {"BOOT": "arch"}),
    "alpine": ("Alpine Linux", QEMU, {"BOOT": "alpine"}),
    "custom": ("Custom ISO (URL)", QEMU, {}),
}

# What each role may do. Admins also manage users.
CAN = {
    "admin": {"use", "manage", "users"},
    "mod": {"use", "manage"},
    "user": {"use"},
}

pending: dict[str, dict] = {}  # VMs whose image is still downloading
failures: dict[str, list[float]] = {}  # sign-in failures per IP


def log(req, msg):
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {client_ip(req)} {req.method} {req.path}: {msg}", flush=True)


def jerr(msg, code=400):
    return web.json_response({"error": msg}, status=code)


def client_ip(req) -> str:
    return (req.headers.get("CF-Connecting-IP")
            or req.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            or req.remote or "?")


def is_local(req) -> bool:
    """True when the request came straight from the home network, not through a tunnel."""
    if req.headers.get("CF-Connecting-IP") or req.headers.get("X-Forwarded-For"):
        return False
    try:
        return ipaddress.ip_address(req.remote or "").is_private
    except ValueError:
        return False


# ---------------------------------------------------------------- auth

PUBLIC = {"/login", "/setup", "/style.css", "/common.js", "/favicon.svg",
          "/api/auth/login", "/api/auth/setup", "/api/sso", "/api/sso/callback",
          "/api/amethyst"}  # signed with the shared secret instead (accounts.py)


@web.middleware
async def auth(req: web.Request, handler):
    if req.path in PUBLIC:
        return await handler(req)
    found = store.session_user(req.cookies.get(COOKIE))
    if not found:
        if "/console/" in req.path:
            log(req, "screen request without a valid sign-in -> login")
        if req.path.startswith("/api/"):
            return jerr("Please sign in.", 401)
        if not store.has_users():
            raise web.HTTPFound("/setup")
        raise web.HTTPFound("/login")
    req["user"], req["session_key"] = found
    if req.path.startswith("/api/") and req.method != "GET" and req.headers.get("X-VoidBox") != "1":
        return jerr("Missing request header.", 403)
    return await handler(req)


def need(req, perm):
    if perm not in CAN.get(req["user"]["role"], set()):
        raise web.HTTPForbidden(text=json.dumps({"error": "You don't have permission for that."}),
                                content_type="application/json")


def set_login_cookie(req, resp, uid):
    token = store.new_session(uid, client_ip(req), req.headers.get("User-Agent", ""))
    resp.set_cookie(COOKIE, token, max_age=store.SESSION_DAYS * 86400, httponly=True,
                    samesite="Lax", path="/",
                    secure=req.headers.get("X-Forwarded-Proto") == "https" or req.secure)


async def api_login(req):
    ip = client_ip(req)
    now = time.time()
    recent = [t for t in failures.get(ip, []) if now - t < 900]
    failures[ip] = recent
    if len(recent) >= 10:
        return jerr("Too many wrong tries. Wait 15 minutes and try again.", 429)
    try:
        d = await req.json()
    except ValueError:
        return jerr("Bad request.")
    name, pw = str(d.get("username", "")), str(d.get("password", ""))
    agent = req.headers.get("User-Agent", "")
    u = store.find_user(name)
    if u and store.check_password(pw, u["password"]):
        store.record_signin(u["username"], u["id"], True, ip, agent)
        resp = web.json_response({"ok": True})
        set_login_cookie(req, resp, u["id"])
        return resp
    failures[ip].append(now)
    store.record_signin(name, u["id"] if u else None, False, ip, agent)
    await asyncio.sleep(1)
    return jerr("Wrong username or password.", 401)


async def api_logout(req):
    store.end_session(req.cookies.get(COOKIE))
    resp = web.json_response({"ok": True})
    resp.del_cookie(COOKIE, path="/")
    return resp


async def api_setup_get(req):
    return web.json_response({"needed": not store.has_users(), "local": is_local(req)})


async def api_setup(req):
    if store.has_users():
        return jerr("Setup is already done.", 403)
    if not is_local(req):
        return jerr("First-time setup only works from your home network.", 403)
    d = await req.json()
    try:
        u = store.create_user(str(d.get("username", "")), str(d.get("password", "")), "admin")
    except ValueError as e:
        return jerr(str(e))
    resp = web.json_response({"ok": True})
    set_login_cookie(req, resp, u["id"])
    return resp


# ---------------------------------------------------------------- Sign in with Amethyst

SSO_COOKIE = "voidbox_sso_state"


def redirect(to: str) -> web.Response:
    return web.Response(status=302, headers={"Location": to})


async def api_sso(req):
    """GET /api/sso: {enabled}, for the login page. GET /api/sso?start=1: off to Amethyst."""
    cfg = sso.config()
    if not req.query.get("start"):
        return web.json_response({"enabled": bool(cfg)})
    if not cfg:
        return redirect("/login?sso_error=" + quote("Sign in with Amethyst isn't set up here."))
    origin = sso.origin_from(req)
    state = secrets.token_urlsafe(24)
    q = urlencode({"app": sso.APP, "return": f"{origin}/api/sso/callback", "state": state})
    via = sso.checked_via(cfg["secret"], req.query.get("via"), req.query.get("vsig"))
    sso.follow(cfg, via)
    resp = redirect(f"{via or cfg['url']}/sso?{q}")
    resp.set_cookie(SSO_COOKIE, state, max_age=600, httponly=True, samesite="Lax", path="/api/sso",
                    secure=origin.startswith("https:"))
    return resp


async def api_sso_callback(req):
    """Amethyst sends the browser back here with a signed pass."""
    def fail(msg):
        log(req, f"Amethyst sign-in refused: {msg}")
        r = redirect("/login?sso_error=" + quote(msg))
        r.del_cookie(SSO_COOKIE, path="/api/sso")
        return r

    cfg = sso.config()
    if not cfg:
        return fail("Sign in with Amethyst isn't set up here.")
    cookie = req.cookies.get(SSO_COOKIE, "")
    if not cookie or not secrets.compare_digest(cookie, req.query.get("state", "")):
        return fail("That sign-in didn't start here. Try again.")
    try:
        p = sso.verify_pass(cfg["secret"], req.query.get("token"),
                            aud=sso.origin_from(req), nonce=cookie)
    except ValueError as e:
        return fail(str(e))
    sso.follow(cfg, p.get("iss"))
    agent = req.headers.get("User-Agent", "")
    try:
        u = sso.account_for_pass(p)
    except ValueError as e:
        store.record_signin(p["sub"], None, False, client_ip(req), agent)
        return fail(str(e))
    store.record_signin(u["username"], u["id"], True, client_ip(req), agent)
    resp = redirect("/")
    set_login_cookie(req, resp, u["id"])
    resp.del_cookie(SSO_COOKIE, path="/api/sso")
    return resp


async def api_amethyst(req):
    """POST /api/amethyst: Amethyst managing VoidBox's accounts. See accounts.py."""
    if (req.content_length or 0) > accounts.MAX_BODY:
        return jerr("That's too large.", 413)
    raw = await req.read()
    if len(raw) > accounts.MAX_BODY:
        return jerr("That's too large.", 413)
    status, out = accounts.answer(req.headers.get("X-Amethyst"), raw)
    return web.json_response(out, status=status, headers={"Cache-Control": "no-store"})


async def api_admin_sso(req):
    need(req, "users")
    return web.json_response(sso.status())


async def api_admin_sso_save(req):
    """{url, secret} turns it on; {off: true} turns it off."""
    need(req, "users")
    d = await req.json()
    if d.get("off"):
        store.set_settings(sso_url=None, sso_secret=None)
        return web.json_response(sso.status())
    url = sso.amethyst_origin(d.get("url"))
    if not url:
        return jerr("Put in Amethyst's address, like example.com or http://192.168.1.5:3000")
    secret = str(d.get("secret") or "").strip()
    if not sso.is_good_secret(secret):
        return jerr("Paste the whole shared secret from Amethyst (Dashboard → System).")
    store.set_settings(sso_url=url, sso_secret=secret)
    return web.json_response(sso.status())


# ---------------------------------------------------------------- profile

async def api_me(req):
    u = req["user"]
    return web.json_response({**store.public(u), "can": sorted(CAN[u["role"]]),
                              "site": SITE_NAME, "version": VERSION})


async def api_me_update(req):
    u = req["user"]
    d = await req.json()
    if not store.check_password(str(d.get("current_password", "")), u["password"]):
        return jerr("Your current password is wrong.")
    try:
        out = store.update_user(u["id"], username=d.get("username") or None,
                                password=d.get("new_password") or None)
    except ValueError as e:
        return jerr(str(e))
    if d.get("new_password"):
        store.end_sessions(u["id"], keep_key=req["session_key"])
    return web.json_response(out)


async def api_me_signins(req):
    uid = req["user"]["id"]
    return web.json_response({"signins": store.signins_for(uid)[:20],
                              "sessions": store.session_count(uid)})


async def api_me_signout_others(req):
    n = store.end_sessions(req["user"]["id"], keep_key=req["session_key"])
    return web.json_response({"ended": n})


# ---------------------------------------------------------------- users (admin)

async def api_users(req):
    need(req, "users")
    users = store.list_users()
    for u in users:
        u["sessions"] = store.session_count(u["id"])
        full = store.get_user(u["id"]) or {}
        u["amethyst"] = bool(full.get("amethyst"))
        u["no_password"] = str(full.get("password", "")).startswith("!sso-")
        last = next((r for r in store.signins_for(u["id"]) if r["ok"]), None)
        u["last_signin"] = last["at"] if last else None
    return web.json_response(users)


async def api_user_create(req):
    need(req, "users")
    d = await req.json()
    try:
        return web.json_response(store.create_user(str(d.get("username", "")),
                                                   str(d.get("password", "")),
                                                   str(d.get("role", "user"))))
    except ValueError as e:
        return jerr(str(e))


async def api_user_update(req):
    need(req, "users")
    uid = int(req.match_info["id"])
    d = await req.json()
    try:
        out = store.update_user(uid, username=d.get("username"), password=d.get("password") or None,
                                role=d.get("role"))
    except ValueError as e:
        return jerr(str(e))
    if d.get("password") and uid != req["user"]["id"]:
        store.end_sessions(uid)
    return web.json_response(out)


async def api_user_delete(req):
    need(req, "users")
    uid = int(req.match_info["id"])
    if uid == req["user"]["id"]:
        return jerr("You can't delete your own account here.")
    try:
        store.delete_user(uid)
    except ValueError as e:
        return jerr(str(e))
    return web.json_response({"ok": True})


async def api_user_signout(req):
    need(req, "users")
    uid = int(req.match_info["id"])
    keep = req["session_key"] if uid == req["user"]["id"] else None
    return web.json_response({"ended": store.end_sessions(uid, keep_key=keep)})


# ---------------------------------------------------------------- docker

class DockerError(Exception):
    pass


async def dk(app, method, path, **kw):
    async with app["docker"].request(method, "http://docker" + path, **kw) as r:
        body = await r.read()
        if r.status >= 400:
            try:
                msg = json.loads(body).get("message", body.decode())
            except Exception:
                msg = body.decode(errors="replace")
            raise DockerError(msg)
        if body and r.content_type == "application/json":
            return json.loads(body)
        return None


async def ensure_image(app, image):
    try:
        await dk(app, "GET", f"/images/{image}:latest/json")
        return
    except DockerError:
        pass
    async with app["docker"].post("http://docker/images/create",
                                  params={"fromImage": image, "tag": "latest"},
                                  timeout=ClientTimeout(total=3600)) as r:
        async for line in r.content:
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if "error" in msg:
                raise DockerError(msg["error"])
        if r.status >= 400:
            raise DockerError(f"image download failed ({r.status})")


def host_info():
    mem = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, v = line.split(":", 1)
            mem[k] = int(v.split()[0]) * 1024
    du = shutil.disk_usage(STORAGE_LOCAL)
    return {"cpus": os.cpu_count(), "mem_total": mem["MemTotal"],
            "mem_avail": mem["MemAvailable"], "disk_total": du.total, "disk_free": du.free}


def vm_view(c):
    lab = c.get("Labels") or {}
    osid = lab.get(f"{LABEL}.os", "?")
    return {
        "name": lab.get(f"{LABEL}.name", c["Names"][0].lstrip("/")[len(PREFIX):]),
        "os": osid, "os_label": CATALOG.get(osid, (osid,))[0],
        "ram": lab.get(f"{LABEL}.ram"), "cpu": lab.get(f"{LABEL}.cpu"),
        "disk": lab.get(f"{LABEL}.disk"), "created": lab.get(f"{LABEL}.created"),
        "created_by": lab.get(f"{LABEL}.by", ""),
        "state": c["State"], "status": c["Status"],
        "vpn": lab.get(f"{LABEL}.vpn") == "1",
    }


async def list_vms(app):
    flt = json.dumps({"label": [f"{LABEL}=1"]})
    cs = await dk(app, "GET", "/containers/json", params={"all": "1", "filters": flt})
    vms = [vm_view(c) for c in cs]
    names = {v["name"] for v in vms}
    vms += [p for n, p in pending.items() if n not in names]
    vms.sort(key=lambda v: v["name"])
    return vms


# ---------------------------------------------------------------- VPN
#
# With VM_VPN_FROM set, every VM gets its own gluetun container (vmvpn-<name>) with the
# same VPN account and servers as that container, and the VM shares its network. All the
# VM's traffic then leaves through the VPN, and if the VPN is down the VM has no internet
# rather than using the home connection. The VM uses user-mode networking (passt), so its
# connections are ordinary sockets that gluetun's firewall routes into the tunnel.
#
# Each VM needs its own: every VM serves its screen on port 8006, so two can't share one
# network. The VPN container answers to vm-<name> on VM_NETWORK, so the screen proxy is
# unchanged. Port forwarding is left off (only the arr stack's VPN needs it).

VPN_SKIP = ("VPN_PORT_FORWARDING", "FIREWALL_INPUT_PORTS", "FIREWALL_VPN_INPUT_PORTS")


async def vpn_template(app) -> tuple[str, list[str]]:
    """The image and VPN settings of VM_VPN_FROM: the env it sets beyond the image's own defaults."""
    c = await dk(app, "GET", f"/containers/{VPN_FROM}/json")
    image = c["Config"]["Image"]
    try:
        defaults = set((await dk(app, "GET", f"/images/{image}/json"))["Config"]["Env"] or [])
    except DockerError:
        defaults = set()
    env = [e for e in c["Config"]["Env"] or []
           if e not in defaults and not e.split("=", 1)[0].startswith(VPN_SKIP)]
    extra = ["VPN_PORT_FORWARDING=off", "FIREWALL_INPUT_PORTS=8006"]
    if any(e.startswith("VPN_PORT_FORWARDING=on") for e in c["Config"]["Env"] or []):
        # Port forwarding also limits the template to the servers that offer it. Keep that
        # server list (other PIA servers often don't answer) without forwarding a port.
        extra.append("PORT_FORWARD_ONLY=on")
    if VPN_REGIONS:
        extra.append(f"SERVER_REGIONS={VPN_REGIONS}")
    return image, [e for e in env if not e.startswith(("PORT_FORWARD_ONLY=", "SERVER_REGIONS="))
                   or (e.startswith("SERVER_REGIONS=") and not VPN_REGIONS)] + extra


async def create_vpn(app, name: str) -> None:
    image, env = await vpn_template(app)
    try:
        await dk(app, "DELETE", f"/containers/{VPN_PREFIX}{name}", params={"force": "1"})
    except DockerError:
        pass
    spec = {
        "Image": image, "Env": env,
        "Labels": {f"{LABEL}.vpnfor": name},
        "HostConfig": {
            "CapAdd": ["NET_ADMIN"],
            "Devices": [{"PathOnHost": "/dev/net/tun", "PathInContainer": "/dev/net/tun",
                         "CgroupPermissions": "rwm"}],
            "NetworkMode": NETWORK,
            "RestartPolicy": {"Name": "no"},
        },
        "NetworkingConfig": {"EndpointsConfig": {NETWORK: {"Aliases": [PREFIX + name]}}},
    }
    await dk(app, "POST", "/containers/create", params={"name": VPN_PREFIX + name}, json=spec)


async def copy_server_list(app, name: str) -> None:
    """Give the VM's VPN the template's up-to-date server list. The one built into the
    gluetun image goes stale, and old servers just don't answer."""
    src = (await dk(app, "GET", f"/containers/{VPN_FROM}/json"))["Config"]["Env"] or []
    path = next((e.split("=", 1)[1] for e in src if e.startswith("STORAGE_FILEPATH=")), "/gluetun/servers.json")
    async with app["docker"].get(f"http://docker/containers/{VPN_FROM}/archive", params={"path": path}) as r:
        if r.status != 200:
            print(f"VPN server list not copied ({r.status}); {name} uses the built-in one", flush=True)
            return
        tar = await r.read()
    async with app["docker"].put(f"http://docker/containers/{VPN_PREFIX}{name}/archive",
                                 params={"path": os.path.dirname(path)}, data=tar,
                                 headers={"Content-Type": "application/x-tar"}) as r:
        if r.status != 200:
            print(f"VPN server list not copied into {name} ({r.status})", flush=True)


async def start_vpn(app, name: str) -> None:
    try:
        c = await dk(app, "GET", f"/containers/{VPN_PREFIX}{name}/json")
        if not c["State"]["Running"]:
            await copy_server_list(app, name)
    except DockerError:
        pass
    try:
        await dk(app, "POST", f"/containers/{VPN_PREFIX}{name}/start")
    except DockerError as e:
        if "already started" not in str(e):
            raise


async def stop_vpn(app, name: str) -> None:
    try:
        await dk(app, "POST", f"/containers/{VPN_PREFIX}{name}/stop", params={"t": "10"})
    except DockerError:
        pass


VPN_VM_ENV = {
    "NETWORK": "passt",
    # No dnsmasq: passt passes the guest's DNS to the VPN container's own (encrypted) resolver.
    "DNSMASQ_DISABLE": "Y",
    # Once the VPN is up, the VM script would otherwise take the tunnel for its network card
    # and stop with "does not support host mode networking". passt still sends everything
    # by the routing table, which is the tunnel.
    "DEV": "eth0",
}


def use_vpn_network(spec: dict, name: str) -> None:
    """Point a VM spec at its VPN container's network, with user-mode networking."""
    spec["Env"] = [e for e in spec["Env"] if not e.startswith(tuple(k + "=" for k in VPN_VM_ENV))]
    spec["Env"] += [f"{k}={v}" for k, v in VPN_VM_ENV.items()]
    spec["Labels"][f"{LABEL}.vpn"] = "1"
    spec["HostConfig"]["NetworkMode"] = f"container:{VPN_PREFIX}{name}"
    spec.pop("NetworkingConfig", None)


def use_plain_network(spec: dict) -> None:
    """Undo use_vpn_network: back on VM_NETWORK with the VM's normal networking."""
    spec["Env"] = [e for e in spec["Env"] if not e.startswith(tuple(k + "=" for k in VPN_VM_ENV))]
    spec["Labels"].pop(f"{LABEL}.vpn", None)
    spec["HostConfig"]["NetworkMode"] = NETWORK


def spec_from(c: dict) -> dict:
    """A create spec that makes the same VM container again (same disk, image and settings)."""
    h = c["HostConfig"]
    return {
        "Image": c["Config"]["Image"], "Env": list(c["Config"]["Env"] or []),
        "StopTimeout": c["Config"].get("StopTimeout") or 120,
        "Labels": dict(c["Config"]["Labels"] or {}),
        "HostConfig": {"Binds": list(h.get("Binds") or []), "Devices": h.get("Devices"),
                       "CapAdd": h.get("CapAdd"), "NetworkMode": h.get("NetworkMode") or NETWORK,
                       "RestartPolicy": {"Name": "no"}},
    }


async def replace_container(app, cid: str, new_cid: str, spec: dict) -> None:
    """Swap a stopped container for one made from spec. The old one stays (renamed) until
    the new one exists, and comes back if making the new one fails."""
    old = f"{cid}-old"
    await dk(app, "POST", f"/containers/{cid}/rename", params={"name": old})
    try:
        await dk(app, "POST", "/containers/create", params={"name": new_cid}, json=spec)
    except DockerError:
        await dk(app, "POST", f"/containers/{old}/rename", params={"name": cid})
        raise
    await dk(app, "DELETE", f"/containers/{old}")


async def rebuild_on_vpn(app, name: str, c: dict) -> None:
    """Recreate a stopped VM's container on its VPN container's network. The disk is kept."""
    spec = spec_from(c)
    use_vpn_network(spec, name)
    await replace_container(app, PREFIX + name, PREFIX + name, spec)


async def ready_vpn(app, name: str, c: dict) -> None:
    """Before starting a VPN VM: make sure its VPN container exists and is running, and that
    the VM is joined to that container. Docker links them by container ID, so a VPN container
    that was removed and made again would leave the VM unable to start."""
    try:
        vpn = await dk(app, "GET", f"/containers/{VPN_PREFIX}{name}/json")
    except DockerError:
        await create_vpn(app, name)
        vpn = await dk(app, "GET", f"/containers/{VPN_PREFIX}{name}/json")
    await start_vpn(app, name)
    stale = (c["HostConfig"]["NetworkMode"] != f"container:{vpn['Id']}"
             or not all(f"{k}={v}" in (c["Config"]["Env"] or []) for k, v in VPN_VM_ENV.items()))
    if stale and not c["State"]["Running"]:
        log_line(f"{name}: re-joining the VM to its VPN container")
        await rebuild_on_vpn(app, name, c)


def log_line(msg):
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}", flush=True)


async def move_to_vpn(app, name: str) -> str:
    """Recreate an existing VM's container so it runs through the VPN. The disk is kept."""
    c = await dk(app, "GET", f"/containers/{PREFIX}{name}/json")
    if (c["Config"]["Labels"] or {}).get(f"{LABEL}.vpn") == "1":
        return f"{name}: already on the VPN"
    if c["State"]["Running"]:
        return f"{name}: shut it down first"
    await create_vpn(app, name)
    await rebuild_on_vpn(app, name, c)
    return f"{name}: now runs through the VPN"


# ---------------------------------------------------------------- VM API

async def api_vms(req):
    need(req, "use")
    return web.json_response({"vms": await list_vms(req.app), "host": host_info()})


async def api_catalog(req):
    return web.json_response([{"id": k, "label": v[0], "windows": v[1] == WIN}
                              for k, v in CATALOG.items()])


async def api_create(req):
    need(req, "manage")
    d = await req.json()
    name = str(d.get("name", "")).strip().lower()
    osid = d.get("os")
    info = host_info()
    if not NAME_RE.match(name):
        return jerr("Name: lowercase letters, numbers and dashes (max 31).")
    if osid not in CATALOG:
        return jerr("Pick an operating system.")
    try:
        ram, cpu, disk = int(d.get("ram")), int(d.get("cpu")), int(d.get("disk"))
    except (TypeError, ValueError):
        return jerr("RAM, CPU and disk must be numbers.")
    if not 1 <= ram <= info["mem_total"] // 2**30 - 2:
        return jerr("RAM is out of range.")
    if not 1 <= cpu <= info["cpus"]:
        return jerr("CPU cores out of range.")
    if not 8 <= disk <= 4096:
        return jerr("Disk must be 8–4096 GB.")
    if name in {v["name"] for v in await list_vms(req.app)}:
        return jerr("A VM with that name already exists.")
    if (STORAGE_LOCAL / name).exists():
        return jerr("A disk folder with that name already exists; pick another name.")

    label, image, env = CATALOG[osid]
    env = dict(env)
    if osid == "custom":
        url = str(d.get("iso", "")).strip()
        if not re.match(r"^https?://\S+$", url):
            return jerr("Custom needs an http(s) link to an ISO.")
        env["BOOT"] = url
    if image == WIN:
        user = str(d.get("username") or "user").strip()
        if not re.match(r"^[A-Za-z0-9._-]{1,20}$", user):
            return jerr("Windows username: letters, numbers, . _ - (max 20).")
        env["USERNAME"] = user
        if d.get("password"):
            env["PASSWORD"] = str(d["password"])
    env.update({"RAM_SIZE": f"{ram}G", "CPU_CORES": str(cpu), "DISK_SIZE": f"{disk}G"})

    today = time.strftime("%Y-%m-%d")
    spec = {
        "Image": f"{image}:latest",
        "Env": [f"{k}={v}" for k, v in env.items()],
        "StopTimeout": 120,
        "Labels": {
            LABEL: "1", f"{LABEL}.name": name, f"{LABEL}.os": osid,
            f"{LABEL}.ram": str(ram), f"{LABEL}.cpu": str(cpu), f"{LABEL}.disk": str(disk),
            f"{LABEL}.created": today, f"{LABEL}.by": req["user"]["username"],
        },
        "HostConfig": {
            "Binds": [f"{STORAGE_HOST}/{name}:/storage"],
            "Devices": [
                {"PathOnHost": "/dev/kvm", "PathInContainer": "/dev/kvm", "CgroupPermissions": "rwm"},
                {"PathOnHost": "/dev/net/tun", "PathInContainer": "/dev/net/tun", "CgroupPermissions": "rwm"},
            ],
            "CapAdd": ["NET_ADMIN"],
            "NetworkMode": NETWORK,
            "RestartPolicy": {"Name": "no"},
        },
    }
    if VPN_FROM:
        use_vpn_network(spec, name)
    (STORAGE_LOCAL / name).mkdir(parents=True, exist_ok=True)
    pending[name] = {"name": name, "os": osid, "os_label": label, "ram": str(ram),
                     "cpu": str(cpu), "disk": str(disk), "created": today,
                     "created_by": req["user"]["username"],
                     "state": "creating", "status": "Downloading VM software…", "vpn": bool(VPN_FROM)}
    task = asyncio.create_task(finish_create(req.app, name, image, spec))
    req.app["tasks"].add(task)
    task.add_done_callback(req.app["tasks"].discard)
    return web.json_response({"ok": True})


async def finish_create(app, name, image, spec):
    try:
        await ensure_image(app, image)
        pending[name]["status"] = "Starting…"
        if VPN_FROM:
            await create_vpn(app, name)
            await start_vpn(app, name)
        await dk(app, "POST", "/containers/create", params={"name": PREFIX + name}, json=spec)
        await dk(app, "POST", f"/containers/{PREFIX}{name}/start")
        pending.pop(name, None)
    except Exception as e:  # keep the error visible in the list
        pending[name].update(state="error", status=f"Failed: {e}")


async def api_action(req):
    need(req, "use")
    name, action = req.match_info["name"], req.match_info["action"]
    if not NAME_RE.match(name):
        return jerr("Bad name.")
    cid = PREFIX + name
    app = req.app
    try:
        info = await dk(app, "GET", f"/containers/{cid}/json")
    except DockerError as e:
        return jerr(str(e))
    vpn = (info["Config"]["Labels"] or {}).get(f"{LABEL}.vpn") == "1"
    try:
        if action == "start":
            if vpn:
                await ready_vpn(app, name, info)
            await dk(app, "POST", f"/containers/{cid}/start")
        elif action == "stop":
            await dk(app, "POST", f"/containers/{cid}/stop", params={"t": "120"},
                     timeout=ClientTimeout(total=180))
        elif action == "restart":
            if vpn:  # the VM can't start if its VPN container isn't running
                await ready_vpn(app, name, info)
            await dk(app, "POST", f"/containers/{cid}/restart", params={"t": "120"},
                     timeout=ClientTimeout(total=300))
        elif action == "kill":
            await dk(app, "POST", f"/containers/{cid}/kill")
        else:
            return jerr("Unknown action.")
    except DockerError as e:
        if not ("already started" in str(e) or "is not running" in str(e)):
            return jerr(str(e))
    if vpn and action in ("stop", "kill"):
        await stop_vpn(app, name)
    return web.json_response({"ok": True})


async def api_delete(req):
    need(req, "manage")
    name = req.match_info["name"]
    if not NAME_RE.match(name):
        return jerr("Bad name.")
    if name in pending and pending[name]["state"] == "error":
        pending.pop(name)
    elif name in pending:
        return jerr("Wait until the VM has finished setting up.")
    else:
        try:
            await dk(req.app, "DELETE", f"/containers/{PREFIX}{name}", params={"force": "1"})
        except DockerError as e:
            if "No such container" not in str(e):
                return jerr(str(e))
    try:
        await dk(req.app, "DELETE", f"/containers/{VPN_PREFIX}{name}", params={"force": "1"})
    except DockerError:
        pass
    if req.query.get("disk") == "1":
        target = (STORAGE_LOCAL / name).resolve()
        if target.parent == STORAGE_LOCAL.resolve() and target.is_dir():
            await asyncio.to_thread(shutil.rmtree, target)
    return web.json_response({"ok": True})


# ---------------------------------------------------------------- VM settings
#
# Settings change only while the VM is off: the container is made again with the new
# settings, on the same disk. dockur grows a disk image when DISK_SIZE goes up (it refuses
# to shrink one). Extra disks are DISK<n>_SIZE with their files in <vm folder>/disk<n>,
# mounted at /storage<n>, which is where dockur looks for them.

EXTRA = (2, 3, 4)


def env_get(env: list, key: str):
    p = key + "="
    return next((e[len(p):] for e in env if e.startswith(p)), None)


def env_set(env: list, key: str, val) -> list:
    p = key + "="
    out = [e for e in env if not e.startswith(p)]
    if val is not None:
        out.append(f"{p}{val}")
    return out


def size_gb(v) -> int | None:
    m = re.match(r"^(\d+)\s*G", str(v or ""), re.I)
    return int(m.group(1)) if m else None


def folder_used(path: Path) -> int:
    """Bytes really used on disk (disk images are sparse, so not their full size)."""
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_blocks * 512
            except OSError:
                pass
    return total


def vm_param(req) -> str:
    name = req.match_info["name"]
    if not NAME_RE.match(name):
        raise web.HTTPBadRequest(text=json.dumps({"error": "Bad name."}), content_type="application/json")
    return name


async def inspect_vm(app, name: str) -> dict:
    try:
        c = await dk(app, "GET", f"/containers/{PREFIX}{name}/json")
    except DockerError:
        raise web.HTTPNotFound(text=json.dumps({"error": "No VM with that name."}),
                               content_type="application/json")
    if (c["Config"]["Labels"] or {}).get(LABEL) != "1":
        raise web.HTTPNotFound(text=json.dumps({"error": "No VM with that name."}),
                               content_type="application/json")
    return c


async def api_vm_get(req):
    need(req, "use")
    name = vm_param(req)
    c = await inspect_vm(req.app, name)
    lab, env = c["Config"]["Labels"] or {}, c["Config"]["Env"] or []
    osid = lab.get(f"{LABEL}.os", "?")
    folder = STORAGE_LOCAL / name
    disks = [{"n": n, "size": size_gb(env_get(env, f"DISK{n}_SIZE"))}
             for n in EXTRA if env_get(env, f"DISK{n}_SIZE")]

    def usage():
        extra = {d["n"]: folder_used(folder / f"disk{d['n']}") for d in disks}
        return folder_used(folder) - sum(extra.values()), extra
    used, extra_used = await asyncio.to_thread(usage)
    for d in disks:
        d["used"] = extra_used[d["n"]]
    info = host_info()
    return web.json_response({
        "name": name, "os": osid, "os_label": CATALOG.get(osid, (osid,))[0],
        "windows": c["Config"]["Image"].startswith(WIN),
        "ram": size_gb(env_get(env, "RAM_SIZE")) or int(lab.get(f"{LABEL}.ram") or 0),
        "cpu": int(env_get(env, "CPU_CORES") or lab.get(f"{LABEL}.cpu") or 0),
        "disk": size_gb(env_get(env, "DISK_SIZE")) or int(lab.get(f"{LABEL}.disk") or 0),
        "used": used, "disks": disks,
        "vpn": lab.get(f"{LABEL}.vpn") == "1", "vpn_available": bool(VPN_FROM),
        "running": c["State"]["Running"], "state": c["State"]["Status"],
        "started": c["State"].get("StartedAt"),
        "created": lab.get(f"{LABEL}.created"), "created_by": lab.get(f"{LABEL}.by", ""),
        "max_ram": info["mem_total"] // 2**30 - 2, "max_cpu": info["cpus"],
    })


async def api_vm_update(req):
    need(req, "manage")
    app = req.app
    name = vm_param(req)
    c = await inspect_vm(app, name)
    if c["State"]["Running"]:
        return jerr("Shut the VM down first, then change its settings.")
    d = await req.json()
    lab, env = c["Config"]["Labels"] or {}, c["Config"]["Env"] or []
    info = host_info()

    new = str(d.get("name") or name).strip().lower()
    if not NAME_RE.match(new):
        return jerr("Name: lowercase letters, numbers and dashes (max 31).")
    if new != name:
        if new in {v["name"] for v in await list_vms(app)} or new in pending:
            return jerr("A VM with that name already exists.")
        if (STORAGE_LOCAL / new).exists():
            return jerr("A disk folder with that name already exists; pick another name.")
    try:
        ram, cpu, disk = int(d.get("ram")), int(d.get("cpu")), int(d.get("disk"))
    except (TypeError, ValueError):
        return jerr("RAM, CPU and disk must be numbers.")
    if not 1 <= ram <= info["mem_total"] // 2**30 - 2:
        return jerr("RAM is out of range.")
    if not 1 <= cpu <= info["cpus"]:
        return jerr("CPU cores out of range.")
    old_disk = size_gb(env_get(env, "DISK_SIZE")) or 0
    if disk < old_disk:
        return jerr(f"The disk can only grow (it is {old_disk} GB now).")
    if disk > 4096:
        return jerr("Disk can be at most 4096 GB.")

    old_extra = {n: size_gb(env_get(env, f"DISK{n}_SIZE")) for n in EXTRA if env_get(env, f"DISK{n}_SIZE")}
    extra = {}
    for x in d.get("disks") or []:
        try:
            n, size = int(x.get("n")), int(x.get("size"))
        except (TypeError, ValueError, AttributeError):
            return jerr("Extra disk sizes must be numbers.")
        if n not in EXTRA or n in extra:
            return jerr("Bad extra disk.")
        if not 1 <= size <= 4096:
            return jerr("Extra disks must be 1–4096 GB.")
        if size < (old_extra.get(n) or 0):
            return jerr(f"Disk {n} can only grow (it is {old_extra[n]} GB now).")
        extra[n] = size
    removed = [n for n in old_extra if n not in extra]

    vpn_was = lab.get(f"{LABEL}.vpn") == "1"
    vpn = bool(d.get("vpn"))
    if vpn and not VPN_FROM:
        return jerr("The VPN isn't set up for VMs (VM_VPN_FROM).")

    # The new container
    spec = spec_from(c)
    e = spec["Env"]
    e = env_set(e, "RAM_SIZE", f"{ram}G")
    e = env_set(e, "CPU_CORES", cpu)
    e = env_set(e, "DISK_SIZE", f"{disk}G")
    for n in EXTRA:
        e = env_set(e, f"DISK{n}_SIZE", f"{extra[n]}G" if n in extra else None)
    spec["Env"] = e
    binds = [b for b in spec["HostConfig"]["Binds"]
             if b.split(":")[1] not in ["/storage"] + [f"/storage{n}" for n in EXTRA]]
    binds.append(f"{STORAGE_HOST}/{new}:/storage")
    binds += [f"{STORAGE_HOST}/{new}/disk{n}:/storage{n}" for n in sorted(extra)]
    spec["HostConfig"]["Binds"] = binds
    spec["Labels"].update({f"{LABEL}.name": new, f"{LABEL}.ram": str(ram),
                           f"{LABEL}.cpu": str(cpu), f"{LABEL}.disk": str(disk)})
    if vpn:
        use_vpn_network(spec, new)
    else:
        use_plain_network(spec)

    # Do it: folder, VPN container, VM container, then tidy up
    old_dir, new_dir = STORAGE_LOCAL / name, STORAGE_LOCAL / new
    if new != name and old_dir.exists():
        old_dir.rename(new_dir)
    try:
        for n in extra:
            (new_dir / f"disk{n}").mkdir(parents=True, exist_ok=True)
        if vpn and (new != name or not vpn_was):
            await create_vpn(app, new)
        await replace_container(app, PREFIX + name, PREFIX + new, spec)
    except Exception as ex:
        if new != name and new_dir.exists() and not old_dir.exists():
            new_dir.rename(old_dir)
        log(req, f"settings for {name} not saved: {ex!r}")
        return jerr(f"Couldn't save: {ex}")
    if vpn_was and (new != name or not vpn):
        try:
            await dk(app, "DELETE", f"/containers/{VPN_PREFIX}{name}", params={"force": "1"})
        except DockerError:
            pass
    if d.get("delete_removed"):
        for n in removed:
            target = (new_dir / f"disk{n}").resolve()
            if target.parent == new_dir.resolve() and target.is_dir():
                await asyncio.to_thread(shutil.rmtree, target)
    log(req, f"settings saved for {name}" + (f" (now {new})" if new != name else ""))
    return web.json_response({"ok": True, "name": new})


ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def demux(b: bytes) -> bytes:
    """Docker's log stream has an 8-byte header per chunk when the container has no TTY."""
    out, i = [], 0
    while i + 8 <= len(b) and b[i] in (0, 1, 2) and b[i + 1:i + 4] == b"\0\0\0":
        n = int.from_bytes(b[i + 4:i + 8], "big")
        out.append(b[i + 8:i + 8 + n])
        i += 8 + n
    return b"".join(out) if out else b


async def api_vm_logs(req):
    """The last lines the VM's container (or ?vpn=1: its VPN container) printed."""
    need(req, "manage")
    name = vm_param(req)
    cid = (VPN_PREFIX if req.query.get("vpn") == "1" else PREFIX) + name
    async with req.app["docker"].get(f"http://docker/containers/{cid}/logs",
                                     params={"stdout": "1", "stderr": "1", "tail": "300"}) as r:
        if r.status != 200:
            return jerr("No log for that.", 404)
        raw = await r.read()
    text = ANSI.sub("", demux(raw).decode(errors="replace")).replace("\r", "")
    return web.json_response({"log": text})


# ---------------------------------------------------------------- console proxy

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
       "trailers", "transfer-encoding", "upgrade", "content-encoding", "content-length",
       "host", "cookie", "accept-encoding",
       # The VM serves its boot-progress page and the screen page at the same URL, and
       # answers "not modified" when the browser asks about its cached boot page. The
       # browser then shows the old boot page forever, so never let it revalidate.
       "if-none-match", "if-modified-since", "etag", "last-modified"}

STARTING_PAGE = (
    "<body style='background:#0a0a12;color:#8892a4;font:15px monospace;display:grid;"
    "place-items:center;height:90vh'><div>The VM is starting or stopped…</div>"
    "<script>setTimeout(()=>location.reload(),3000)</script></body>")


async def console(req):
    need(req, "use")
    name, tail = req.match_info["name"], req.match_info["tail"]
    if not NAME_RE.match(name):
        raise web.HTTPNotFound()
    base = f"{PREFIX}{name}:8006/{tail}"
    if req.query_string:
        base += "?" + req.query_string
    sess = req.app["http"]

    if req.headers.get("Upgrade", "").lower() == "websocket":
        protos = [p.strip() for p in req.headers.get("Sec-WebSocket-Protocol", "").split(",") if p.strip()]
        try:
            up = await sess.ws_connect("ws://" + base, protocols=protos, max_msg_size=0)
        except Exception as e:
            log(req, f"VM screen not reachable: {e!r}")
            raise web.HTTPBadGateway(text="VM screen not reachable")
        down = web.WebSocketResponse(protocols=[up.protocol] if up.protocol else (), max_msg_size=0)
        try:
            await down.prepare(req)
        except Exception as e:
            log(req, f"browser websocket handshake failed: {e!r} headers={dict(req.headers)!r}"[:600])
            await up.close()
            raise

        async def pump(src, dst):
            async for m in src:
                if m.type == WSMsgType.BINARY:
                    await dst.send_bytes(m.data)
                elif m.type == WSMsgType.TEXT:
                    await dst.send_str(m.data)
                else:
                    break

        t1 = asyncio.create_task(pump(up, down))
        t2 = asyncio.create_task(pump(down, up))
        await asyncio.wait([t1, t2], return_when=asyncio.FIRST_COMPLETED)
        for t in (t1, t2):
            t.cancel()
        await up.close()
        await down.close()
        return down

    headers = {k: v for k, v in req.headers.items() if k.lower() not in HOP}
    try:
        async with sess.request(req.method, "http://" + base, headers=headers,
                                data=await req.read() if req.can_read_body else None,
                                allow_redirects=False, timeout=ClientTimeout(total=60)) as r:
            body = await r.read()
            out = {k: v for k, v in r.headers.items() if k.lower() not in HOP}
            if r.content_type == "text/html" or tail in ("", "msg.html"):
                out["Cache-Control"] = "no-store"
            return web.Response(status=r.status, body=body, headers=out)
    except Exception:
        return web.Response(status=502, content_type="text/html", text=STARTING_PAGE)


async def console_redirect(req):
    raise web.HTTPFound(f"/vm/{req.match_info['name']}/console/")


# ---------------------------------------------------------------- pages

def page(file, perm=None):
    async def handler(req):
        if perm and "user" in req and perm not in CAN[req["user"]["role"]]:
            raise web.HTTPFound("/")
        return web.FileResponse(STATIC / file, headers={"Cache-Control": "no-cache"})
    return handler


async def login_page(req):
    if not store.has_users():
        raise web.HTTPFound("/setup")
    return web.FileResponse(STATIC / "login.html", headers={"Cache-Control": "no-cache"})


async def setup_page(req):
    if store.has_users():
        raise web.HTTPFound("/login")
    return web.FileResponse(STATIC / "setup.html", headers={"Cache-Control": "no-cache"})


# ---------------------------------------------------------------- app

async def on_start(app):
    app["docker"] = ClientSession(connector=UnixConnector(path="/var/run/docker.sock"),
                                  timeout=ClientTimeout(total=120))
    app["http"] = ClientSession(timeout=ClientTimeout(total=None, sock_connect=5))
    app["tasks"] = set()


async def on_stop(app):
    await app["docker"].close()
    await app["http"].close()


# Browser protections for VoidBox's own pages and API. A VM's screen (/vm/<name>/console/...) is the VM's
# own web page passed through, so it keeps the headers the VM sends.
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                               "img-src 'self' data: blob:; connect-src 'self'; font-src 'self' data: https://fonts.gstatic.com; frame-src 'self'; "
                               "frame-ancestors 'self'; base-uri 'self'; form-action 'self'; object-src 'none'",
}


async def security_headers(req: web.Request, resp: web.StreamResponse) -> None:
    if "/console/" in req.path or isinstance(resp, web.WebSocketResponse):
        return
    for k, v in SECURITY_HEADERS.items():
        resp.headers.setdefault(k, v)


def build():
    app = web.Application(middlewares=[auth], client_max_size=4 * 2**20)
    app.on_response_prepare.append(security_headers)
    app.on_startup.append(on_start)
    app.on_cleanup.append(on_stop)
    r = app.router
    # pages
    r.add_get("/login", login_page)
    r.add_get("/setup", setup_page)
    r.add_get("/", page("index.html"))
    r.add_get("/profile", page("profile.html"))
    r.add_get("/admin", page("admin.html", "users"))
    r.add_get("/vm/{name}", page("viewer.html"))
    for f in ("style.css", "common.js", "favicon.svg"):
        r.add_get("/" + f, page(f))
    # auth + profile
    r.add_post("/api/auth/login", api_login)
    r.add_post("/api/auth/logout", api_logout)
    r.add_get("/api/auth/setup", api_setup_get)
    r.add_post("/api/auth/setup", api_setup)
    r.add_get("/api/sso", api_sso)
    r.add_get("/api/sso/callback", api_sso_callback)
    r.add_post("/api/amethyst", api_amethyst)
    r.add_get("/api/admin/sso", api_admin_sso)
    r.add_put("/api/admin/sso", api_admin_sso_save)
    r.add_get("/api/me", api_me)
    r.add_post("/api/me", api_me_update)
    r.add_get("/api/me/signins", api_me_signins)
    r.add_post("/api/me/signout-others", api_me_signout_others)
    # users
    r.add_get("/api/users", api_users)
    r.add_post("/api/users", api_user_create)
    r.add_patch("/api/users/{id:\\d+}", api_user_update)
    r.add_delete("/api/users/{id:\\d+}", api_user_delete)
    r.add_post("/api/users/{id:\\d+}/signout", api_user_signout)
    # VMs
    r.add_get("/api/vms", api_vms)
    r.add_get("/api/catalog", api_catalog)
    r.add_post("/api/vms", api_create)
    r.add_get("/api/vms/{name}", api_vm_get)
    r.add_patch("/api/vms/{name}", api_vm_update)
    r.add_get("/api/vms/{name}/logs", api_vm_logs)
    r.add_post("/api/vms/{name}/{action}", api_action)
    r.add_delete("/api/vms/{name}", api_delete)
    r.add_get("/vm/{name}/console", console_redirect)
    r.add_route("*", "/vm/{name}/console/{tail:.*}", console)
    return app


def cli(args):
    """docker exec -it -e PW=... voidbox python app.py adduser <name> [admin|mod|user]
    docker exec -it -e PW=... voidbox python app.py passwd <name>
    docker exec voidbox python app.py vpn <vm-name>   (move a shut-down VM onto the VPN)"""
    pw = os.environ.get("PW", "")
    if len(args) >= 2 and args[0] == "adduser":
        u = store.create_user(args[1], pw, args[2] if len(args) > 2 else "user")
        print(f"created {u['username']} ({u['role']})")
    elif len(args) == 2 and args[0] == "passwd":
        u = store.find_user(args[1])
        if not u:
            sys.exit("no such user")
        store.update_user(u["id"], password=pw)
        store.end_sessions(u["id"])
        print(f"password changed for {u['username']}")
    elif len(args) == 2 and args[0] == "vpn":
        if not VPN_FROM:
            sys.exit("set VM_VPN_FROM on the voidbox container first")

        async def run():
            app = {"docker": ClientSession(connector=UnixConnector(path="/var/run/docker.sock"),
                                           timeout=ClientTimeout(total=120))}
            try:
                print(await move_to_vpn(app, args[1]))
            finally:
                await app["docker"].close()
        asyncio.run(run())
    else:
        sys.exit(cli.__doc__)


if __name__ == "__main__":
    if len(sys.argv) > 1:
        cli(sys.argv[1:])
    else:
        # ACCESS_LOG=1 logs every request, for troubleshooting.
        if os.environ.get("ACCESS_LOG") == "1":
            import logging
            logging.basicConfig(level=logging.INFO, format="%(message)s")
            web.run_app(build(), port=PORT, access_log_format='%t %a "%r" %s %b "%{User-Agent}i"')
        else:
            web.run_app(build(), port=PORT, access_log=None)
