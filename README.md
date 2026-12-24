# VoidBox

A self-hosted web manager for virtual machines with a cyberpunk look. Create Windows and Linux VMs, pick one from the list, and use its screen right in your browser, from your couch or from anywhere through a Cloudflare tunnel.

![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)
![aiohttp](https://img.shields.io/badge/aiohttp-3.10-2C5BB4?style=flat-square)
![Docker](https://img.shields.io/badge/Docker-ready-2496ED?style=flat-square&logo=docker)
![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)

---

## Features

### Virtual machines
- **One page for all your VMs.** Each card shows whether the VM is on, plus its RAM, cores and disk size
- **Open a VM's screen in the browser.** Mouse, keyboard and full screen work, and a dropdown switches to another VM without going back
- **Create VMs in a few clicks.** Windows 11, Windows 11 LTSC, Windows 10, Ubuntu Desktop and Server, Debian, Linux Mint, Fedora, Kali, Zorin OS, Arch, Alpine, or a link to any ISO
- **Windows installs itself.** Pick a username and password, and Windows downloads and installs without you clicking through setup
- **Start, shut down, restart and delete.** Shutting down asks the OS to power off cleanly (up to 2 minutes). When you delete a VM, you choose whether to keep its disk
- **Server stats.** Free RAM, RAM given to running VMs, and free disk space for VM disks
- **VMs stay off until you start them.** They don't take RAM after a server reboot

### Accounts
- **Three roles**
  - **admin**: everything, plus user management
  - **mod**: create and delete VMs, plus everything a user can do
  - **user**: open, start, restart and shut down VMs
- **Admin page** at `/admin` to add, edit and delete accounts, reset passwords and sign people out
- **Profile page.** Change your username and password, see recent sign-ins and wrong-password tries, and use **Sign out everywhere else**
- **Sign in with Amethyst.** An optional button on the login page that signs you in with your [Amethyst](https://github.com/RayderC/Amethyst) account
- **First-time setup.** With no accounts, VoidBox shows a page to create the admin. It only works from your home network, so nobody can claim it through a tunnel
- **Backups.** Accounts live in `config/data.json`, and a copy goes to `config/backups` once a day (the last 7 are kept)

### Under the hood
- Each VM is a [dockur/windows](https://github.com/dockur/windows) or [qemus/qemu](https://github.com/qemus/qemu) container using KVM, so VMs run at near-native speed
- VMs publish **no ports**. Their screens are reached only through VoidBox, after sign-in, so one address (and one Cloudflare hostname) covers every VM

---

## Requirements

- Linux host with **KVM** (`/dev/kvm` must exist; enable SVM/VT-x in the BIOS)
- Docker with Compose
- A 64-bit Intel or AMD machine (the image is `linux/amd64`)

**VoidBox controls Docker through its socket, which amounts to full control of the machine it runs on.** Give admin and mod accounts only to people you'd trust with the whole server.

---

## Quick Start (Docker Compose)

```yaml
services:
  voidbox:
    image: rayderc/voidbox:latest
    container_name: voidbox
    environment:
      VM_NETWORK: vmnet
      VM_STORAGE_HOST: /opt/vms
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /opt/vms:/vms
      - ./config:/app/config
    ports:
      - "8010:8080"
    networks:
      - vmnet
    restart: unless-stopped

networks:
  vmnet:
    name: vmnet
```

```bash
docker compose up -d
```

Open `http://<server-ip>:8010` from your home network and create the admin account.

You can also create accounts from the command line, which is handy when there's no setup page:

```bash
docker exec -e PW='your-password' voidbox python app.py adduser yourname admin
docker exec -e PW='new-password' voidbox python app.py passwd yourname
```

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `VM_NETWORK` | `vmnet` | Docker network VoidBox and its VMs share. VoidBox must be attached to it |
| `VM_STORAGE_HOST` | `/opt/vms` | **Host** folder for VM disks. Each VM gets `<folder>/<vm-name>` |
| `VM_STORAGE` | `/vms` | Where that same folder is mounted inside the VoidBox container |
| `CONFIG_DIR` | `/app/config` | Where accounts, sessions and backups are kept |
| `SITE_NAME` | `VoidBox` | Name shown in the top bar |
| `PORT` | `8080` | Port VoidBox listens on inside the container |
| `VM_VPN_FROM` | | Name of a [gluetun](https://github.com/qdm12/gluetun) container. Each VM then gets its own VPN container with the same VPN account and servers, and all the VM's traffic goes through it. If the VPN is down, the VM has no internet |
| `VM_VPN_REGIONS` | | VPN server regions for the VMs, like `CA Toronto`, instead of the ones in `VM_VPN_FROM` |
| `AMETHYST_URL` | | Amethyst's address, for Sign in with Amethyst (or set it on the Admin page) |
| `AMETHYST_SSO_SECRET` | | Amethyst's shared login secret (Dashboard → System) |

## Volumes

| Container path | Purpose |
|---|---|
| `/var/run/docker.sock` | Lets VoidBox create and control the VM containers |
| `/vms` | VM disks. Must be the same folder as `VM_STORAGE_HOST` |
| `/app/config` | Accounts, sessions and daily backups. **Persist this** |

---

## Using it from anywhere (Cloudflare Tunnel)

1. In Cloudflare Zero Trust, go to **Networks → Tunnels**, choose your tunnel and add a public hostname such as `vms.example.com` pointing to `http://<server-ip>:8010`.
2. Under **Access → Applications**, add a self-hosted application for that hostname with a policy that only allows your email.

VoidBox has its own sign-in, but it controls Docker on your server, so keep Cloudflare Access in front of it as a second lock.

---

## Sign in with Amethyst (optional)

If you run [Amethyst](https://github.com/RayderC/Amethyst), people can sign in here with their Amethyst account. In Amethyst, open **Dashboard → System** and turn on shared login. Then on VoidBox's **Admin** page, under **Sign in with Amethyst**, put in Amethyst's address and paste the shared secret. The login page gets a **Sign in with Amethyst** button.

It signs in the VoidBox account with the same username as the Amethyst one, so create the accounts here first (that's also where their role comes from). Passwords keep working. You can also set `AMETHYST_URL` and `AMETHYST_SSO_SECRET` on the container instead.

---

## Updating

```bash
docker compose pull
docker compose up -d
```

Running VMs are separate containers, so updating VoidBox doesn't turn them off.

---

## Running Locally (Development)

**Requirements:** Python 3.12+, and Docker with KVM to actually run VMs.

```bash
git clone https://github.com/RayderC/VoidBox.git
cd VoidBox
pip install -r requirements.txt
CONFIG_DIR=./config VM_STORAGE=./vms VM_STORAGE_HOST="$PWD/vms" python app.py
```

Open `http://localhost:8080`.

---

## Tech Stack

| Concern | Choice |
|---|---|
| Server | Python 3.12 + aiohttp (HTTP, WebSocket proxy, Docker API over the Unix socket) |
| VMs | dockur/windows and qemus/qemu containers (QEMU + KVM, noVNC screen) |
| Auth | Random session tokens in HTTP-only cookies, 30-day sessions; only token hashes are stored |
| Passwords | scrypt (Python standard library) |
| Data store | JSON file (`config/data.json`), no database server needed |
| Styling | Custom CSS with the same design tokens as SkyBit, AstroFit and Amethyst |

---

## Security Notes

- **VoidBox has full control of Docker** through the socket, which means control of the host. Only give accounts to people you trust, and put Cloudflare Access (or a VPN) in front of it before exposing it.
- Ten wrong passwords from one IP within 15 minutes blocks that IP's sign-ins for 15 minutes.
- Changes are sent as JSON with a custom header, and session cookies are `SameSite=Lax`, so other sites can't make your browser act on VoidBox.
- A Windows VM's password is stored in its container settings. Anyone with Docker access on the host can read it.
