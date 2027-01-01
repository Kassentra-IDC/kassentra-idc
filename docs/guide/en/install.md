# Installing Kassentra IDC

Kassentra IDC has three parts:

1. **The server** — the way AI (Claude, ChatGPT and others) gets access to your computers. It runs on your computer and, if you want, also in the free Cloudflare cloud.
2. **The service on each computer** — runs the AI's commands while you have opened access.
3. **The phone app (Android)** — the owner's remote: AI requests, opening and closing access, terminal, files, monitoring, repair, network analysis.

Below is the order for a fresh setup. Administrator rights (root, sudo) are never needed.

---

## 1. Server

### Requirements

- A Linux x86_64 computer with systemd that is almost always on.
- Node.js 22.5 or newer (for the local server), Python 3.
- For access from the internet: a free Tailscale account (Funnel) and/or Cloudflare.

### Local server

```sh
sh scripts/idc-server.sh local    # Node + SQLite, systemd --user service kassentra-idc-server
sh scripts/idc-server.sh funnel   # publish the server on the internet with Tailscale Funnel
```

After `funnel` the script prints an address like `https://<name>.ts.net/mcp` — the MCP address for AI clients.

### Cloud server (optional)

```sh
sh scripts/idc-server.sh cloudflare   # Cloudflare Workers + D1, free plan
```

The script asks you to sign in to Cloudflare (or takes an API token from `~/.config/kassentra-idc-server/cloudflare-token`, mode 0600) and prints `https://…workers.dev/mcp`. The cloud server is always on, even when your computer is off. The app works with both servers at once.

### Owner key

On the first run the script creates the owner key in `~/.config/kassentra-idc-server/owner-key` (mode 0600) and **does not print it**. Open the file yourself and keep the key in a password manager. Only its SHA-256 hash leaves the machine.

---

## 2. Phone app

1. Install the Kassentra IDC APK (Android 10 or newer).
2. On a computer, open the server owner page in a browser, sign in with the owner key, tap **Connect the phone app → Get a code**.
3. In the app open **«AI access»**, enter the server address and the code.

The code works for 10 minutes and only once. Never send it to anyone. With two servers, connect both.

To disconnect an old phone, revoke it on the owner page under «Connected apps». The button in the app removes the connection only from the phone.

---

## 3. Computers

The setup wizard: on Windows `KassentraIDC-Setup.exe`, on Linux and SteamOS the archive `kassentra-idc-setup-*-linux-x86_64.tar.gz`.

### Windows 11

1. Run `KassentraIDC-Setup.exe` with a double click, **not** as administrator. Change the wizard language in the «Language» menu at the top.
2. Tap «Next» and choose components. The service is required; ADB only if the AI should work with a phone through this computer.
3. Tick «I allow downloading and installing».
4. Enter the server address and tap «Check». With two servers, enter the second address.
5. Tap «Next». The wizard shows an eight-character code.

The wizard is not code-signed yet: Windows may show a SmartScreen warning.

- Install the service as a **standard user**. If User Account Control (UAC) is off and you are signed in as an administrator, the wizard refuses to install the service: the AI must not get administrator rights. Create a standard user and install there.
- Every Windows user on one computer can install the service. Each gets their own scheduled task (`KassentraIDC-<SID>`), their own binding and their own card in the app. The service runs while that user is signed in.

### Linux and SteamOS

Needs Linux x86_64 with systemd and Python 3.9 or newer.

```sh
tar xzf kassentra-idc-setup-*-linux-x86_64.tar.gz
./kassentra-idc-setup/install.sh          # no sudo
```

Then as on Windows: components, server address, code. On a computer without a screen the wizard asks in the terminal; on one with a screen, `--console` turns the terminal mode on.

In terminal mode `--lang` sets the language (`ru`, `en`, `uk`, `de`, `es`, `fr`, `pt`, `he`); without it the system language is used. Install without questions, for example on a server:

```sh
./kassentra-idc-setup/install.sh --console --lang en --yes \
  --server https://<name>.ts.net --server https://<name>.workers.dev
```

You still confirm the binding on the phone.

### Confirming on the phone

1. Open the «A new computer wants to connect» notification or the «Home» screen.
2. Compare the code on the phone with the code in the wizard.
3. Enter the computer name and tap «The code matches — bind». With two servers, confirm both cards.

You have 10 minutes. If a request comes and you are not installing anything, tap «Deny».

No phone at hand: in the wizard tap «Copy the long code» → «Open in the browser», sign in with the owner key and paste the code under «New devices».

### Release files

- `KassentraIDC-Setup-<version>.exe` — the wizard for Windows 11.
- `kassentra-idc-setup-<version>-linux-x86_64.tar.gz` and `.sha256` — the wizard for Linux and SteamOS; check it: `sha256sum -c *.sha256`.
- `KassentraIDC-<version>.apk` — the Android app. Build channels: stable, daily, nightly — shown in «About».

### Update and removal

### Server address and service settings

There is no built-in server address: the wizard writes your address to the `server` file (Linux: `~/.config/kassentra-idc/server`, Windows: `%LOCALAPPDATA%\KassentraIDC\config\server`). Without that file the service does not start and says where to create it. If the server address changes, change it in the app («AI access» → «Servers») and run the wizard again with the new address.

Optional files in the same folder (Linux):

- `workspace` — the AI's working folder, an absolute path. Default `~/idc-workspace`.
- `adb` — the path to your own `adb` program, if ADB was not installed by the wizard.

### Updating the service

- From the app: «AI access» → «Maintenance» → «Install or update the service», on one computer or on all at once. On Linux and SteamOS this also installs the service for the first time, if the computer is already in «Machines» → «Profiles»: then confirm its code on «Home».

- Update: run the wizard again → «Update or reinstall». The binding is kept. After the first update, «Restore the previous version» appears.
- On Linux the wizard does not update the service while the AI is running tasks: close access first.
- Removal: wizard → «Remove Kassentra IDC», tick «Also remove the settings and the binding»; then in the app «AI access» → ⋮ at the computer → «Remove computer». This cannot be undone.

---

## 4. SSH profiles (terminal, files, monitoring)

Terminal, files, «Status», «Repair» and «Network» work over SSH directly from the phone, without AI.

1. «Machines» → «Profiles» → «Add computer».
2. Name, SSH user, port (usually 22), LAN and/or Tailscale address → «Save».
3. Sign-in key: «App key». Add its public part to `~/.ssh/authorized_keys` on the computer («Share the public key»).
4. On the first connection compare the computer key fingerprint:

```sh
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Tap «Trust» only when the whole `SHA256:…` line matches.

---

## 5. Connecting AI clients

An AI client needs your server's `…/mcp` address: `https://<name>.ts.net/mcp` for the local server or `https://<name>.workers.dev/mcp` for the cloud one. You can connect both.

**Claude** (claude.ai, apps): Settings → Connectors → «Add custom connector» → a name and the `…/mcp` address → «Connect». The server page opens: sign in with the owner key and allow access. Claude shows a letter as the connector icon, not a picture from the server.

**ChatGPT**: turn on developer mode in settings, then «Plugins» → create an MCP app → the `…/mcp` address, OAuth sign-in. Then the same: server page, owner key, «Allow». A private (unpublished) plugin is enough.

**Other clients** with remote MCP and OAuth connect the same way.

The AI can only **ask** for access: you see the request on the phone and decide whether to open it, to which computer and for how long. Disconnect a client on the owner page under «Connected apps».
