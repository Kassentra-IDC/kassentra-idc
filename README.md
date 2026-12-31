<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/branding/logo-dark.webp">
  <img src="assets/branding/logo-light.webp" alt="Kassentra IDC — Intelligent Device Control" width="600">
</picture>

### Your AI. Your computers. Your rules.

Claude, ChatGPT and other AI assistants work on your Linux, SteamOS and Windows computers and your Android phone,<br>
only through **your own server** and only while **you** keep access open.

[![Version](https://img.shields.io/badge/version-0.1.6-22d3ee?style=flat-square)](https://github.com/Kassentra-IDC/kassentra-idc/releases/latest)
![Platforms](https://img.shields.io/badge/Windows%2011%20%C2%B7%20Linux%20%C2%B7%20SteamOS%20%C2%B7%20Android-0b1220?style=flat-square)
![AI](https://img.shields.io/badge/Claude%20%C2%B7%20ChatGPT%20%C2%B7%20any%20MCP%20client-0b1220?style=flat-square)
[![License](https://img.shields.io/badge/license-PolyForm%20Noncommercial-34d399?style=flat-square)](LICENSE-ADDENDUM.md)
[![Kassentra IDC MCP server](https://glama.ai/mcp/servers/Kassentra-IDC/kassentra-idc/badges/score.svg)](https://glama.ai/mcp/servers/Kassentra-IDC/kassentra-idc)

**[Download](https://github.com/Kassentra-IDC/kassentra-idc/releases/latest)** · **[Install guide](docs/guide/en/install.md)** · **[App guide](docs/guide/en/guide.md)** · **[Security](docs/guide/en/security.md)** · **[Русский](README.ru.md)**

</div>

---

## Why Kassentra IDC

**Built for coding first.** You talk to Claude or ChatGPT in the browser or on your phone, and the AI does the work on your real computer: opens the project, runs the build and the tests, reads the errors, fixes the code, commits. You can start Claude Code or Codex on the machine and watch them work. You don't need to sit at the desk: you can be on the sofa, at work or on the road.

Other tasks come for free: find out why the laptop is slow, clean up a folder, update packages, install an app on your phone, check what happens on the home server.

The question is how to let an AI onto your machines without giving away the keys. Kassentra IDC answers it:

- 🔐 **Access is a shift, not a key.** The AI asks, you tap «Allow» on your phone and choose the computer and the time: 15 minutes, an hour, a whole working day. When the time runs out, access closes by itself. «Stop all» closes it everywhere at once and stops what the AI started.
- 🏠 **Your server, your data, no subscription.** The server runs on your own computer (no limits at all) or on a free Cloudflare account. Cloudflare's free plan gives 100,000 requests a day. Nobody sits in the middle, and nothing to pay.
- ✋ **Dangerous steps wait for you.** Deleting files, installing software, shutdown, disk commands: you decide which ones need your «yes». It guards against mistakes on Linux and Windows; it is [not a wall](docs/guide/en/security.md) against an AI that means harm.
- 👀 **You see everything.** Every action of the AI goes to a log: what, where, when and with what result. A read-only mode and per-machine rules are one tap away.
- 📱 **One phone app for everything.** Requests and approvals, access timers, an SSH terminal, files, a network scan, machine health and repair, in 10 languages.
- 🧩 **Works with any AI.** Claude, ChatGPT and any client that supports remote MCP. One address, standard OAuth sign-in, no keys to copy.

## What the AI can do

Kassentra IDC gives the AI 58 tools. They work only on the machine you opened, and only until the time runs out:

| | |
|---|---|
| 💻 **Terminal** | commands and scripts, long builds in the background, interactive sessions with input, process control |
| 📂 **Files** | read, write, edit by lines with a check that nothing changed in between, search by name and content, automatic backups and one-step restore |
| 🧑‍💻 **Coding** | git, builds, tests and package managers through the terminal; Android builds; start Claude Code, Codex and other CLI agents and read their output |
| 🖥️ **Screen** | screenshots, mouse and keyboard, windows, the accessibility tree of apps: the AI can check a UI it just built |
| 📱 **Android phone** | ADB over USB or Wi-Fi: install and launch apps, screenshots, screen recording, logs, files. Open the phone together with the computer, for an hour of its own, or the phone alone |
| 📄 **Documents** | PDF, Word and Excel as text, images and PDF pages as pictures |
| 🩺 **Health** | CPU, memory, disks, temperature, services that failed: one call instead of ten commands |

Limits are yours to set per machine: read-only mode, files only in the work folder or the whole home folder, blocked command categories.

## How it works

```mermaid
flowchart LR
    AI["Claude · ChatGPT · any MCP client"] -- "OAuth" --> S["Your Kassentra IDC server<br/>own PC or free Cloudflare"]
    P["📱 Kassentra IDC app"] -- "approve · time · stop" --> S
    S -- "only during an open shift" --> W["Windows 11"]
    S --> L["Linux · SteamOS"]
    W -. "ADB" .-> A["Android phone"]
    L -. "ADB" .-> A
```

The service on each computer connects **out** to your server. No open ports on your computers, no remote desktop to expose.

## Built from modules

Kassentra IDC is a set of separate parts that talk through one open protocol (MCP):

- **Server**: sign-in, access shifts, rules and the log. Local or Cloudflare, same code.
- **Computer service**: one small program per machine (Rust), Windows, Linux and SteamOS.
- **Phone app**: your remote and the place where you approve.
- **Modules on top**: ADB for phones, CLI agents, documents, the repair helper, the network scan.

A new ability is a new tool on the server and the service: every AI client sees it at once, with no update of Claude, ChatGPT or the app. This is how the project grows: more devices, more tools, more ways to keep control, without rebuilding what already works.

## The phone app

Your remote for everything: the access timer and «Stop», approvals, servers and machines, live health of every computer. Since 0.1.1 it also moves files from one computer to another: tick them, pick the target, done.

<p align="center">
  <img src="assets/screenshots/app-home-en.webp" width="32%" alt="Home: access timer">
  <img src="assets/screenshots/app-access-en.webp" width="32%" alt="AI access: servers and machines">
  <img src="assets/screenshots/app-machines-en.webp" width="32%" alt="Machines: live status">
</p>

## The setup wizard

One wizard for Windows, Linux and SteamOS, in 8 languages. No administrator rights needed.

<p align="center">
  <img src="assets/screenshots/setup-01-welcome-en.png" width="49%" alt="Welcome">
  <img src="assets/screenshots/setup-04-components-en.png" width="49%" alt="Components">
  <img src="assets/screenshots/setup-07-pairing-en.png" width="49%" alt="Pairing with the phone">
  <img src="assets/screenshots/setup-08-done-en.png" width="49%" alt="Done">
</p>

A new computer joins only after you compare a short code on the screen with the code in the phone app and tap «Code matches».

## Kassentra IDC and Remote Desktop Commander

Remote Desktop Commander is a good tool and the reason this project started. Both let an AI from the browser or the phone work with a terminal, processes and files on your computer. Here is what changes with Kassentra IDC:

| | Kassentra IDC | Remote Desktop Commander |
|---|:---:|:---:|
| Price of remote access | **free** | free up to 10,000 tool calls a month, then Pro at $20/month |
| Limit | none on your own server; on free Cloudflare 100,000 requests and 5 million database reads a day | 10,000 tool calls a month on Free |
| Where the server runs | your computer or your Cloudflare account | the developer's service |
| Screen, mouse and keyboard | ✅ | — |
| Android phone over ADB | ✅ | — |
| Start and watch CLI AI agents | ✅ | — |
| Backups and one-step restore | ✅ | — |
| Terminal, processes, files, search | ✅ | ✅ |

<sub>Remote Desktop Commander: public pricing page and remote MCP tool list, December 2026. Its local MCP server is free and has no limit, but works only with desktop AI apps on the same computer. If something here is out of date, open an issue and we will fix it.</sub>

On top of that, Kassentra IDC is built around your control: access that ends by itself, approval on your phone, per-machine rules, «Stop all» and a log of every action.

In short: with Remote Desktop Commander you start paying once your AI really gets to work. With Kassentra IDC you don't pay, and the keys stay with you.

## Tested, not just written

- **390** Rust tests for the computer service and the setup wizard
- **133** server tests: sign-in, access, pairing, limits, rules
- Android unit tests on every build
- A separate check of 0.1.5 by an AI agent that did not know the project: it did not get in without a token, found weak places inside an open access, and 0.1.6 fixes most of them. [What is protected and what is not](docs/guide/en/security.md)
- Installed and removed for real on Windows 11 (as a standard user, several users on one PC), Debian and SteamOS.

## Try it on Glama

Kassentra IDC is listed in the [Glama MCP directory](https://glama.ai/mcp/servers/Kassentra-IDC/kassentra-idc). There you can browse the server's tools, check its quality score and try it online with the [MCP Inspector](https://glama.ai/mcp/inspector) before you install anything.

## Get started

1. **Server.** On a Linux computer that stays on: `sh scripts/idc-server.sh local` (and `funnel` for Tailscale), or `sh scripts/idc-server.sh cloudflare` for a free cloud server.
2. **Phone.** Install the app from [Releases](https://github.com/Kassentra-IDC/kassentra-idc/releases/latest) and connect it with a one-time code from your server's owner page.
3. **Computers.** Run the setup wizard on each computer and confirm it on the phone.
4. **AI.** Add your server's `…/mcp` address to Claude or ChatGPT.

Step by step: **[Install guide](docs/guide/en/install.md)**.

## Check your download

Every release file has a signature (`.sig`) made with the project's release key. To check a file, download it, its `.sig` and [`allowed_signers`](allowed_signers) from this repository, then run (Linux, macOS, Windows 10+ with OpenSSH):

```sh
ssh-keygen -Y verify -f allowed_signers -I kassentra-idc -n file -s FILE.sig < FILE
```

`Good "file" signature for kassentra-idc` means the file is genuine. Anything else: do not install it.

The Android app is signed with the certificate `AC:09:AD:F7:15:85:2E:B6:51:31:81:5A:1A:5F:4B:CE:AD:8A:74:67:86:3E:10:0A:2A:5F:8D:E8:DF:6D:3E:F2` (SHA-256).

## Support the project

⭐ **The easiest way to help: star the repo.** It takes a second and helps other people find the project.

Kassentra IDC is free and made by one person in his free time. If it saves you time or money and you want it to keep growing, you can support the author. Any amount helps and is truly appreciated.

| Network | Coins | Address |
|---|---|---|
| **Tron** | USDT (TRC-20) · TRX | `TQyzgvuudWgpaBSTs1wQWbvh4dPbNtZUCf` |
| **Ethereum · BNB Chain** | ETH · USDT · USDC (ERC-20) · BNB · USDT (BEP-20); also Polygon, Arbitrum, Base | `0xf7e5957980616df925a4336734Dc4e4486F90586` |
| **Bitcoin** | BTC | `bc1qpg54wpr4mu6udmd74gsmapsqte0zcapnwkuu8x` |
| **TON** | TON · USDT (TON) | `UQDl67XEu2zIG0YuMZGaYdDwQsVG8kKUGh3WQDZCHg7TDVup` |

Always check the network before you send: coins sent on the wrong network are lost. The same addresses are in the app: «More» → «Support the project».

## Official source

The only official home of Kassentra IDC is **github.com/Kassentra-IDC/kassentra-idc**. Download the program only from this repository's [Releases](https://github.com/Kassentra-IDC/kassentra-idc/releases) page. Every release file is signed: see [Check your download](#check-your-download).

The code here is open and checked. It has no malicious functions and does not collect personal data. Your computers connect only to the server you set up yourself. Error reports go to the developer only after your explicit consent and contain no personal data.

The author is not responsible for forks, copies, or builds from other sources: their code may have been changed. If you find a Kassentra IDC build outside this repository, do not install it.

## License

Free for personal and other noncommercial use under the [PolyForm Noncommercial License 1.0.0](LICENSE). Plain-language summary and the extra rules: [LICENSE-ADDENDUM.md](LICENSE-ADDENDUM.md). Commercial use needs the author's permission: kassentra.idc@gmail.com.

<div align="center">
<sub>Made with care by Dr.Creos · Found a security issue? See <a href="SECURITY.md">SECURITY.md</a></sub>
</div>
