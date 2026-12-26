<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/branding/logo-dark.webp">
  <img src="assets/branding/logo-light.webp" alt="Kassentra IDC — Intelligent Device Control" width="600">
</picture>

### Your AI. Your computers. Your rules.

Claude, ChatGPT and other AI assistants work on your Linux, SteamOS and Windows computers and your Android phone,<br>
only through **your own server** and only while **you** keep access open.

[![Version](https://img.shields.io/badge/version-0.1.0-22d3ee?style=flat-square)](https://github.com/Kassentra-IDC/kassentra-idc/releases/latest)
![Platforms](https://img.shields.io/badge/Windows%2011%20%C2%B7%20Linux%20%C2%B7%20SteamOS%20%C2%B7%20Android-0b1220?style=flat-square)
![AI](https://img.shields.io/badge/Claude%20%C2%B7%20ChatGPT%20%C2%B7%20any%20MCP%20client-0b1220?style=flat-square)
[![License](https://img.shields.io/badge/license-PolyForm%20Noncommercial-34d399?style=flat-square)](LICENSE-ADDENDUM.md)

**[Download](https://github.com/Kassentra-IDC/kassentra-idc/releases/latest)** · **[Install guide](docs/guide/en/install.md)** · **[App guide](docs/guide/en/guide.md)** · **[Security](docs/guide/en/security.md)** · **[Русский](README.ru.md)**

</div>

---

## Why Kassentra IDC

You want an AI to fix the build, tidy a folder, check why the laptop is slow, or install an app on your phone. But you do not want it on your machines all the time, and you do not want your files going through someone else's cloud.

Kassentra IDC solves both:

- 🔐 **Access is a shift, not a key.** The AI asks, you tap «Allow» on your phone and pick the computer and the time. When the time runs out, access closes by itself. «Stop all» closes it everywhere at once.
- 🏠 **Your server, your data.** Run the server on your own computer, or on a free Cloudflare account. No middleman, no subscription.
- ✋ **Dangerous steps wait for you.** Deleting files, installing software, power and disk commands: you decide which ones need your «yes». Linux and Windows commands are both recognized.
- 📱 **One phone app for everything.** Requests, approvals, access timers, an SSH terminal, files, network scan and a log of what the AI did.
- 🧩 **Works with any AI.** Claude, ChatGPT and any client that supports remote MCP. One address, standard OAuth sign-in.

## What the AI can do

Kassentra IDC gives the AI 58 tools. They work only on the machine you opened, and only until the time runs out:

| | |
|---|---|
| 💻 **Terminal** | commands, long jobs in the background, interactive sessions |
| 📂 **Files** | read, write, edit by lines, search, backups and one-step restore |
| 🖥️ **Screen** | screenshots, mouse and keyboard, windows, accessibility tree |
| 📱 **Android phone** | ADB over USB or Wi-Fi: install, launch, screenshots, screen recording, logs |
| 🤖 **AI agents** | start Claude Code, Codex and other CLI agents on the machine and watch them |
| 📄 **Documents** | PDF, Word and Excel as text, images and PDF pages as pictures |

Limits are yours to set per machine: read-only mode, workspace-only files, blocked command categories.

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

Remote Desktop Commander is a good tool and the reason this project started. Both give the AI a terminal, processes, files and search. Kassentra IDC adds what the AI could not reach before:

| The AI can… | Kassentra IDC | Remote Desktop Commander |
|---|:---:|:---:|
| run commands, manage processes, edit and search files | ✅ | ✅ |
| see the screen and use mouse and keyboard | ✅ | — |
| work with an Android phone over ADB | ✅ | — |
| start and watch CLI AI agents (Claude Code, Codex…) | ✅ | — |
| keep backups and restore a file in one step | ✅ | — |

<sub>Compared with the public tool list of Remote Desktop Commander's remote MCP, December 2026. If something here is out of date, open an issue and we will fix it.</sub>

And on top of the tools, Kassentra IDC is built around your control: access that ends by itself, approval on your phone, per-machine rules, «Stop all», and a server that belongs to you.

## Tested, not just written

- **354** Rust tests for the computer service and the setup wizard
- **110** server tests: sign-in, access, pairing, limits, rules
- Android unit tests on every build
- A full security audit and penetration test before release: forged tokens, foreign origins, look-alike sign-in apps, oversized requests, path tricks. Every attack was refused.
- Installed and removed for real on Windows 11 (as a standard user, several users on one PC), Debian and SteamOS.

## Get started

1. **Server.** On a Linux computer that stays on: `sh scripts/idc-server.sh local` (and `funnel` for Tailscale), or `sh scripts/idc-server.sh cloudflare` for a free cloud server.
2. **Phone.** Install the app from [Releases](https://github.com/Kassentra-IDC/kassentra-idc/releases/latest) and connect it with a one-time code from your server's owner page.
3. **Computers.** Run the setup wizard on each computer and confirm it on the phone.
4. **AI.** Add your server's `…/mcp` address to Claude or ChatGPT.

Step by step: **[Install guide](docs/guide/en/install.md)**.

## Official source

The only official home of Kassentra IDC is **github.com/Kassentra-IDC/kassentra-idc**. Download the program only from this repository's [Releases](https://github.com/Kassentra-IDC/kassentra-idc/releases) page. Every release file comes with its SHA-256, so you can check it before installing.

The code here is open and checked. It has no malicious functions and does not collect personal data. Your computers connect only to the server you set up yourself. Error reports go to the developer only after your explicit consent and contain no personal data.

The author is not responsible for forks, copies, or builds from other sources: their code may have been changed. If you find a Kassentra IDC build outside this repository, do not install it.

## License

Free for personal and other noncommercial use under the [PolyForm Noncommercial License 1.0.0](LICENSE). Plain-language summary and the extra rules: [LICENSE-ADDENDUM.md](LICENSE-ADDENDUM.md). Commercial use needs the author's permission: kassentra.idc@gmail.com.

<div align="center">
<sub>Made with care by Dr.Creos · Found a security issue? See <a href="SECURITY.md">SECURITY.md</a></sub>
</div>
