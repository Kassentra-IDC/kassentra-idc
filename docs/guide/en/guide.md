# Kassentra IDC app guide

The app is the owner's remote. At the bottom there are five sections: **Home, AI access, Terminal, Machines, More**. The computer you work with is chosen in the top right corner.

The app speaks 10 languages: English, Russian, Ukrainian, Hebrew, Spanish, Portuguese (Brazil), German, French, Arabic, Chinese (Simplified). Hebrew and Arabic are shown right to left.

---

## Home

- **Access ring** — how much time the open AI access has left and how many computers are online. «Extend all (N)»: +15 min, +1 h, +4 h or your own time, added to the end of the access (12 hours from now at most). To extend one machine, open «By machine ▾»: machines are grouped by server («Local server» and «Cloud»), each with its own button. «Stop» closes access.
- **Requests** — a new computer wants to connect, an AI asks for access or more time.
- **«Something wrong with a device?»** — a quick check of the chosen computer, summary in one line; the details are in «Machines» → «Repair».
- **AI agents working now** — running Claude, Codex and other agent sessions; «Screen» opens their output.
- **Computer** — processor, memory, temperature, uptime, tmux sessions.

## AI access

From top to bottom:

1. **Server and «Stop all»** — server status and a button that closes access on every computer at once and stops AI tasks.
2. **Confirmations** — a dangerous AI action waits for your «Allow» or «Deny». You can require a fingerprint (Settings → Security).
3. **AI requests** — an AI asks for access or more time. You see which AI, which computer and for how long.
4. **Open access** — duration (1 h, 8 h, 12 h or custom 5 min – 12 h) and what to open: «Computer», «Computer and phone» (the AI can also work with the phone over ADB) or «Phone only» (commands and files of the computer stay closed, but it has to be on: ADB goes through it).
5. **Machines** — for each computer: «Open access for …», «Read only», and with open access «Extend», «Close access» and «Phone (ADB)»: add the phone to an access that is already open for an hour, four hours or to its end, or close only the phone while the computer stays open. The ⋮ menu: «What the AI did», «Limits for the computer» (with «Files for the AI»: workspace or home folder), «Access on a schedule…», «Rename» (the name changes on every server at once, the SSH profile takes it too), «Remove computer» (asks in a separate window).
6. **Maintenance**: without AI, over SSH. Choose one computer or all of them. «Check the state»: disks, temperature and failed services (green is fine, yellow is worth a look, orange will soon be a problem, red is a problem, grey is no answer). «Check the service version»: what is installed and whether there is a newer one. «Install or update the service»: runs in the background with a percentage and ends with a notification; on Linux and SteamOS it also installs the service where there was none. «Find a file»: by name, on Linux and SteamOS.
7. **What to confirm** — which AI actions need your consent.
8. **Servers** — change the name and address (the app checks a new address first), add a second server, disconnect.

While access opens on one machine, the other machines' buttons keep working.

Access always ends by itself. You can close it at any moment.

## What the AI can do on a computer

While access is open, the AI works through your server with these tools:

- **Commands** — up to 16 KB, multi-line scripts; long commands continue in the background and their output is read in parts.
- **Files** — reading and output in pages of 128 KB; writing up to 128 KB per call and an «append» mode for files of any size (up to 512 MB); editing, moving, search by name and content, restoring a changed file.
- **Documents and images** — text of PDF, Word and Excel; viewing images.
- **Screen and phone** — screenshots and screen control, ADB for the phone (when the phone is open).
- **Agents** — running Codex, Claude Code and other agents on the computer.

You decide where the file tools work: «AI access» → ⋮ → «Limits» → «Files for the AI»: workspace (default) or home folder.

## Terminal

A full SSH terminal with ESC, TAB, CTRL, arrows, F-keys and the «⋯» panel (templates, history, PGUP/PGDN, tmux). «Agents» shows AI sessions on the computer: «View» or «Control». After `exit` the terminal starts a new session instead of closing.

## Machines

Tabs for the chosen computer:

- **Status** — processor, memory, graphics card, disks, temperatures every 2 seconds; «Watch screen».
- **Tasks** — AI tasks, tmux sessions, the busiest processes.
- **Files** — the computer's folders, upload and download, a text editor. The round arrow next to the house refreshes the list. The app does not delete a folder with contents — only in the terminal.
- **Files between computers** — «Files» → ⋯ → «Select files», tick the files and tap «Copy to…» or «Move to…», pick the computer and the folder (empty — the home folder). Both computers need an SSH profile. The files go through the phone; nothing on the target is replaced, a file with the same name gets a new one. On a move the original is deleted only after the copy is read back and matches by SHA-256. Folders are not moved yet.
- **Profiles** — SSH addresses, sign-in key and computer key. The ⋮ menu: «Edit», «Test connection», «Delete».
- **Repair** — the diagnostics and repair helper: quick check (summary, areas with issues first; tap an area to see what was checked, what was found and what to do, for updates the list with versions and a command to copy), new case, case history. The helper reads first and changes something only after you agree.
- **Network** — home network analysis and diagnostics (below).

## Network: analysis and diagnostics

The search runs from the chosen computer (Linux with python3) and changes nothing in the network.

- **Find devices** — about 10 seconds. The list: name, IP, maker (from the IEEE table), type, online or not. Filters: all, computers, phones, other.
- **New device** — a device that appeared since the last search is shown on top: «Who is it?».
- **Device card** — IP, MAC, maker, names in the network, first seen; «Ping», «Ports», «Route», «Wake over the network» (Wake-on-LAN), «Name and type».
- **Internet → Check** — ping of the router, 1.1.1.1 and 8.8.8.8, DNS time and a one-line verdict: the problem is at home, with the provider, in DNS, or the link has losses.

Phones often use a random MAC address: then the maker is unknown. Windows ignores ping by default, but the device is still shown online if it answered in the network.

## More

- **Passwords and tokens** — kept only on the phone, encrypted with the Android Keystore; the clipboard is cleared after 45 seconds.
- **SSH keys** — sign-in keys, import, public key.
- **Settings** — look, security, notifications, data (below).
- **Help** — answers for every section.
- **About** — version, build and channel: stable, daily or nightly.
- **Report a problem** (you see what will be sent before sending), **Write to the author**, **Support development**.

## Settings

- **Look:** theme (dark, light, as the phone), text size, terminal text, what «Home» shows first, animations (auto, less, all), language.
- **Security:** entry by fingerprint or PIN and how often to ask (5 min, 10 min, custom, once after each phone unlock); confirm «Allow» with a fingerprint.
- **Notifications:** one main switch (turns everything off, the background watch included). Three levels: «Urgent» (confirmations, access requests, new computers; they pop up over other apps with sound and vibration and can't be turned off separately), «Important» (computer problems, updates, reports) and «Quiet» (summaries after an access, no sound). Each level has its own sound: six sounds made for the app, any sound of the phone, or «No sound»; vibration can be turned off. «Repeat urgent ones» rings again after 30 and 60 seconds if a request has no answer. If Android gets in the way (notifications off, urgent ones lowered, the app put to sleep in the background), a warning with a «Fix» button shows here; on Xiaomi, Redmi and POCO there are also buttons for «Floating notifications» and «Autostart». Computer alerts (disk, heat, failed services — every 30 minutes over SSH, without AI) and quiet hours are here too.
- **Data:** move to another phone (a file encrypted with a password; SSH keys are not moved), error journal, erase all app data.
