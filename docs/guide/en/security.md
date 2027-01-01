# Kassentra IDC security

The main rule: **the AI never gets anything forever**. It has no permanent keys to your computers. It can only ask for access — you decide, on your phone.

## AI access

- **Only by your decision.** The AI sends a request: which AI, which computer, for how long. You allow or deny.
- **Always with an end.** Access is opened for 5 minutes to 12 hours and ends by itself. Extending also needs your consent.
- **Stop with one tap.** «Stop» on «Home» or «Stop all» in «AI access» close access everywhere and stop AI tasks. Nothing new starts after that. On Linux and SteamOS everything the AI started is closed as well. Stop does not undo what is already done: a changed file, a scheduled task or a program added to startup stays. The app shows such leftovers after the access.
- **Dangerous actions wait for you.** You choose in «What to confirm» what needs consent. You see the whole text, and your answer is good for one AI and one access. This protects from mistakes. It does not stop an AI that means harm or was tricked by a text it read: a command can be written in endless ways. Confirmation can require a fingerprint; then a notification can only deny.
- **Limits per computer.** «Read only», forbidden kinds of commands, allowed folders. Forbidden actions are refused at once. The computer checks «Read only» and the length of access itself. In «Read only» the screen, clipboard, output of running programs and the phone are closed too, unless you allow them. Folders limit only file tools; a command can still read everything your user can.
- **Files for the AI.** By default the AI file tools work only in the workspace. You can allow the home folder per computer; system folders outside it stay out of reach of the file tools, and so do the folders of Kassentra IDC itself. Commands run as your user and can still read them. «Change only the workspace» takes priority.
- **Your own limits on the computer.** A file `~/.config/kassentra-idc/limits.json`, for example `{"readonly": true, "max_hours": 4}`. No server can widen them. On Linux `"read_only_workspace_view": true` also keeps commands from reading your home folder outside the workspace.
- **Schedule.** Access by days and hours, optionally read only.
- **«What the AI did» journal.** 7 days, up to 2000 actions. Command texts and input are not stored — only the program name and the number of characters. No passwords, keys, file contents, prompts or clipboard.
- **Access summary.** When access ends, a summary arrives: how many actions and commands, how many files changed and how many can be restored.

## Server

- **The server cannot open access by itself.** Your phone signs every access: which computer, until when, with which limits. The key is made in the phone's security chip and never leaves it. The computer remembers this key the first time and then checks every signature itself. How it is signed, for those who want to check: [signature.md](signature.md). Compare the code on the computer's card with `idc-agent owner-key list`.
- **The newest signature wins.** A new access or new limits void every earlier signature, and the computer remembers this over restarts.
- **What a broken-in server can still do.** It can hide from the computer that you closed an access; then the access runs until the time you signed. So open it for as long as you need.
- **What the signature does not cover.** Forbidden kinds of commands, allowed folders and questions before risky actions are checked by the server, not signed. While access is open, commands come through the server, and somebody who controls it could send their own within the time and limits you signed. Protect the owner key and the Cloudflare account, or run the server at home.
- **A lost phone.** On the computer run `idc-agent owner-key reset`, then open the app on the new phone. The next key the computer sees becomes yours, so do it right away.
- Commands, results and confirmations are encrypted in the database and removed soon. The key lies in the server's settings, so this protects a copy of the database, not a server somebody already controls.
- Runs as an ordinary user, without root.
- The owner key is created on your computer (mode 0600) and never printed; only its SHA-256 hash leaves the machine.
- A phone connects with a one-time code (10 minutes). Connected phones are listed on the owner page and revoked there.
- An access to the phone alone («Phone only») is checked by the server and by the computer: commands, files, the screen and earlier sessions of the computer stay closed. The AI cannot copy files between the phone and the computer; the one thing it can still do is install an APK that already lies in the work folder.
- After an access the app lists what was left in autostart. «Review» shows what it starts and what the AI did.
- A new computer is bound only after you compared the eight-character code on the phone.

## Phone

- Private SSH keys, server tokens and passwords are encrypted with the Android Keystore and never leave the phone.
- «Unlock the keys with the fingerprint» in Settings opens SSH keys for five minutes only after your fingerprint or the phone code. It is off by default.
- App entry by fingerprint or PIN, with a choice of how often to ask. While it is on, the app is hidden in the recent apps view.
- Each computer's key fingerprint is remembered on the first connection; if it changes, the connection is blocked (protection against substitution).
- Moving to a new phone uses a file encrypted with your password (PBKDF2 + AES-GCM). SSH keys are not included.
- A copied password is marked as sensitive in the clipboard and cleared after 45 seconds.
- «Report a problem» shows the exact text before sending; the error journal holds only kinds of errors and exception classes — no texts, paths or files.

## Network analysis

Device search and checks (ping, ports, route, Wake-on-LAN) run from your computer over SSH, only when you tap them. They change nothing in the network. A device address is checked strictly: a command cannot be put in place of an address. The device list, your names and types stay only on the phone.

## Reviews

We check every release ourselves. Before 0.1.6 a separate AI agent that did not know the project reviewed the code and tried to get around the limits in an isolated copy. It did not get in without a token. It did find weak places inside an open access, and 0.1.6, 0.1.7 and 0.1.8 fix most of them; what remains is written on this page. This is not a professional audit.

## What stays with you

- Keep the owner key in a password manager and never send pairing codes to anyone.
- Open access only to AIs and computers you trust, and only for as long as needed. An open access without limits is like giving the AI your user account for that time.
- The Windows setup wizard is not code-signed yet — take it only from the server owner.
- The software comes as is, without warranty (see `LICENSE`).

Report a vulnerability: kassentra.idc@gmail.com.
