# Changelog

**English** · **[Русский](CHANGELOG.ru.md)**

## 0.1.8

**The third security update. Nothing new to confirm and no new windows: the protection works quietly.**

**How to update:** the server first (take the new code and run `sh scripts/idc-server.sh local` or `sh scripts/idc-server.sh cloudflare` again), then the app, then the program on your computers.

**Fixed: security**
- The newest signature wins. Once your phone has signed a new access or new limits, every earlier signature is void, also after a restart. An old, wider permission cannot be brought back.
- What you take back during an open access reaches the computer within about half a minute, not only at the next access.
- The AI file tools never reach the folders of Kassentra IDC itself: its keys, settings and limits. This holds even when the whole home folder is allowed.
- «Phone only» is now checked by the computer too: no files go between the phone and the computer.
- The schedule follows the clock of your phone, whatever time the server tells.
- The server always encrypts commands and results. A server on your own computer makes the missing key itself; on Cloudflare the setup script adds it.
- In «Read only» the list of AI programs no longer starts them to ask for a version.
- «Review» after an access notices more: more login files, a Git hook that was only switched on, a changed link. Important changes are never pushed out by a long list.
- More kinds of keys and tokens are hidden in the journals.
- When an AI app connects for the first time, the page says that its name is not verified and where it returns to.
- Importing profiles no longer replaces a computer with the same number or its saved key. Turning the fingerprint for SSH keys on or off is safe even if the phone switches off halfway.

**Improved**
- One access, one decision. If you open an access yourself, all requests waiting for that computer disappear. If you allow one request, the others disappear too.
- An AI that asks for a computer that is already open goes on working at once, without a new request.
- A waiting request is shown at the top, so «Allow» is visible right away.
- When a computer opens only from the app, the chat says so and tells where to tap. Before, it led to a page that could not help.
- «All computers» is now «Maintenance» and folds away into one line. Inside you choose one computer or all of them: check the state, check the service version, install or update the service, find a file.
- A Linux or SteamOS computer without the service gets it right from the app; then you confirm its code on «Home».
- A computer that is open on two servers is shown once when you prolong access.

**Good to know**
- An open access still gives the AI the rights of your user, and its commands can read what your user can read.
- If somebody controls your server, they can hide from the computer that you closed an access. It then runs until the time you signed. Open access for as long as you need, not with a reserve.

## 0.1.7

**Correction, 31 December:** on Cloudflare the app got «HTTP 500» from a 0.1.7 server. If you use Cloudflare, take the latest code from the `main` branch and run `sh scripts/idc-server.sh cloudflare` again. A server on your own computer is not affected.

**The second security update. It closes what 0.1.6 left open.**

**How to update:** the server first (take the new code and run `sh scripts/idc-server.sh local` or `sh scripts/idc-server.sh cloudflare` again), then the app, then the program on your computers. A computer is protected by the signature once the app and its program are both new; the app shows «Protected by the signature of this phone» on its card.

**Fixed: security**
- Your phone now signs every access. The computer checks the signature itself, so a server that was broken into cannot open, prolong or widen an access. From the web page such a computer can only be closed.
- A second phone is added only from the computer itself (`idc-agent owner-key add`) or over SSH from the app.
- An access that has ended never opens again, even with its old signature.
- «Read only» no longer gives the screen, windows, clipboard, output of running programs and the phone. If you need them, there is a separate switch.
- Commands, their results and confirmations are encrypted in the server's database.
- After an access the app tells you what was left in autostart: tasks, services, shell files, SSH keys, Git hooks. «Review» shows what each of them starts and what the AI did in that access.
- Building an Android project and continuing another AI's session that may change files now ask first. You can also turn on a question before a script with dangerous commands is written.
- Pairing of new computers cannot be blocked by a flood of requests from one address.
- SSH keys in the app can be locked with your fingerprint. It is off until you turn it on in Settings.
- The strict file mode on Windows no longer follows a link at the end of a path.
- Libraries with a known weakness are updated.

**Added**
- Several windows in the terminal: «+» opens a new one, a second tap on the open window lets you name or close it. Names stay after a restart of the app.
- Help in the app: the signature, a new or lost phone, «Review», terminal windows and locking the SSH keys.

**Improved**
- Windows: the app shows the temperature of the board, corrects the system in the profile by itself and names the right key file for administrators.
- «Retry» shows at once that the app is connecting. «Update the service everywhere» also names computers that are not in «Profiles».
- The line with CPU, memory and temperature is gone from the terminal: the text no longer jumps, and there is more room for it. The numbers are on «Home» and in «Machines».
- «Allow» also works when an AI asks for a computer that is already open, and an access can be prolonged after the time of the phone in it is over.

**Good to know**
- An open access still gives the AI the rights of your user. While it is open, somebody who controls your server could send commands within the time and limits you signed.
- The computer trusts the first phone it sees. Compare the code in the app with `idc-agent owner-key list` once.

## 0.1.6

**This is a security update. We recommend it to everyone; it covers 0.1.5 and older.**

**How to update:** update the server first (take the new code and run `sh scripts/idc-server.sh local` or `sh scripts/idc-server.sh cloudflare` again), then the app, then the program on your computers. Older parts keep working, but the new protection works fully only when all three are updated. You may have to sign in again in your AI app.

**Fixed: security**
- File tools can no longer reach outside the work folder when folders change during the work.
- «Read only» and the length of access are now checked by the computer itself, not only by the server. You can add your own limits in a file on the computer.
- In «Change only the workspace» a command no longer reaches the service's own files.
- A confirmation shows the whole command, says when it runs in the background, and is good for one AI and one access. More kinds of actions ask first, including starting another AI that may change files.
- If the server cannot read the limits of a computer, it refuses instead of allowing.
- Limits you switch on now also stop tasks that were already waiting.
- Stop on Linux and SteamOS also closes programs that moved to the background.
- Stop on Windows also closes programs the AI started through system services (WMI) and through new scheduled tasks. The computer keeps a list of what was added to autostart during the access.
- Special Windows file names are refused without closing the access.
- Sign-in of AI apps ends after 90 days, and a copied sign-in key is noticed and closed. Strangers cannot lock you out of your own server.
- Phone (ADB): the AI connects only to phones you already used, pairing attempts are limited, files are checked before copying.
- The app installs an update of the computer program only with a valid signature of the project.

**Added**
- Stop one computer: with several open, you can close one and leave the others working.
- The app tells you about a new version and updates itself after your tap.
- «AI access» shows ready commands to connect Claude, ChatGPT, Claude Code and Codex.
- A tap on a notification about a computer opens the problem itself.

**Improved**
- An access request comes once: if your phone is connected, you answer there and the chat goes on by itself.
- When something fails on the computer, the AI gets the usual reasons instead of «Linux operation failed».
- Claude Code signs in from the terminal.
- The terminal keyboard keeps the digits layout.

**Good to know**
- Confirmations protect from mistakes, not from an AI that means harm. Stop does not undo what is already done. [What is protected and what is not](docs/guide/en/security.md)
- On Windows a program started through another program, for example Explorer, can still stay after Stop. Open access to Windows for a short time and only to an AI you trust.
- «Change only the workspace» does not work for commands on Windows, the program refuses it.
- In the strict file mode of the local program on Windows, a folder link can lead outside the work folder. Access through the app is not affected. We will fix it in 0.1.7.

## 0.1.5

**Updating:** install the app over the old one, your data stays. For «Phone only» and the phone inside an open access update the server too: get the new code and run `sh scripts/idc-server.sh local` or `sh scripts/idc-server.sh cloudflare` again. The program on the computers has not changed, no need to reinstall it. If you use the app's quick settings tiles, add them again after the update.

**Added**
- «Phone only» access: the AI works with the phone over ADB while commands, files and the screen of the computer stay closed. Opening an access is now a choice of three: computer, computer and phone, phone only.
- Phone (ADB) inside an open access, on Home and on the computer card: add the phone to an access that is already running, for an hour, four hours or to its end, or close only the phone while the computer stays open. When the phone's time is up only the phone closes. Works with a server of this version; with an older one the app says that the server needs an update.
- The quick check opens on a tap: every section shows what was checked, what was found and what to do. Updates are listed by name with the old and the new version and a «Security» mark, with a command to copy (the app never runs it). Recent error lines of the log are shown the same way.
- «Check all computers» is a list now: one line for every disk, the temperature and each failed service, green, yellow, orange, red or grey by what it means.

**Improved**
- «Files»: the refresh button is a round arrow next to the house, one tap away. «Select files» and «Show hidden» share a row.
- An AI that asks for the phone while an access is already open gets it after «Allow». Before, the request was answered but the phone stayed closed.
- The app's code moved to the package com.kassentra.idc. The app, its data and its signature are the same, it installs over 0.1.x.

**Found and fixed**
- «Extend» counted from the current time, so with 6 hours left «+1 h» could not be pressed. The time is now added to the end of the access, 12 hours from now at most.
- The quick check raised false alarms on Linux: a Wi-Fi driver that answers -256 dBm for a moment was reported as a bad signal, and without rights to the system log normal starts were counted as «ended without a shutdown». The repair helper is now 1.0.3.
- «Check all computers» painted a healthy computer red when one thing was wrong, and a computer that is simply off.
- «Passwords and tokens» showed an empty list when the saved file could not be opened, and a new entry would have replaced it. The app now says so and does not write over the file.
- On Android 10 to 12 updating the program on a computer from the app never found the new version. It does now.

**Checked**
- 121 server tests, 140 app tests, 62 tests of the repair helper, Android lint without errors, a signed release build.
- On a real phone: installed over the earlier version, the background watch came back by itself, an access was extended and the phone got its own hour inside it.
- The database change was tried on a copy of a live database first, then applied to a home server and to Cloudflare. An open access survived it.
- «Phone only» is covered by server tests: commands, files, screen and copying are refused, ADB works, closing and extending work.
- No new permissions in the app and no new libraries.

## 0.1.4

**Improved**
- The agent's 15 MCP tools now have clear English descriptions: what each tool does, when to use it, what every parameter means, defaults and limits. Claude, ChatGPT and other MCP clients pick the right tool more reliably. No change in behavior, permissions or the Android app.

## 0.1.3

**Improved**
- Minor Arabic wording fixes in the prompts section: «موجّهاتي» for «My prompts» and «إلى موجّهاتي» for the button that copies a ready prompt there (thanks to @ds1s1s1).

## 0.1.2

**Added**
- Notification levels in «Settings» → «Notifications»: «Urgent» (confirmations, access requests, new computers) pop up over any app with sound and vibration, «Important» (computer problems, updates, reports) arrive as normal notifications, «Quiet» (summaries after an access) make no sound.
- Six notification sounds made for the app (Signal, Sunrise, Marimba, Glass, Bubble, Space). Each level can use any of them, any sound of the phone, or no sound; vibration can be turned off per level.
- «Repeat urgent ones»: a request with no answer rings again after 30 and 60 seconds. It can be turned off.
- A readiness check: if Android turned the app's notifications off, lowered urgent ones or puts the app to sleep in the background, the settings say so and offer a «Fix» button. On Xiaomi, Redmi and POCO there are buttons for «Floating notifications» and «Autostart».
- New Hebrew and Arabic translations of the whole app and its help, made with native-speaker review (1861 strings each, terminology made consistent).

**Improved**
- One «Notifications» switch instead of two. It also runs the background watch that brings AI requests, so they can't be silently missed because a second switch was off.
- Clearer buttons: «Open request» on «Home» when an action waits for approval (was «Check»), «Quick check» in the troubleshooting helper, «Rename PC» in the computer menu.
- The language list shows every language in its own name, so anyone can find theirs.

**Found and fixed**
- An approval request could expire unnoticed: with the separate requests switch off the app did not watch for requests at all, and on some phones Android kept notifications from popping up. Both are now shown and fixed in one place.
- In Hebrew and Arabic, lines that start with a Latin name (Kassentra IDC, sshj, Android) were laid out left to right; they now read and align right to left. Code, paths and commands stay left to right.
- In Hebrew and Arabic the «About» rows ran into each other («Apache 2.0sshj»), the © sign stood on the wrong side, and the logo read «IDC Kassentra».
- Cut-off labels in Hebrew and Arabic (the custom access time, the «AI access» tab).

**Checked**
- App: unit tests and a signed release build. Live check on a phone: notifications pop up over other apps, sounds and vibration per level, repeats, the main switch, all main screens in Hebrew and Arabic.
- Review of the changes: no new permissions or libraries, no server changes; approvals keep the same rules (the server still checks expiry and one-time use, «Allow» stays hidden when the fingerprint check is on); repeats stop as soon as a request is answered or expires.

## 0.1.1

**Added**
- Copy or move files between computers right in the app: «Files» → ⋯ → «Select files», tick the files, «Copy to…» or «Move to…». Nothing on the target is replaced; on a move the original is deleted only after its copy is read back and matches by SHA-256.
- Rename a computer from the app: ⋮ → «Rename». The name changes on every server at once, and the SSH profile follows it.

**Improved**
- «Remove computer» asks in a separate window. Before, the question could open below the edge of the screen and the button seemed not to work.

**Found and fixed**
- The free Cloudflare server could stop for the rest of the day: the server cleaned its action log on every request from the computers and used up the free database quota (5 million rows read a day). The cleanup now runs at most once every 10 minutes; daily reads drop to roughly a third.
- Small fixes on the service pages (no machine names left in page titles).
- When a computer refused the app's key, the app said «No connection (LAN and Tailscale)». It now says that the key was not accepted, so it is clear what to fix.
- A copied file keeps the permissions of the original: a private file stays private on the target.
- A wrong target folder is named before any transfer («Folder … was not found on …»), instead of an unclear «no such file».
- New SSH keys of the app carry the label `kassentra-idc@android` (an old internal name was used before).

**Checked**
- Server: 110 tests. App: unit tests, signed release build, live check on a phone: rename, removal window, moving files between two computers (SHA-256 of every file compared, originals removed only after the check, an existing file on the target kept, permissions kept, a wrong folder reported).
- Security review of the changes: renaming only with the owner's app key and only for the owner's own computers; file moves never delete before a verified copy; no overwrite on the target. Live probes against both servers.

## 0.1.0 — first public release

- Computer service for Windows 11, Linux and SteamOS, with one setup wizard in 8 languages.
- Android app: access requests and approvals, timers, «Stop all», SSH terminal, files, network scan, AI activity log.
- Own server on your computer (Tailscale Funnel) or on free Cloudflare; Claude, ChatGPT and other MCP clients sign in with OAuth.
- 58 AI tools: terminal, files, screen, Android over ADB, CLI AI agents, documents.
- Security audit and penetration test before release.
