# Changelog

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
