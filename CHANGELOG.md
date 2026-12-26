# Changelog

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
