# Kassentra IDC — Android app

The phone app of Kassentra IDC: access requests and approvals, timers, «Stop all», SSH terminal, files, network scan and the log of what the AI did.

- `android/` — the app (Kotlin, Jetpack Compose). Build: `cd android && ./gradlew :app:assembleRelease`.
- `repair/` — the repair helper that runs on your own server.
- `reports-worker/` — the optional error-report server (Cloudflare Worker). Reports are sent only after the user's consent.
- `docs/` — Linux, Windows and privacy notes.

User guide: [docs/guide](../docs/guide/README.md).
