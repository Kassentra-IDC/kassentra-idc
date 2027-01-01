# How an access is signed

For people who want to check the protection or write their own client. The code: `crates/idc-device/src/owner.rs`, `transport.rs` and, in the app, `Permit.kt`.

**The key.** ECDSA P-256 with SHA-256, made in the Android Keystore, never exported. The key id is the first 16 hex characters of the SHA-256 of the public key (DER SubjectPublicKeyInfo).

**What is signed.** UTF-8 text, lines joined with a line feed, none at the end:

```
kassentra-idc-permit-v1
<server origin, lower case, no slash at the end>
<device id>
<epoch: the first end of the access in ms; it stays the same while the access is open>
<until: the end this permit allows, ms>
<scope: terminal-session | terminal-session-android | phone-session | workspace-read>
<phone_until: ms, or 0>
<limits: four digits: read only, change only the workspace, home folder, screen in read only>
<issued: ms>
```

**What the computer checks.**
- The signature belongs to a pinned key, and origin, device and epoch are its own.
- `issued` is newer than every permit it has accepted from this server, or it is the very same permit. The highest value is kept in `permit-high.json` and survives a restart.
- `issued` is at most five minutes ahead of its clock.
- The epoch was never closed on this computer.
- The end is the earlier one of the server and the permit. A server can only make limits stricter.
- A permit for more than 12 hours and 10 minutes is read only.
- Every operation must fit the signed scope.

**Not signed:** forbidden kinds of commands, allowed folders, questions before risky actions. The server checks them.

**Not covered:** a server under foreign control can withhold the news that an access was closed. The access then ends at `until`.
