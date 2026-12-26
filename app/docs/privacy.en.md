# Kassentra IDC — what data goes to the author

Short and honest: the app does not collect or send your files, commands, passwords or keys.

## What the app may send

Only if you allowed error reports or tapped “Send” yourself in the “Report a problem” form:

- error kind (crash, freeze, process kill, connection, files, terminal, AI access);
- exception class and cause class chain — never the exception message;
- stack frames as “class.method:line”;
- app version and build number, phone model, Android version and app language;
- description and optional reply contact — only from the “Report a problem” form;
- journal records — only when “Attach the journal” is checked in the form.

## What is never sent

Exception messages, terminal content, commands, file text and names, paths, addresses, machine names,
logins, passwords, keys, codes, tokens and clipboard content. The journal has no fields for them by
design. The form warns about passwords and keys and asks again when the description looks like a secret.

## Where and for how long

- Journal on the phone: up to 200 records, at most 256 KB, no older than 14 days. “View journal” and
  “Clear journal” are in Settings.
- On the reports server: reports and messages are kept for 90 days, then cron deletes them. The IP address
  is not stored: only an HMAC with a daily salt for the 20 reports/day counter, and that row is deleted
  within a day.
- The author key on the phone is kept in Android Keystore (the same way as other app secrets). The server
  stores only a SHA-256 hash of the key.

## Your choice

- Consent is asked once after the splash; refusal means no automatic reports are sent and the app makes
  no requests to the reports server. The journal stays on the phone.
- You can change the decision in Settings: “Error reports”.
- “Report a problem” works even after refusal: you send the report yourself. Without a network it is
  saved on the phone and sent on the next launch. If no reports server address is set (it is empty by
  default), the app offers to share the text through the Android share menu.
- The author's access can be revoked by rotating the key on the server or deleting the Worker/D1.
