# Virtual Exchange Gift Draw

A small, mobile-friendly Secret Santa app with a SQLite database and private recipient reveal.

## Requirements
- Node.js 20+
- npm

## Run locally
```bash
npm install
SESSION_SECRET="use-a-long-random-secret" npm start
```
Open http://localhost:3000.

The SQLite database (`exchange-gift.sqlite`) is created automatically in the project folder.

## How to use
1. An organizer creates an event and sets an admin password.
2. Share the generated 8-character event code with participants.
3. Each participant joins using their name and a private 4–8 digit PIN.
4. The organizer starts the draw after at least two people have joined.
5. Each participant signs in with the event code, name and PIN to see only their assigned recipient.

## Deploying online
Deploy this Node app to a host that supports persistent disk storage (for example, a VPS or a platform with persistent volumes). Set:
- `NODE_ENV=production`
- `SESSION_SECRET` to a long random secret
- `DB_FILE` to a path on persistent storage, e.g. `/var/data/exchange-gift.sqlite`
- `PORT` if required by your host

Use HTTPS in production. Do not use ephemeral serverless storage for the SQLite database. For multiple server instances, configure a shared session store and shared database; the default in-memory session store is intended for a single-instance starter deployment only.

## Privacy and limitations
- PINs and organizer passwords are stored as bcrypt hashes.
- Participants can only retrieve their own recipient through their authenticated session.
- The organizer can see the participant list and whether assignments exist, but not the pairings.
- A draw is one-time and transactionally saved.
- The app does not currently support exclusions (such as couples not drawing each other), email notifications, password resets, or editing/removing participants after registration.
- For a real event, use unique names within the event and have participants keep their PIN private.
