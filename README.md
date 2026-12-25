# Alizay Cold Store

## Run locally

Requires Node.js 24 or newer and PostgreSQL.

```powershell
npm.cmd install
npm.cmd start
```

Set `DATABASE_URL` before starting the app:

```powershell
$env:DATABASE_URL = "postgresql://postgres:YOUR_PASSWORD@127.0.0.1:5432/coldstore_db"
npm.cmd start
```

Open `http://localhost:3000`.

On the first PostgreSQL startup, the app creates its tables and migrates existing data from `alizay.sqlite` when that file exists.

## Production

Set these environment variables before starting:

- `PORT`: listening port (default `3000`)
- `DATABASE_PATH`: location of the SQLite database file
- `SESSION_SECRET`: a long random secret; keep it stable across restarts
- `NODE_ENV=production`: enables the Secure session cookie

The server stores all records in SQLite and serves the website. Deploy it to a Node hosting service with persistent disk storage. Do not deploy to a host that deletes files on restart unless you mount persistent storage at `DATABASE_PATH`.
