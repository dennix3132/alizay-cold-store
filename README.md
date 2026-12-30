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
- `DATABASE_URL`: PostgreSQL connection URL
- `SESSION_SECRET`: a long random secret; keep it stable across restarts
- `NODE_ENV=production`: enables the Secure session cookie

The server stores all records in PostgreSQL and serves the website.

### Railway

1. Create a Railway project.
2. Add a PostgreSQL database to the project.
3. Deploy this GitHub repository to the same project.
4. In the web-service variables, set:
   - `DATABASE_URL=${{Postgres.DATABASE_URL}}`
   - `SESSION_SECRET` to a long random secret
   - `NODE_ENV=production`
5. Deploy the web service.
