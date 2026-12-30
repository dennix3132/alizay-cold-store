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

All records are stored in PostgreSQL. Several copies of the server can safely run at once, so the app can be hosted on Vercel or on any Node host.

Set these environment variables:

- `DATABASE_URL`: PostgreSQL connection URL (on Vercel, use the provider's pooled connection URL)
- `SESSION_SECRET`: a long random secret; keep it stable, because changing it logs everyone out
- `SETUP_CODE`: a long random code that must be entered to create the first admin account; it has no effect once an account exists
- `NODE_ENV=production`: enables the Secure session cookie and makes the two secrets above mandatory (always on when running on Vercel)
- `PORT`: listening port (default `3000`; not needed on Vercel)

Never commit these values. Use a separate database for preview deployments so tests cannot change real shop records.

Do not run `npm run migrate-postgres` as part of a deployment. The app does not use the tables it fills.

### Railway

1. Create a Railway project.
2. Add a PostgreSQL database to the project.
3. Deploy this GitHub repository to the same project.
4. In the web-service variables, set:
   - `DATABASE_URL=${{Postgres.DATABASE_URL}}`
   - `SESSION_SECRET` to a long random secret
   - `SETUP_CODE` to a long random code, needed to create the first admin account
   - `NODE_ENV=production`
5. Deploy the web service.
