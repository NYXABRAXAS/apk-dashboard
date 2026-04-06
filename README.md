# Sharing App Portal

This project is a lightweight internal portal for managing bank-wise app builds and creating public download links for specific shared files.

## What it does

- Create folders logically by bank
- Upload app files by environment: `DEV`, `UAT`, `PROD`
- Store uploaded files inside `uploads/<bank-code>/<environment>/`
- Generate a public share link for a single app file
- Allow the bank user to open only that link and download that file
- Enable or disable any generated share link
- Protect the admin dashboard with owner login
- Support forgot-password with one-time reset links

## Run locally

1. Open PowerShell in this folder
2. Start the app:

```powershell
py app.py
```

3. Open `http://127.0.0.1:8000/setup` for first-time owner creation
4. Later use `http://127.0.0.1:8000/login`

## Security notes

- Passwords are never stored in frontend code or page source
- Passwords are stored only as salted PBKDF2 hashes in SQLite
- Session cookie is `HttpOnly` and `SameSite=Strict`
- Basic security headers are enabled for VAPT-friendly behavior

## Data storage

By default the app stores data under `data/`.

- Database: `portal.db`
- Uploaded files: `uploads/`

If `DATA_ROOT` is set, the app stores both the database and uploaded files there instead. This is how Render persistent disk support is configured.

## Render deploy

This repo includes:

- `render.yaml`
- `.python-version`
- `requirements.txt`

### GitHub to Render steps

1. Push this project to a GitHub repository
2. In Render, choose `New +`
3. Select `Blueprint`
4. Connect your GitHub repo
5. Render will read `render.yaml` and create the web service
6. Keep the attached persistent disk enabled so uploads and the SQLite database are not lost

### Render environment variables

Set these in Render if you want email-based password reset:

- `SMTP_HOST`
- `SMTP_PORT`
- `SMTP_USERNAME`
- `SMTP_PASSWORD`
- `SMTP_SENDER`

If SMTP is not configured, the reset link is written to the Render logs.

## Important production note

This current Render setup uses SQLite plus a persistent disk. That is okay for a first production version with one admin owner. If later you want stronger scale and auditability, the next upgrade should be:

- PostgreSQL for database
- Object storage for APK files
- Admin audit logs
- Share-link expiry and revoke history
