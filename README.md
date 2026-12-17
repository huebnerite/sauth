# sauth

Multi-User authentication backend written in Python with Flask and PostgreSQL. Developer accounts can create isolated apps, generate single-use registration tokens for their end-users, and view paginated audit logs.

## Structure

- `app.py`: Flask entry point, session settings, rate limiting, static file serving (`dist/`), and developer hub routes.
- `app_users.py`: `/api/app` blueprint for end-user registration and login.
- `db.py`: Shared `psycopg2` `ThreadedConnectionPool` (1-10 connections) and all SQL queries.
- `helper.py`: Session auth decorators (`isauthorized`, `isauthorized_user`), email regex validation, and audit log helpers.

## How it works

- Passwords and registration tokens are hashed with Argon2 (`argon2-cffi`). Developer logins check `check_needs_rehash` and update stored hashes automatically if needed.
- Registration tokens are generated with `secrets.token_hex(24)`, shown once on creation, and stored as an Argon2 hash alongside a 6-character prefix. Tokens expire after 30 days and are marked as used after a single registration.
- All SQL queries use parameterized `%s` placeholders with `psycopg2`.
- Session cookies use `HttpOnly`, `Secure`, `SameSite=Lax`, and a 1-hour lifetime.
- `Flask-Limiter` enforces a default limit of 1,000 requests/hour (in-memory), with tighter limits on `/api/register` (5/hr), `/api/login` (10/hr), and `/api/hub/app/token` (100/hr).
- End-user accounts lock for 10 minutes after 5 failed login attempts.
- Token creation, end-user signups, logins, and lockouts are recorded in `app_audit_log` with IP addresses and UTC timestamps.

## Requirements

- Python 3.10+
- PostgreSQL
- `flask`, `flask-limiter`, `psycopg2-binary`, `argon2-cffi`

## Running locally

Install dependencies:

```bash
pip install flask flask-limiter psycopg2-binary argon2-cffi
```

Set the database connection string:

```bash
export DATABASE_URL="postgresql://user:password@localhost:5432/sauth"
```

Make sure the database contains the required tables: `accounts`, `apps`, `app_tokens`, `app_users`, and `app_audit_log`.

Start the server:

```bash
python app.py
```

The server runs on `127.0.0.1:8080` and serves `index.html` and `dashboard.html` from `dist/`.

## API Endpoints

### Developer accounts

| Method | Route | Limit | JSON Body | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/api/register` | 5/hr | `email`, `username`, `password` | Creates a developer account (default limit: 2 apps). |
| `POST` | `/api/login` | 10/hr | `user`, `password` | Starts a developer session. |

### Hub (requires developer session)

| Method | Route | JSON Body | Notes |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/hub/app` | `app_name`, `backup` | Creates an app under the current account. |
| `GET` | `/api/hub/apps` | - | Lists all apps owned by the account. |
| `POST` | `/api/hub/app/details` | `app_id` | Returns details for one app. |
| `POST` | `/api/hub/users` | `app_id` | Returns the end-user count for an app. |
| `POST` | `/api/hub/app/users` | `app_id` | Lists end-users and plan info for an app. |
| `POST` | `/api/hub/app/token` | `app_id`, `plan_level` | Issues a single-use registration token (100/hr limit). |
| `POST` | `/api/hub/app/tokens` | `app_id` | Lists tokens (prefix, usage status, expiry) for an app. |
| `POST` | `/api/hub/app/audit_log` | `app_id`, `page_number` | Returns audit logs, 50 entries per page (newest first). |

### End-user auth (`/api/app`)

| Method | Route | JSON Body | Notes |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/app/register` | `email`, `username`, `password`, `token`, `app_id` | Registers an end-user with a valid one-time token. |
| `POST` | `/api/app/login` | `username`, `password`, `app_id` | Authenticates an end-user and sets `session["user_id"]`. |

## TODO

- Implement app backup and recovery codes (`backup` flag on `/api/hub/app`).
