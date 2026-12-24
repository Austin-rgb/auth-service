# Semi-Live Platform API Reference

Dec 6, 2026 · @Austin

## Overview

This is one HTTP service that bundles four modules (auth, notifications, Semi-Live, files) behind a single port, with every route under `/api`. It is built on Axum and the Ferrumec module system, and stores data in PostgreSQL.

**Base URL:** `http://<HOST>:<PORT>/api`, where `HOST` defaults to `0.0.0.0` and `PORT` to `8080`. If the `FRONTEND` environment variable is set, any non-`/api` path serves that static directory and falls back to its `index.html`.

| Mount point | Module | What it does |
| --- | --- | --- |
| `/api/auth` | Auth (`authnz`) | Registration, login, sessions, JWTs, passwordless and passkey sign-in |
| `/api/notifications` | Notifications | Per-user delivery preferences and WebSocket push |
| `/api/semilive` | Semi-Live | Classes, timed lesson playback, comments, lessons |
| `/api/files` | Files (`s3-upload`) | Streaming file upload, download and delete with per-user quotas |
| `/api/health` | Platform | Health endpoint added by the infrastructure layer |

### Conventions

- **Format:** JSON request and response bodies (`Content-Type: application/json`). IDs are UUIDs unless stated.
- **Path syntax:** `{id}` marks a path parameter.
- **Timestamps:** RFC 3339 in UTC, for example `2026-12-02T08:06:00Z`.
- **Authorization layer:** every request also passes through a permissions middleware configured by `permissions.json` in the working directory. The service panics at startup if that file is missing. Its rules were not provided, so a route listed here as public can still be refused by it.

### Response shapes

Three error and success shapes are in use, depending on the module and route. Check the route before parsing.

| Shape | Used by | Example |
| --- | --- | --- |
| Envelope | Most `/auth/auth/*` and `/auth/me/*` routes | `{"success": true, "message": "…", "data": {…}}` |
| Error object | Viewset resources and passkey routes | `{"error": "resource not found"}` |
| Bare status or text | Login, passwordless and several others | `200 OK` with only a `Set-Cookie` header, or a plain-text message |

## Authentication and sessions

Browser clients authenticate with a `session` cookie issued by any login route. Service-to-service callers can instead exchange that session for a JWT pair at `POST /api/auth/me/jwt`.

### Session cookie

Every successful login (password, passwordless, passkey) sets this cookie:

| Attribute | Value |
| --- | --- |
| Name | `session` |
| Value | Session UUID |
| Flags | `HttpOnly; Secure; SameSite=Strict; Path=/` |
| Max-Age | 30 days |

`Secure` means browsers only send it over HTTPS (localhost excepted). Each session also carries `expires_at` and `idle_until` timestamps, and a session past either one is rejected.

Protected routes return these responses when the cookie is bad:

| Status | Body | Cause |
| --- | --- | --- |
| `401` | `no session` | Cookie missing, not a UUID, or session not found or expired |
| `500` | `server failed to authenticate` | Session store unavailable |
| `500` | `Configuration Error` | A handler needing identity was mounted without the session middleware (server misconfiguration) |

### JWT

A JWT pair is issued by `POST /api/auth/me/jwt` (session required). The access token is an HS256-signed identity token. The refresh token is 32 random bytes encoded as 43 base64url characters, valid for 30 days, and only its SHA-256 hash is stored. Refreshing rotates the token: the old one is deleted in the same transaction that issues the new pair.

### Rate limiting and timing

- `/auth/auth/*` routes are padded to a minimum of **200 ms** per response, which hides timing differences between "user exists" and "user not found".
- `/auth/passwordless/*` routes allow **2 requests per 60 seconds per client IP**. Set `PROXIES` (comma-separated CIDR list) so the real client IP is read from forwarded headers behind a trusted proxy.

### Notes on route protection

- Routes under `/auth/me/*` require a session.
- `/auth/passkey/register*` routes require a session. `/auth/passkey/login/*` routes are public.
- The routes in the Semi-Live module have their own protection rules, described in that section.

## Auth module (`/api/auth`)

The module is mounted at `/api/auth` and nests its routers again, so password routes read `/api/auth/auth/...`. Paths below are relative to `/api/auth`.

### Account and password flows (`/auth`, public)

| Method and path | Body | Success | Errors |
| --- | --- | --- | --- |
| `POST /auth/register` | `username` (3–30 chars), `email`, `password` (min 8) | `201`, envelope with the new user and the message to check email | `400` validation (plain text), `409` username taken |
| `POST /auth/confirm_email` | `token` | `200` envelope | `401` invalid or expired token |
| `POST /auth/resend_confirmation` | `email` | Always `200` envelope, whether or not the address exists | none |
| `POST /auth/login/email` | `identifier` (email), `password` | `200`, empty body, sets `session` cookie | `400` missing credentials, `401` invalid credentials |
| `POST /auth/login/username` | `identifier` (username), `password` | `200`, empty body, sets `session` cookie | `400`, `401` |
| `POST /auth/request_password_reset` | `email` | Always `200` envelope | none |
| `POST /auth/confirm_password_reset` | `token`, `new_password` | `200`, empty body. Revokes every session and refresh token for the user. | `400`, `401` invalid token |

Example login:

```bash
curl -i -X POST http://localhost:8080/api/auth/auth/login/username \
  -H 'Content-Type: application/json' \
  -d '{"identifier":"austin","password":"correct horse battery"}'
# HTTP/1.1 200 OK
# set-cookie: session=3f2a…; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=2592000
```

Errors on these routes use the envelope: `{"success": false, "message": "Invalid credentials", "data": null}`. Database, hashing and cache failures return `500` with no body.

### Current user (`/me`, session required)

| Method and path | Body | Success | Errors |
| --- | --- | --- | --- |
| `GET /me/account` | none | `200` envelope, `data` is the user: `id`, `username`, `email`, `created_at`, `updated_at`, `email_confirmed` | `401`, `500` |
| `POST /me/logout` | none | `200` envelope. Clears the `session` cookie. | `401` |
| `POST /me/jwt` | none | `200` envelope, `data`: `access_token`, `refresh_token`, `expires_in` (seconds) | `401`, `500` |
| `POST /me/change_password` | `current_password`, `new_password` | `200` envelope. Revokes all other sessions and refresh tokens, then sets a fresh cookie for the caller. | `400`, `401` |
| `GET /me/sessions` | none | `200`, a **flat JSON array** of the caller's sessions (not paginated) | `401` |
| `DELETE /me/delete_session/{id}` | none | `200` | `403` not your session, `404` unknown id |

A session object has `id`, `created_at`, `sub`, `username`, `email`, `expires_at`, `idle_until`, `ip_address` and `deleted_at`.

### JWT (`/jwt`, public)

These take the refresh token in the body, so no cookie is needed.

| Method and path | Body | Success |
| --- | --- | --- |
| `POST /jwt/refresh` | `refresh_token` | `200` envelope with a new `access_token`, `refresh_token`, `expires_in`. The old refresh token stops working. |
| `POST /jwt/logout` | `refresh_token` | `200` envelope. Idempotent: an unknown token is not an error. |

Any failure on `/jwt/refresh`, including an invalid or expired token, returns a bare `500` rather than a `401`.

### Passwordless sign-in (`/passwordless`, public)

A challenge emails the user a 6-digit code, a magic link and a nonce. Each is single-use and lasts **120 seconds**. Completing either route also marks the email confirmed and sets the `session` cookie.

| Method and path | Input | Success | Errors |
| --- | --- | --- | --- |
| `POST /passwordless/challenge/email` | `{"email": "…"}` | `201`, no body | `404` user not found. Calls beyond 2 per minute per IP are refused by the rate limiter. |
| `GET /passwordless/challenge/username/{username}` | path | `201`, no body | `404` |
| `POST /passwordless/confirm_token` | `{"token": 123456, "nonce": "…"}` | `200`, sets cookie | `400` `Invalid or expired token` |
| `GET /passwordless/confirm_link/{link}` | path | `200`, sets cookie | `400` |

Unlike password reset and resend-confirmation, the challenge routes do return `404` for unknown users, so they reveal whether an account exists.

### Passkeys (`/passkey`, only when built with the `passkey` feature)

WebAuthn needs `WEBAUTHN_RP_ID` and `WEBAUTHN_RP_ORIGIN` set. In-flight ceremony state lives for 300 seconds. Errors here use `{"error": "…"}`.

| Method and path | Input | Success |
| --- | --- | --- |
| `POST /passkey/register/start` | none | WebAuthn creation options (JSON) for the signed-in user |
| `POST /passkey/register/finish?label=` | Browser credential response; optional `label` names the device | `{"status": "success", "message": "Passkey registered"}` |
| `GET /passkey/register` | none | Array of `{id, label, created_at, last_used_at}` |
| `DELETE /passkey/register/{id}` | none | `{"status": "success"}`, or `404` `Passkey not found` |
| `POST /passkey/login/start` | `{"username": "…"}` | WebAuthn request options. `400` if the user has no passkeys. |
| `POST /passkey/login/finish?username=` | Browser assertion response | `200`, sets `session` cookie |

### Lookup

`GET /user_id/username/{username}` returns `200` with the user's UUID as plain text, or `404`. It is not session-protected inside this module.

### Admin viewsets (`/me/admin`, session required)

`/me/admin/users` and `/me/admin/sessions` are generic resource endpoints (see the viewset section for list, filter and error behaviour). This module adds only the rules below, and it does not check for an admin role itself, so restrict them in `permissions.json`.

| Resource | Searchable / sortable / filterable | Rules |
| --- | --- | --- |
| `/me/admin/users` | search `username`; sort `username`, `email`, `created_at`; filter `username`, `email` | `POST` always fails with `422` (use registration). `PATCH` accepts `username` and `email_confirmed` only. `password_hash` is never returned. |
| `/me/admin/sessions` | sort `created_at`; filter `sub` | `POST` always fails with `422` (use login). `PATCH` accepts `idle_until` only. `DELETE` is a soft delete. |

## Notifications module (`/api/notifications`)

The module turns events from the event bus into three kinds of notification: stored in-app items, live WebSocket pushes, and emails. Every route below requires a valid `session` cookie, and a missing one returns `401 no session`.

### How an event reaches a user

An event carries an `audience` list in its metadata. Each entry is either a user UUID or a **tag**, and tags resolve to a user through the `/tags` resource. For each resolved user:

| Channel | Condition | Result |
| --- | --- | --- |
| In-app | Always | Stored once per user; read with `GET /in-app` |
| Push | User has a WebSocket open | Forwarded immediately. Offline users miss it. |
| Email | Subject is in `EMAIL_SUBJECTS` and the user confirmed an address for that subject | Email sent to the confirmed address |

In the current code the in-app and push channels subscribe to every subject (`>`), so `PUSH_SUBJECTS` and `IN_APP_SUBJECTS` are validated at startup but do not filter delivery.

### In-app notifications

`GET /in-app` returns the caller's stored notifications. The `user_id` filter is forced to the caller, and other query parameters are ignored because only `user_id` is filterable.

```json
{
  "items": [
    {
      "id": "6f1c…",
      "user_id": "9a3e…",
      "subject": "semilive.comment.create",
      "payload": { "metadata": { "audience": ["…"] }, "data": { } },
      "created_at": "2026-12-02T08:06:00Z"
    }
  ],
  "count": 1
}
```

Use `page` and `page_size` (default 25, max 200) to page through results. `count` is the total number of matches.

### Push over WebSocket

`GET /ws` (also `/ws/`) upgrades to a WebSocket, authenticated by the session cookie sent with the upgrade request.

- **Server to client:** a text frame `{"id": "<uuid>", "source": "push", "payload": "<event JSON as a string>"}`. Parse `payload` a second time to read the event.
- **Client to server:** `{"type": "private", "to": "<user UUID>", "content": "…"}` relays a message to another connected user, who receives `{"from": "<sender UUID>", "content": "…"}`. Other message types are ignored.
- **Heartbeat:** the server pings every 5 seconds and closes the socket if nothing comes back within 10 seconds. Browsers answer pings automatically.
- **One socket per user:** opening a new connection closes the previous one.

### Email preferences (`/email/preferences`)

A user registers an address for one or more event subjects, then proves they own it with a 6-digit code sent to that address.

| Method and path | Input | Success | Errors |
| --- | --- | --- | --- |
| `POST /email/preferences/set` | `{"preferences": [{"subject": "…", "address": "…"}]}`. Each field is 1–64 chars. All entries must share one address. | `200` `{"nonce": "…"}`. The code is emailed. | `400` empty list. `403` with a text reason: invalid data, mixed addresses, or `Subject not allowed: <subject>`. |
| `POST /email/preferences/confirm` | `{"nonce": "…", "token": 123456}` | `200`, no body. Saves every pending row. | `500` with a text reason: `no pending entry`, `Token not found or expired`, or `invalid token: …`. |
| `GET /email/preferences/get?subject=<subject>` | query | `200` with the address as a JSON string | `404` none saved |

The pending request lives for 30 minutes and is deleted after a successful confirm. Saving again for the same subject replaces the old address. A confirmed address emits a `contact.channel.confirmed` event. If the email provider fails, `set` still returns `200` and the failure is only logged.

### Tags (`/tags`)

A tag maps a name to a user so events can address people by tag. It is a standard viewset resource (see the viewset section).

| Field | Type | Notes |
| --- | --- | --- |
| `id` | UUID | Server-generated |
| `tag` | string | Set on create, not changeable |
| `user_id` | UUID | Required on create. `PATCH` can change it. |

The module does not limit tags to their owner, so any signed-in user can create and edit tags for any `user_id` unless `permissions.json` forbids it.

## Semi-Live module (`/api/semilive`)

Semi-Live plays a recorded lesson as if it were live. A **lesson** holds a timeline of timed prompts. A **class** (stored as a `klass`) is one run of a lesson. When a class starts, the server posts each prompt as a comment at its scheduled time and tracks which students reply.

### Data shapes

| Resource | Fields |
| --- | --- |
| Lesson | `id`, `timeline`, `duration` (seconds, 0 or more), `author` (UUID), `media_info`, `deleted_at` (`null` while the lesson is live) |
| `media_info` | `video` (URL), `thumbnail` (URL), `provider` (string naming the video host). All three are required strings. |
| Class | `id`, `lesson` (UUID), `position` (seconds into the lesson; `0` before it starts) |
| Comment | `id`, `klass`, `lesson`, `author`, `message` (not blank), `reply_to` (UUID or `null`) |

`timeline` is an array of beats, and each beat is `[seconds_from_start, prompt_text, reply_window_seconds]`:

```json
{
  "timeline": [
    [0, "Welcome. Say hi in the chat.", 30],
    [120, "Pause the video: what did you get for step 2?", 60]
  ],
  "duration": 600,
  "media_info": {
    "video": "https://cdn.example.com/lesson-1.mp4",
    "thumbnail": "https://cdn.example.com/lesson-1.jpg",
    "provider": "cdn"
  }
}
```

### Actions (session required)

| Method and path | Body | Success | Errors |
| --- | --- | --- | --- |
| `POST /classes/{id}/start` | none | `200` class snapshot (below). Safe to call again while the class runs: you get the current snapshot and no second run starts. | `500` for any failure, including an unknown class id or a lesson that was deleted |
| `GET /classes/{id}` | none | `200` snapshot of a class that is running right now | `404` with the plain text `class not running`. This also covers classes that exist but are stopped or finished. |
| `POST /classes/{id}/comments` | `{"message": "…", "reply_to": "<comment UUID>" }` (`reply_to` optional) | `200` the created comment. `author` is the signed-in user. The class does not have to be running: a comment on a stopped class is saved, but it counts for no beat and its event has an empty audience. | `404` unknown class. `500` for a blank `message` or a `reply_to` that is not an existing comment. |

Class snapshot returned by `start` and `GET /classes/{id}`:

```json
{
  "klass":   { "id": "…", "lesson": "…", "position": 0 },
  "lesson":  { "id": "…", "timeline": [[0, "Welcome…", 30]], "duration": 600, "author": "…", "media_info": { "video": "…", "thumbnail": "…", "provider": "…" }, "deleted_at": null },
  "position": 0,
  "members": { "present_now": ["<user UUID>"], "present_previously": [] }
}
```

`GET /classes/{id}` is how a client polls progress. `position` is the live value, while `klass.position` is the value as it was when the class started. `present_now` and `present_previously` are unordered arrays.

### How playback works

1. Each class has a lesson clock. It runs only while the server waits for the next beat, and it pauses while a beat is posted and replies are collected.
2. For each beat, the server waits until the clock reaches the beat's timestamp, saves `position`, then posts the prompt as a comment authored by the lesson's author.
3. Students answer by posting a comment with `reply_to` set to the prompt's id. Each replier is added to `present_now`. Only a reply to the prompt that is open right now counts. Other comments, and replies that arrive after the beat closes, are saved but ignored by the roll call.
4. The beat closes when every student who was present at the previous beat has replied, or after `reply_window_seconds + 1000` seconds. Then `present_now` becomes `present_previously`. When nobody is expected (the first beat, or a beat after one that got no replies), the first reply from anyone closes the beat, and with no reply at all it runs the full wait. The extra 1000 seconds is a fixed value the server adds to every reply window, so an unanswered beat blocks for about 17 minutes beyond its window.
5. After the last beat, the final `position` is saved. It equals the **last beat's timestamp**, not the lesson's `duration`.

Beats run in array order and this module does not sort or validate them. When a beat's turn comes and its timestamp is earlier than the lesson clock, it is skipped, so keep `timeline` in ascending timestamp order. If the server cannot save a prompt comment, the run ends, the class drops out of the running set (`GET /classes/{id}` returns `404`) and `start` resumes it from the saved beat.

Playback runs in server memory. Restarting the service stops running classes. Calling `start` again resumes from the saved `position` and replays the beat that was interrupted. Because a finished class is saved at its last beat's timestamp, calling `start` on a finished class replays that last beat.

### Own lessons (`/my_lessons`, session required)

A full CRUD resource scoped to the caller. `author` is always set to the signed-in user, and a row owned by someone else returns `404`, not `403`.

| Method and path | Notes |
| --- | --- |
| `GET /my_lessons` | Paginated list of the caller's live lessons |
| `POST /my_lessons` | Body: `timeline`, `duration`, `media_info`. Returns `201` with the lesson. |
| `GET /my_lessons/{id}` | `404` if missing, deleted or not yours |
| `PUT` or `PATCH /my_lessons/{id}` | Partial update. Send any of `timeline`, `duration`, `media_info`; omitted fields keep their value. `author` cannot be changed. |
| `DELETE /my_lessons/{id}` | `204`. A soft delete: the lesson disappears from every lessons endpoint, but the row is kept because classes still point to it. |

A class whose lesson was deleted can no longer be started.

### Read resources (`/klasses`, `/comments`, `/lessons`)

`GET /<resource>` lists with pagination and `GET /<resource>/{id}` returns one item, in the format described in the viewset section. Deleted lessons are never listed. `/lessons` also accepts the filters `id` and `author`, for example `GET /lessons?author=<user UUID>`. `/klasses` and `/comments` declare no filter, search or sort fields, so those query parameters have no effect there.

These three resources are **read-only**. Only the two `GET` routes exist, and `POST`, `PUT`, `PATCH` and `DELETE` return a bare `405 Method Not Allowed` from the web framework, not the `{"error": …}` object. They are mounted outside the session middleware, so they answer without a `session` cookie unless `permissions.json` blocks them.

Rows are created only through these routes:

| Row | How it is created |
| --- | --- |
| Comment | `POST /classes/{id}/comments` |
| Lesson | `POST /my_lessons` |
| Class | **No route.** The code can create a class from `{"lesson": "<uuid>"}`, but nothing exposes it over HTTP. |

Because `POST /classes/{id}/start` needs an existing class id and `POST /klasses` returns `405`, a client cannot currently create a class. Only classes that already exist in the database can be started.

### Events

Each comment publishes `semilive.comment.create`. Its audience is every user who has commented in that class so far, including the comment just posted, so the commenter is always in it, and the lesson's author is in it once the first prompt is posted. It is empty when the class is not currently running. The notifications module turns these events into in-app, push and email notifications.

## Files module (`/api/files`)

The files module stores uploads in S3-compatible storage (AWS S3 or MinIO) and keeps a metadata row per file in PostgreSQL. Every route requires a `session` cookie, and a file is visible only to its owner. Someone else's file returns `404`, the same as a missing one. Routes are under `/api/files/v1`.

| Method and path | Purpose | Success |
| --- | --- | --- |
| `PUT /v1/files?filename=<name>` | Upload. The request body is the raw file bytes, not multipart. | `201` file object |
| `GET /v1/files` | List your files | `200` page object |
| `GET /v1/files/{id}` | Metadata for one file | `200` file object |
| `GET /v1/files/{id}/download` | Stream the file | `200` file bytes |
| `DELETE /v1/files/{id}` | Delete the file and its stored object | `204`, no body |

The file object never exposes the owner or the storage key:

```json
{
  "id": "6f1c2d9e-…",
  "filename": "report.pdf",
  "content_type": "application/pdf",
  "size_bytes": 48213,
  "created_at": "2026-12-02T08:06:00Z"
}
```

### Upload

```bash
curl -X PUT 'http://localhost:8080/api/files/v1/files?filename=report.pdf' \
  -H 'Content-Type: application/pdf' \
  --cookie 'session=<session-id>' \
  --data-binary @report.pdf
```

- `filename` is optional and defaults to `upload.bin`. Any directory part is stripped, control characters are removed and the name is cut to 180 characters. It is a display name only.
- The `Content-Type` header is stored and returned on download. If it is missing, empty or longer than 255 characters, `application/octet-stream` is used.
- Send `Content-Length` when you can. The server refuses an upload that cannot fit before reading the body.
- The body streams to storage in parts, so large files do not sit in server memory.

| Status | Message | Cause |
| --- | --- | --- |
| `400` | `invalid Content-Length` or `failed to read upload body` | Bad header, or the client's body stream failed |
| `408` | `timed out waiting for upload data` or `upload took too long` | No data for 30 s, or the upload ran past 600 s |
| `413` | `upload exceeds configured size limit` | Larger than 100 MiB |
| `413` | `upload would exceed your storage quota` | Would take the user past 5 GiB stored |
| `429` | `too many concurrent uploads` | More than 2 uploads at once for this user. `Retry-After: 5`. |
| `429` | `upload quota exceeded` | More than 1 GiB uploaded in the current hour. `Retry-After` gives the seconds left. |
| `502` | `storage upload failed` | The storage backend failed. Partial uploads are cleaned up. |
| `503` | `server is at capacity, try again shortly` | More than 8 uploads running service-wide. `Retry-After: 5`. |

The defaults above are configurable (see below).

### List

`GET /v1/files` returns only the caller's files as a page object (`items`, `page`, `page_size`, `total`, `total_pages`).

| Parameter | Behaviour |
| --- | --- |
| `page` | Default `1` |
| `page_size` | Default `25`, clamped to 1–200 |
| `sort` | `created_at`, `filename` or `size_bytes`; prefix `-` for descending, comma-separate several |
| `content_type` | Exact match, e.g. `content_type=application/pdf` |

Other parameters are ignored.

### Download

`GET /v1/files/{id}/download` responds with the raw bytes and these headers: `Content-Type` as stored, `Content-Length` of the exact size, `Content-Disposition: attachment; filename*=UTF-8''<percent-encoded name>` and `X-Content-Type-Options: nosniff`.

| Status | Message | Cause |
| --- | --- | --- |
| `404` | `resource not found` or `file not found` | Unknown id, not yours, or the stored object is missing |
| `429` | `download quota exceeded` | More than 5 GiB downloaded in the current hour. `Retry-After` gives the seconds left. |
| `502` | `storage download failed` | The storage backend failed |
| `503` | `server is at capacity, try again shortly` | More than 32 downloads running service-wide |

If the quota runs out mid-download, or storage stalls for 30 s, the connection is cut. Compare the bytes received with `Content-Length` to detect a truncated file.

### Delete

`DELETE /v1/files/{id}` removes the stored object first and then the metadata row. If it fails after the object is gone, retry the same request. Failures return `502 storage delete failed` or a `500`.

### Errors

All errors are `{"error": "<message>"}`. An invalid `{id}` that is not a UUID is rejected by the web framework with a plain-text `400`-class response.

### Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `S3_BUCKET` | required | Bucket name |
| `S3_ENDPOINT` | AWS | e.g. `http://127.0.0.1:9000` for MinIO (uses path-style addressing) |
| `S3_CREATE_BUCKET` | off | `1` creates the bucket at startup if missing |
| `AWS_REGION`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | `us-east-1` | Storage credentials |
| `S3_CONNECT_TIMEOUT_SECS`, `S3_OP_TIMEOUT_SECS` | `5`, `120` | Storage timeouts |
| `MAX_UPLOAD_BYTES` | 100 MiB | Largest accepted file |
| `PART_SIZE_BYTES` | 8 MiB | Multipart part size, minimum 5 MiB. This is also the memory used per upload. |
| `MAX_CONCURRENT_UPLOADS`, `MAX_CONCURRENT_DOWNLOADS` | `8`, `32` | Service-wide caps |
| `MAX_UPLOADS_PER_USER` | `2` | Concurrent uploads per user |
| `UPLOAD_IDLE_TIMEOUT_SECS`, `UPLOAD_TOTAL_TIMEOUT_SECS`, `DOWNLOAD_IDLE_TIMEOUT_SECS` | `30`, `600`, `30` | Stall and duration limits |
| `USER_STORAGE_QUOTA_BYTES` | 5 GiB | Total stored per user (kept in the database) |
| `USER_UPLOAD_QUOTA_BYTES`, `USER_DOWNLOAD_QUOTA_BYTES` | 1 GiB, 5 GiB | Bytes per user per window |
| `QUOTA_WINDOW_SECS` | `3600` | Length of the upload and download quota window |
| `SESSION_COOKIE` | `session` | Cookie that holds the session id |

The per-window upload and download quotas and the concurrency counters live in memory. They reset on restart and are not shared between instances. The service creates its `uploaded_files` table at startup.

It publishes `files.uploaded` (`id`, `owner_id`, `filename`, `content_type`, `size_bytes`) and `files.deleted` (`id`, `owner_id`) events, and exports the counters `files.uploads`, `files.upload.bytes` and `files.downloads`.

## Generic resource endpoints (viewsets)

Many resources (`/me/admin/users`, `/me/admin/sessions`, `/notifications/tags`, `/semilive/*`) come from one shared CRUD toolkit, so they all list, page, filter and fail the same way. In the table below, `<base>` stands for a resource's mount path.

| Method and path | Purpose | Success |
| --- | --- | --- |
| `GET <base>` | List with paging, search, sort and filters | `200` page object |
| `POST <base>` | Create | `201` the created item |
| `GET <base>/{id}` | Retrieve one | `200` the item |
| `PUT` or `PATCH <base>/{id}` | Partial update: only the fields you send change | `200` the updated item |
| `DELETE <base>/{id}` | Delete (a soft delete where the resource defines one) | `204`, no body |

Some resources expose only part of this set. The module sections above say which.

### List query parameters

| Parameter | Behaviour |
| --- | --- |
| `page` | 1-based page number. Default `1`. |
| `page_size` | Items per page. Default `25`, clamped to 1–200. |
| `sort` | Comma-separated fields, `-` prefix for descending, e.g. `sort=-created_at,username`. Fields the resource does not mark sortable are ignored. |
| `search` | Case-insensitive substring match across the resource's searchable fields. Ignored if it has none. |
| `<field>=<value>` | Exact match on a filterable field, compared as text. Unknown fields are silently ignored. |

Response:

```json
{
  "items": [ { "id": "…" } ],
  "page": 1,
  "page_size": 25,
  "total": 1,
  "total_pages": 1
}
```

`total_pages` is at least `1`, even when there are no items. Lists and single items may be served from a cache.

### Errors

Errors from these resources are always `{"error": "<message>"}`.

| Status | Message | Cause |
| --- | --- | --- |
| `401` | `unauthorized` | Not signed in |
| `403` | `permission denied` | Not allowed |
| `404` | `resource not found` | Unknown id, or a row you do not own on owner-scoped resources |
| `409` | `conflict: …` | Conflicting write |
| `422` | `validation failed: …` | Malformed id (`invalid id: abc`), a value that does not fit the field type, or a blocked operation such as creating users directly |
| `500` | `internal server error` | Database or internal failure. Details are logged, never returned. |

A request body that is not valid JSON, or has the wrong `Content-Type`, is rejected by the web framework before reaching the resource, and its response is plain text rather than the `error` object. A method the resource does not offer, such as `POST /semilive/klasses`, gets a bare `405` the same way.

## Events, configuration and operations

### Events

| Subject | Published by | Meaning |
| --- | --- | --- |
| `semilive.comment.create` | Semi-Live | A comment was posted in a class. The audience is the class's commenters. |
| `contact.channel.confirmed` | Notifications | A user confirmed an email address: `{user, channel, address}` |
| files.uploaded | Files | An upload finished: id, owner\_id, filename, content\_type, size\_bytes |
| files.deleted | Files | A file was deleted: id, owner\_id |

Events are JSON of the form `{"metadata": {"audience": […]}, …}`. Audience entries are user UUIDs or tags.

### Environment variables

Variables load from the process environment and from a `.env` file.

| Variable | Used by | Meaning |
| --- | --- | --- |
| `HOST`, `PORT` | Platform | Bind address. Default `0.0.0.0:8080`. |
| `FRONTEND` | Platform | Directory of static files to serve outside `/api` |
| `RUST_LOG` | Platform | Log filter. Default `info`. |
| `OTEL_LOGS_ENDPOINT` | Platform | OTLP/HTTP logs. Default `http://127.0.0.1:9428/insert/opentelemetry/v1/logs` |
| `OTEL_METRICS_ENDPOINT` | Platform | OTLP/HTTP metrics. Default `http://127.0.0.1:8428/opentelemetry/v1/metrics` |
| `signer.secret`, `signer.aud` | Auth | HS256 signing secret and audience. Required, and the names contain a dot. |
| `AUD` | Auth | Comma-separated audiences written into issued JWTs. Required. |
| `EMAIL_PROVIDER` | Auth, Notifications | `gmail`, `brevo`, `resend` or `console` (prints emails to stdout). Required. |
| `EMAIL_FROM_ADDRESS`, `EMAIL_FROM_NAME` | Auth, Notifications | Sender. Address is required except for `console` (and `gmail`, which falls back to `GMAIL_USER` in Auth). |
| `BREVO_API_KEY`, `RESEND_API_KEY`, `GMAIL_USER`, `GMAIL_APP_PASSWORD` | Auth, Notifications | Credentials for the chosen provider |
| `CONFIRM_EMAIL_URL_BASE` | Auth | Base of the confirmation link. Default `http://localhost:8080/confirm-email`. |
| `WEBAUTHN_RP_ID`, `WEBAUTHN_RP_ORIGIN`, `WEBAUTHN_RP_NAME` | Auth (passkey) | Relying-party settings. The first two are required with the `passkey` feature. |
| `PROXIES` | Auth | Comma-separated CIDRs of trusted reverse proxies |
| `EMAIL_SUBJECTS` | Notifications | Comma-separated subjects users may attach an email to. Required. |
| `PUSH_SUBJECTS` | Notifications | Required at startup. See the note under the notifications section. |
| `IN_APP_SUBJECTS` | Notifications | Optional. Defaults to `PUSH_SUBJECTS`. |
| `CACHE_TTL_SECS` | Notifications | Address cache lifetime. Default `3600`. |
| `SESSION_TTL_SECS`, `SESSION_COOKIE` | Notifications | Defaults `86400` and `session` |

The database, cache and event-bus connection settings come from the Ferrumec infrastructure layer (`LocalInfra`), whose source was not provided.

### Observability

- Logs and metrics are exported over OTLP to VictoriaLogs and VictoriaMetrics under the service name `mains`.
- Every request is counted and timed by method, matched route and status code.
- `GET /api/health` is added by the infrastructure layer. Its response format was not in the provided source.

### Behaviours to check before relying on this reference

These came up while reading the source. Several affect security, so treat them as a review list.

| Area | Observation |
| --- | --- |
| Semi-Live | `/klasses`, `/comments` and `/lessons` are read-only but sit outside the session middleware, so anyone can list every class, comment and lesson without signing in unless `permissions.json` blocks it. |
| Semi-Live | No route creates a class. `POST /klasses` returns `405`, so a client cannot start a class for a lesson that has none. |
| Semi-Live | A beat with no expected repliers closes on the first reply from anyone. The code comment on `mark_present` says it should only close when someone was expected, but the code does not check. |
| Semi-Live | Every reply window gets 1000 seconds added (`engage(&module, 1000)`), so an unanswered beat blocks for about 17 minutes past its window. |
| Semi-Live | Timeline order is not checked, and a beat earlier than the clock is skipped without any error. |
| Auth | `/passkey/register*` routes read the signed-in user but are not wrapped in the session middleware, so they would answer `500 Configuration Error`. |
| Auth | `/me/admin/users` and `/me/admin/sessions` need only a valid session, with no admin-role check in this code. |
| Auth | `/jwt/refresh` and `/jwt/logout` return `500` for bad or expired tokens, not `401`. |
| Auth | The social login code (Google, Facebook) is written for Actix and is not mounted on the Axum router, so there are no `/social/*` routes. |
| Auth | The "password too short" message says 6 characters, but registration enforces 8. |
| Notifications | `OTP_TTL_SECS` is read but not used. Pending email confirmations always last 30 minutes. |
| Notifications | `/tags` lets any signed-in user map any tag to any user. |
| Files | The hourly upload and download quotas and the per-user concurrency counters are held in memory. They reset on restart, and each instance counts separately. |
