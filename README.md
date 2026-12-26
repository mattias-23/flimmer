# Flimmer

A camera-first messenger with disappearing photos, for phones and browsers. Media and messages are encrypted on the device, and the server stores only what it cannot read.

## Try it on your computer

You need Node 22.13 or newer.

```
npm install
npm start
```

Open http://localhost:8080. To test with two people, open a second browser or a private window. Camera and notifications need `localhost` or HTTPS, so a phone on your Wi-Fi will not get them from this address.

## Put it online

You need a small server in the EU with Docker (2 GB of memory is enough to start) and a domain that points to it.

```
cp .env.example .env      # then set your domain and email
docker compose up -d --build
```

HTTPS is set up automatically. Open your domain on a phone and choose **Add to Home Screen** to install it. On iPhone, notifications only work after that step.

## Run it

| Task | Command |
| --- | --- |
| See open reports | `docker compose exec app node admin.js reports` |
| All moderation commands | `docker compose exec app node admin.js` |
| Logs | `docker compose logs -f app` |
| Update | `docker compose up -d --build` |
| Back up | `docker compose stop app`, copy the `data` volume, `docker compose start app` |

Back up every day, keep copies in the EU and delete old ones, because a backup still holds data that people have since deleted.

## Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `ORIGIN` | none | Public address, such as `https://flimmer.example`. Required online |
| `CONTACT_EMAIL` | none | Shown to suspended users, and required for notifications |
| `MIN_AGE` | 16 | Lowest age allowed to join |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS` | none | Mail account for password reset by email. `MAIL_FROM` changes the sender |
| `INVITE_CODE` | none | If set, people need this code to join. Share it as `https://your-domain/#invite-CODE` |
| `MAX_MEDIA_MB` | 25 | Largest photo or video |
| `USER_QUOTA_MB` | 1000 | Storage per person |
| `TRUST_PROXY` | off | Set to `1` only behind your own proxy |

## How the encryption works

- Each account has a P-256 key pair. The private key is encrypted with a key made from the password (PBKDF2, 600,000 rounds) and, separately, from the recovery code. The server stores only those encrypted copies.
- The password never leaves the device. The server gets a separate value derived from it and stores that hashed with scrypt.
- Each photo, video or voice note has its own AES-256-GCM key, which is encrypted for each recipient (ECDH).
- A passkey logs people in with their face, fingerprint or phone PIN. Its PRF secret, which stays on the phone, encrypts another copy of the private key.
- A password reset by email gives the account back with a new key. Messages, stories, memories and settings encrypted with the old key are deleted, because nobody can open them any more. Friends see a notice for seven days.
- Friends can compare a safety number to check that the server has not swapped a key.

Limits: keys do not change per message, so someone who gets a private key can read any stored messages it opens (no forward secrecy). Because this is a web app, whoever controls the server could ship changed code. Get an independent security review before a public launch.

## Limits of this version

- One server with SQLite. That suits a launch and early growth. To run several servers, move `db.js` to PostgreSQL, media to EU object storage and live updates to Redis.
- No group chats, map, calls, or text or stickers on videos.
- Age is self-declared. See `LAUNCH.md`.

Bundled libraries: ws, web-push, qrcode-generator, @vladmandic/face-api (all MIT or MPL-2.0; see their packages).
