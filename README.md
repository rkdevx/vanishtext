# VanishText — prototype 0.1

Author: Radhakrishan
- GitHub: [@rkdevx](https://github.com/rkdevx)
- X: [@rkdevx](https://x.com/rkdevx)

A small self-hostable prototype for one-time encrypted text sharing. It uses browser Web Crypto (HKDF + AES-256-GCM + HMAC) and Redis for atomic one-time claims.

## Important prototype limitations

- This is an MVP scaffold, **not production-ready security software**. Obtain an independent security review before handling sensitive or high-risk secrets.
- The browser derives encryption and claim keys from a random 256-bit master key. The master key and salt are placed in the URL fragment (`#...`), which browsers do not send in HTTP requests. The server stores ciphertext and a key-derived HMAC verifier, not plaintext or the master key.
- The receiver decrypts locally, then submits the HMAC proof. Redis atomically deletes the record only if the proof matches. A successful claim wins once; concurrent claims cannot both succeed.
- Per-IP rate limiting is built in (Redis fixed window: create 10/min, read 30/min, claim 30/min by default, env-tunable). It still has no CAPTCHA, abuse-reporting workflow, observability, account system, payment system, or hardened deployment configuration.
- The frontend is served separately in this scaffold. For local testing, serve `frontend/` on `http://localhost:8000` only after configuring a reverse proxy or use a local static server and set `API` in `app.js` accordingly. Recommended: serve frontend and API behind the same HTTPS origin in deployment.
- A recipient can still copy, photograph, or remember the message. Deleting the server copy cannot erase screenshots, browser memory, network captures, or backups outside this service's control.

## Run the API

```bash
cd backend
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\\Scripts\\activate
pip install -r requirements.txt
redis-server
uvicorn main:app --reload
```

Serve the frontend on the same origin (or adjust `API` and `CORS_ORIGINS` for local development). For a quick separate frontend server:

```bash
cd frontend
python -m http.server 8080
```

Then change `API` at the top of `app.js` to `http://localhost:8000` and set `CORS_ORIGINS=http://localhost:8080` for the API.

## API

- `POST /api/secrets` — create ciphertext record
- `GET /api/secrets/{id}` — retrieve ciphertext for local decryption
- `POST /api/secrets/{id}/claim` — verify key-derived proof and atomically consume the secret
- `GET /health` — health check

## Before public launch

Use HTTPS, strict same-origin deployment, a restrictive Content Security Policy, request-size limits, bot protection, abuse reporting, secure logging defaults, Redis authentication/network isolation, monitoring, automated tests, and an external cryptographic/security audit. Define and test deletion/backup retention semantics.

## Open Secret button

Opening a secret link does **not** claim the secret. The page shows an
"Open Secret" button first; only the click fetches the ciphertext,
decrypts locally and submits the one-time claim. Link-preview bots and
chat-app unfurlers therefore cannot burn a secret by fetching the page.

## Deploy free: Vercel Hobby + Upstash Redis

No paid plan needed:

1. Create a free Redis database at upstash.com and copy its `rediss://` URL.
2. Import this repo into Vercel (Hobby plan). The static frontend
   (`index.html`, `app.js`, `styles.css`) is served as-is; `api/index.py`
   is the serverless FastAPI entry and `vercel.json` rewrites `/api/*`
   and `/health` to it, so frontend and API share one HTTPS origin.
3. In Vercel Project Settings → Environment Variables set:
   - `REDIS_URL` = the Upstash `rediss://...` URL
   - `TRUST_PROXY` = `true` (so per-IP rate limiting uses the real client IP)
4. Deploy. See `.env.example` for optional tuning.

## Tests

```bash
pip install fastapi httpx redis pydantic
python3 -m unittest discover -s tests -v
```

Tests run against an in-memory fake Redis — no server required.
