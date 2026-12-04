# DocSeek: PDF search engine

Upload PDFs, search them with BM25 relevance ranking, see the exact matching sentence, and talk to the voice agent.

## Run locally (no install step, zero dependencies)
    node server.js          # needs Node 18+
    open http://localhost:3000

Demo login: `demo` / `demo123` (or create an account).

## Architecture
- `server.js`: Node HTTP server. Accounts (scrypt-hashed passwords, HttpOnly session cookies, login rate limit), per-user document + history storage in `data/db.json` (atomic writes), static hosting.
- `public/index.html`: UI. PDF text is extracted in the browser with pdf.js, then saved to the server. BM25 indexing and search run in the browser for instant results.
- API: `POST /api/register`, `/api/login`, `/api/logout`, `GET /api/me`, `PUT /api/data`, `GET /api/health`.

## Deploy (pick one, about 5 minutes)
**Render:** push this folder to GitHub, New > Blueprint (uses `render.yaml`), deploy.
**Railway / Fly / any Docker host:** the included `Dockerfile` works as is.
**Persistence:** set `DATA_DIR` to a mounted disk/volume path. On free tiers with no disk, data resets when the service restarts.

## Known limits (say these before judges ask)
- PDFs must have selectable text; scanned PDFs need OCR (flagged and skipped).
- PDF text is extracted client-side; the server stores text, not the original PDF files.
- JSON-file storage suits a demo; swap for Postgres/SQLite to scale.
