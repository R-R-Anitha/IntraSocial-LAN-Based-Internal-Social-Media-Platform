# IntraSocial

LAN-based internal social media platform built with Python, FastAPI, Streamlit, SQLite, and End-to-End Encrypted Direct Messaging.

## Features
- **OOP Domain Models**: `User`, `Post`, `Comment`, and `Message` classes (`src/intrasocial/models.py`).
- **Decorators**: `@require_auth`, `@require_role`, `@require_owner_or_admin`, and `@audit_action` (`src/intrasocial/security/decorators.py`).
- **Generators**: Memory-efficient keyset/cursor pagination (`stream_feed_batches`, `stream_comments`, `stream_encrypted_messages`) in `src/intrasocial/services/feed_generator.py`.
- **Async I/O**: Concurrent frontend data fetching and non-blocking outbound webhook dispatch using `httpx.AsyncClient` and `asyncio.gather` (`src/intrasocial/services/async_client.py`).
- **REST API**: FastAPI endpoints for auth, profiles, posts, comments, E2EE messages, webhooks, and audit logs (`src/intrasocial/api/app.py`).
- **End-to-End Encryption (E2EE)**: X25519 ECDH + HKDF-SHA256 + AES-256-GCM for direct messages, with private keys wrapped client-side using PBKDF2-HMAC-SHA256 (`src/intrasocial/security/crypto.py`).
- **Mobile-Friendly UI**: Clean, emoji-free Streamlit interface (`src/intrasocial/ui/streamlit_app.py`).

## Run Commands

### 1. Start the full platform (API + Web UI)
```powershell
python run.py
```
(Automatically uses `.venv`; you can also run `.\.venv\Scripts\python.exe run.py`.)
This binds both services to `0.0.0.0` and prints:
- Local Web UI: `http://localhost:8501`
- LAN / Mobile Web UI: `http://<YOUR-LAN-IP>:8501`
- REST API OpenAPI Docs: `http://<YOUR-LAN-IP>:8000/docs`

### 2. Run services separately (optional)
Backend REST API:
```powershell
$env:PYTHONPATH="src"; .\.venv\Scripts\python.exe -m uvicorn intrasocial.api.app:app --host 0.0.0.0 --port 8000
```
Frontend Streamlit UI:
```powershell
$env:PYTHONPATH="src"; .\.venv\Scripts\python.exe -m streamlit run src/intrasocial/ui/streamlit_app.py --server.address 0.0.0.0 --server.port 8501 --server.headless true --browser.gatherUsageStats false
```

### 3. Run automated tests
```powershell
$env:PYTHONPATH="src"; .\.venv\Scripts\python.exe -m pytest -v
```
