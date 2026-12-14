# BIEL-PD

**Adaptive Bio-Inspired Ensemble Learning Paradigm for Multi-Stage, Self-Evolving and Adversarially Hardened Phishing Detection**

BIEL-PD is a research prototype with a React + Vite frontend and a FastAPI backend. It includes a URL-pattern quick check and separate research-model inference using a complete dataset feature record.

## Run locally

### 1. Backend (PowerShell)

```powershell
cd .\BIEL-PD\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload
```

The API is available at `http://127.0.0.1:8000`; interactive API documentation is at `http://127.0.0.1:8000/docs`.

### 2. Frontend (a second PowerShell terminal)

```powershell
cd .\BIEL-PD\frontend
npm install
npm run dev
```

Open `http://localhost:5173`.

## How "Check a Link" works (engine v2)

`POST /api/scan-url` with `{"url": "...", "inspect_page": true}` returns a 0-100 risk score, a verdict
(recognised / no strong warning signs / caution / suspicious / likely phishing) and every signal behind it.

- **Address signals:** brand impersonation (brand in subdomain or domain, official domain written inside another host, look-alike spellings, digit/homoglyph and mixed-alphabet tricks), `user@host` and backslash tricks, raw or disguised IPs, shorteners, abusable hosting, heavily abused TLDs, open-redirect parameters, executable downloads, lure keywords, random-looking names.
- **Page signals (optional):** follows redirects, then looks for login forms posting to another site, a page presenting itself as a brand it is not, urgency language, hidden or full-page iframes, scrambled scripts, blocked right-click, bad certificates, forced downloads.
- Signals are combined with a noisy-OR so weak hints add up but cannot condemn a link alone. Known official domains are recognised.
- **Safety of page inspection:** every hop is DNS-resolved and refused if private/loopback/link-local, the connection is pinned to the checked IP, only ports 80/443/8080/8443, 1.5 MB cap, 14 s budget, no cookies, no scripts executed.
- A clean result means "no warning signs found", never "safe". Unknown domains are not vouched for.
- `backend/tests/corpus.py` is a hand-written regression set, not a benchmark. Evaluate on a labelled feed (PhishTank/OpenPhish) before quoting accuracy.

## Research models

The trained PhiUSIIL models need all 53 dataset features (some, like URLSimilarityIndex, cannot be computed from a pasted link), so they are demonstrated on a stored dataset example via `POST /api/predict`. `GET /api/metrics` shows held-out dataset results, not live scans.

## API routes

`GET /api/health`, `/api/metrics`, `/api/model-info`, `/api/sample`; `POST /api/predict`, `/api/scan-url`.

### Internationalized domain names (IDNs)

Unicode hostnames (including Chinese-character domains) and their Punycode representation are treated as informational URL properties, not phishing indicators by themselves. Ordinary hyphens in hostnames are also not treated as independent warning signs. The quick URL check still evaluates other URL patterns, and it does not establish whether a domain is registered, reputable, or safe.
