# Spot the Fake

Spot the Fake is a web dashboard, FastAPI service, and Chrome extension for assessing potentially deceptive URLs and suspicious page signals. The repository includes a URL classification model and rule-based domain, page, and brand signals. Results are risk indicators, not a guarantee that a site is safe or malicious.

## Implemented features

- Submit a URL for risk assessment using the bundled model, domain intelligence, and risk rules.
- Analyze page signals collected at page load and as visible text or security-related page elements change, including login forms, password fields, suspicious wording, and brand claims.
- Review dashboard security activity and synchronized threat-cache entries when backend storage and account access are configured.
- Run the Manifest V3 Chrome extension to inspect page signals, warn about risky sites, and manage local protection rules.
- Use account and session endpoints backed by MongoDB. Account registration is disabled by default and requires explicit backend configuration.

The repository does not implement broad malware detection, traffic analytics, or multimodal model capabilities.

## Technology and layout

- **Frontend:** React 18, TypeScript, Vite, Tailwind CSS.
- **Backend:** Python, FastAPI, Pydantic, and a bundled NumPy URL model; MongoDB supports account and security-activity storage.
- **Extension:** Chrome Manifest V3, JavaScript modules, and Chrome Declarative Net Request.
- **API proxy:** Vercel Node.js function forwards supported API requests to the backend origin.

```text
api/                 Vercel API proxy and tests
backend/app/          FastAPI routes and services
backend/ml/           URL model inference and evaluation support
backend/tests/        Backend tests
extension/            Unpacked Chrome extension
extension/tests/      Extension tests
src/                  React application, components, hooks, and services
.env.example          Example frontend and backend settings
vercel.json           Vercel function and SPA routing configuration
```

## Architecture

The project has three clients and services: the React dashboard, the Chrome extension, and the FastAPI backend. In production, the dashboard calls the same-origin Vercel API proxy, which forwards supported requests to the backend. During local development, the dashboard can call FastAPI directly. The extension uses its configured backend origin directly.

```mermaid
flowchart LR
    User[User] --> Web[React dashboard<br/>Vite]
    Browser[Chrome browser] --> Ext[Manifest V3 extension<br/>content script + service worker]
    Web -->|Production /api| Proxy[Vercel API proxy]
    Web -->|Local VITE_API_BASE_URL| API[FastAPI]
    Ext -->|Configured API origin| API
    Proxy -->|/api/v1/* and /api/health| API
    API --> Routes[Analysis, auth,<br/>security events, threat cache]
    Routes --> Model[Bundled URL model<br/>and URL features]
    Routes --> Signals[Domain intelligence,<br/>page and brand signals, risk engine]
    Routes --> Mongo[(MongoDB<br/>accounts and activity data)]
    Model --> Result[Risk result and reasons]
    Signals --> Result
    Result --> Web
    Result --> Ext
```

### Request and analysis flow

1. The dashboard sends a URL precheck to `POST /api/v1/precheck`. The extension's service worker sends the same precheck for a destination before deciding whether to allow, warn, or apply a browser rule.
2. The backend sanitizes the URL, extracts URL features, runs the bundled phishing model, checks domain intelligence, and combines available evidence with the risk engine.
3. The extension content script collects bounded page signals (such as form counts and suspicious wording) and sends them through its service worker to `POST /api/v1/analyze-page`. The backend combines these with URL, domain, and brand signals.
4. Results return to the dashboard or extension. When an authenticated user is available, security events and threat-cache operations use MongoDB-backed API services; URL assessment remains available independently of account storage.

The model is a local NumPy inference implementation loaded from `backend/ml/url_model/url_phishing_model.npz`; the request path does not call an external AI provider. The architecture does not imply a malware scanner or visual page classifier.

## Local development

Requirements: Node.js 24.x and Python 3.10 or newer. MongoDB is needed for authenticated account and activity features.

Install frontend dependencies and start Vite:

```bash
npm ci
npm run dev
```

For the backend, create a local environment file from the example, set a private `AUTH_SIGNING_KEY` (at least 32 bytes), and configure MongoDB if using account or activity features. Do not commit `.env` or put backend credentials in `VITE_*` variables.

```powershell
Copy-Item .env.example .env
python -m venv backend/venv
backend/venv/Scripts/python -m pip install -r backend/requirements.txt
cd backend
..\venv\Scripts\python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

In a separate terminal, use the repository root to run the frontend. Vite uses `http://localhost:8000` by default; `VITE_API_BASE_URL` in `.env` can point to another local API origin. The backend exposes `/health` for liveness and `/ready` for model and authentication database readiness.

## Configuration

`.env.example` lists the supported settings. The frontend setting is `VITE_API_BASE_URL`. Backend settings include `APP_ENV`, `MONGODB_URI`, `MONGODB_DATABASE`, `AUTH_SIGNING_KEY`, JWT/session and rate-limit options, `AUTH_REGISTRATION_ENABLED`, `AUTH_REGISTRATION_KEY`, and `CORS_ALLOWED_ORIGINS`. Registration is off by default. Use exact CORS origins and keep signing and registration keys private.

## API overview

The FastAPI service provides:

- `POST /api/v1/precheck` and `POST /api/v1/analyze-page` for URL and page-signal assessment.
- `POST /api/analyze/url` for the URL analysis interface.
- `/api/v1/auth/*` for CSRF bootstrap, account registration/login, session refresh, current account, and logout; extension-specific login/logout routes are also present.
- `/api/v1/security-events` and `/api/v1/threat-cache` for authenticated activity and cache operations.
- `GET /health` and `GET /ready` for service health.

The Vercel function exposes the supported backend API through the frontend origin under `/api` and also proxies `/api/health`.

## Chrome extension setup

1. Download `public/spot-the-fake-extension.zip` from the dashboard's Extension page and extract it.
2. Open `chrome://extensions` (or `edge://extensions`), enable **Developer mode**, choose **Load unpacked**, and select the extracted folder containing `manifest.json`.
3. Open the extension's **Options** page and sign in with the same account used by the dashboard to sync scans to Security Activity.
4. The hosted API is configured by default. To use a local backend instead, set **Backend API URL** to its reachable origin, such as `http://localhost:8000`. Save the settings, then visit a site.

The extension uses local protection and scanning without an account. Sign in from its Options page with the same account used by the dashboard to record extension scans in Security Activity and sync the account's threat cache. Scan history stores the sanitized scheme, host, and path; query parameters and fragments are omitted. An unpacked-install developer integration check is also provided in Options.

## Tests and build

Run the frontend, extension, and Vercel proxy tests from the repository root:

```bash
npm test
```

Run backend tests from the repository root after installing `backend/requirements.txt`:

```bash
python -m unittest discover -s backend/tests -v
```

Build and preview the frontend with:

```bash
npm run build
npm run preview
```

## Deployment

### Vercel frontend

The checked-in `vercel.json` configures the Vite SPA fallback and `api/proxy.ts` function (15-second maximum duration). Use the repository root, `npm run build`, and `dist` as the output directory. Production frontend API requests use same-origin `/api` routes. No Vercel or Render service configuration is checked into this repository beyond `vercel.json`.

### Render backend

No Render deployment manifest is present. To deploy manually, create a Render web service with root directory `backend`, build command `pip install -r requirements.txt`, start command `uvicorn app.main:app --host 0.0.0.0 --port $PORT`, and health check path `/health`. Configure the backend environment variables listed in `.env.example`, including a secure signing key, MongoDB connection, and exact allowed frontend origins. Use `/ready` to check model and authentication database readiness.

## Responsible use

Do not rely on a single scan as proof that a website is safe. Avoid submitting private or confidential URLs unless you understand how the application processes them. Use results as an additional signal alongside browser protections and established security practices.

## Planned enhancements

No roadmap items are currently specified in the repository. Additional model types, external threat-feed integrations, richer visual analysis, and mobile applications are future work unless implemented in a later release.

## Contributing

Keep changes focused, document new configuration, and avoid committing `.env` files, credentials, datasets, generated caches, or private user data. Run the relevant test suites and describe the changes and verification when opening a contribution.

## License

No open-source license is specified in this repository. Do not assume that reuse, redistribution, or modification is permitted under an open-source license unless one is added.
