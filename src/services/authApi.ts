export interface AuthUser { id: string; email: string; created_at: string }
interface AuthResponse { user: AuthUser; csrf_token?: string }

let csrfToken = "";
let refreshInFlight: Promise<AuthUser> | null = null;

export function authApiBase(): string {
  if (import.meta.env.PROD) return '/api';
  const configured = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000';
  const parsed = new URL(configured);
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password || parsed.search || parsed.hash || !['', '/'].includes(parsed.pathname)) throw new Error('API base URL must be a plain HTTP or HTTPS origin.');
  if (parsed.protocol === 'http:' && !['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname)) throw new Error('A remote backend must use HTTPS.');
  return parsed.origin;
}

export function authApiUrl(path: string): string {
  return import.meta.env.PROD ? `${authApiBase()}${path}` : `${authApiBase()}/api${path}`;
}

async function errorMessage(response: Response): Promise<string> {
  try {
    const body = await response.json();
    if (typeof body?.detail === 'string') return body.detail;
    if (response.status === 401) return 'Your session has expired. Sign in again.';
    if (response.status >= 500) return 'The authentication service is unavailable. Check the backend and MongoDB connection.';
  } catch { /* Use status fallback. */ }
  return `Authentication request failed (${response.status}).`;
}

export async function bootstrapCsrf(): Promise<string> {
  const response = await fetch(authApiUrl('/v1/auth/csrf'), { credentials: 'include', headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(8000) });
  if (!response.ok) throw new Error(await errorMessage(response));
  const body = await response.json();
  if (typeof body?.csrf_token !== 'string') throw new Error('The backend returned an invalid security token.');
  csrfToken = body.csrf_token;
  return csrfToken;
}

async function postCookieAuth(path: string, body?: unknown): Promise<AuthResponse> {
  const csrf = await bootstrapCsrf();
  const response = await fetch(authApiUrl(`/v1/auth/${path}`), {
    method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-CSRF-Token': csrf },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }), signal: AbortSignal.timeout(10000),
  });
  if (!response.ok) throw new Error(await errorMessage(response));
  const result = await response.json();
  if (typeof result?.csrf_token === 'string') csrfToken = result.csrf_token;
  return result;
}

export async function registerAccount(email: string, password: string, registrationKey: string): Promise<AuthUser> {
  return (await postCookieAuth('register', { email, password, registration_key: registrationKey })).user;
}

export async function loginAccount(email: string, password: string): Promise<AuthUser> {
  return (await postCookieAuth('login', { email, password })).user;
}

export function refreshAccountSession(): Promise<AuthUser> {
  if (refreshInFlight) return refreshInFlight;

  const refresh = () => postCookieAuth('refresh').then(result => result.user);
  const locks = typeof navigator !== 'undefined' ? navigator.locks : undefined;
  const request = locks
    ? locks.request('spot-the-fake-auth-refresh', { mode: 'exclusive' }, refresh)
    : refresh();

  refreshInFlight = request.finally(() => { refreshInFlight = null; });
  return refreshInFlight;
}

export async function logoutAccount(): Promise<void> {
  await postCookieAuth('logout');
}

export async function currentAccount(): Promise<AuthUser | null> {
  await bootstrapCsrf();
  const response = await fetch(authApiUrl('/v1/auth/me'), { credentials: 'include', headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(8000) });
  if (response.status === 401) {
    try { return await refreshAccountSession(); }
    catch (error) {
      if (error instanceof Error && error.message.includes('expired')) return null;
      if (error instanceof Error && error.message.includes('401')) return null;
      throw error;
    }
  }
  if (!response.ok) throw new Error(await errorMessage(response));
  const body = await response.json();
  return body?.user || null;
}
