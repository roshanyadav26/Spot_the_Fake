const UPSTREAM_ORIGIN = 'https://spot-the-fake-api-ezwr.onrender.com';
const UPSTREAM_TIMEOUT_MS = 12_000;
const MAX_UPSTREAM_RESPONSE_BYTES = 4 * 1024 * 1024;
const ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const FORWARDED_REQUEST_HEADERS = [
  'accept', 'access-control-request-headers', 'access-control-request-method',
  'authorization', 'content-type', 'cookie', 'if-match', 'if-none-match',
  'origin', 'user-agent', 'x-csrf-token',
];
const HOP_BY_HOP_HEADERS = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade',
]);

/** Restore the browser-facing API path after Vercel routes it to /api/proxy. */
export function restoreApiRequestUrl(functionUrl) {
  const routed = new URL(functionUrl, 'https://vercel.invalid');
  const marker = '__stf_original_api_path';
  const markerValues = routed.searchParams.getAll(marker);
  if (markerValues.length !== 1) return null;

  const originalPath = markerValues[0];
  if (!originalPath.startsWith('/') || originalPath.startsWith('//') || /[?#\\]/.test(originalPath) || originalPath.includes('..')) return null;

  const rawQueryItems = routed.search.slice(1).split('&').filter(Boolean);
  let markerRemoved = false;
  const preservedQuery = [];
  for (const item of rawQueryItems) {
    const rawName = item.split('=', 1)[0];
    let name;
    try { name = decodeURIComponent(rawName.replace(/\+/g, ' ')); } catch { return null; }
    if (name === marker) {
      if (markerRemoved) return null;
      markerRemoved = true;
    } else {
      preservedQuery.push(item);
    }
  }
  if (!markerRemoved) return null;

  return `https://vercel.invalid/api${originalPath}${preservedQuery.length ? `?${preservedQuery.join('&')}` : ''}`;
}

/** Forward one Vercel /api request to the fixed FastAPI deployment. */
export async function proxyApiRequest(request, fetchImpl = fetch) {
  const method = request.method.toUpperCase();
  if (!ALLOWED_METHODS.has(method)) {
    return { status: 405, headers: new Headers({ allow: [...ALLOWED_METHODS].join(', '), 'content-type': 'application/json' }), setCookies: [], body: JSON.stringify({ detail: 'Method not allowed.' }) };
  }

  const incoming = new URL(request.url);
  // Only API routes this frontend uses are reachable through the proxy.
  if (!/^\/api\/(?:v1(?:\/|$)|health$)/.test(incoming.pathname) || incoming.pathname.includes('..')) {
    return { status: 404, headers: new Headers({ 'content-type': 'application/json' }), setCookies: [], body: JSON.stringify({ detail: 'Not found.' }) };
  }

  const backendPath = incoming.pathname === '/api/health' ? '/health' : incoming.pathname;
  const upstreamUrl = new URL(`${backendPath}${incoming.search}`, UPSTREAM_ORIGIN);
  const headers = new Headers();
  for (const name of FORWARDED_REQUEST_HEADERS) {
    const value = request.headers.get(name);
    if (value !== null) headers.set(name, value);
  }

  const timeoutSignal = AbortSignal.timeout(UPSTREAM_TIMEOUT_MS);
  try {
    const upstream = await fetchImpl(upstreamUrl, {
      method,
      headers,
      ...(method === 'GET' || method === 'HEAD' ? {} : { body: request.body, duplex: 'half' }),
      redirect: 'manual',
      signal: timeoutSignal,
    });
    const responseHeaders = new Headers();
    upstream.headers.forEach((value, name) => {
      const normalizedName = name.toLowerCase();
      if (normalizedName !== 'set-cookie' && normalizedName !== 'content-length' && normalizedName !== 'content-encoding' && !HOP_BY_HOP_HEADERS.has(normalizedName)) {
        responseHeaders.append(name, value);
      }
    });
    responseHeaders.set('cache-control', 'private, no-store');
    // Node 20+ exposes each Set-Cookie field separately; never split on commas,
    // since Expires attributes contain commas.
    if (upstream.headers.has('set-cookie') && typeof upstream.headers.getSetCookie !== 'function') {
      throw new Error('The Node runtime cannot preserve separate Set-Cookie headers.');
    }
    const setCookies = typeof upstream.headers.getSetCookie === 'function' ? upstream.headers.getSetCookie() : [];
    const body = await readResponseBody(upstream.body);
    return { status: upstream.status, headers: responseHeaders, setCookies, body };
  } catch (error) {
    const timedOut = timeoutSignal.aborted || (error instanceof Error && error.name === 'TimeoutError');
    return {
      status: timedOut ? 504 : 502,
      headers: new Headers({ 'content-type': 'application/json', 'cache-control': 'no-store' }),
      setCookies: [],
      body: JSON.stringify({ detail: timedOut ? 'The API request timed out.' : 'The API service is unavailable.' }),
    };
  }
}

async function readResponseBody(body) {
  if (!body) return null;
  const reader = body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_UPSTREAM_RESPONSE_BYTES) {
        await reader.cancel();
        throw new Error('The API response is too large.');
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const result = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return result;
}

export const proxyConfiguration = Object.freeze({ upstreamOrigin: UPSTREAM_ORIGIN, allowedMethods: [...ALLOWED_METHODS] });
