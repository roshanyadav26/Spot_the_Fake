import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { proxyApiRequest, proxyConfiguration, restoreApiRequestUrl } from './proxy-handler.mjs';

test('GET preserves query parameters and forwards browser cookies and origin', async () => {
  const request = new Request('https://vercel.invalid/api/v1/auth/me?view=full&page=2', {
    headers: { Cookie: 'stf_access=secret; stf_csrf=csrf', Origin: 'https://spot-the-fake-two.vercel.app', Accept: 'application/json' },
  });
  let called;
  const result = await proxyApiRequest(request, async (url, init) => {
    called = { url: String(url), init };
    return new Response('{"ok":true}', { status: 200, headers: { 'content-type': 'application/json' } });
  });

  assert.equal(called.url, `${proxyConfiguration.upstreamOrigin}/api/v1/auth/me?view=full&page=2`);
  assert.equal(called.init.method, 'GET');
  assert.equal(called.init.headers.get('cookie'), 'stf_access=secret; stf_csrf=csrf');
  assert.equal(called.init.headers.get('origin'), 'https://spot-the-fake-two.vercel.app');
  assert.equal(result.status, 200);
});

test('POST forwards JSON body and CSRF header without changing the payload', async () => {
  const payload = JSON.stringify({ url: 'https://example.com/path' });
  const request = new Request('https://vercel.invalid/api/v1/precheck?source=dashboard', {
    method: 'POST', body: payload,
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': 'csrf-value', Origin: 'https://spot-the-fake-two.vercel.app' },
  });
  let called;
  await proxyApiRequest(request, async (url, init) => {
    called = { url: String(url), init };
    return new Response('{}', { status: 200 });
  });

  assert.equal(called.url, `${proxyConfiguration.upstreamOrigin}/api/v1/precheck?source=dashboard`);
  assert.equal(called.init.method, 'POST');
  assert.equal(called.init.headers.get('x-csrf-token'), 'csrf-value');
  assert.equal(await new Response(called.init.body).text(), payload);
});

test('OPTIONS forwards browser CORS preflight headers to the backend', async () => {
  const request = new Request('https://vercel.invalid/api/v1/auth/extension/login', {
    method: 'OPTIONS',
    headers: {
      Origin: 'chrome-extension://hpmllbddefefoekbmfkdlbohnikknngl',
      'Access-Control-Request-Method': 'POST',
      'Access-Control-Request-Headers': 'content-type',
    },
  });
  let forwarded;
  const result = await proxyApiRequest(request, async (_url, init) => {
    forwarded = init.headers;
    return new Response(null, { status: 200 });
  });

  assert.equal(forwarded.get('origin'), 'chrome-extension://hpmllbddefefoekbmfkdlbohnikknngl');
  assert.equal(forwarded.get('access-control-request-method'), 'POST');
  assert.equal(forwarded.get('access-control-request-headers'), 'content-type');
  assert.equal(result.status, 200);
});

test('each upstream Set-Cookie header is returned separately with its attributes', async () => {
  const upstreamHeaders = new Headers({ 'content-type': 'application/json' });
  upstreamHeaders.append('set-cookie', 'stf_access=access; Path=/; Secure; HttpOnly; SameSite=lax; Expires=Wed, 21 Oct 2030 07:28:00 GMT');
  upstreamHeaders.append('set-cookie', 'stf_refresh=refresh; Path=/api/v1/auth; Secure; HttpOnly; SameSite=lax; Max-Age=1209600; Expires=Wed, 21 Oct 2030 07:28:00 GMT');
  upstreamHeaders.append('set-cookie', 'stf_csrf=csrf; Path=/; Secure; SameSite=lax; Expires=Wed, 21 Oct 2030 07:28:00 GMT');
  const result = await proxyApiRequest(new Request('https://vercel.invalid/api/v1/auth/login'), async () => new Response('{}', { headers: upstreamHeaders }));

  assert.equal(result.setCookies.length, 3);
  assert.match(result.setCookies[0], /Path=\/; Secure; HttpOnly; SameSite=lax; Expires=Wed, 21 Oct 2030 07:28:00 GMT/);
  assert.match(result.setCookies[1], /Path=\/api\/v1\/auth; Secure; HttpOnly; SameSite=lax; Max-Age=1209600; Expires=Wed, 21 Oct 2030 07:28:00 GMT/);
  assert.match(result.setCookies[2], /Path=\/; Secure; SameSite=lax; Expires=Wed, 21 Oct 2030 07:28:00 GMT/);
});

test('upstream HTTP errors retain their status and content type', async () => {
  const result = await proxyApiRequest(new Request('https://vercel.invalid/api/v1/auth/me'), async () => new Response('{"detail":"denied"}', { status: 401, headers: { 'content-type': 'application/json' } }));
  assert.equal(result.status, 401);
  assert.equal(result.headers.get('content-type'), 'application/json');
});

test('connection failures and timeouts return sanitized gateway errors', async () => {
  const request = new Request('https://vercel.invalid/api/v1/precheck', { method: 'POST', body: '{}' });
  const failed = await proxyApiRequest(request, async () => { throw new TypeError('upstream secret endpoint details'); });
  assert.equal(failed.status, 502);
  assert.equal(await new Response(failed.body).text(), '{"detail":"The API service is unavailable."}');
  const timedOut = await proxyApiRequest(request, async () => { throw new DOMException('timed out', 'TimeoutError'); });
  assert.equal(timedOut.status, 504);
  const stalledBody = await proxyApiRequest(request, async () => new Response(new ReadableStream({
    start(controller) { controller.error(new DOMException('timed out', 'TimeoutError')); },
  })));
  assert.equal(stalledBody.status, 504);
});

test('unsupported methods, paths, and dynamic destinations are rejected', async () => {
  let fetchCalled = false;
  const fetchImpl = async () => { fetchCalled = true; return new Response(); };
  const method = await proxyApiRequest({ url: 'https://vercel.invalid/api/v1/precheck', method: 'TRACE', headers: new Headers() }, fetchImpl);
  const path = await proxyApiRequest(new Request('https://vercel.invalid/api/admin/secrets'), fetchImpl);
  const configured = proxyConfiguration;

  assert.equal(method.status, 405);
  assert.equal(path.status, 404);
  assert.equal(configured.upstreamOrigin, 'https://spot-the-fake-api-ezwr.onrender.com');
  assert.equal(fetchCalled, false);
});

test('the health alias maps only to the backend liveness route', async () => {
  const restored = restoreApiRequestUrl('/api/proxy?__stf_original_api_path=%2Fhealth');
  assert.equal(new URL(restored).pathname, '/api/health');
  let target;
  const result = await proxyApiRequest(new Request(restored), async url => {
    target = String(url);
    return new Response('{"status":"healthy"}', { status: 200 });
  });
  assert.equal(target, `${proxyConfiguration.upstreamOrigin}/health`);
  assert.equal(result.status, 200);
  assert.equal(await new Response(result.body).text(), '{"status":"healthy"}');
});

test('the CSRF path reaches the exact upstream auth endpoint and keeps its query string', async () => {
  const restored = restoreApiRequestUrl('/api/proxy?__stf_original_api_path=%2Fv1%2Fauth%2Fcsrf&probe=a%2Fb&page=2');
  assert.equal(new URL(restored).pathname, '/api/v1/auth/csrf');
  assert.equal(new URL(restored).search, '?probe=a%2Fb&page=2');
  let target;
  const result = await proxyApiRequest(new Request(restored), async url => {
    target = String(url);
    const headers = new Headers({ 'content-type': 'application/json' });
    headers.append('set-cookie', 'stf_csrf=csrf-value; Path=/; Secure; SameSite=lax');
    return new Response('{"csrf_token":"csrf-value"}', { status: 200, headers });
  });
  assert.equal(target, `${proxyConfiguration.upstreamOrigin}/api/v1/auth/csrf?probe=a%2Fb&page=2`);
  assert.equal(result.status, 200);
  assert.equal(result.setCookies.length, 1);
  assert.equal(await new Response(result.body).json().then(body => body.csrf_token), 'csrf-value');
});

test('unknown API paths return JSON 404 and cannot reach the SPA fallback', async () => {
  const restored = restoreApiRequestUrl('/api/proxy?__stf_original_api_path=%2Fv1%2Funknown');
  const result = await proxyApiRequest(new Request(restored), async () => new Response('{"detail":"Not Found"}', {
    status: 404, headers: { 'content-type': 'application/json' },
  }));
  assert.equal(result.status, 404);
  assert.match(result.headers.get('content-type'), /application\/json/);
  assert.equal(await new Response(result.body).text(), '{"detail":"Not Found"}');
});

test('Vercel routes API paths to the named function and excludes them from the SPA fallback', async () => {
  const config = JSON.parse(await readFile(new URL('../vercel.json', import.meta.url), 'utf8'));
  assert.equal(config.functions['api/proxy.ts'].maxDuration, 15);
  assert.deepEqual(config.rewrites[0], {
    source: '/api/:path*',
    destination: '/api/proxy?__stf_original_api_path=/:path*',
  });
  const spaSource = config.rewrites[1].source;
  const spaPattern = new RegExp(`^${spaSource.slice(1)}$`);
  assert.equal(config.rewrites[1].destination, '/index.html');
  assert.equal(spaPattern.test('dashboard'), true);
  assert.equal(spaPattern.test('api/health'), false);
  assert.equal(spaPattern.test('api'), false);
});

test('route restoration preserves all non-routing query bytes and rejects ambiguous markers', () => {
  const restored = restoreApiRequestUrl('/api/proxy?__stf_original_api_path=%2Fv1%2Fsecurity-events&tag=a%2Fb&tag=two&empty=');
  assert.equal(new URL(restored).search, '?tag=a%2Fb&tag=two&empty=');
  assert.equal(restoreApiRequestUrl('/api/proxy?__stf_original_api_path=%2Fhealth&__stf_original_api_path=%2Fevil'), null);
  assert.equal(restoreApiRequestUrl('/api/proxy?__stf_original_api_path=%2F..%2Fadmin'), null);
});
