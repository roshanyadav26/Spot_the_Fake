import { authApiUrl, bootstrapCsrf } from './authApi';

export type SecurityEventType = 'scan' | 'warning' | 'block';
export interface SecurityEvent {
  event_id: string;
  timestamp: string;
  event_type: SecurityEventType;
  url: string;
  hostname: string;
  scheme: 'http' | 'https';
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'UNKNOWN';
  risk_points: number;
  phishing_probability: number;
  allowed: boolean;
  source: 'dashboard' | 'extension';
  reasons: string[];
}
export interface SecurityEventPage { items: SecurityEvent[]; total: number; page: number; page_size: number }
export interface SecurityActivity {
  period_start: string;
  period_end: string;
  total_events: number;
  total_scans: number;
  confirmed_threats: number;
  warnings: number;
  allowed_urls: number;
  blocked_urls: number;
  by_type: Record<SecurityEventType, number>;
  by_risk: Record<'LOW' | 'MEDIUM' | 'HIGH' | 'UNKNOWN', number>;
  daily: Array<{ date: string; count: number }>;
}

export type ThreatCacheStatus = 'active' | 'expired';
export type ThreatCategory = 'phishing' | 'malicious_domain';
export interface ThreatCacheEntry {
  cache_id: string;
  hostname: string;
  category: ThreatCategory;
  risk_level: 'HIGH';
  kind: 'url' | 'domain';
  created_at: string;
  expires_at: string;
  status: ThreatCacheStatus;
}
export interface ThreatCachePage {
  items: ThreatCacheEntry[];
  total: number;
  page: number;
  page_size: number;
}

async function requestJson<T>(path: string, method = 'GET'): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (method !== 'GET') {
    headers['X-CSRF-Token'] = await bootstrapCsrf();
  }
  const response = await fetch(authApiUrl(path), {
    method,
    credentials: 'include',
    headers,
    signal: AbortSignal.timeout(8000),
  });
  if (!response.ok) {
    if (response.status === 401) throw new Error('Your session expired. Sign in again to view security activity.');
    if (response.status >= 500) throw new Error('Security activity is temporarily unavailable.');
    throw new Error(`Security activity request failed (${response.status}).`);
  }
  return response.json() as Promise<T>;
}

export function getSecurityEvents(options: {
  page?: number;
  pageSize?: number;
  eventType?: SecurityEventType | '';
  riskLevel?: 'LOW' | 'MEDIUM' | 'HIGH' | 'UNKNOWN' | '';
} = {}): Promise<SecurityEventPage> {
  const page = Math.max(1, Math.floor(options.page ?? 1));
  const pageSize = Math.max(1, Math.min(Math.floor(options.pageSize ?? 20), 100));
  const query = new URLSearchParams({ page: String(page), page_size: String(pageSize) });
  if (options.eventType) query.set('event_type', options.eventType);
  if (options.riskLevel) query.set('risk_level', options.riskLevel);
  return requestJson(`/v1/security-events?${query}`);
}

export function getRecentSecurityEvents(pageSize = 5): Promise<SecurityEventPage> {
  return getSecurityEvents({ page: 1, pageSize });
}

export function getSecurityActivity(days = 30): Promise<SecurityActivity> {
  const bounded = Math.max(1, Math.min(Math.floor(days), 365));
  return requestJson(`/v1/security-events/activity?days=${bounded}`);
}

export function getThreatCache(options: {
  page?: number;
  pageSize?: number;
  status?: ThreatCacheStatus | '';
  category?: ThreatCategory | '';
} = {}): Promise<ThreatCachePage> {
  const query = new URLSearchParams({
    page: String(Math.max(1, Math.floor(options.page ?? 1))),
    page_size: String(Math.max(1, Math.min(Math.floor(options.pageSize ?? 20), 100))),
  });
  if (options.status) query.set('status', options.status);
  if (options.category) query.set('category', options.category);
  return requestJson(`/v1/threat-cache?${query}`);
}

export async function removeThreatCacheEntry(cacheId: string): Promise<void> {
  await requestJson(`/v1/threat-cache/${encodeURIComponent(cacheId)}`, 'DELETE');
}

export async function clearThreatCache(): Promise<void> {
  await requestJson('/v1/threat-cache', 'DELETE');
}
