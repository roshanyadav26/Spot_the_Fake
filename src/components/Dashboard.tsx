import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, ArrowRight, Clock3, Database, Loader2, Shield, ShieldCheck } from 'lucide-react';
import type { Page } from '../App';
import { checkBackend } from '../services/analysisApi';
import { getRecentSecurityEvents, getSecurityActivity, type SecurityActivity, type SecurityEvent } from '../services/securityEventsApi';

function formatEventTime(value: string) {
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? 'Date unavailable' : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export default function Dashboard({ onNavigate }: { onNavigate: (page: Page) => void }) {
  const [backend, setBackend] = useState<'checking' | 'online' | 'offline'>('checking');
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [activity, setActivity] = useState<SecurityActivity | null>(null);
  const [activityStatus, setActivityStatus] = useState<'loading' | 'ready' | 'error'>('loading');
  const [activityError, setActivityError] = useState('');
  useEffect(() => { let mounted = true; const refresh = () => checkBackend().then(ok => { if (mounted) setBackend(ok ? 'online' : 'offline'); }); refresh(); const id = window.setInterval(refresh, 30000); return () => { mounted = false; window.clearInterval(id); }; }, []);
  const refreshActivity = useCallback(() => {
    setActivityStatus('loading');
    setActivityError('');
    Promise.all([getRecentSecurityEvents(5), getSecurityActivity(30)])
      .then(([recent, stats]) => { setEvents(recent.items); setActivity(stats); setActivityStatus('ready'); })
      .catch(error => { setActivityError(error instanceof Error ? error.message : 'Activity data is unavailable.'); setActivityStatus('error'); });
  }, []);
  useEffect(() => {
    refreshActivity();
    window.addEventListener('security-activity-updated', refreshActivity);
    const timer = window.setInterval(refreshActivity, 30000);
    return () => { window.removeEventListener('security-activity-updated', refreshActivity); window.clearInterval(timer); };
  }, [refreshActivity]);
  const activityTotal = activity?.total_events ?? 0;
  const scanCount = activity?.total_scans ?? 0;
  const warningCount = activity?.warnings ?? 0;
  const threatCount = activity?.confirmed_threats ?? 0;
  const allowedCount = activity?.allowed_urls ?? 0;
  const blockCount = activity?.blocked_urls ?? 0;
  return <section className="page-wrap"><div className="page-heading"><div><div className="eyebrow">SECURITY OVERVIEW</div><h1>Protection overview</h1><p>Current service connectivity and available security data.</p></div><button className="button primary" onClick={() => onNavigate('scanner')}><Shield size={17} /> Analyze a URL</button></div>
    <div className="status-grid"><article className="panel status-panel"><span className={`status-icon ${backend === 'online' ? 'good' : backend === 'offline' ? 'bad' : ''}`}>{backend === 'offline' ? <AlertCircle size={19} /> : <ShieldCheck size={19} />}</span><div><span className="eyebrow">FASTAPI ANALYSIS</span><h2>{backend === 'checking' ? 'Checking connection' : backend === 'online' ? 'Backend available' : 'Backend unavailable'}</h2><p>{backend === 'online' ? 'The health endpoint responded successfully. URL analysis is available.' : backend === 'offline' ? 'The dashboard cannot reach the configured health endpoint. URL analysis may fail until service is restored.' : 'Checking configured backend health endpoint.'}</p></div><span className={`status-chip ${backend === 'online' ? 'status-ok' : backend === 'offline' ? 'status-error' : 'status-muted'}`}>{backend}</span></article>
      <article className="panel status-panel"><span className="status-icon neutral"><Database size={19} /></span><div><span className="eyebrow">THREAT INTELLIGENCE</span><h2>Synced extension cache</h2><p>Minimized threat metadata synchronized by the connected extension account.</p><button className="text-button" onClick={() => onNavigate('threats')}>View threat cache <ArrowRight size={15} /></button></div></article></div>
    <div className="section-heading"><div><h2>Security activity</h2><p>Persisted account events from the last 30 days.</p></div></div>
    {activityStatus === 'loading' && <div className="notice info" role="status"><Loader2 className="spin" size={17} /> Loading account activity…</div>}
    {activityStatus === 'error' && <div className="notice error" role="alert"><AlertCircle size={17} />{activityError}</div>}
    {activityStatus === 'ready' && <>
      <div className="activity-stat-grid" aria-label="Security activity totals for the last 30 days">
        <article className="panel activity-stat"><span className="eyebrow">ALL EVENTS</span><span className="activity-stat-value" data-testid="activity-total">{activityTotal}</span></article>
        <article className="panel activity-stat"><span className="eyebrow">URL SCANS</span><span className="activity-stat-value">{scanCount}</span></article>
        <article className="panel activity-stat"><span className="eyebrow">CONFIRMED THREATS</span><span className="activity-stat-value">{threatCount}</span></article>
        <article className="panel activity-stat"><span className="eyebrow">WARNINGS</span><span className="activity-stat-value">{warningCount}</span></article>
        <article className="panel activity-stat"><span className="eyebrow">ALLOWED URLS</span><span className="activity-stat-value">{allowedCount}</span></article>
        <article className="panel activity-stat"><span className="eyebrow">BLOCKED URLS</span><span className="activity-stat-value">{blockCount}</span></article>
      </div>
      <div className="panel recent-events"><div className="recent-events-heading"><div><h2>Recent events</h2><p>Most recent persisted scans and extension outcomes.</p></div></div>
        {events.length === 0 ? <div className="empty-state compact"><span className="empty-icon"><Clock3 size={21} /></span><h2>No recorded security events</h2><p>Sign in to the extension with this account to record its URL scans here.</p></div> : <ul className="security-event-list">{events.map(event => <li key={event.event_id} className="security-event-row"><span className={`event-kind event-${event.event_type}`}><ShieldCheck size={16} /></span><div className="security-event-main"><strong title={event.url}>{event.url}</strong><span>{event.event_type === 'scan' ? 'URL scan' : event.event_type === 'block' ? 'Site blocked' : 'Warning shown'} · {event.source}</span></div><span className={`risk-pill risk-${event.risk_level.toLowerCase()}`}>{event.risk_level}</span><time dateTime={event.timestamp}>{formatEventTime(event.timestamp)}</time></li>)}</ul>}
      </div>
    </>}
  </section>;
}
