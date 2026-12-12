import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, BarChart3, Clock3, Loader2, RefreshCw } from 'lucide-react';
import {
  getSecurityActivity,
  getSecurityEvents,
  type SecurityActivity,
  type SecurityEvent,
  type SecurityEventType,
} from '../services/securityEventsApi';

function formatDay(day: string) {
  const date = new Date(`${day}T00:00:00Z`);
  return Number.isNaN(date.valueOf()) ? day : date.toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' });
}

function formatTime(value: string) {
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? 'Date unavailable' : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export default function Analytics() {
  const [activity, setActivity] = useState<SecurityActivity | null>(null);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [eventTotal, setEventTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [eventType, setEventType] = useState<SecurityEventType | ''>('');
  const [riskLevel, setRiskLevel] = useState<'LOW' | 'MEDIUM' | 'HIGH' | 'UNKNOWN' | ''>('');
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading');
  const [error, setError] = useState('');

  const refresh = useCallback(() => {
    setState('loading');
    setError('');
    Promise.all([
      getSecurityActivity(30),
      getSecurityEvents({ page, pageSize: 10, eventType, riskLevel }),
    ])
      .then(([stats, history]) => {
        setActivity(stats);
        setEvents(history.items);
        setEventTotal(history.total);
        setState('ready');
      })
      .catch(cause => {
        setError(cause instanceof Error ? cause.message : 'Security activity is unavailable.');
        setState('error');
      });
  }, [eventType, page, riskLevel]);

  useEffect(() => {
    refresh();
    window.addEventListener('security-activity-updated', refresh);
    const timer = window.setInterval(refresh, 30000);
    return () => { window.removeEventListener('security-activity-updated', refresh); window.clearInterval(timer); };
  }, [refresh]);

  const pageCount = Math.max(1, Math.ceil(eventTotal / 10));

  return <section className="page-wrap">
    <div className="page-heading">
      <div><div className="eyebrow">REPORTING</div><h1>Security activity</h1><p>Persisted account events and server aggregates for the last 30 days.</p></div>
      <button className="button secondary" type="button" onClick={refresh} disabled={state === 'loading'}><RefreshCw size={16} /> Refresh</button>
    </div>
    {state === 'loading' && <div className="notice info" role="status"><Loader2 className="spin" size={17} /> Loading security activity…</div>}
    {state === 'error' && <div className="notice error" role="alert"><AlertCircle size={17} />{error}</div>}
    {state === 'ready' && activity && <>
      <div className="activity-stat-grid" aria-label="Security activity totals for the last 30 days">
        <article className="panel activity-stat"><span className="eyebrow">TOTAL SCANS</span><span className="activity-stat-value">{activity.total_scans}</span></article>
        <article className="panel activity-stat"><span className="eyebrow">CONFIRMED THREATS</span><span className="activity-stat-value">{activity.confirmed_threats}</span></article>
        <article className="panel activity-stat"><span className="eyebrow">WARNINGS</span><span className="activity-stat-value">{activity.warnings}</span></article>
        <article className="panel activity-stat"><span className="eyebrow">ALLOWED URLS</span><span className="activity-stat-value">{activity.allowed_urls}</span></article>
        <article className="panel activity-stat"><span className="eyebrow">BLOCKED URLS</span><span className="activity-stat-value">{activity.blocked_urls}</span></article>
      </div>
      {activity.total_events === 0 ? <div className="empty-state"><span className="empty-icon"><BarChart3 size={23} /></span><h2>No recorded activity yet</h2><p>Sign in to the extension with this account to record its scans here. No sample statistics are shown.</p></div> : <>
        <div className="activity-detail-grid">
          <section className="panel activity-detail"><h2>Risk distribution</h2><ul className="risk-distribution">{Object.entries(activity.by_risk).map(([level, count]) => <li key={level}><span className={`risk-pill risk-${level.toLowerCase()}`}>{level}</span><strong>{count}</strong></li>)}</ul></section>
          <section className="panel activity-detail"><h2>Daily activity</h2><ul className="daily-activity">{activity.daily.length === 0 ? <li className="activity-empty-line">No events in this period.</li> : activity.daily.map(day => <li key={day.date}><time dateTime={day.date}>{formatDay(day.date)}</time><strong>{day.count}</strong></li>)}</ul></section>
        </div>
        <section className="panel recent-events">
          <div className="recent-events-heading">
            <div><h2>Security events</h2><p>Recorded URLs include the path; query parameters and fragments are hidden.</p></div>
            <div className="activity-filters">
              <label>Event
                <select value={eventType} onChange={event => { setEventType(event.target.value as SecurityEventType | ''); setPage(1); }}>
                  <option value="">All events</option><option value="scan">Scans</option><option value="warning">Warnings</option><option value="block">Blocks</option>
                </select>
              </label>
              <label>Risk
                <select value={riskLevel} onChange={event => { setRiskLevel(event.target.value as typeof riskLevel); setPage(1); }}>
                  <option value="">All risk levels</option><option value="HIGH">High</option><option value="MEDIUM">Medium</option><option value="LOW">Low</option><option value="UNKNOWN">Unknown</option>
                </select>
              </label>
            </div>
          </div>
          {events.length === 0 ? <p className="activity-empty-line">No events match these filters.</p> : <ul className="security-event-list">{events.map(event => <li key={event.event_id} className="security-event-row"><span className={`event-kind event-${event.event_type}`}><Clock3 size={16} /></span><div className="security-event-main"><strong title={event.url}>{event.url}</strong><span>{event.event_type === 'scan' ? 'URL scan' : event.event_type === 'block' ? 'Site blocked' : 'Warning shown'} · {event.source}</span></div><span className={`risk-pill risk-${event.risk_level.toLowerCase()}`}>{event.risk_level}</span><time dateTime={event.timestamp}>{formatTime(event.timestamp)}</time></li>)}</ul>}
          <div className="event-pagination"><span>{eventTotal} matching events</span><div><button className="button secondary" type="button" onClick={() => setPage(current => Math.max(1, current - 1))} disabled={page <= 1}>Previous</button><span>Page {page} of {pageCount}</span><button className="button secondary" type="button" onClick={() => setPage(current => Math.min(pageCount, current + 1))} disabled={page >= pageCount}>Next</button></div></div>
        </section>
      </>}
    </>}
  </section>;
}
