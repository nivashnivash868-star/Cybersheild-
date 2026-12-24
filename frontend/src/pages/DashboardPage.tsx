import { useEffect, useRef, useState } from 'react';
import { Activity, ArrowUpRight, ChevronRight, ClipboardList, Pause, Play, RefreshCw, ShieldAlert, Siren } from 'lucide-react';
import { api } from '../api/client';
import { Analytics, DashboardMetrics, QueueSnapshot } from '../types';
import { SecuritySummary } from '../components/charts/SecuritySummary';
import { fmt, time, totals } from '../components/charts/analytics';
import { SimulatedBadge } from '../components/common/Simulated';
import { EventInvestigation } from '../components/investigation/EventInvestigation';
import { NavTab } from '../components/layout/Sidebar';

interface Props {
  metrics: DashboardMetrics | null;
  onNavigateToTab: (tab: NavTab) => void;
  onSelectIncident?: (incidentId: string) => void;
}

function useMonitor(paused: boolean) {
  const [queue, setQueue] = useState<QueueSnapshot>();
  const [report, setReport] = useState<Analytics>();
  const [error, setError] = useState('');
  const [mode, setMode] = useState('Connecting');
  const refresh = useRef<() => void>(() => {});

  useEffect(() => {
    let disposed = false;
    let busy = false;
    let pending = false;
    let stream: EventSource | undefined;
    let lastSignal = 0;
    let lastReport = 0;
    const controller = new AbortController();
    const load = async (full = false) => {
      if (disposed) return;
      if (busy) { pending = true; return; }
      busy = true;
      try {
        const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(12000)]);
        const [q, r] = await Promise.all([
          api.getQueue(signal),
          full || Date.now() - lastReport > 12000 ? api.getAnalytics(1, true, signal) : undefined,
        ]);
        if (disposed) return;
        setQueue(q);
        if (r) { setReport(r); lastReport = Date.now(); }
        setError('');
      } catch (e) {
        if (!disposed) setError(e instanceof Error ? e.message : 'Update failed.');
      } finally {
        busy = false;
        if (pending && !disposed) { pending = false; void load(); }
      }
    };
    refresh.current = () => void load(true);

    const connect = () => {
      if (disposed || paused || document.hidden || stream || !window.EventSource) return;
      const connection = api.monitor();
      stream = connection;
      connection.onmessage = ({ data }) => {
        if (stream !== connection) return;
        const initial = !lastSignal;
        lastSignal = Date.now();
        setMode('Streaming');
        if (data === 'refresh' || (data === 'ready' && !initial)) void load();
      };
      connection.onerror = () => {
        if (stream !== connection) return;
        setMode('Reconnecting');
        if (connection.readyState === EventSource.CLOSED) stream = undefined;
      };
    };
    const visible = () => {
      if (document.hidden) {
        stream?.close();
        stream = undefined;
        lastSignal = 0;
      } else if (!paused) {
        void load(true);
        connect();
      }
    };
    if (!paused) visible();
    const timer = window.setInterval(() => {
      if (document.hidden || paused) return;
      if (!lastSignal || Date.now() - lastSignal > 18000) {
        setMode('Polling every 10s');
        connect();
        void load();
      } else if (Date.now() - lastReport > 25000) void load(true);
    }, 10000);
    document.addEventListener('visibilitychange', visible);
    return () => {
      disposed = true;
      controller.abort();
      stream?.close();
      document.removeEventListener('visibilitychange', visible);
      window.clearInterval(timer);
    };
  }, [paused]);
  return { queue, report, error, refresh, mode: paused ? 'Paused' : error ? 'Update failed' : mode };
}

export function DashboardPage({ metrics, onNavigateToTab, onSelectIncident }: Props) {
  const [paused, setPaused] = useState(false);
  const [priority, setPriority] = useState(true);
  const [eventId, setEventId] = useState<string | null>(null);
  const { queue, report, error, refresh, mode } = useMonitor(paused);
  const alerts = queue && (priority ? queue.priority : queue.recent);
  const stats = report && totals(report);
  const simulated = stats && queue && (stats.simulated || queue.simulated_open || queue.simulated_pending);
  return <div className="soc">
    <div className="soc-head">
      <div>
        <h1>Security overview</h1>
        <div className="soc-note mt-1.5" role="status">
          <i style={{ background: mode === 'Streaming' ? '#10a77b' : '#da9028' }} /> {mode}
          {queue && <> · Queue updated {time(queue.as_of).toLocaleTimeString()}</>}
        </div>
      </div>
      <div className="soc-tools">
        <button className="soc-btn" onClick={() => setPaused(!paused)} disabled={!queue}>
          {paused ? <Play size={14}/> : <Pause size={14}/>} {paused ? 'Resume' : 'Pause'}
        </button>
        <button className="soc-btn" aria-label="Refresh overview" onClick={() => refresh.current()}><RefreshCw size={15}/></button>
        <button className="soc-btn primary" onClick={() => onNavigateToTab('reports')}>View reports <ArrowUpRight size={15}/></button>
      </div>
    </div>

    {error && <p role="alert" className="text-sm text-red-600 dark:text-red-300">
      {queue ? 'Showing the previous snapshot. ' : ''}{error}</p>}
    {!queue && !error && <p className="soc-empty">Loading the event queue…</p>}
    {stats && report && queue && <>
      {!!simulated && <div className="soc-sim"><SimulatedBadge/>
        {fmt(stats.simulated)} of {fmt(stats.events)} events in 24h and {queue.simulated_open} open incidents include test data.
        <button className="soc-link" onClick={() => onNavigateToTab('zetaris')}>Data sources</button>
      </div>}
      <div className="soc-stats">
        <div className="soc-stat"><div className="stat-name"><Activity/> Events</div>
          <strong>{fmt(stats.events)}</strong><p className="soc-note">Last 24 hours</p></div>
        <div className="soc-stat"><div className="stat-name"><ShieldAlert/> Flagged events</div>
          <strong>{fmt(stats.flagged)}</strong><p className="soc-note">{fmt(report.severity.Critical ?? 0)} critical in 24h</p></div>
        <div className="soc-stat"><div className="stat-name"><Siren/> Awaiting review</div>
          <strong className={queue.pending ? 'urgent' : ''}>{fmt(queue.pending)}</strong>
          <p className="soc-note">Open high &amp; critical{queue.simulated_pending ? ` · ${queue.simulated_pending} simulated` : ''}</p></div>
        <div className="soc-stat"><div className="stat-name"><ClipboardList/> Open incidents</div>
          <strong>{fmt(queue.open)}</strong>
          <button className="soc-link" onClick={() => onNavigateToTab('incidents')}>{fmt(queue.unassigned)} unassigned · Open queue →</button></div>
      </div>
      {stats.events === 0 && <p className="soc-note">No events recorded in the last day. <button className="soc-link"
        onClick={() => onNavigateToTab('zetaris')}>Check data sources</button></p>}
      <SecuritySummary report={report} />
    </>}
    {alerts && <section className="soc-panel" style={{ padding: 0 }}>
      <div className="soc-head px-5 py-4">
        <div><h2>Alert queue</h2><p className="soc-note">{priority ? 'Open high and critical alerts, unacknowledged first' : 'Latest events across all sources'} · Up to 20</p></div>
        <div className="soc-tabs">
          <button aria-pressed={priority} onClick={() => setPriority(true)}>Priority</button>
          <button aria-pressed={!priority} onClick={() => setPriority(false)}>Recent</button>
        </div>
      </div>
      {!alerts.length && <p className="soc-empty">{priority ? 'No open high or critical alerts.' : 'No events recorded.'}</p>}
      {alerts.map(e => <button key={e.event_id} className="soc-alert" onClick={() => setEventId(e.event_id)}>
        <span className={'sev ' + e.severity}>{e.severity}</span>
        <span className="event-name"><b>{e.threat_category}</b>{e.is_simulated && <SimulatedBadge/>}</span>
        <span className="soc-note origin truncate" title={e.event_source}>{e.source_ip || e.event_source}</span>
        <span className="soc-note">{e.is_acknowledged ? 'Reviewed' : 'Unreviewed'}</span>
        <time className="soc-note" title={time(e.timestamp).toLocaleString()}>{time(e.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</time>
        <ChevronRight className="arrow" size={15}/>
      </button>)}
    </section>}
    {!paused && metrics && <details className="soc-panel">
      <summary className="cursor-pointer font-semibold text-sm">Monitoring coverage and integrations</summary>
      <p className="soc-note mt-3">All stored events · {fmt(metrics.total_events_analyzed)} total · {fmt(metrics.simulated_events_total ?? 0)} simulated</p>
      <p className="soc-note">{fmt(metrics.active_employees_monitored)} active employees · {fmt(metrics.suspicious_urls_total)} flagged URLs · {fmt(metrics.secret_leaks_total)} active secret findings</p>
      <p className="soc-note">{metrics.reputation_service_status} · {metrics.zetaris_connected_sources} Zetaris sources last reported OK</p>
      <button className="soc-link mt-2" onClick={() => onNavigateToTab('zetaris')}>Review data sources</button>
    </details>}
    {eventId && <EventInvestigation key={eventId} eventId={eventId} onClose={() => setEventId(null)}
      onChanged={() => refresh.current()} onOpenIncident={id => { setEventId(null); onSelectIncident?.(id); }} />}
  </div>;
}
