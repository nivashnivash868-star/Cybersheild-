import { useEffect, useRef, useState } from 'react';
import { ChevronRight, RefreshCw } from 'lucide-react';
import { api } from '../api/client';
import { SecurityEvent } from '../types';
import { SimulatedBadge } from '../components/common/Simulated';
import { EventInvestigation } from '../components/investigation/EventInvestigation';
import { time } from '../components/charts/analytics';
import '../components/charts/security.css';
import { MonitoringSourcesPage } from './MonitoringSourcesPage';

const groups = { all: 'All events', web: 'Web', email: 'Email', files: 'Files & data', sources: 'Sensors' };
type Group = keyof typeof groups;

interface Props {
  initialSubTab?: Group;
  onSelectIncident: (id: string) => void;
}

export function MonitoringCenterPage({ initialSubTab = 'all', onSelectIncident }: Props) {
  const [channel, setChannel] = useState<Group>(initialSubTab);
  return <div className="soc">
    <div className="soc-head">
      <h1>Monitoring center</h1>
      <div className="soc-tabs flex-wrap">
        {(Object.keys(groups) as Group[]).map(k => <button key={k} aria-pressed={channel === k}
          onClick={() => setChannel(k)}>{groups[k]}</button>)}
      </div>
    </div>
    {channel === 'sources' ? <MonitoringSourcesPage/> :
      <EventFeed key={channel} channel={channel} onSelectIncident={onSelectIncident}/>}
  </div>;
}

function EventFeed({ channel, onSelectIncident }: { channel: Group; onSelectIncident: Props['onSelectIncident'] }) {
  const [severity, setSeverity] = useState('All');
  const [hours, setHours] = useState(24);
  const [search, setSearch] = useState('');
  const [rows, setRows] = useState<SecurityEvent[]>();
  const [error, setError] = useState('');
  const [updated, setUpdated] = useState<Date>();
  const [selected, setSelected] = useState<string | null>(null);
  const [page, setPage] = useState(0);
  const refresh = useRef<() => void>(() => {});
  const reset = () => { setRows(undefined); setError(''); setPage(0); };

  useEffect(() => {
    const controller = new AbortController();
    let busy = false;
    let stream: EventSource | undefined;
    async function load() {
      if (busy || controller.signal.aborted) return;
      busy = true;
      try {
        const result = await api.getEvents({ channel: channel === 'all' ? undefined : channel, severity, hours,
          search: search.trim(), offset: page * 25, limit: 26 },
          AbortSignal.any([controller.signal, AbortSignal.timeout(12000)]));
        if (!controller.signal.aborted) {
          setRows(result);
          setUpdated(new Date());
          setError('');
        }
      } catch (e) {
        if (!controller.signal.aborted) setError(e instanceof Error ? e.message : 'Could not load events.');
      } finally { busy = false; }
    }
    refresh.current = () => void load();
    const timer = window.setTimeout(() => void load(), 250);
    const onVisibility = () => {
      stream?.close();
      if (document.hidden || page !== 0 || !window.EventSource) return;
      stream = api.monitor();
      stream.onmessage = ({ data }) => { if (data === 'refresh') void load(); };
    };
    // Start a stream only after the filter settles. Keep historical pages stable.
    const start = window.setTimeout(() => {
      onVisibility();
      document.addEventListener('visibilitychange', onVisibility);
    }, 800);
    const poll = window.setInterval(() => {
      if (page === 0 && !document.hidden) void load();
    }, 15000);
    return () => {
      controller.abort();
      document.removeEventListener('visibilitychange', onVisibility);
      stream?.close();
      window.clearTimeout(start);
      window.clearTimeout(timer);
      window.clearInterval(poll);
    };
  }, [channel, severity, search, hours, page]);

  return <>
    <div className="soc-tools">
      <input aria-label="Search events" className="soc-picker min-w-0 flex-1" placeholder="Search events, sources or indicators"
        maxLength={128} value={search} onChange={e => { reset(); setSearch(e.target.value); }}/>
      <select className="soc-picker" aria-label="Severity" value={severity} onChange={e => { reset(); setSeverity(e.target.value); }}>
        <option value="All">All severities</option>
        {['Critical', 'High', 'Medium', 'Low'].map(s => <option key={s}>{s}</option>)}
      </select>
      <select className="soc-picker" aria-label="Time range" value={hours} onChange={e => { reset(); setHours(Number(e.target.value)); }}>
        <option value="1">Last hour</option><option value="24">Last 24 hours</option>
        <option value="168">Last 7 days</option><option value="720">Last 30 days</option>
      </select>
      <button className="soc-btn" aria-label="Refresh events" onClick={() => refresh.current()}><RefreshCw size={15}/></button>
    </div>
    {error && <p className="text-sm text-red-600 dark:text-red-300" role="alert">{error}</p>}
    <div className="soc-panel" style={{ padding: 0 }}>
      <div className="soc-head px-5 py-4">
        <h2>{groups[channel]}</h2>
        <p className="soc-note">{page === 0 ? 'Auto-refresh' : 'Manual refresh'}{rows && updated && ' · Updated ' + updated.toLocaleTimeString()}</p>
      </div>
      {!rows && !error && <p className="soc-empty">Loading events…</p>}
      {rows?.length === 0 && <p className="soc-empty">No matching events in this period.</p>}
      {rows?.slice(0, 25).map(e => <button key={e.event_id} className="soc-alert" onClick={() => setSelected(e.event_id)}>
        <span className={'sev ' + e.severity}>{e.severity}</span>
        <span className="event-name"><b>{e.threat_category}</b>{e.is_simulated && <SimulatedBadge/>}</span>
        <span className="soc-note origin truncate" title={e.event_source}>{e.event_source}</span>
        <span className="soc-note">Risk {e.risk_score}</span>
        <time className="soc-note">{time(e.timestamp).toLocaleString([], { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })}</time>
        <ChevronRight className="arrow" size={15}/>
      </button>)}
      <div className="soc-head px-5 py-3">
        <button className="soc-btn" disabled={!page} onClick={() => { setRows(undefined); setPage(page - 1); }}>Previous</button>
        <span className="soc-note">Page {page + 1}</span>
        <button className="soc-btn" disabled={!rows || rows.length <= 25} onClick={() => { setRows(undefined); setPage(page + 1); }}>Next</button>
      </div>
    </div>
    {selected && <EventInvestigation key={selected} eventId={selected} onClose={() => setSelected(null)}
      onChanged={() => refresh.current()} onOpenIncident={onSelectIncident}/>}
  </>;
}
