import { useEffect, useState } from 'react';
import { api } from '../api/client';
import { MonitoringSource } from '../types';
import { SimulatedBadge } from '../components/common/Simulated';
import { fmt, time } from '../components/charts/analytics';

export function MonitoringSourcesPage() {
  const [sources, setSources] = useState<MonitoringSource[]>();
  const [canSimulate, setCanSimulate] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const [rows, permissions] = await Promise.all([api.getMonitoringSources(), api.monitoringCapabilities()]);
        if (active) { setSources(rows); setCanSimulate(permissions.can_simulate); setError(''); }
      } catch (e) {
        if (active) setError(e instanceof Error ? e.message : 'Could not load sources.');
      }
    }
    void load();
    const timer = window.setInterval(() => { if (!document.hidden) void load(); }, 20000);
    return () => { active = false; window.clearInterval(timer); };
  }, []);
  const pulse = async (id: string) => {
    setBusy(true);
    setNotice('');
    try {
      const entry = await api.simulateMonitoringPulse(id);
      setNotice('Created simulated event ' + entry.event_id);
      setSources(await api.getMonitoringSources());
    } catch (e) { setError(e instanceof Error ? e.message : 'Simulation failed.'); }
    finally { setBusy(false); }
  };
  return <section className="soc-panel">
    <h2>Registered sensors</h2>
    <p className="soc-note mt-1 mb-3">Last reported status and heartbeat · Refreshes every 20 seconds</p>
    {notice && <p role="status" className="soc-note">{notice}</p>}
    {error && <p role="alert" className="text-sm text-red-500">{error}</p>}
    {!sources && !error && <p className="soc-empty">Loading sensors…</p>}
    {sources?.length === 0 && <p className="soc-empty">No sensors registered.</p>}
    {sources?.map(s => <div className="soc-head py-4 border-t border-slate-200 dark:border-slate-800" key={s.source_id}>
      <div><div className="soc-tools text-sm font-medium">{s.name} {s.is_simulated && <SimulatedBadge/>}</div>
        <p className="soc-note mt-1">{s.source_type} · {s.status} · {time(s.last_heartbeat).toLocaleString()}</p></div>
      <div className="soc-tools"><span className="soc-note">{fmt(s.events_ingested_count)} events</span>
        {canSimulate && s.is_simulated && <button className="soc-btn" disabled={busy} onClick={() => void pulse(s.source_id)}>Simulate event</button>}
      </div>
    </div>)}
  </section>;
}
