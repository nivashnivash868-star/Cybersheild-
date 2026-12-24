import { useEffect, useState } from 'react';
import { Download, Printer, RefreshCw } from 'lucide-react';
import { api } from '../api/client';
import { Analytics } from '../types';
import { SecuritySummary } from '../components/charts/SecuritySummary';
import { fmt, ranges, time, totals } from '../components/charts/analytics';
import { SimulatedBadge } from '../components/common/Simulated';

function csvCell(input: string | number) {
  const value = String(input).replace(/[\r\n\t]/g, ' ');
  const safe = /^\s*[=+@-]/u.test(value) ? "'" + value : value;
  return '"' + safe.replace(/"/g, '""') + '"';
}

function download(report: Analytics) {
  const rows = [
    ['from_utc_exclusive', 'to_utc_inclusive', 'include_simulated', 'group', 'label', 'count', 'flagged', 'simulated'],
    ...[
      ...report.trend.map(t => ['interval_end_utc', t.end, t.events, t.flagged, t.simulated]),
      ...report.categories.map(c => ['top_category', c.category, c.count, '', '']),
      ...Object.entries(report.severity).map(([k, n]) => ['severity', k, n, '', '']),
      ...Object.entries(report.incidents).map(([k, n]) => ['incident_status', k, n, '', '']),
      ['incidents', 'with_simulated_events', report.simulated_incidents, '', ''],
    ].map(row => [report.from_utc, report.to_utc, String(report.include_simulated), ...row]),
  ];
  const csv = rows.map(row => row.map(csvCell).join(',')).join('\r\n');
  const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = `cybershield-${report.days}d-${report.to_utc.slice(0, 10)}.csv`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function ReportsPage() {
  const [days, setDays] = useState(7);
  const [include, setInclude] = useState(true);
  const [version, setVersion] = useState(0);
  const [report, setReport] = useState<Analytics>();
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();

    api.getAnalytics(days, include, AbortSignal.any([controller.signal, AbortSignal.timeout(20000)]))
      .then(value => { if (!controller.signal.aborted) setReport(value); })
      .catch(e => { if (!controller.signal.aborted) setError(e.message); });
    return () => controller.abort();
  }, [days, include, version]);

  const reload = () => { setReport(undefined); setError(''); };
  const data = report?.days === days && report.include_simulated === include ? report : undefined;
  const counts = data && totals(data);
  return <div className="soc soc-report">
    <div className="soc-head">
      <h1>Security reports</h1>
      <div className="soc-tools">
        <select className="soc-picker" aria-label="Reporting period" value={days} onChange={e => { reload(); setDays(Number(e.target.value)); }}>
          {ranges.map(([value, label]) => <option key={value} value={value}>Last {label}</option>)}
        </select>
        <button className="soc-btn" aria-label="Refresh report" onClick={() => { reload(); setVersion(v => v + 1); }}><RefreshCw size={14}/></button>
        <button className="soc-btn" disabled={!data} onClick={() => window.print()}><Printer size={14}/> Print / PDF</button>
        <button className="soc-btn primary" disabled={!data} onClick={() => data && download(data)}><Download size={14}/> Export CSV</button>
      </div>
    </div>
    <label className="soc-tools text-xs"><input type="checkbox" checked={include} onChange={e => { reload(); setInclude(e.target.checked); }} />
      Include simulated events and incidents with mixed or unknown sources</label>
    {error && <p role="alert" className="text-sm text-red-600 dark:text-red-300">{error}</p>}
    {!error && !data && <p role="status" className="soc-empty">Preparing report…</p>}
    {data && counts && <>
      <p className="soc-note">{time(data.from_utc).toLocaleString()} – {time(data.to_utc).toLocaleString()} (local time)
        {!include && ' · Excludes simulated events, mixed incidents and unlinked incidents'}</p>
      {(counts.simulated > 0 || data.simulated_incidents > 0) && <div className="soc-sim"><SimulatedBadge />
        {fmt(counts.simulated)} events and {fmt(data.simulated_incidents)} incidents include test data.</div>}
      <div className="soc-stats">
        {([['Events', counts.events], ['Flagged events', counts.flagged], ['Critical events', data.severity.Critical ?? 0],
          ['Incidents created', Object.values(data.incidents).reduce((a, b) => a + b, 0)]] as const)
          .map(([name, value]) => <div key={name} className="soc-stat"><span className="stat-name">{name}</span>
            <strong>{fmt(value)}</strong></div>)}
      </div>
      <SecuritySummary report={data}/>
      <div className="grid gap-4 lg:grid-cols-2">
        {[{ title: 'Event severity', rows: data.severity, fields: ['Critical', 'High', 'Medium', 'Low'] },
          { title: 'Current status of incidents created in this period', rows: data.incidents,
            fields: ['New', 'Investigating', 'Contained', 'Resolved', 'False Positive'] }].map(group =>
          <section className="soc-panel" key={group.title}>
            <h2>{group.title}</h2>
            <dl className="mt-3 divide-y divide-slate-100 dark:divide-slate-800">
              {[...new Set([...group.fields, ...Object.keys(group.rows)])].map(key =>
                <div key={key} className="soc-head text-xs py-2"><dt>{key}</dt><dd>{fmt(group.rows[key] ?? 0)}</dd></div>)}
            </dl>
          </section>)}
      </div>
    </>}
  </div>;
}
