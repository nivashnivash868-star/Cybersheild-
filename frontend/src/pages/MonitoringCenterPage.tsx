import React, { useEffect, useState } from 'react';
import { Activity, Download, RefreshCw, Radio } from 'lucide-react';
import { MonitoringSourcesPage } from './MonitoringSourcesPage';
import { api } from '../api/client';
import { SecurityEvent } from '../types';

type Surface = 'web' | 'email' | 'files' | 'sources';
const fields = 'rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs';
const shell = 'rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900';
const titles = {web:'Web activity', email:'Email security', files:'File & data monitoring', sources:'Telemetry sources'};
export function csvDownload(filename: string, cells: unknown[][]) {
  const escape = (v: unknown) => { let s = String(v ?? ''); if (/^[\s]*[=+\-@]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g,'""') + '"'; };
  const url = URL.createObjectURL(new Blob([cells.map(r => r.map(escape).join(',')).join('\r\n')], {type:'text/csv;charset=utf-8'}));
  const a = document.createElement('a'); a.href = url; a.download = filename; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export const MonitoringCenterPage: React.FC<{initialSubTab?: Surface}> = ({initialSubTab='web'}) => {
  const [tab, setTab] = useState(initialSubTab);
  useEffect(() => setTab(initialSubTab), [initialSubTab]);
  const [days, setDays] = useState(1);
  const [severity, setSeverity] = useState('All');
  const [search, setSearch] = useState('');
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [error, setError] = useState('');
  const [updated, setUpdated] = useState<Date | null>(null);
  const [refresh, setRefresh] = useState(0);
  useEffect(() => {
    if (tab === 'sources') return;
    let active = true; let inFlight = false;
    setEvents([]); setUpdated(null);
    const load = async () => {
      if (inFlight) return; inFlight = true;
      try {
        const rows = await api.getEvents({surface:tab, actual_only:true, days, severity, search:search.trim(), limit:200});
        if (active) {setEvents(rows); setUpdated(new Date()); setError('');}
      } catch(e) { if(active) setError((e as Error).message); }
      finally {inFlight=false;}
    };
    void load(); const id = window.setInterval(load,5000);
    return () => {active=false; clearInterval(id);};
  }, [tab, days, severity, search, refresh]);
  return <div className="space-y-5">
    <div className="flex flex-wrap gap-2">{(Object.keys(titles) as Surface[]).map(v => <button key={v} onClick={() => setTab(v)} className={'px-3 py-2 rounded-lg text-xs font-semibold '+(v===tab?'bg-sky-600 text-white':'bg-slate-100 dark:bg-slate-800')}>{titles[v]}</button>)}</div>
    {tab==='sources' ? <MonitoringSourcesPage/> : <>
      <header className="flex flex-wrap items-center justify-between gap-3"><div><h1 className="text-2xl font-bold flex items-center gap-2"><Activity className="text-sky-500"/> {titles[tab]}</h1><p className="text-xs text-slate-500 mt-1">Actual stored telemetry only · refreshes every 5 seconds · latest 200 matching events</p></div>
      <span className={'text-xs font-semibold flex items-center gap-1 '+(error?'text-amber-600':'text-emerald-600')}><Radio size={15}/>{error?'Feed unavailable':updated?'Updated '+updated.toLocaleTimeString():'Connecting…'}</span></header>
      <div className={shell+' p-4 flex flex-wrap gap-2 items-center'}><select aria-label="Time range" className={fields} value={days} onChange={e=>setDays(+e.target.value)}><option value={1}>Last 24 hours</option><option value={7}>Last 7 days</option><option value={30}>Last 30 days</option></select>
      <select aria-label="Severity" className={fields} value={severity} onChange={e=>setSeverity(e.target.value)}>{['All','Critical','High','Medium','Low'].map(x=><option key={x}>{x}</option>)}</select>
      <input className={fields+' flex-1'} aria-label="Search events" placeholder="Find event, domain, source or account" value={search} onChange={e=>setSearch(e.target.value)}/>
      <button className={fields} onClick={()=>setRefresh(x=>x+1)}><RefreshCw size={15}/></button><button disabled={!updated || !!error} className="bg-sky-600 text-white rounded-lg px-3 py-2 flex gap-2 text-xs" onClick={()=>csvDownload('cybershield-events.csv',[['Time','Event','Source','Category','Severity','Risk','Status'],...events.map(e=>[e.timestamp,e.event_id,e.event_source,e.threat_category,e.severity,e.risk_score,e.analysis_status])])}><Download size={15}/> Export CSV</button></div>
      {error && <p role="alert" className="p-3 rounded-lg bg-red-50 text-red-700 text-sm">{error}. Any prior results may be stale.</p>}
      <div className={shell+' overflow-x-auto'}><table className="min-w-full text-left text-xs"><thead className="bg-slate-100 dark:bg-slate-800 text-slate-500"><tr>{['Time / ID','Source / Indicator','Threat','Risk','Status'].map(x=><th className="p-3" key={x}>{x}</th>)}</tr></thead><tbody>
        {events.map(e=><tr key={e.event_id} className="border-t border-slate-200 dark:border-slate-800"><td className="p-3 whitespace-nowrap">{new Date(e.timestamp.endsWith('Z')?e.timestamp:e.timestamp+'Z').toLocaleString()}<div className="text-slate-500 font-mono">{e.event_id}</div></td><td className="p-3">{e.event_source}<div className="text-slate-500 break-all">{e.domain||e.file_hash||e.source_ip||'—'}</div></td><td className="p-3">{e.threat_category}</td><td className={'p-3 font-semibold '+(['High','Critical'].includes(e.severity)?'text-red-600':'text-amber-600')}>{e.severity} · {e.risk_score}</td><td className="p-3">{e.analysis_status}</td></tr>)}
        {!events.length&&<tr><td colSpan={5} className="p-8 text-center text-slate-500">{updated?'No actual matching events. Connect authorized sources or submit a threat analysis.':'Waiting for telemetry…'}</td></tr>}</tbody></table></div></>}
  </div>;
};
