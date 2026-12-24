import { useId } from 'react';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Analytics } from '../../types';
import { useTheme } from '../../context/ThemeContext';
import './security.css';

import { fmt, time, totals } from './analytics';

export function SecuritySummary({ report }: { report: Analytics }) {
  const gradient = useId().replace(/[^a-zA-Z0-9]/g, '');
  const { theme } = useTheme();
  const accent = theme === 'dark' ? '#38bdf8' : '#0879c7';
  const number = totals(report).events;
  const interval = report.days === 1 ? 'Hour' : report.days === 90 ? '3-day period' : 'Day';
  const label = (iso: string) => time(iso).toLocaleString([], report.days === 1
    ? { hour: '2-digit', minute: '2-digit' } : { day: 'numeric', month: 'short' });
  return <div className="soc-plots">
    <section className="soc-panel min-w-0">
      <div className="soc-head">
        <h2>Event volume</h2>
        <div className="flex gap-4 text-xs">
          <span><i style={{ background: accent }} /> All events</span>
          <span><i style={{ background: '#e08832' }} /> Flagged</span>
        </div>
      </div>
      {number ? <div className="h-48 mt-4">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={report.trend} margin={{ left: -24, right: 12, top: 8 }} accessibilityLayer>
            <defs><linearGradient id={gradient} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={accent} stopOpacity={0.26} />
              <stop offset="100%" stopColor={accent} stopOpacity={0.02} />
            </linearGradient></defs>
            <CartesianGrid vertical={false} stroke="var(--line)" strokeDasharray="4 4" />
            <XAxis dataKey="end" tickFormatter={label} minTickGap={24} tickMargin={8} tickLine={false}
              axisLine={false} tick={{ fill: 'var(--muted)', fontSize: 11 }} />
            <YAxis allowDecimals={false} tickLine={false} axisLine={false} tick={{ fill: 'var(--muted)', fontSize: 11 }} />
            <Tooltip labelFormatter={value => new Date(String(value)).toLocaleString()}
              contentStyle={{ background: 'var(--paper)', border: '1px solid var(--line)', borderRadius: 8, fontSize: 12 }} />
            <Area type="linear" name="All events" dataKey="events" stroke={accent} strokeWidth={2.5}
              fill={`url(#${gradient})`} isAnimationActive={false} />
            <Area type="linear" name="Flagged" dataKey="flagged" stroke="#e08832" strokeWidth={2}
              fill="none" isAnimationActive={false} />
          </AreaChart>
        </ResponsiveContainer>
      </div> : <p className="soc-empty">No events in this period.</p>}
      <p className="soc-note">{interval} ending in local time · Flagged at risk 35 or above</p>
    </section>
    <section className="soc-panel min-w-0">
      <div className="soc-head"><h2>Top categories</h2><span className="soc-note">Events</span></div>
      {report.categories.length === 0 && <p className="soc-empty">No categories recorded.</p>}
      <div className="space-y-3 mt-4">
        {report.categories.map(row => <div key={row.category}>
          <div className="flex gap-3 justify-between text-xs mb-1">
            <span className="truncate" title={row.category + " · " + Math.round(row.count * 100 / Math.max(number, 1)) + "% of events"}>{row.category}</span><b>{fmt(row.count)}</b>
          </div>
          <div className="soc-track"><span style={{ width: (100 * row.count / Math.max(number, 1)) + '%' }} /></div>
        </div>)}
      </div>
    </section>
  </div>;
}
