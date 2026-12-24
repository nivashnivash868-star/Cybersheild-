import { Analytics } from '../../types';

export const fmt = (n: number) => n.toLocaleString();
export const time = (iso: string) => new Date(/[zZ]$|[+-]\d\d:?\d\d$/.test(iso) ? iso : iso + 'Z');
export const ranges = [[1, '24 hours'], [7, '7 days'], [30, '30 days'], [90, '90 days']] as const;

export function totals(report: Analytics) {
  return report.trend.reduce((out, row) => ({
    events: out.events + row.events, flagged: out.flagged + row.flagged, simulated: out.simulated + row.simulated,
  }), { events: 0, flagged: 0, simulated: 0 });
}
