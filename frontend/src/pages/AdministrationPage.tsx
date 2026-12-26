import React, { useCallback, useEffect, useState } from 'react';
import { ShieldCheck, UserPlus, RefreshCw, Search, BadgeCheck, TriangleAlert } from 'lucide-react';
import { api } from '../api/client';
import { AdminUser, AuditEntry, IntegrationRow, PermissionRow, SettingDef, UserRole, UserSession } from '../types';

interface Props {
  currentUser: UserSession;
}

const ROLES: UserRole[] = ['Super Admin', 'Security Administrator', 'SOC Analyst', 'Employee'];
const when = (iso: string | null) => (iso ? new Date(/[zZ]$/.test(iso) ? iso : iso + 'Z').toLocaleString() : 'never');

const field = 'px-3 py-1.5 text-xs bg-slate-50 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-white';
const card = 'bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800';

function composeInvite(email: string) {
  const link = window.location.origin + '/';
  const body = [
    'Hello,', '',
    'Your CyberShield AI account is ready. Sign in with your work email at ' + link,
    'You can also install the app at ' + link + '?install=1',
    '', 'Your administrator will share your temporary password separately. Change it at first sign-in.',
    'If you did not expect this invitation, contact your administrator.'
  ].join('\n');
  const query = new URLSearchParams({ view: 'cm', fs: '1', to: email, su: 'Your CyberShield AI invitation', body });
  return 'https://mail.google.com/mail/?' + query.toString();
}

export const AdministrationPage: React.FC<Props> = ({ currentUser }) => {
  const isSuper = currentUser.role === 'Super Admin';
  const roleChoices: UserRole[] = ['Security Administrator', 'SOC Analyst', 'Employee'];
  const [tab, setTab] = useState<'users' | 'audit' | 'config'>('users');
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // users
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [form, setForm] = useState({ email: '', full_name: '', role: 'SOC Analyst', department: '', temporary_password: '' });
  const [invites, setInvites] = useState<Awaited<ReturnType<typeof api.getInvites>> | null>(null);
  const [passwordTarget, setPasswordTarget] = useState<AdminUser | null>(null);
  const [replacement, setReplacement] = useState('');
  const [deleteTarget, setDeleteTarget] = useState<AdminUser | null>(null);
  const [confirmation, setConfirmation] = useState('');
  const [settings, setSettings] = useState<SettingDef[]>([]);
  const [draft, setDraft] = useState<Record<string, number | string>>({});
  const [integrations, setIntegrations] = useState<IntegrationRow[]>([]);
  const [matrix, setMatrix] = useState<PermissionRow[]>([]);

  // audit
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [search, setSearch] = useState('');
  const [integrity, setIntegrity] = useState<{ valid: boolean; checked: number; first_bad_id: number | null } | null>(null);

  const loadUsers = useCallback(async () => {
    try { setUsers(await api.getUsers()); if (isSuper) setInvites(await api.getInvites()); } catch (e: any) { setError(e.message); }
  }, [isSuper]);

  const loadConfig = useCallback(async () => {
    try {
      const [s, i, m] = await Promise.all([api.getSecuritySettings(), api.getIntegrations(), api.getPermissions()]);
      setSettings(s);
      setDraft(Object.fromEntries(s.map((x) => [x.key, x.value])));
      setIntegrations(i);
      setMatrix(m);
    } catch (e: any) { setError(e.message); }
  }, []);

  const loadAudit = useCallback(async () => {
    try { setEntries(await api.getAudit({ q: search.trim() || undefined, limit: 100 })); } catch (e: any) { setError(e.message); }
  }, [search]);

  useEffect(() => { if (tab !== 'users') return; void loadUsers(); const timer = window.setInterval(loadUsers, 5000); return () => clearInterval(timer); }, [tab, loadUsers]);
  useEffect(() => { if (tab === 'audit') void loadAudit(); }, [tab, loadAudit]);
  useEffect(() => { if (tab === 'config') void loadConfig(); }, [tab, loadConfig]);

  const act = async (label: string, fn: () => Promise<unknown>, after?: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await fn();
      setNotice(label);
      if (after) await after();
    } catch (e: any) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const createUser = (e: React.FormEvent) => {
    e.preventDefault();
    void act(`Created ${form.email}. Check the invitation status below. Share the temporary password privately.`, async () => {
      await api.createUser({
        email: form.email, full_name: form.full_name, role: form.role, department: form.department || undefined,
        temporary_password: form.temporary_password,
      });
      setForm({ email: '', full_name: '', role: 'SOC Analyst', department: '', temporary_password: '' });
    }, loadUsers);
  };

  const tabBtn = (id: 'users' | 'audit' | 'config', label: string) => (
    <button onClick={() => setTab(id)} className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition ${tab === id ? 'bg-sky-600 text-white' : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'}`}>
      {label}
    </button>
  );

  return (
    <div className="space-y-6">
      <div className="pb-2 border-b border-slate-200 dark:border-slate-800">
        <h1 className="text-xl sm:text-2xl font-bold tracking-tight text-slate-900 dark:text-white flex items-center gap-2">
          <ShieldCheck className="w-5 h-5 text-sky-500" /> Administration
        </h1>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">Accounts, access and the tamper-evident audit trail</p>
      </div>

      <div className="flex gap-2 border-b border-slate-200 dark:border-slate-800 pb-2">
        {tabBtn('users', 'Users')}
        {tabBtn('audit', 'Audit log')}
        {tabBtn('config', 'Security configuration')}
      </div>

      {error && <div role="alert" className="p-3 rounded-lg bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-900 text-red-700 dark:text-red-300 text-xs">{error}</div>}
      {notice && <div className="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/60 text-emerald-800 dark:text-emerald-300 text-xs">{notice}</div>}

      {tab === 'users' && (
        <>
          {isSuper && <div className={card + ' p-4 text-xs space-y-2'}>
            <div className="flex items-center justify-between"><h2 className="text-sm font-semibold">User onboarding</h2><span className={invites?.configured ? 'text-emerald-600' : 'text-amber-600'}>{invites?.configured ? 'Automatic invitations enabled' : 'Automatic email needs setup'}</span></div>
            <p className="text-slate-500">{invites?.configured
              ? 'Creating a user sends a sign-in link automatically. Share the temporary password separately.'
              : 'Use Compose in Gmail beside an active account to review and send an invitation manually. Passwords are never included.'}</p>
            {invites && !invites.configured && <details className="text-slate-600 dark:text-slate-300">
              <summary className="cursor-pointer font-semibold">Enable automatic email</summary>
              <p className="mt-2">For a Gmail owner, create a <a className="underline" href="https://myaccount.google.com/apppasswords" target="_blank" rel="noreferrer">Google app password</a>. Save it privately as <code>GMAIL_APP_PASSWORD</code> in the production environment and redeploy. You can also configure an SMTP provider. Use Resend invite for existing accounts.</p>
            </details>}
          </div>}
          {isSuper && <form onSubmit={createUser} className={card + ' p-4 grid gap-3 md:grid-cols-6 items-end'}>
            <label className="text-xs font-semibold text-slate-700 dark:text-slate-300 md:col-span-2">Work email
              <input required type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} className={field + ' w-full mt-1'} />
            </label>
            <label className="text-xs font-semibold text-slate-700 dark:text-slate-300 md:col-span-2">Full name
              <input required value={form.full_name} onChange={(e) => setForm({ ...form, full_name: e.target.value })} className={field + ' w-full mt-1'} />
            </label>
            <label className="text-xs font-semibold text-slate-700 dark:text-slate-300">Role
              <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })} className={field + ' w-full mt-1'}>
                {roleChoices.map((r) => <option key={r}>{r}</option>)}
              </select>
            </label>
            <label className="text-xs font-semibold text-slate-700 dark:text-slate-300">Department
              <input value={form.department} onChange={(e) => setForm({ ...form, department: e.target.value })} className={field + ' w-full mt-1'} />
            </label>
            <label className="md:col-span-3 text-xs font-semibold text-slate-700 dark:text-slate-300">Temporary password (12+ characters)
              <input required minLength={12} maxLength={256} type="password" autoComplete="new-password" value={form.temporary_password} onChange={(e) => setForm({ ...form, temporary_password: e.target.value })} className={field + ' w-full mt-1'} />
            </label>
            <div className="md:col-span-3 flex items-end">
              <button disabled={busy} className="flex items-center gap-1.5 px-3.5 py-2 bg-sky-600 hover:bg-sky-700 text-white rounded-lg text-xs font-semibold disabled:opacity-50">
                <UserPlus className="w-3.5 h-3.5" /> Create user
              </button>
            </div>
          </form>}

          <div className={card + ' overflow-hidden'}>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="bg-slate-50 dark:bg-slate-800/60 text-slate-500 dark:text-slate-400 uppercase tracking-wider text-[11px]">
                    <th className="py-3 px-4">User</th><th className="py-3 px-4">Role</th><th className="py-3 px-4">MFA</th>
                    <th className="py-3 px-4">Last sign-in</th><th className="py-3 px-4">Status</th>{isSuper && <th className="py-3 px-4">Invitation</th>}<th className="py-3 px-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {users.map((u) => {
                    const self = u.id === currentUser.id;
                    const invite = invites?.invitations[u.email];
                    return (
                      <tr key={u.id}>
                        <td className="py-3 px-4"><div className="font-semibold text-slate-900 dark:text-white">{u.full_name}</div><div className="text-slate-500 font-mono">{u.email}</div></td>
                        <td className="py-3 px-4">
                          <select disabled={self || busy || !isSuper} value={u.role}
                            onChange={(e) => void act(`Role for ${u.email} is now ${e.target.value}. Their sessions were signed out.`, () => api.updateUser(u.id, { role: e.target.value }), loadUsers)}
                            className={field}>
                            {roleChoices.concat(roleChoices.includes(u.role) ? [] : [u.role]).map((r) => <option key={r}>{r}</option>)}
                          </select>
                        </td>
                        <td className="py-3 px-4">{u.mfa_enabled ? <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400"><BadgeCheck className="w-3.5 h-3.5" />On</span> : <span className="text-slate-500">Off</span>}</td>
                        <td className="py-3 px-4 text-slate-600 dark:text-slate-400">{when(u.last_login)}</td>
                        <td className="py-3 px-4">{u.is_active ? 'Active' : <span className="text-red-600 dark:text-red-400 font-semibold">Deactivated</span>}</td>
                        {isSuper && <td className="py-3 px-4"><span title={invite?.error || undefined} className={invite?.status === 'SENT' ? 'text-emerald-600' : 'text-slate-500'}>{invite?.status === 'SENT' ? 'Accepted by mail server' : invite?.status === 'NOT_CONFIGURED' ? 'Not sent · setup needed' : invite?.status?.replace('_', ' ') || '—'}</span>
                          {invite?.error && <p className="text-red-600 text-xs mt-1">{invite.error}</p>}</td>}
                        <td className="py-3 px-4 text-right whitespace-nowrap space-x-3">
                          {isSuper && !self && <>
                          {u.is_active && invites && (!invites.configured || invite?.status === 'FAILED') && (
                            <a className="font-semibold text-sky-600 hover:underline" target="_blank" rel="noreferrer" href={composeInvite(u.email)}>Compose in Gmail</a>
                          )}
                          {u.is_active && invites?.configured && <button disabled={busy || invite?.status === 'SENDING'} onClick={() => void act(`Invitation requested for ${u.email}. Check delivery status.`, () => api.resendInvite(u.id), loadUsers)} className="text-violet-600 dark:text-violet-400 font-semibold hover:underline disabled:opacity-50">Resend invite</button>}
                          <button disabled={busy} onClick={() => void act(`MFA reset for ${u.email}. They must enrol again.`, () => api.resetUserMfa(u.id), loadUsers)} className="text-sky-600 dark:text-sky-400 font-semibold hover:underline disabled:opacity-50">Reset MFA</button>
                          <button disabled={busy} onClick={() => void act(`Signed ${u.email} out everywhere.`, () => api.revokeUserSessions(u.id))} className="text-sky-600 dark:text-sky-400 font-semibold hover:underline disabled:opacity-50">Sign out</button>
                          <button disabled={busy} onClick={() => {setReplacement(''); setPasswordTarget(u);}} className="text-sky-600 font-semibold hover:underline">Set password</button>
                          <button disabled={busy} onClick={() => {setConfirmation(''); setDeleteTarget(u);}} className="text-red-600 font-semibold hover:underline">Delete</button>
                          {!self && (
                            <button disabled={busy} onClick={() => void act(`${u.email} is now ${u.is_active ? 'deactivated' : 'active'}.`, () => api.updateUser(u.id, { is_active: !u.is_active }), loadUsers)}
                              className={`font-semibold hover:underline disabled:opacity-50 ${u.is_active ? 'text-red-600 dark:text-red-400' : 'text-emerald-600 dark:text-emerald-400'}`}>
                              {u.is_active ? 'Deactivate' : 'Reactivate'}
                            </button>
                          )}
                          </>}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {passwordTarget && <div role="dialog" aria-modal="true" className="fixed inset-0 z-50 bg-slate-950/70 flex items-center justify-center p-4"><form className={card + ' p-6 w-full max-w-md space-y-4'} onSubmit={e => { e.preventDefault(); void act('Temporary password updated. Sessions revoked.', async () => { await api.setTemporaryPassword(passwordTarget.id, replacement); setPasswordTarget(null); setReplacement(''); }, loadUsers); }}>
        <h2 className="font-bold">Set temporary password</h2><p className="text-xs text-slate-500">{passwordTarget.email} · Share the new password privately.</p><input aria-label="New temporary password" autoFocus type="password" required minLength={12} autoComplete="new-password" value={replacement} onChange={e => setReplacement(e.target.value)} className={field + ' w-full'} />{error && <p role="alert" className="text-red-600 text-xs">{error}</p>}
        <div className="flex justify-end gap-3"><button type="button" onClick={() => {setPasswordTarget(null); setReplacement('');}}>Cancel</button><button disabled={busy} className="px-4 py-2 bg-sky-600 text-white rounded-lg">Set password</button></div></form></div>}
      {deleteTarget && <div role="dialog" aria-modal="true" className="fixed inset-0 z-50 bg-slate-950/70 flex items-center justify-center p-4"><form className={card + ' p-6 w-full max-w-md space-y-4'} onSubmit={e => { e.preventDefault(); if (confirmation !== deleteTarget.email) return; void act('Account deleted. Sessions and reset links revoked; audit history preserved.', async () => {await api.deleteUser(deleteTarget.id); setDeleteTarget(null);}, loadUsers); }}>
        <h2 className="font-bold text-red-600">Delete account</h2><p className="text-sm">Permanently remove access for {deleteTarget.email}? Type their email to confirm. Historical incidents and audit logs are retained.</p><input aria-label="Confirm account email" autoFocus value={confirmation} onChange={e => setConfirmation(e.target.value)} className={field + ' w-full'} />{error && <p role="alert" className="text-red-600 text-xs">{error}</p>}
        <div className="flex justify-end gap-3"><button type="button" onClick={() => setDeleteTarget(null)}>Cancel</button><button disabled={busy || confirmation !== deleteTarget.email} className="px-4 py-2 bg-red-600 text-white rounded-lg disabled:opacity-50">Delete account</button></div></form></div>}
      {tab === 'audit' && (
        <>
          <div className="flex flex-wrap items-center gap-3">
            <div className="relative">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2" />
              <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search actor, action or details…" className={field + ' pl-9 w-72'} />
            </div>
            <button onClick={() => void loadAudit()} aria-label="Refresh" className="p-1.5 text-slate-500 hover:text-sky-600"><RefreshCw className="w-4 h-4" /></button>
            {isSuper && (
              <button disabled={busy} onClick={() => void act('Integrity check finished.', async () => setIntegrity(await api.verifyAudit()))}
                className="ml-auto flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 dark:bg-slate-700 text-white rounded-lg text-xs font-semibold disabled:opacity-50">
                <ShieldCheck className="w-3.5 h-3.5" /> Verify integrity
              </button>
            )}
          </div>

          {integrity && (
            <div className={`p-3 rounded-lg text-xs flex items-center gap-2 border ${integrity.valid ? 'bg-emerald-50 dark:bg-emerald-950/50 border-emerald-200 dark:border-emerald-900 text-emerald-800 dark:text-emerald-300' : 'bg-red-50 dark:bg-red-950/50 border-red-200 dark:border-red-900 text-red-700 dark:text-red-300'}`}>
              {integrity.valid ? <BadgeCheck className="w-4 h-4" /> : <TriangleAlert className="w-4 h-4" />}
              {integrity.valid
                ? `The chain is intact: ${integrity.checked} entries checked, none altered.`
                : `The chain is BROKEN at entry #${integrity.first_bad_id}: that entry or an earlier one was changed or removed.`}
            </div>
          )}

          <div className={card + ' overflow-hidden'}>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="bg-slate-50 dark:bg-slate-800/60 text-slate-500 dark:text-slate-400 uppercase tracking-wider text-[11px]">
                    <th className="py-3 px-4">When</th><th className="py-3 px-4">Actor</th><th className="py-3 px-4">Action</th>
                    <th className="py-3 px-4">Target</th><th className="py-3 px-4">Details</th><th className="py-3 px-4">From</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {entries.length === 0 && <tr><td colSpan={6} className="py-8 text-center text-slate-500">No entries match.</td></tr>}
                  {entries.map((a) => (
                    <tr key={a.id} title={a.request_id ? `Request ${a.request_id}` : undefined}>
                      <td className="py-2.5 px-4 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">{when(a.timestamp)}</td>
                      <td className="py-2.5 px-4 text-slate-900 dark:text-white break-all">{a.actor}</td>
                      <td className="py-2.5 px-4 font-semibold text-slate-800 dark:text-slate-200">{a.action}</td>
                      <td className="py-2.5 px-4 font-mono text-slate-600 dark:text-slate-400 break-all">{a.resource_type} {a.resource_id}</td>
                      <td className="py-2.5 px-4 text-slate-600 dark:text-slate-400 max-w-md">{a.details}</td>
                      <td className="py-2.5 px-4 font-mono text-slate-500">{a.ip_address ?? '-'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {tab === 'config' && (
        <div className="space-y-6">
          <section className={card + ' p-4 space-y-4'}>
            <div>
              <h2 className="text-sm font-bold text-slate-900 dark:text-white">Severity thresholds and alerting</h2>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">Applied by the automated triage tier. Every change is audited.</p>
            </div>
            <form onSubmit={(e) => { e.preventDefault(); const changed = Object.fromEntries(Object.entries(draft).filter(([k, v]) => settings.find((s) => s.key === k)?.value !== v)); if (Object.keys(changed).length) void act('Configuration saved.', () => api.putSecuritySettings(changed), loadConfig); }} className="grid gap-4 md:grid-cols-2">
              {settings.map((s) => (
                <label key={s.key} className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                  {s.label}
                  {s.type === 'int'
                    ? <input type="number" min={s.min} max={s.max} value={draft[s.key] ?? ''} onChange={(e) => setDraft({ ...draft, [s.key]: Number(e.target.value) })} className={field + ' w-full mt-1'} />
                    : <select value={String(draft[s.key] ?? '')} onChange={(e) => setDraft({ ...draft, [s.key]: e.target.value })} className={field + ' w-full mt-1'}>{s.choices?.map((c) => <option key={c}>{c}</option>)}</select>}
                  <span className="block font-normal text-[11px] text-slate-500 mt-0.5">{s.help}{s.min !== undefined ? ` (${s.min}–${s.max}, default ${s.default})` : ` (default ${s.default})`}{s.updated_by ? ` Last changed by ${s.updated_by}.` : ''}</span>
                </label>
              ))}
              <div className="md:col-span-2"><button disabled={busy} className="px-3.5 py-2 bg-sky-600 hover:bg-sky-700 text-white rounded-lg text-xs font-semibold disabled:opacity-50">Save configuration</button></div>
            </form>
          </section>

          <section className={card + ' p-4 space-y-3'}>
            <h2 className="text-sm font-bold text-slate-900 dark:text-white">Security integrations</h2>
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {integrations.map((i) => (
                <li key={i.name} className="py-2 text-xs flex flex-wrap items-center gap-x-3">
                  <span className={`w-2 h-2 rounded-full ${i.configured ? 'bg-emerald-500' : 'bg-slate-300 dark:bg-slate-600'}`} />
                  <span className="font-semibold text-slate-900 dark:text-white w-64">{i.name}</span>
                  <span className="text-slate-500 flex-1">{i.configured ? 'Connected' : 'Not connected'} · {i.detail}{i.synthetic ? ' · data marked simulated' : ''}</span>
                </li>
              ))}
            </ul>
            <p className="text-[11px] text-slate-500">Credentials are set in the server environment, never in the browser. Firewall feed credentials are managed on the Blocklist page; alert rules on SOC Operations.</p>
          </section>

          <section className={card + ' overflow-hidden'}>
            <h2 className="text-sm font-bold text-slate-900 dark:text-white p-4 pb-2">Role permissions</h2>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead><tr className="bg-slate-50 dark:bg-slate-800/60 text-slate-500 dark:text-slate-400 uppercase tracking-wider text-[11px]"><th className="py-2 px-4">Capability</th>{ROLES.map((r) => <th key={r} className="py-2 px-3">{r}</th>)}</tr></thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {matrix.map((m) => (
                    <tr key={m.capability}>
                      <td className="py-2 px-4 text-slate-800 dark:text-slate-200">{m.capability}</td>
                      {ROLES.map((r) => <td key={r} className="py-2 px-3">{m[r] === true ? <span className="text-emerald-600 dark:text-emerald-400 font-bold">Yes</span> : m[r] === false ? <span className="text-slate-300 dark:text-slate-600">—</span> : <span className="text-amber-600 dark:text-amber-400">{String(m[r])}</span>}</td>)}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}
    </div>
  );
};
