import { useCallback, useEffect, useMemo, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import {
  Activity, ArrowDownToLine, ArrowUpRight, BadgeCheck, BarChart3, Bell, Cable, Check, ChevronDown, Delete,
  CircleHelp, Clock3, LayoutDashboard, LockKeyhole, LogOut,
  Megaphone, MessageSquareText, Network, Pencil, Phone, Plus, Radio, RefreshCw, Search,
  ShieldCheck, Siren, Smartphone, Trash2, Users, X,
} from 'lucide-react';
import { api, json } from './api';

type PageId = 'overview' | 'users' | 'routing' | 'network' | 'sms' | 'broadcasts' | 'dongle' | 'calls' | 'analytics' | 'backups';
type Department = { id: number; name: string };
type Codec = 'ulaw' | 'alaw' | 'opus';
type Extension = {
  number: string; display_name: string; codecs: string; max_contacts: number;
  qualify_frequency: number; allow_outbound: number; department_id: number | null;
  department: string | null; priority: number; available: number; managed: number;
  discovered: boolean; registration: string; contact: string | null; rtt: string | null;
};
type ExtensionForm = {
  number: string; display_name: string; password: string; codecs: Codec[];
  max_contacts: number; qualify_frequency: number; allow_outbound: boolean;
  department_id: string; priority: number; available: boolean;
};
type Message = {
  id: number; thread_id: string; direction: string; phone_number: string; message: string;
  source: string; status: string; created_at: string; department: string | null;
};
type CallAnalytics = {
  days: number; total_calls: number; answered_calls: number; total_talk_seconds: number;
  daily: { date: string; calls: number; answered: number }[];
  hourly: { hour: number; calls: number; answered: number }[];
  weekday_hour: { weekday: number; label: string; hours: number[] }[];
  countries: { country: string; calls: number }[];
};
type Recording = {
  id: string; path: string; filename: string; size_bytes: number; modified_at: string;
  timestamp: string | null; caller: string | null; callee: string | null;
};
type BroadcastPreviewResult = {
  preview_only: boolean; delivery_enabled: boolean; sent: boolean; called: boolean;
  recipient_count: number; counts: { sms: number; sip_voice: number; external_voice: number }; message: string;
};
type SmsCampaign = {
  id: number; status: 'queued' | 'sending' | 'completed' | 'partial' | 'failed' | 'cancelled';
  total: number; submitted: number; failed: number; pending: number; cancelled: number;
  created_at: string; message: string;
  results: { number: string; status: string; error: string | null; response: string | null }[];
};

const navigation: { id: PageId; label: string; icon: typeof LayoutDashboard; section: string }[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard, section: 'Workspace' },
  { id: 'users', label: 'SIP users', icon: Users, section: 'Workspace' },
  { id: 'routing', label: 'Call routing', icon: Cable, section: 'Workspace' },
  { id: 'broadcasts', label: 'Bulk messaging', icon: Megaphone, section: 'Workspace' },
  { id: 'network', label: 'Network & IP', icon: Network, section: 'Configuration' },
  { id: 'sms', label: 'SMS & integrations', icon: MessageSquareText, section: 'Configuration' },
  { id: 'dongle', label: 'GSM dongle', icon: Smartphone, section: 'Devices' },
  { id: 'analytics', label: 'Call analytics', icon: BarChart3, section: 'Devices' },
  { id: 'calls', label: 'Calls & CDR', icon: Activity, section: 'Devices' },
  { id: 'backups', label: 'Backups', icon: ShieldCheck, section: 'System' },
];

function PageTitle({ eyebrow, title, detail, action }: { eyebrow: string; title: string; detail: string; action?: ReactNode }) {
  return <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
    <div><p className="mb-1 text-[10px] font-bold uppercase tracking-[.16em] text-primary">{eyebrow}</p>
      <h1 className="text-[26px] font-bold tracking-tight text-ink">{title}</h1>
      <p className="mt-1 text-sm text-muted">{detail}</p></div>{action}
  </div>;
}

function Card({ children, className = '' }: { children: ReactNode; className?: string }) {
  return <section className={`surface ${className}`}>{children}</section>;
}

function CardHeading({ title, detail, action }: { title: string; detail?: string; action?: React.ReactNode }) {
  return <div className="flex items-center justify-between gap-3 border-b border-slate-100 px-5 py-4">
    <div><h2 className="text-sm font-bold text-ink">{title}</h2>{detail && <p className="mt-1 text-xs text-muted">{detail}</p>}</div>{action}
  </div>;
}

function Empty({ children }: { children: ReactNode }) {
  return <div className="px-5 py-10 text-center text-sm text-muted">{children}</div>;
}

function parseCodecs(value: string): Codec[] {
  const parsed: unknown = JSON.parse(value);
  if (!Array.isArray(parsed)) throw new Error('Stored codec settings are invalid');
  const codecs = parsed.filter((codec): codec is Codec => codec === 'ulaw' || codec === 'alaw' || codec === 'opus');
  if (codecs.length !== parsed.length || codecs.length === 0) throw new Error('Stored codec settings are invalid');
  return codecs;
}

function parsePhoneList(value: string): string[] {
  return [...new Set(value.split(/[\s,;]+/).map(number => number.trim()).filter(Boolean))];
}

function Login({ onLogin }: { onLogin: () => void }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true); setError('');
    try { await api('/api/login', json('POST', { username, password })); onLogin(); }
    catch (e) { setError(e instanceof Error ? e.message : 'Login failed'); }
    finally { setBusy(false); }
  }
  return <main className="flex min-h-screen items-center justify-center bg-[#f2f5fa] p-5">
    <div className="surface w-full max-w-[410px] p-8">
      <div className="mb-8 flex items-center gap-3"><div className="grid h-11 w-11 place-items-center rounded-xl bg-primary text-white"><Radio size={22} /></div>
        <div><div className="text-lg font-bold text-ink">PBIX Server</div><div className="text-xs text-muted">Asterisk operations dashboard</div></div></div>
      <h1 className="text-xl font-bold text-ink">Welcome back</h1><p className="mb-6 mt-1 text-sm text-muted">Sign in to manage your PBX.</p>
      <form className="space-y-4" onSubmit={submit}>
        <label className="block text-xs font-semibold text-slate-600">Username<input className="field mt-1.5" autoComplete="username" value={username} onChange={e => setUsername(e.target.value)} /></label>
        <label className="block text-xs font-semibold text-slate-600">Password<input className="field mt-1.5" type="password" autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} /></label>
        {error && <p className="rounded-lg bg-rose-50 p-3 text-xs text-rose-700">{error}</p>}
        <button className="btn btn-primary w-full py-3" disabled={busy}>{busy ? 'Signing in…' : 'Sign in securely'}<LockKeyhole size={15} /></button>
      </form>
      <p className="mt-5 text-center text-[11px] text-slate-400">Credentials are configured by the server administrator.</p>
    </div>
  </main>;
}

function OverviewPage({ go, reloadEnabled }: { go: (page: PageId) => void; reloadEnabled: boolean }) {
  const [overview, setOverview] = useState<{ active_channels: number; channels: string[]; dongle: string; dongle_available: boolean; extensions: number; messages: number } | null>(null);
  const [error, setError] = useState('');
  const [reloadMessage, setReloadMessage] = useState('');
  const [reloadError, setReloadError] = useState('');
  const refresh = useCallback(async () => {
    try { setOverview(await api('/api/overview')); setError(''); }
    catch (e) { setError(e instanceof Error ? e.message : 'Could not load PBX overview'); }
  }, []);
  useEffect(() => { void refresh(); const timer = window.setInterval(() => void refresh(), 5000); return () => window.clearInterval(timer); }, [refresh]);
  useEffect(() => {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const socket = new WebSocket(`${protocol}//${window.location.host}/api/ws/live`);
    socket.onmessage = event => {
      try {
        const live = JSON.parse(event.data) as { channels: string };
        const channels = live.channels.split('\n').filter(Boolean);
        setOverview(current => current ? { ...current, active_channels: channels.length, channels } : current);
      } catch { setError('Received an invalid live-channel update'); }
    };
    socket.onerror = () => setError('Live channel stream disconnected; HTTP refresh will continue.');
    return () => socket.close();
  }, []);
  async function reloadPbx() {
    if (!window.confirm('Reload the Asterisk dialplan and PJSIP module?')) return;
    setReloadMessage(''); setReloadError('');
    try {
      await api('/api/pbx/reload', json('POST'));
      setReloadMessage('PBX reload completed.');
    } catch (e) {
      setReloadError(e instanceof Error ? e.message : 'PBX reload failed');
    }
  }
  return <>
    <PageTitle eyebrow="Operations" title="Overview" detail="Live health and activity across your PBX." action={<div className="flex gap-2"><button className="btn disabled:opacity-50" disabled={!reloadEnabled} title={reloadEnabled ? 'Reload allowlisted PBX services' : 'Set PBIX_RELOAD_ENABLED=1 on the backend to enable reload'} onClick={() => void reloadPbx()}><RefreshCw size={14} /> Reload PBX</button><button className="btn" onClick={() => void refresh()}><RefreshCw size={14} /> Refresh</button></div>} />
    {error && <div className="mb-5 rounded-xl border border-amber-200 bg-amber-50 p-4 text-sm text-amber-800">{error}. Check server connectivity and configuration.</div>}
    {reloadError && <Alert text={reloadError} />}{reloadMessage && <Success text={reloadMessage} />}
    <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
      <StatCard label="Active channels" value={overview?.active_channels ?? '—'} icon={Activity} tone="blue" caption="Live Asterisk channels" />
      <StatCard label="SIP extensions" value={overview?.extensions ?? '—'} icon={Users} tone="violet" caption="Live PJSIP endpoints" />
      <StatCard label="Open conversations" value={overview?.messages ?? '—'} icon={MessageSquareText} tone="green" caption="Inbound SMS threads" />
      <StatCard label="GSM module" value={overview ? overview.dongle_available ? 'Connected' : 'Unavailable' : '—'} icon={Smartphone} tone="amber" caption="dongle0 status from AMI" />
    </div>
    <div className="mt-5 grid gap-5 xl:grid-cols-[1.4fr_1fr]">
      <Card><CardHeading title="Live channels" detail="Refreshed every five seconds" action={<span className="pill bg-blue-50 text-blue-700"><span className="mr-1.5 h-1.5 w-1.5 rounded-full bg-blue-500" />Live</span>} />
        {overview?.channels.length ? <div className="scrollbar max-h-80 overflow-auto">{overview.channels.map((channel, i) => <div key={`${channel}-${i}`} className="border-b border-slate-100 px-5 py-3 font-mono text-xs text-slate-600">{channel}</div>)}</div> : <Empty>No active calls at the moment.</Empty>}
        <div className="border-t border-slate-100 px-5 py-3"><button className="text-xs font-semibold text-primary" onClick={() => go('calls')}>Open call monitor <ArrowUpRight size={13} className="ml-1 inline" /></button></div>
      </Card>
      <Card><CardHeading title="GSM device" detail="chan_dongle · dongle0" action={<Smartphone size={17} className="text-primary" />} />
        <div className="p-5"><div className="rounded-xl bg-slate-50 p-4 font-mono text-xs leading-6 text-slate-600">{overview?.dongle || 'Waiting for AMI device status…'}</div>
          <button className="btn mt-4 w-full" onClick={() => go('dongle')}>Open dongle controls <ArrowUpRight size={14} /></button></div>
      </Card>
    </div>
  </>;
}

function StatCard({ label, value, icon: Icon, tone, caption }: { label: string; value: React.ReactNode; icon: typeof Activity; tone: string; caption: string }) {
  const tones: Record<string, string> = { blue: 'bg-blue-50 text-blue-600', violet: 'bg-violet-50 text-violet-600', green: 'bg-emerald-50 text-emerald-600', amber: 'bg-amber-50 text-amber-600' };
  return <Card className="p-5"><div className="flex items-start justify-between"><div><p className="text-xs font-semibold text-muted">{label}</p><p className="mt-2 text-3xl font-bold tracking-tight text-ink">{value}</p></div>
    <div className={`grid h-10 w-10 place-items-center rounded-xl ${tones[tone]}`}><Icon size={19} /></div></div><p className="mt-3 text-[11px] text-slate-400">{caption}</p></Card>;
}

function UsersPage({ liveActionsEnabled, configWritesEnabled, endpointCreateEnabled }: {
  liveActionsEnabled: boolean; configWritesEnabled: boolean; endpointCreateEnabled: boolean;
}) {
  const [extensions, setExtensions] = useState<Extension[]>([]);
  const [departments, setDepartments] = useState<Department[]>([]);
  const [selectedMembers, setSelectedMembers] = useState<Record<number, string>>({});
  const [newDept, setNewDept] = useState('');
  const [editingDepartment, setEditingDepartment] = useState<number | null>(null);
  const [editing, setEditing] = useState<string | null>(null);
  const [notice, setNotice] = useState('');
  const [createdSecret, setCreatedSecret] = useState('');
  const [error, setError] = useState('');
  const [form, setForm] = useState<ExtensionForm>({
    number: '', display_name: '', password: '', codecs: ['ulaw', 'alaw'],
    max_contacts: 1, qualify_frequency: 60, allow_outbound: false,
    department_id: '', priority: 1, available: true,
  });
  const canCreate = endpointCreateEnabled;
  const refresh = useCallback(async () => {
    try { const [users, teams] = await Promise.all([api<Extension[]>('/api/extensions'), api<Department[]>('/api/departments')]); setExtensions(users); setDepartments(teams); setError(''); }
    catch (e) { setError(e instanceof Error ? e.message : 'Could not load SIP users'); }
  }, []);
  useEffect(() => { void refresh(); }, [refresh]);
  function resetForm() {
    setEditing(null);
    setForm({
      number: '', display_name: '', password: '', codecs: ['ulaw', 'alaw'],
      max_contacts: 1, qualify_frequency: 60, allow_outbound: false,
      department_id: '', priority: 1, available: true,
    });
  }
  function beginEdit(item: Extension) {
    setError(''); setNotice('');
    try {
      setEditing(item.number);
      setForm({
        number: item.number,
        display_name: item.display_name,
        password: '',
        codecs: parseCodecs(item.codecs),
        max_contacts: item.max_contacts,
        qualify_frequency: item.qualify_frequency,
        allow_outbound: Boolean(item.allow_outbound),
        department_id: item.department_id === null ? '' : String(item.department_id),
        priority: item.priority,
        available: Boolean(item.available),
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not load extension settings');
    }
  }
  async function addDepartment(event: FormEvent) {
    event.preventDefault();
    try {
      await api(editingDepartment ? `/api/departments/${editingDepartment}` : '/api/departments', json(editingDepartment ? 'PUT' : 'POST', { name: newDept }));
      setNewDept(''); setEditingDepartment(null); await refresh();
    }
    catch (e) { setError(e instanceof Error ? e.message : 'Department creation failed'); }
  }
  async function reorderMembers(departmentId: number, members: Extension[], index: number, offset: -1 | 1) {
    const target = index + offset;
    if (target < 0 || target >= members.length) return;
    const ordered = members.map(member => member.number);
    [ordered[index], ordered[target]] = [ordered[target], ordered[index]];
    try {
      await api(`/api/departments/${departmentId}/priorities`, json('PUT', { extensions: ordered }));
      setNotice('Group priority order updated in AstDB.');
      await refresh();
    } catch (e) { setError(e instanceof Error ? e.message : 'Could not update group priority'); }
  }
  async function addExtension(event: FormEvent) {
    event.preventDefault(); setNotice(''); setError('');
    try {
      const body = {
        ...form,
        password: form.password || undefined,
        department_id: form.department_id ? Number(form.department_id) : null,
      };
      const result = await api<{ extension?: string; updated?: string; password?: string }>(
        editing ? `/api/extensions/${editing}` : '/api/extensions',
        json(editing ? 'PUT' : 'POST', body),
      );
      const number = result.extension || result.updated || editing;
      if (!editing && result.password) {
    setCreatedSecret(result.password);
  } else {
    setCreatedSecret('');
  }
  setNotice(editing ? `Extension ${number} updated.` : `Extension ${number} created. Save the SIP password below now.`);
      resetForm(); await refresh();
    } catch (e) { setError(e instanceof Error ? e.message : 'Extension save failed'); }
  }
  async function deleteExtension(item: Extension) {
    const localOnly = !item.managed;
    const warning = localOnly
      ? ' This removes only its local dashboard record; Asterisk configuration will not be changed.'
      : ' Asterisk configuration will be updated.';
    if (!window.confirm(`${localOnly ? 'Remove imported extension' : 'Delete extension'} ${item.number}?${warning}`)) return;
    try {
      const result = await api<{ deleted: string; local_only?: boolean; message?: string }>(`/api/extensions/${item.number}`, json('DELETE'));
      setNotice(result.message || `Extension ${result.deleted} deleted.`);
      if (editing === item.number) resetForm();
      await refresh();
    } catch (e) { setError(e instanceof Error ? e.message : 'Extension deletion failed'); }
  }
  async function deleteDepartment(id: number) {
    if (!window.confirm('Delete this department? Assigned users will become unassigned.')) return;
    try { await api(`/api/departments/${id}`, json('DELETE')); await refresh(); }
    catch (e) { setError(e instanceof Error ? e.message : 'Could not delete department'); }
  }
  async function setMemberDepartment(item: Extension, nextDeptId: number | null): Promise<boolean> {
    setError('');
    setNotice('');
    try {
      await api(`/api/extensions/${item.number}/department`, json('PUT', { department_id: nextDeptId }));
      setNotice(`Updated group assignment for extension ${item.number} in AstDB.`);
      await refresh();
      return true;
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not update department assignment');
      return false;
    }
  }

  async function addMemberToDepartment(event: FormEvent, departmentId: number) {
    event.preventDefault();
    const number = selectedMembers[departmentId];
    const member = extensions.find(item => item.number === number);
    if (!member) return;
    if (await setMemberDepartment(member, departmentId)) {
      setSelectedMembers(current => ({ ...current, [departmentId]: '' }));
    }
  }

  async function unregister(number: string) {
    try { await api(`/api/extensions/${number}/unregister`, json('POST')); setNotice(`Unregister requested for ${number}`); }
    catch (e) { setError(e instanceof Error ? e.message : 'Unregister failed'); }
  }
  return <>
    <PageTitle eyebrow="People & endpoints" title="SIP users" detail="Live PJSIP endpoints are discovered from Asterisk; dashboard settings remain local." action={<button className="btn" onClick={() => void refresh()}><RefreshCw size={14} /> Refresh</button>} />
    {error && <Alert text={error} />}
    {!endpointCreateEnabled && <div role="status" className="mb-4 rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs leading-5 text-amber-900">
      Live SIP user creation is disabled. On the PBX backend, enable <code>PBIX_ENDPOINT_CREATE_ENABLED=1</code> only after reviewing Asterisk configuration and backup-directory access. This is separate from read-only live actions.
    </div>}
    {notice && (
  <div className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800">
    <div>
      <span className="font-semibold">{notice}</span>
      {createdSecret && (
        <code className="ml-2 rounded border border-emerald-200 bg-white px-2 py-0.5 font-mono text-xs text-ink">{createdSecret}</code>
      )}
    </div>
    <div className="flex items-center gap-2">
      {createdSecret && (
        <button
          type="button"
          className="btn px-2 py-1 text-[11px]"
          onClick={() => { void navigator.clipboard?.writeText(createdSecret); }}
        >
          Copy password
        </button>
      )}
      <button
        type="button"
        className="text-[11px] underline"
        onClick={() => { setNotice(''); setCreatedSecret(''); }}
      >
        Dismiss
      </button>
    </div>
  </div>
)}
    <div className="grid gap-5 xl:grid-cols-[1.5fr_1fr]">
      <Card><CardHeading title="Extensions" detail="Imported endpoints remain protected until explicitly managed." action={<span className="pill bg-slate-100 text-slate-600">{extensions.length} endpoints</span>} />
        <div className="table-wrap"><table><thead><tr><th>Extension</th><th>Department</th><th>Registration</th><th>Priority</th><th>Outbound GSM</th><th>Availability</th><th></th></tr></thead>
          <tbody>{extensions.map(item => <tr key={item.number}><td><div className="font-semibold text-ink">{item.display_name}</div><div className="mt-0.5 text-[11px] text-slate-400">{item.number}{item.discovered ? ' · live from Asterisk' : !item.managed && ' · local / unverified'}</div></td>
            <td>{item.department || <span className="text-slate-400">Unassigned</span>}</td><td><span className={`pill ${item.registration === 'Avail' ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-500'}`}>{item.registration}{item.rtt && <span className="ml-1">· RTT {item.rtt}</span>}</span></td>
            <td>{item.priority}</td><td>{item.allow_outbound ? 'Allowed' : 'Blocked'}</td><td>{item.available ? 'Available' : 'Disabled'}</td>
            <td><div className="flex items-center gap-1">
              <button className="btn px-2 py-1.5 text-[11px] disabled:cursor-not-allowed disabled:opacity-50" disabled={!configWritesEnabled || !item.managed} title={item.managed ? configWritesEnabled ? 'Edit managed extension' : 'Asterisk config writes are disabled' : 'Imported extension is protected until it is reconciled'} onClick={() => beginEdit(item)}><Pencil size={12} /> Edit</button>
              <button className="btn btn-danger px-2 py-1.5 text-[11px] disabled:cursor-not-allowed disabled:opacity-50" disabled={item.managed ? !configWritesEnabled : item.discovered || (item.department_id !== null && !configWritesEnabled)} title={item.managed ? configWritesEnabled ? 'Delete managed extension and update Asterisk configuration' : 'Asterisk config writes are disabled' : item.discovered ? 'Asterisk-discovered endpoints cannot be removed from the dashboard' : item.department_id !== null && !configWritesEnabled ? 'Enable Asterisk config writes to clean up its group assignment' : 'Remove imported dashboard record only; Asterisk configuration is unchanged'} onClick={() => void deleteExtension(item)}><Trash2 size={12} /> Delete</button>
              <button className="btn px-2 py-1.5 text-[11px] disabled:cursor-not-allowed disabled:opacity-50" disabled={!liveActionsEnabled} title={liveActionsEnabled ? 'Force unregister contact' : 'Disabled in read-only mode'} onClick={() => void unregister(item.number)}>Unregister</button>
            </div></td></tr>)}</tbody></table>
          {!extensions.length && <Empty>No SIP extensions are recorded.</Empty>}</div>
      </Card>
      <div className="space-y-5">
        <Card><CardHeading title={editing ? `Edit extension ${editing}` : 'Add extension'} detail={editing ? 'Blank password keeps the existing SIP credential.' : 'Creates a dashboard-managed PJSIP endpoint.'} />
          <form onSubmit={addExtension} className="space-y-3 p-5">
            <div className="grid grid-cols-2 gap-3"><label className="text-xs font-semibold text-slate-600">Extension<input className="field mt-1" required pattern="[0-9]{2,8}" disabled={Boolean(editing)} value={form.number} onChange={e => setForm({ ...form, number: e.target.value })} placeholder="107" /></label>
              <label className="text-xs font-semibold text-slate-600">Display name<input className="field mt-1" required value={form.display_name} onChange={e => setForm({ ...form, display_name: e.target.value })} placeholder="Support desk" /></label></div>
            <label className="block text-xs font-semibold text-slate-600">SIP password<input className="field mt-1" type="password" minLength={16} maxLength={128} value={form.password} onChange={e => setForm({ ...form, password: e.target.value })} placeholder={editing ? 'Leave blank to keep current password' : 'Generated automatically if blank'} autoComplete="new-password" /></label>
            <div className="grid grid-cols-2 gap-3"><label className="text-xs font-semibold text-slate-600">Department<select className="field mt-1" value={form.department_id} onChange={e => setForm({ ...form, department_id: e.target.value })}><option value="">None</option>{departments.map(d => <option key={d.id} value={d.id}>{d.name}</option>)}</select></label>
              <label className="text-xs font-semibold text-slate-600">Priority rank<input className="field mt-1" type="number" min="1" max="1000" value={form.priority} onChange={e => setForm({ ...form, priority: Number(e.target.value) })} /></label></div>
            <div className="grid grid-cols-2 gap-3"><label className="text-xs font-semibold text-slate-600">Qualify interval (sec)<input className="field mt-1" type="number" min="0" max="3600" value={form.qualify_frequency} onChange={e => setForm({ ...form, qualify_frequency: Number(e.target.value) })} /></label></div>
            <fieldset><legend className="mb-1 text-xs font-semibold text-slate-600">Allowed codecs</legend><div className="flex gap-4 text-xs text-slate-600">{(['ulaw', 'alaw', 'opus'] as const).map(codec => <label key={codec} className="flex items-center gap-1.5"><input type="checkbox" checked={form.codecs.includes(codec)} onChange={e => setForm({ ...form, codecs: e.target.checked ? [...form.codecs, codec] : form.codecs.filter(value => value !== codec) })} />{codec}</label>)}</div></fieldset>
            <div className="flex flex-wrap gap-4 text-xs text-slate-600"><label className="flex items-center gap-1.5"><input type="checkbox" checked={form.allow_outbound} onChange={e => setForm({ ...form, allow_outbound: e.target.checked })} />Allow outbound GSM</label>
              <label className="flex items-center gap-1.5"><input type="checkbox" checked={form.available} onChange={e => setForm({ ...form, available: e.target.checked })} />Include in routing</label></div>
            {!editing && <p className="text-[11px] leading-5 text-slate-400">A strong SIP password is generated automatically. It is shown once and encrypted at rest.</p>}
            <div className="flex gap-2"><button className="btn btn-primary flex-1 disabled:cursor-not-allowed disabled:opacity-50" disabled={editing ? !configWritesEnabled : !canCreate} title={editing ? 'Save extension settings' : canCreate ? 'Create SIP user' : 'Enable PBIX_ENDPOINT_CREATE_ENABLED=1 and verify Asterisk config and backup access on the PBX backend'}>{editing ? 'Save changes' : <><Plus size={14} /> Create SIP user</>}</button>
              {editing && <button type="button" className="btn" onClick={resetForm}>Cancel</button>}</div>
          </form>
        </Card>
        <Card><CardHeading title="Departments & group priorities" detail="Assign users to groups and adjust member priority anytime." />
          <form onSubmit={addDepartment} className="flex gap-2 p-4"><input className="field" placeholder="e.g. Support" value={newDept} onChange={e => setNewDept(e.target.value)} required /><button className="btn btn-primary" disabled={!configWritesEnabled}>{editingDepartment ? 'Save group' : <><Plus size={15} /> Add group</>}</button>{editingDepartment !== null && <button type="button" className="btn" onClick={() => { setEditingDepartment(null); setNewDept(''); }}>Cancel</button>}</form>
          <div className="divide-y divide-slate-100">{departments.map(d => {
            const members = extensions
              .filter(ext => ext.department_id === d.id)
              .sort((a, b) => a.priority - b.priority || a.number.localeCompare(b.number));
            const candidates = extensions.filter(ext => ext.department_id !== d.id);
            const canEditMember = (ext: Extension) => configWritesEnabled && Boolean(ext.managed);
            return (
              <div key={d.id} className="px-5 py-3.5 text-sm">
                <div className="flex items-center justify-between">
                  <div className="font-semibold text-ink">{d.name} <span className="ml-1.5 text-[11px] font-normal text-slate-400">({members.length} {members.length === 1 ? 'member' : 'members'})</span></div>
                  <div className="flex items-center gap-2"><button aria-label={`Edit ${d.name}`} className="text-slate-400 hover:text-primary" disabled={!configWritesEnabled} onClick={() => { setEditingDepartment(d.id); setNewDept(d.name); }}><Pencil size={14} /></button><button aria-label={`Delete ${d.name}`} className="text-slate-400 hover:text-rose-600" disabled={!configWritesEnabled} onClick={() => void deleteDepartment(d.id)}><X size={15} /></button></div>
                </div>
                <form onSubmit={event => void addMemberToDepartment(event, d.id)} className="mt-3 flex gap-2">
                  <select
                    className="field min-w-0 flex-1"
                    aria-label={`SIP user to add to ${d.name}`}
                    value={selectedMembers[d.id] || ''}
                    disabled={!configWritesEnabled}
                    onChange={event => setSelectedMembers(current => ({ ...current, [d.id]: event.target.value }))}
                    required
                  >
                    <option value="">Select a SIP user to add…</option>
                    {candidates.map(candidate => <option key={candidate.number} value={candidate.number}>
                      {candidate.display_name} · {candidate.number}{candidate.department ? ` (move from ${candidate.department})` : ''}
                    </option>)}
                  </select>
                  <button className="btn" disabled={!configWritesEnabled || !candidates.length || !selectedMembers[d.id]} title={configWritesEnabled ? 'Update group priority in AstDB' : 'Enable Asterisk config writes to edit groups'}>
                    <Plus size={14} /> Add user
                  </button>
                </form>
                <div className="mt-2.5 space-y-1.5">
                  {members.map((member, priorityIndex) => (
                    <div key={member.number} className="flex items-center justify-between gap-2 rounded-lg border border-slate-100 bg-slate-50/70 px-3 py-1.5 text-xs">
                      <div className="min-w-0">
                        <span className="font-semibold text-ink">{member.display_name}</span>
                        <span className="ml-1.5 font-mono text-[11px] text-slate-400">#{member.number}</span>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <span className="text-[11px] text-slate-500">Pri</span>
                        <button
                          type="button"
                          className="btn px-1.5 py-0.5 text-[11px] disabled:opacity-40"
                          disabled={!configWritesEnabled || priorityIndex === 0}
                          title={canEditMember(member) ? 'Higher priority (lower number)' : 'Enable config writes and manage extension first'}
                          onClick={() => void reorderMembers(d.id, members, priorityIndex, -1)}
                        >
                          -
                        </button>
                        <span className="w-7 text-center font-mono font-semibold text-ink">{priorityIndex + 1}</span>
                        <button
                          type="button"
                          className="btn px-1.5 py-0.5 text-[11px] disabled:opacity-40"
                          disabled={!configWritesEnabled || priorityIndex === members.length - 1}
                          title={canEditMember(member) ? 'Lower priority (higher number)' : 'Enable config writes and manage extension first'}
                          onClick={() => void reorderMembers(d.id, members, priorityIndex, 1)}
                        >
                          +
                        </button>
                        <button
                          type="button"
                          className="ml-1 text-[11px] text-slate-400 hover:text-rose-600 disabled:opacity-40"
                          title={configWritesEnabled ? 'Remove from group and update AstDB' : 'Enable config writes to edit groups'}
                          disabled={!configWritesEnabled}
                          onClick={() => void setMemberDepartment(member, null)}
                        >
                          Remove
                        </button>
                      </div>
                    </div>
                  ))}
                  {!members.length && <div className="text-[11px] text-slate-400">No members in this group yet.</div>}
                </div>
              </div>
            );
          })}
            {!departments.length && <Empty>Create a department to organize users.</Empty>}</div>
        </Card>
      </div>
    </div>
  </>;
}

function RoutingPage({ configWritesEnabled }: { configWritesEnabled: boolean }) {
  const [departments, setDepartments] = useState<Department[]>([]);
  const [extensions, setExtensions] = useState<Extension[]>([]);
  type Step = { type: 'department'; department_id: number; timeout: number } | { type: 'user'; extension: string; timeout: number };
  type Hours = { enabled: boolean; start: string; end: string; timezone: string; days: number[] };
  type Routing = { mode: string; steps: Step[]; fallback: string; after_hours_steps: Step[]; after_hours_fallback: string; business_hours: Hours };
  const defaultRouting: Routing = {
    mode: 'sequential', steps: [], fallback: 'hangup', after_hours_steps: [], after_hours_fallback: 'hangup',
    business_hours: { enabled: false, start: '09:00', end: '17:00', timezone: 'UTC', days: [1, 2, 3, 4, 5] },
  };
  const [routing, setRouting] = useState<Routing>(defaultRouting);
  const [stepType, setStepType] = useState<'department' | 'user'>('department');
  const [destinationId, setDestinationId] = useState('');
  const [timeout, setTimeoutValue] = useState(15);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  useEffect(() => {
    void Promise.all([api<Department[]>('/api/departments'), api<Extension[]>('/api/extensions'), api<Partial<Routing>>('/api/routing')])
      .then(([d, users, r]) => {
        setDepartments(d);
        setExtensions(users);
        setRouting({ ...defaultRouting, ...r, business_hours: { ...defaultRouting.business_hours, ...r.business_hours }, after_hours_steps: r.after_hours_steps || [] });
      })
      .catch(e => setError(e instanceof Error ? e.message : 'Could not load routing'));
  }, []);
  function addStep(target: 'steps' | 'after_hours_steps') {
    if (!destinationId) return;
    const step: Step = stepType === 'department'
      ? { type: 'department', department_id: Number(destinationId), timeout }
      : { type: 'user', extension: destinationId, timeout };
    setRouting({ ...routing, [target]: [...routing[target], step] });
  }
  function removeStep(target: 'steps' | 'after_hours_steps', index: number) {
    setRouting({ ...routing, [target]: routing[target].filter((_, i) => i !== index) });
  }
  function renderSteps(steps: Step[], target: 'steps' | 'after_hours_steps') {
    return <div className="mt-4 space-y-2">{steps.map((step, index) => {
      const name = step.type === 'department'
        ? departments.find(d => d.id === step.department_id)?.name || 'Department'
        : extensions.find(extension => extension.number === step.extension)?.display_name || `Extension ${step.extension}`;
      return <div key={`${target}-${step.type}-${index}`} className="flex items-center gap-3 rounded-xl border border-slate-200 p-3">
        <span className="grid h-7 w-7 place-items-center rounded-full bg-blue-50 text-xs font-bold text-primary">{index + 1}</span><div className="flex-1"><div className="text-sm font-semibold">{name}</div><div className="text-xs text-muted">Ring for {step.timeout} seconds</div></div>
        <button className="text-slate-400 hover:text-rose-600" aria-label="Remove routing step" onClick={() => removeStep(target, index)}><X size={16} /></button>
      </div>;
    })}
      {!steps.length && <div className="rounded-xl border border-dashed border-slate-300 py-6 text-center text-xs text-slate-400">No department steps defined.</div>}</div>;
  }
  async function save(apply: boolean) {
    setError(''); setMessage('');
    try { await api('/api/routing', json('PUT', { ...routing, apply })); setMessage(apply ? 'Routing compiled and reloaded through AMI.' : 'Routing saved as a draft.'); }
    catch (e) { setError(e instanceof Error ? e.message : 'Could not save routing'); }
  }
  return <>
    <PageTitle eyebrow="Inbound calls" title="Priority call routing" detail="Build an ordered ring plan for calls from the GSM trunk." />
    {error && <Alert text={error} />}{message && <Success text={message} />}
    <div className="grid gap-5 xl:grid-cols-[1.3fr_.7fr]">
      <Card><CardHeading title="Route builder" detail="Generated into the isolated pbix-from-gsm dialplan context." />
        <div className="p-5">
          <div className="mb-5 rounded-xl border border-primary bg-blue-50/60 p-4"><div className="font-semibold text-sm">Strict sequential priority</div><p className="mt-1 text-xs text-muted">Each selected group's registered extensions are rung one at a time in AstDB priority order.</p></div>
          <label className="mb-4 flex items-center gap-2 text-xs font-semibold text-slate-600"><input type="checkbox" checked={routing.business_hours.enabled} onChange={e => setRouting({ ...routing, business_hours: { ...routing.business_hours, enabled: e.target.checked } })} /> Enable business-hours and after-hours routing</label>
          {routing.business_hours.enabled && <div className="mb-4 grid gap-3 rounded-xl border border-slate-200 p-4 sm:grid-cols-4">
            <label className="text-xs font-semibold text-slate-600">Opens<input className="field mt-1" type="time" value={routing.business_hours.start} onChange={e => setRouting({ ...routing, business_hours: { ...routing.business_hours, start: e.target.value } })} /></label>
            <label className="text-xs font-semibold text-slate-600">Closes<input className="field mt-1" type="time" value={routing.business_hours.end} onChange={e => setRouting({ ...routing, business_hours: { ...routing.business_hours, end: e.target.value } })} /></label>
            <label className="text-xs font-semibold text-slate-600">Timezone<input className="field mt-1" value={routing.business_hours.timezone} onChange={e => setRouting({ ...routing, business_hours: { ...routing.business_hours, timezone: e.target.value } })} placeholder="Asia/Dhaka" /></label>
            <label className="text-xs font-semibold text-slate-600">Days<select className="field mt-1" value={routing.business_hours.days.length === 5 ? 'weekdays' : 'everyday'} onChange={e => setRouting({ ...routing, business_hours: { ...routing.business_hours, days: e.target.value === 'weekdays' ? [1, 2, 3, 4, 5] : [1, 2, 3, 4, 5, 6, 7] } })}><option value="weekdays">Monday–Friday</option><option value="everyday">Every day</option></select></label>
          </div>}
          <div className="flex flex-wrap gap-2 rounded-xl bg-slate-50 p-3">
            <select className="field min-w-32" value={stepType} onChange={e => { setStepType(e.target.value as 'department' | 'user'); setDestinationId(''); }}><option value="department">Department</option><option value="user">SIP extension</option></select>
            {stepType === 'department'
              ? <select className="field min-w-40 flex-1" value={destinationId} onChange={e => setDestinationId(e.target.value)}><option value="">Choose department…</option>{departments.map(d => <option key={d.id} value={d.id}>{d.name}</option>)}</select>
              : <select className="field min-w-40 flex-1" value={destinationId} onChange={e => setDestinationId(e.target.value)}><option value="">Choose extension…</option>{extensions.filter(extension => extension.available).map(extension => <option key={extension.number} value={extension.number}>{extension.display_name} ({extension.number}) · priority {extension.priority}</option>)}</select>}
            <label className="flex items-center gap-2 rounded-lg border border-slate-200 bg-white px-3 text-xs text-slate-500">Ring seconds<input className="w-12 border-0 text-sm text-ink outline-none" type="number" min="1" max="120" value={timeout} onChange={e => setTimeoutValue(Number(e.target.value))} /></label>
            <button className="btn btn-primary" disabled={!destinationId} onClick={() => addStep('steps')}><Plus size={14} /> Add business-hours step</button>
            {routing.business_hours.enabled && <button className="btn" disabled={!destinationId} onClick={() => addStep('after_hours_steps')}><Plus size={14} /> Add after-hours step</button>}
          </div>
          <h3 className="mt-5 text-xs font-bold uppercase tracking-wider text-slate-500">{routing.business_hours.enabled ? 'Business-hours route' : 'Route sequence'}</h3>
          {renderSteps(routing.steps, 'steps')}
          <div className="mt-4 flex flex-wrap justify-between gap-3"><label className="flex items-center gap-2 text-xs font-semibold text-slate-600">Fallback<select className="field w-auto py-2" value={routing.fallback} onChange={e => setRouting({ ...routing, fallback: e.target.value })}><option value="hangup">Hang up</option><option value="busy">Busy tone</option><option value="voicemail">Voicemail</option></select></label></div>
          {routing.business_hours.enabled && <><h3 className="mt-5 text-xs font-bold uppercase tracking-wider text-slate-500">After-hours route</h3>{renderSteps(routing.after_hours_steps, 'after_hours_steps')}
            <div className="mt-4"><label className="flex items-center gap-2 text-xs font-semibold text-slate-600">After-hours fallback<select className="field w-auto py-2" value={routing.after_hours_fallback} onChange={e => setRouting({ ...routing, after_hours_fallback: e.target.value })}><option value="hangup">Hang up</option><option value="busy">Busy tone</option><option value="voicemail">Voicemail</option></select></label></div></>}
          <div className="mt-5 flex justify-end gap-2 border-t border-slate-100 pt-4"><button className="btn" onClick={() => void save(false)}>Save draft</button><button className="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50" disabled={!configWritesEnabled} title={configWritesEnabled ? 'Apply routing to Asterisk' : 'Asterisk configuration writes are disabled'} onClick={() => void save(true)}>Apply to PBX</button></div>
        </div>
      </Card>
      <Card><CardHeading title="Before applying" detail="Base dialplan rules are deliberately left untouched." />
        <div className="space-y-4 p-5 text-xs leading-5 text-slate-600">
          <Notice icon={ShieldCheck} title="Isolated context" text="The compiler writes [pbix-from-gsm] to extensions_custom.conf; it does not replace [from-gsm]." />
          <Notice icon={CircleHelp} title="Review inbound link" text="After reviewing the live context, add an explicit Goto(pbix-from-gsm,s,1) at the right point in its existing routing." />
          <Notice icon={Clock3} title="Business hours" text="The route compiler uses the selected time, weekdays and IANA timezone; verify the PBX timezone database before applying." />
          <div className="rounded-lg bg-amber-50 p-3 text-amber-900">Writes remain blocked unless the server admin enables PBIX_CONFIG_WRITE_ENABLED.</div>
        </div>
      </Card>
    </div>
  </>;
}

function Notice({ icon: Icon, title, text }: { icon: typeof ShieldCheck; title: string; text: string }) {
  return <div className="flex gap-3"><Icon size={16} className="mt-0.5 shrink-0 text-primary" /><div><div className="font-bold text-ink">{title}</div><p className="text-muted">{text}</p></div></div>;
}

function NetworkPage({ configWritesEnabled }: { configWritesEnabled: boolean }) {
  const [network, setNetwork] = useState({
    mode: 'static', public_ip: '', private_ip: '', vpn_ip: '',
    local_subnets: [] as string[], ddns_hostname: '', transport_name: 'pbix-transport-udp',
  });
  const [subnets, setSubnets] = useState('');
  const [history, setHistory] = useState<{ id: number; public_ip: string; created_at: string }[]>([]);
  const [checklist, setChecklist] = useState<{ ports: { protocol: string; port: string; purpose: string }[]; ufw: string; mikrotik: string; note: string } | null>(null);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const refresh = useCallback(async () => {
    try {
      const [n, h, c] = await Promise.all([api<typeof network>('/api/network'), api<typeof history>('/api/network/history'), api<typeof checklist>('/api/network/checklist')]);
      setNetwork(n); setSubnets(n.local_subnets.join(', ')); setHistory(h); setChecklist(c);
    } catch (e) { setError(e instanceof Error ? e.message : 'Could not load network settings'); }
  }, []);
  useEffect(() => { void refresh(); }, [refresh]);
  async function detect() {
    setError(''); setNotice('');
    try { const result = await api<{ public_ip: string }>('/api/network/detect', json('POST')); setNetwork({ ...network, public_ip: result.public_ip }); setNotice(`Detected ${result.public_ip}`); setHistory(await api('/api/network/history')); }
    catch (e) { setError(e instanceof Error ? e.message : 'IP detection failed'); }
  }
  async function save(apply: boolean) {
    setError(''); setNotice('');
    const body = { ...network, local_subnets: subnets.split(',').map(s => s.trim()).filter(Boolean), apply };
    try { await api('/api/network', json('PUT', body)); setNetwork({ ...network, local_subnets: body.local_subnets }); setNotice(apply ? 'Network config applied and reloaded through AMI.' : 'Network settings saved.'); }
    catch (e) { setError(e instanceof Error ? e.message : 'Could not save network settings'); }
  }
  return <>
    <PageTitle eyebrow="Connectivity" title="Network & public IP" detail="Manage NAT-aware PJSIP transport settings for remote endpoints." />
    {error && <Alert text={error} />}{notice && <Success text={notice} />}
    <div className="grid gap-5 xl:grid-cols-[1.15fr_.85fr]">
      <Card><CardHeading title="PBX addresses" detail="Saved settings are not applied until you choose Apply." />
        <div className="space-y-5 p-5">
          <div className="flex gap-2 rounded-xl bg-slate-100 p-1"><button onClick={() => setNetwork({ ...network, mode: 'static' })} className={`flex-1 rounded-lg py-2 text-xs font-bold ${network.mode === 'static' ? 'bg-white text-ink shadow-sm' : 'text-slate-500'}`}>Static IP</button><button onClick={() => setNetwork({ ...network, mode: 'ddns' })} className={`flex-1 rounded-lg py-2 text-xs font-bold ${network.mode === 'ddns' ? 'bg-white text-ink shadow-sm' : 'text-slate-500'}`}>Dynamic DNS</button></div>
          {network.mode === 'static' ? <div><label className="mb-1.5 block text-xs font-semibold text-slate-600">Public IPv4 / IPv6 address</label><div className="flex gap-2"><input className="field" value={network.public_ip} onChange={e => setNetwork({ ...network, public_ip: e.target.value })} placeholder="203.0.113.10" /><button className="btn" onClick={() => void detect()}><Search size={14} /> Detect</button></div></div> :
            <label className="block text-xs font-semibold text-slate-600">DDNS hostname<input className="field mt-1.5" value={network.ddns_hostname} onChange={e => setNetwork({ ...network, ddns_hostname: e.target.value })} placeholder="pbx.example.net" /><span className="mt-1 block font-normal text-slate-400">Asterisk DNS manager refresh interval is set to 60 seconds.</span></label>}
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="text-xs font-semibold text-slate-600">Private / LAN IP<input className="field mt-1.5" value={network.private_ip} onChange={e => setNetwork({ ...network, private_ip: e.target.value })} placeholder="Private PBX address" /></label>
            <label className="text-xs font-semibold text-slate-600">VPN / Tailscale IP<input className="field mt-1.5" value={network.vpn_ip} onChange={e => setNetwork({ ...network, vpn_ip: e.target.value })} placeholder="VPN PBX address" /></label>
          </div>
          <label className="block text-xs font-semibold text-slate-600">Local subnets (comma-separated CIDR)<input className="field mt-1.5" value={subnets} onChange={e => setSubnets(e.target.value)} placeholder="192.168.0.0/16, 100.64.0.0/10" /></label>
          <p className="text-[11px] leading-5 text-slate-400">The private and VPN addresses are also added as host routes. Add endpoint network ranges above as CIDR so Asterisk recognizes the full LAN/VPN subnet.</p>
          <label className="block text-xs font-semibold text-slate-600">PJSIP transport section name<input className="field mt-1.5" value={network.transport_name} onChange={e => setNetwork({ ...network, transport_name: e.target.value })} placeholder="pbix-transport-udp" /></label>
          <div className="flex justify-end gap-2 border-t border-slate-100 pt-4"><button className="btn" onClick={() => void save(false)}>Save settings</button><button className="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50" disabled={!configWritesEnabled} title={configWritesEnabled ? 'Apply network settings to Asterisk' : 'Asterisk configuration writes are disabled'} onClick={() => void save(true)}>Apply to PBX</button></div>
          <p className="text-[11px] leading-5 text-slate-400">Generated transport config uses allow_reload=no. Existing base transport definitions are not inspected or replaced by this dashboard.</p>
        </div>
      </Card>
      <div className="space-y-5">
        <Card><CardHeading title="Firewall checklist" detail="Verify real bind and RTP values before opening ports." />
          <div className="space-y-3 p-5">{checklist?.ports.map(p => <div key={p.port} className="flex items-center justify-between rounded-lg bg-slate-50 p-3"><div><div className="text-sm font-semibold">{p.port} / {p.protocol}</div><div className="text-xs text-muted">{p.purpose}</div></div><Check size={16} className="text-emerald-600" /></div>)}
            {checklist && <><CodeBlock title="UFW" text={checklist.ufw} /><CodeBlock title="MikroTik" text={checklist.mikrotik} /><p className="text-[11px] text-amber-700">{checklist.note}</p></>}</div>
        </Card>
        <Card><CardHeading title="Recent public IPs" detail="Use an earlier detection as a reference." />
          <div className="divide-y divide-slate-100">{history.map(item => <button key={item.id} className="flex w-full items-center justify-between px-5 py-3 text-left hover:bg-slate-50" onClick={() => setNetwork({ ...network, public_ip: item.public_ip, mode: 'static' })}><span className="font-mono text-sm">{item.public_ip}</span><span className="text-[11px] text-slate-400">{new Date(item.created_at).toLocaleString()}</span></button>)}
            {!history.length && <Empty>Detected addresses will appear here.</Empty>}</div>
        </Card>
      </div>
    </div>
  </>;
}

function CodeBlock({ title, text }: { title: string; text: string }) {
  const [copied, setCopied] = useState(false);
  async function copy() { await navigator.clipboard.writeText(text); setCopied(true); window.setTimeout(() => setCopied(false), 1200); }
  return <div><div className="mb-1 flex justify-between text-[10px] font-bold uppercase tracking-wider text-slate-400">{title}<button onClick={() => void copy()} className="normal-case text-primary">{copied ? 'Copied' : 'Copy'}</button></div><code className="block break-all rounded-lg bg-[#17243a] p-3 text-[10px] leading-5 text-blue-100">{text}</code></div>;
}

function SMSPage({ smsSendEnabled }: { smsSendEnabled: boolean }) {
  const messagePageSize = 500;
  const [messages, setMessages] = useState<Message[]>([]);
  const [hasOlderMessages, setHasOlderMessages] = useState(false);
  const [loadingOlderMessages, setLoadingOlderMessages] = useState(false);
  const [keys, setKeys] = useState<{ id: number; label: string; created_at: string; revoked_at: string | null }[]>([]);
  const [webhookUrl, setWebhookUrl] = useState('');
  const [webhookTokenConfigured, setWebhookTokenConfigured] = useState(false);
  const [label, setLabel] = useState('WHMCS');
  const [freshKey, setFreshKey] = useState('');
  const [replies, setReplies] = useState<Record<string, string>>({});
  const [smsRecipient, setSmsRecipient] = useState('');
  const [smsMessage, setSmsMessage] = useState('');
  const [sendingSms, setSendingSms] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const refresh = useCallback(async () => {
    try {
      const [m, k, webhook] = await Promise.all([
        api<Message[]>(`/api/messages?limit=${messagePageSize}&offset=0`), api<typeof keys>('/api/keys'),
        api<{ url: string; token_configured: boolean }>('/api/webhook'),
      ]);
      setMessages(m); setHasOlderMessages(m.length === messagePageSize); setKeys(k); setWebhookUrl(webhook.url); setWebhookTokenConfigured(webhook.token_configured);
    }
    catch (e) { setError(e instanceof Error ? e.message : 'Could not load SMS inbox'); }
  }, []);
  useEffect(() => { void refresh(); }, [refresh]);
  async function createKey(event: FormEvent) {
    event.preventDefault();
    try { const result = await api<{ key: string }>('/api/keys', json('POST', { label })); setFreshKey(result.key); setNotice('API key created. Copy it now; it cannot be retrieved again.'); await refresh(); }
    catch (e) { setError(e instanceof Error ? e.message : 'Could not create API key'); }
  }
  async function revoke(id: number) {
    try { await api(`/api/keys/${id}`, json('DELETE')); await refresh(); }
    catch (e) { setError(e instanceof Error ? e.message : 'Could not revoke API key'); }
  }
  async function saveWebhook(event: FormEvent) {
    event.preventDefault();
    try {
      const result = await api<{ url: string; token_configured: boolean }>('/api/webhook', json('PUT', { url: webhookUrl }));
      setWebhookUrl(result.url); setWebhookTokenConfigured(result.token_configured); setNotice('Outbound webhook saved.');
    } catch (e) { setError(e instanceof Error ? e.message : 'Could not save outbound webhook'); }
  }
  async function sendSms(event: FormEvent) {
    event.preventDefault();
    setError(''); setNotice('');
    setSendingSms(true);
    try {
      await api('/api/messages/send', json('POST', {
        to: smsRecipient.trim(),
        message: smsMessage,
        source: 'dashboard',
      }));
      setSmsMessage('');
      setNotice(`SMS submitted to dongle0 for ${smsRecipient.trim()}. Carrier delivery is not confirmed.`);
      await refresh();
    } catch (e) {
      setError(`SMS not sent: ${e instanceof Error ? e.message : 'Could not send SMS'}`);
    } finally {
      setSendingSms(false);
    }
  }
  async function sendReply(thread: string, phone: string) {
    const message = replies[thread] || '';
    if (!message.trim()) return;
    try { await api(`/api/messages/${encodeURIComponent(thread)}/reply`, json('POST', { to: phone, message, source: 'dashboard' })); setReplies({ ...replies, [thread]: '' }); setNotice('SMS submitted to dongle0.'); await refresh(); }
    catch (e) { setError(e instanceof Error ? e.message : 'Could not send SMS'); }
  }
  async function loadOlderMessages() {
    setLoadingOlderMessages(true);
    try {
      const older = await api<Message[]>(`/api/messages?limit=${messagePageSize}&offset=${messages.length}`);
      setMessages(current => [...current, ...older.filter(message => !current.some(item => item.id === message.id))]);
      setHasOlderMessages(older.length === messagePageSize);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not load older messages');
    } finally {
      setLoadingOlderMessages(false);
    }
  }
  const threads = useMemo(() => {
    const grouped = new Map<string, Message[]>();
    for (const message of messages) grouped.set(message.thread_id, [...(grouped.get(message.thread_id) || []), message]);
    return [...grouped.entries()];
  }, [messages]);
  return <>
    <PageTitle eyebrow="Customer messaging" title="SMS & integrations" detail="Two-way inbox and API keys for website or WHMCS notifications." action={<button className="btn" onClick={() => void refresh()}><RefreshCw size={14} /> Refresh</button>} />
    {error && <Alert text={error} />}{notice && <Success text={notice} />}
    <div className="grid gap-5 xl:grid-cols-[1.2fr_.8fr]">
      <Card><CardHeading title="SMS inbox" detail="Messages are grouped by sender number." />
        <div className="divide-y divide-slate-100">{threads.map(([thread, items]) => {
          const latest = items[0]; return <div key={thread} className="p-5"><div className="flex items-start justify-between"><div><div className="font-semibold text-ink">{latest.phone_number}</div><div className="mt-1 text-[11px] text-slate-400">{items.length} message{items.length === 1 ? '' : 's'} loaded · {latest.department || 'Unassigned'}</div></div><span className={`pill ${latest.status === 'open' ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-500'}`}>{latest.status}</span></div>
            <div className="mt-3 space-y-2">{[...items].reverse().map(message => <div key={message.id} className={`max-w-[90%] rounded-xl p-3 text-sm leading-5 text-slate-700 ${message.direction === 'outbound' ? 'ml-auto bg-blue-50' : 'bg-slate-50'}`}>
              <div className="mb-1 flex items-center justify-between gap-4 text-[10px] text-slate-400"><span>{message.direction === 'inbound' ? 'Incoming' : 'Outgoing'}</span><time>{new Date(message.created_at).toLocaleString()}</time></div>
              <div className="whitespace-pre-wrap break-words">{message.message}</div>
            </div>)}</div>
            <div className="mt-3 flex gap-2"><input className="field" value={replies[thread] || ''} onChange={e => setReplies({ ...replies, [thread]: e.target.value })} placeholder="Write a reply…" /><button className="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50" disabled={!smsSendEnabled} title={smsSendEnabled ? 'Send SMS' : 'Outbound SMS is disabled by PBIX_SMS_SEND_ENABLED'} onClick={() => void sendReply(thread, latest.phone_number)}>Send</button></div>
          </div>;
        })}{!threads.length && <Empty>No SMS messages yet.</Empty>}
          {hasOlderMessages && <div className="p-4 text-center"><button className="btn disabled:cursor-not-allowed disabled:opacity-50" disabled={loadingOlderMessages} onClick={() => void loadOlderMessages()}>{loadingOlderMessages ? 'Loading…' : 'Load older messages'}</button></div>}
        </div>
      </Card>
      <div className="space-y-5">
        <Card><CardHeading title="Send SMS" detail="Send a new message through the PBX SIM, with or without an existing conversation." />
          <form onSubmit={sendSms} className="space-y-3 p-5">
            {!smsSendEnabled && <p role="status" className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs leading-5 text-amber-900">Outbound SMS is disabled. Set PBIX_SMS_SEND_ENABLED=1 and restart PBIX Server to enable SMS only; this does not enable calls or dongle controls.</p>}
            <label className="block text-xs font-semibold text-slate-600">Recipient phone number
              <input className="field mt-1.5" type="tel" inputMode="tel" autoComplete="tel" required pattern="\+?[0-9]{7,16}" maxLength={17} value={smsRecipient} onChange={e => setSmsRecipient(e.target.value)} placeholder="+8801604419446" />
            </label>
            <label className="block text-xs font-semibold text-slate-600">Message
              <textarea className="field mt-1.5 min-h-24 resize-y" required maxLength={1600} rows={3} value={smsMessage} onChange={e => setSmsMessage(e.target.value)} placeholder="Write your message…" />
            </label>
            <p className="text-[11px] leading-5 text-slate-400">Up to 1600 characters. Asterisk currently rejects line breaks, double quotes, and backslashes.</p>
            <button type="submit" className="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50" disabled={!smsSendEnabled || sendingSms}>{sendingSms ? 'Sending…' : 'Send SMS'}</button>
          </form>
        </Card>
        <Card><CardHeading title="Website / WHMCS API" detail="Send message requests with a bearer key." />
          <form onSubmit={createKey} className="flex gap-2 p-5"><input className="field" value={label} onChange={e => setLabel(e.target.value)} placeholder="Key label" required /><button className="btn btn-primary"><Plus size={14} /> Generate key</button></form>
          {freshKey && <div className="mx-5 mb-4 rounded-xl border border-amber-200 bg-amber-50 p-3"><p className="mb-2 text-xs font-bold text-amber-900">Copy now — shown once</p><code className="block break-all text-[11px] text-amber-900">{freshKey}</code></div>}
          <div className="px-5 pb-5"><CodeBlock title="POST /api/v1/messages/send" text={'{"to":"8801XXXXXXXXX","message":"Your ticket has been updated.","source":"whmcs"}'} /><p className="mt-2 text-[11px] text-slate-400">Header: Authorization: Bearer &lt;API_KEY&gt;</p></div>
          <div className="divide-y divide-slate-100 border-t border-slate-100">{keys.map(k => <div key={k.id} className="flex items-center justify-between px-5 py-3"><div><div className="text-sm font-semibold">{k.label}</div><div className="text-[10px] text-slate-400">{new Date(k.created_at).toLocaleDateString()} {k.revoked_at && '· revoked'}</div></div>{!k.revoked_at && <button className="btn btn-danger py-1.5 text-[11px]" onClick={() => void revoke(k.id)}>Revoke</button>}</div>)}</div>
        </Card>
        <Card><CardHeading title="Inbound SMS hook" detail="Forward replies from the GSM SIM to your web app." />
          <div className="p-5"><CodeBlock title="POST /api/hooks/incoming-sms" text={'{"from":"8801XXXXXXXXX","sms_base64":"SGVsbG8="}'} /><p className="mt-2 text-[11px] text-slate-400">Include X-Hook-Token. Configure the dialplan integration only after reviewing the existing [from-gsm] context.</p></div>
        </Card>
        <Card><CardHeading title="Outbound reply webhook" detail="Send inbound customer replies to your website or WHMCS endpoint." />
          <form onSubmit={saveWebhook} className="space-y-3 p-5"><label className="block text-xs font-semibold text-slate-600">Webhook URL<input className="field mt-1.5" type="url" value={webhookUrl} onChange={e => setWebhookUrl(e.target.value)} placeholder="https://example.com/hooks/sms" /></label>
            <p className="text-[11px] text-slate-400">{webhookTokenConfigured ? 'Bearer webhook token is configured on the server.' : 'No webhook bearer token configured; set PBIX_OUTBOUND_WEBHOOK_TOKEN on the server if needed.'}</p>
            <button className="btn btn-primary">Save webhook</button>
          </form>
        </Card>
      </div>
    </div>
  </>;
}

function BroadcastPage({ smsSendEnabled }: { smsSendEnabled: boolean }) {
  const [messages, setMessages] = useState<Message[]>([]);
  const [extensions, setExtensions] = useState<Extension[]>([]);
  const [selectedSmsThreads, setSelectedSmsThreads] = useState<string[]>([]);
  const [manualSmsNumbers, setManualSmsNumbers] = useState('');
  const [selectedExtensions, setSelectedExtensions] = useState<string[]>([]);
  const [externalVoiceNumbers, setExternalVoiceNumbers] = useState('');
  const [smsMessage, setSmsMessage] = useState('');
  const [voiceScript, setVoiceScript] = useState('');
  const [reviewing, setReviewing] = useState(false);
  const [previewResult, setPreviewResult] = useState<BroadcastPreviewResult | null>(null);
  const [deliveryResult, setDeliveryResult] = useState<SmsCampaign | null>(null);
  const [campaigns, setCampaigns] = useState<SmsCampaign[]>([]);
  const [error, setError] = useState('');
  const [busyAction, setBusyAction] = useState<'preview' | 'send' | null>(null);
  const smsContacts = useMemo(() => [...new Set(messages.map(message => message.phone_number))].sort(), [messages]);
  const smsNumbers = useMemo(
    () => [...new Map([...selectedSmsThreads, ...parsePhoneList(manualSmsNumbers)]
      .map(number => [number.replace(/^\+/, ''), number])).values()],
    [selectedSmsThreads, manualSmsNumbers],
  );
  const voiceNumbers = useMemo(() => parsePhoneList(externalVoiceNumbers), [externalVoiceNumbers]);
  const availableExtensions = extensions.filter(extension => extension.available && extension.managed === 1);
  const totalRecipients = smsNumbers.length + selectedExtensions.length + voiceNumbers.length;
  const hasVoiceRecipients = selectedExtensions.length + voiceNumbers.length > 0;
  const canSendSms = smsNumbers.length > 0
    && Boolean(smsMessage.trim()) && smsSendEnabled;
  const canReview = totalRecipients > 0
    && (!smsNumbers.length || Boolean(smsMessage.trim()))
    && (!hasVoiceRecipients || Boolean(voiceScript.trim()));

  function clearResults() {
    setPreviewResult(null);
    setDeliveryResult(null);
  }

  const refreshRecipients = useCallback(async () => {
    try {
      const [threads, users, recentCampaigns] = await Promise.all([
        api<Message[]>('/api/messages'),
        api<Extension[]>('/api/extensions'),
        api<SmsCampaign[]>('/api/broadcasts'),
      ]);
      setMessages(threads);
      setExtensions(users);
      setCampaigns(recentCampaigns);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not load broadcast recipients');
    }
  }, []);

  useEffect(() => { void refreshRecipients(); }, [refreshRecipients]);

  useEffect(() => {
    if (!deliveryResult || !['queued', 'sending'].includes(deliveryResult.status)) return;
    let active = true;
    let timer: number | undefined;
    const poll = async () => {
      try {
        const current = await api<SmsCampaign>(`/api/broadcasts/${deliveryResult.id}`);
        if (!active) return;
        setDeliveryResult(current);
        setCampaigns(previous => previous.map(campaign => campaign.id === current.id ? current : campaign));
        if (!['queued', 'sending'].includes(current.status)) {
          await refreshRecipients();
          return;
        }
      } catch (e) {
        if (active) setError(e instanceof Error ? e.message : 'Could not refresh campaign progress');
        return;
      }
      timer = window.setTimeout(() => void poll(), 2000);
    };
    timer = window.setTimeout(() => void poll(), 1000);
    return () => {
      active = false;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [deliveryResult?.id, deliveryResult?.status, refreshRecipients]);

  function payload() {
    return {
      sms_numbers: smsNumbers,
      sms_message: smsMessage,
      voice_extensions: selectedExtensions,
      voice_numbers: voiceNumbers,
      voice_script: voiceScript,
    };
  }

  async function runPreview() {
    if (!window.confirm('Run a preview only? This will not send SMS or place calls.')) return;
    setBusyAction('preview'); setError(''); setPreviewResult(null); setDeliveryResult(null);
    try {
      setPreviewResult(await api<BroadcastPreviewResult>('/api/broadcasts/preview', json('POST', payload())));
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not validate broadcast');
    } finally {
      setBusyAction(null);
    }
  }

  async function sendBroadcastSms() {
    const confirmed = window.confirm(
      `Send this SMS to ${smsNumbers.length} recipient(s) using dongle0? Voice options will not be sent.`,
    );
    if (!confirmed) return;
    setBusyAction('send'); setError(''); setPreviewResult(null); setDeliveryResult(null);
    try {
      const result = await api<SmsCampaign>('/api/broadcasts/send', json('POST', {
        sms_numbers: smsNumbers,
        sms_message: smsMessage,
      }));
      setDeliveryResult(result);
      await refreshRecipients();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not send bulk SMS');
    } finally {
      setBusyAction(null);
    }
  }

  async function selectCampaign(campaignId: number) {
    setError('');
    try {
      setDeliveryResult(await api<SmsCampaign>(`/api/broadcasts/${campaignId}`));
      setPreviewResult(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not load campaign');
    }
  }

  async function cancelCampaign() {
    if (!deliveryResult || !window.confirm('Cancel recipients that have not started sending? One SMS already in progress may still be queued.')) return;
    setError('');
    try {
      setDeliveryResult(await api<SmsCampaign>(`/api/broadcasts/${deliveryResult.id}/cancel`, json('POST')));
      await refreshRecipients();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not cancel campaign');
    }
  }

  return <>
    <PageTitle eyebrow="Customer messaging" title="Bulk messaging" detail="Queue the same SMS for any number of recipients and track progress; voice remains preview-only." />
    {error && <Alert text={error} />}
    <div role="status" className="mb-5 rounded-xl border border-amber-200 bg-amber-50 p-4 text-sm leading-5 text-amber-900">
      <strong>SMS:</strong> send the same message to selected phone numbers through dongle0 after reviewing and confirming. <strong>Voice:</strong> preview only; this page never places voice calls.
    </div>
    {!smsSendEnabled && <div role="status" className="mb-5 rounded-xl border border-amber-200 bg-amber-50 p-4 text-sm leading-5 text-amber-900">
      Outbound SMS is disabled. Set <code>PBIX_SMS_SEND_ENABLED=1</code> and restart PBIX Server to enable SMS only; this does not enable calls or dongle controls.
    </div>}
    <div className="grid gap-5 xl:grid-cols-2">
      <Card><CardHeading title="SMS recipients" detail="Choose existing SMS conversation numbers and/or enter phone numbers." />
        <div className="space-y-4 p-5">
          <div className="max-h-48 space-y-2 overflow-auto">
            {smsContacts.map(number => <label key={number} className="flex items-center gap-2 text-sm text-slate-700">
              <input type="checkbox" checked={selectedSmsThreads.includes(number)} onChange={event => {
                clearResults();
                setSelectedSmsThreads(current => event.target.checked ? [...current, number] : current.filter(value => value !== number));
              }} />
              {number}
            </label>)}
            {!smsContacts.length && <p className="text-xs text-muted">No SMS conversation numbers are available yet.</p>}
          </div>
          <label className="block text-xs font-semibold text-slate-600">Additional phone numbers
            <textarea className="field mt-1.5 min-h-20" value={manualSmsNumbers} onChange={event => { setManualSmsNumbers(event.target.value); clearResults(); }} placeholder="+8801XXXXXXXXX, one number per line" />
          </label>
          <label className="block text-xs font-semibold text-slate-600">Message to send to SMS recipients
            <textarea className="field mt-1.5 min-h-24" maxLength={1600} value={smsMessage} onChange={event => { setSmsMessage(event.target.value); clearResults(); }} placeholder="Write one message for all selected SMS recipients." />
          </label>
          <p className="text-[11px] leading-5 text-slate-400">Up to 1600 characters. Use numbers with country code; one number per line. Duplicate numbers are counted once. Large campaigns are queued and sent one at a time.</p>
        </div>
      </Card>
      <Card><CardHeading title="Optional voice preview (not sent)" detail="Keep voice targets and a script for review; this feature never places calls." />
        <div className="space-y-4 p-5">
          <div className="max-h-48 space-y-2 overflow-auto">
            {availableExtensions.map(extension => <label key={extension.number} className="flex items-center gap-2 text-sm text-slate-700">
              <input type="checkbox" checked={selectedExtensions.includes(extension.number)} onChange={event => {
                clearResults();
                setSelectedExtensions(current => event.target.checked ? [...current, extension.number] : current.filter(value => value !== extension.number));
              }} />
              {extension.display_name} ({extension.number})
            </label>)}
            {!availableExtensions.length && <p className="text-xs text-muted">No available managed SIP extensions are available for this preview.</p>}
          </div>
          <label className="block text-xs font-semibold text-slate-600">External phone numbers
            <textarea className="field mt-1.5 min-h-20" value={externalVoiceNumbers} onChange={event => { setExternalVoiceNumbers(event.target.value); clearResults(); }} placeholder="+8801XXXXXXXXX, one number per line" />
          </label>
          <label className="block text-xs font-semibold text-slate-600">Separate voice script
            <textarea className="field mt-1.5 min-h-24" maxLength={2000} value={voiceScript} onChange={event => { setVoiceScript(event.target.value); clearResults(); }} placeholder="Optional announcement script for preview only." />
          </label>
        </div>
      </Card>
    </div>
    <Card className="mt-5">
      <CardHeading title="Review and send" detail="Check the message and recipient numbers carefully. Only SMS targets are sent." />
      <div className="flex flex-wrap items-center justify-between gap-4 p-5">
        <div className="text-sm text-slate-600">
          <div>{totalRecipients} target{totalRecipients === 1 ? '' : 's'} selected</div>
          <div className="mt-1 text-xs text-muted">SMS to send: {smsNumbers.length} · Voice preview only: {selectedExtensions.length + voiceNumbers.length}</div>
        </div>
        <button className="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50" disabled={!canReview || Boolean(busyAction)} onClick={() => { setReviewing(true); clearResults(); }}>
          Review selection
        </button>
      </div>
      {reviewing && <div className="border-t border-slate-100 p-5">
        <h3 className="text-sm font-bold text-ink">Final review</h3>
        <p className="mt-1 text-xs leading-5 text-muted">Only SMS recipients below will receive a message. Voice selections remain preview-only.</p>
        <div className="mt-3 grid gap-4 text-xs text-slate-600 md:grid-cols-2">
          <div className="rounded-lg bg-slate-50 p-3"><strong>SMS recipients ({smsNumbers.length})</strong><p className="mt-2 break-all">{smsNumbers.join(', ') || 'None selected'}</p><p className="mt-3 whitespace-pre-wrap break-words">{smsNumbers.length ? smsMessage : 'No SMS message selected.'}</p></div>
          <div className="rounded-lg bg-slate-50 p-3"><strong>Voice preview only ({selectedExtensions.length + voiceNumbers.length})</strong><p className="mt-2 break-all">{[...selectedExtensions, ...voiceNumbers].join(', ') || 'None selected'}</p><p className="mt-3 whitespace-pre-wrap break-words">{hasVoiceRecipients ? voiceScript : 'No voice script selected.'}</p></div>
        </div>
        <div className="mt-4 flex flex-wrap gap-2">
          <button className="btn disabled:cursor-not-allowed disabled:opacity-50" disabled={!canReview || Boolean(busyAction)} onClick={() => void runPreview()}>
            {busyAction === 'preview' ? 'Checking…' : 'Preview only'}
          </button>
          <button className="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50" disabled={!canSendSms || Boolean(busyAction)} onClick={() => void sendBroadcastSms()}>
            {busyAction === 'send' ? 'Creating campaign…' : `Queue ${smsNumbers.length} SMS`}
          </button>
        </div>
      </div>}
      {previewResult && <div className="border-t border-slate-100 p-5"><Success text={previewResult.message} />
        <p className="text-xs text-slate-600">Checked {previewResult.recipient_count} targets — SMS: {previewResult.counts.sms}, SIP voice preview: {previewResult.counts.sip_voice}, external voice preview: {previewResult.counts.external_voice}. No messages or calls were made.</p>
      </div>}
      {deliveryResult && <div className="border-t border-slate-100 p-5">
        {deliveryResult.failed || deliveryResult.status === 'partial' || deliveryResult.status === 'failed'
          ? <Alert text={deliveryResult.message} />
          : <Success text={deliveryResult.message} />}
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600">
          <span>Status: <strong className="capitalize">{deliveryResult.status}</strong> · Queued: {deliveryResult.submitted} · Failed: {deliveryResult.failed} · Remaining: {deliveryResult.pending}</span>
          {['queued', 'sending'].includes(deliveryResult.status) && deliveryResult.pending > 0 && <button className="btn btn-danger py-1.5 text-[11px]" onClick={() => void cancelCampaign()}>Cancel remaining</button>}
        </div>
        <progress className="mb-3 h-2 w-full" max={deliveryResult.total} value={deliveryResult.total - deliveryResult.pending} />
        {deliveryResult.results.length > 0 && <div className="max-h-80 overflow-y-auto rounded-lg border border-slate-100 p-3">
          <ul className="space-y-1 text-xs text-slate-600">
            {deliveryResult.results.map(item => <li key={item.number}>
              <span className="font-semibold">{item.number}</span> — {item.status === 'submitted'
                ? 'Queued by Asterisk; delivery not confirmed'
                : item.status === 'cancelled' ? 'Cancelled before sending' : `Failed: ${item.error || 'Delivery status unknown'}`}
              {item.response && <span className="ml-1 text-slate-400">({item.response})</span>}
            </li>)}
          </ul>
        </div>}
      </div>}
    </Card>
    {campaigns.length > 0 && <Card className="mt-5">
      <CardHeading title="Campaign activity" detail="Campaigns stay here while sending, including after a page refresh or backend restart." />
      <div className="divide-y divide-slate-100">
        {campaigns.map(campaign => <button key={campaign.id} className="flex w-full flex-wrap items-center justify-between gap-2 px-5 py-3 text-left hover:bg-slate-50" onClick={() => void selectCampaign(campaign.id)}>
          <span className="text-xs font-semibold text-ink">Campaign #{campaign.id} · {new Date(campaign.created_at).toLocaleString()}</span>
          <span className="text-xs text-slate-500">{campaign.submitted}/{campaign.total} queued · {campaign.failed} failed · <span className="capitalize">{campaign.status}</span></span>
        </button>)}
      </div>
    </Card>}
  </>;
}

function DonglePage({ liveActionsEnabled }: { liveActionsEnabled: boolean }) {
  const [status, setStatus] = useState('');
  const [extensions, setExtensions] = useState<Extension[]>([]);
  const [selectedExtension, setSelectedExtension] = useState('');
  const [dialNumber, setDialNumber] = useState('');
  const [calling, setCalling] = useState(false);
  const [ussd, setUssd] = useState('');
  const [rxgain, setRxgain] = useState('0');
  const [txgain, setTxgain] = useState('0');
  const [output, setOutput] = useState('');
  const [error, setError] = useState('');
  const refresh = useCallback(async () => {
    try {
      const [result, pjsipExtensions] = await Promise.all([
        api<{ status: string }>('/api/dongle'),
        api<Extension[]>('/api/extensions'),
      ]);
      setStatus(result.status);
      setExtensions(pjsipExtensions);
      setSelectedExtension(current => pjsipExtensions.some(extension => extension.number === current && extension.registration === 'Avail')
        ? current
        : pjsipExtensions.find(extension => extension.registration === 'Avail')?.number || '');
      setError('');
    } catch (e) { setError(e instanceof Error ? e.message : 'Could not read dongle status'); }
  }, []);
  useEffect(() => { void refresh(); }, [refresh]);
  const registeredExtensions = extensions.filter(extension => extension.registration === 'Avail');
  async function action(action: string, value = '', confirmed = false) {
    if (action === 'ussd' && !window.confirm(`Run USSD code ${value}? The operator may charge for a package or service you select.`)) return;
    setError(''); setOutput('');
    try {
      const result = await api<{ result: string; request_id?: string }>('/api/dongle/action', json('POST', { action, value, confirmed }));
      setOutput(result.result || 'Command completed.');
      if (result.request_id) {
        for (let attempt = 0; attempt < 32; attempt += 1) {
          await new Promise(resolve => window.setTimeout(resolve, 1000));
          const response = await api<{ status: string; response: string | null; network_type: string | null }>(`/api/dongle/ussd/${encodeURIComponent(result.request_id)}`);
          if (response.status !== 'pending') {
            const type = response.network_type ? ` (network status ${response.network_type})` : '';
            setOutput(response.response ? `${response.response}${type}` : `USSD request ${response.status}${type}`);
            break;
          }
        }
      }
      await refresh();
    }
    catch (e) { setError(e instanceof Error ? e.message : 'Dongle command failed'); }
  }
  function pressDialKey(key: string) {
    setDialNumber(current => {
      if (key === '+') return current.startsWith('+') ? current : `+${current}`;
      return current.length < 17 ? `${current}${key}` : current;
    });
  }
  async function callThroughSim() {
    if (!registeredExtensions.some(extension => extension.number === selectedExtension) || !/^\+?[0-9]{7,16}$/.test(dialNumber)) return;
    const extensionName = extensions.find(extension => extension.number === selectedExtension)?.display_name || selectedExtension;
    if (!window.confirm(`Call ${dialNumber} through SIM dongle0? Asterisk will ring ${extensionName} first; answer that PJSIP phone to connect. Call charges may apply.`)) return;
    setError(''); setOutput(''); setCalling(true);
    try {
      const result = await api<{ message: string }>('/api/dongle/call', json('POST', {
        extension: selectedExtension,
        number: dialNumber,
        confirmed: true,
      }));
      setOutput(`${result.message}. Answer ${extensionName} to start the SIM call; the dashboard is not the audio endpoint.`);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not start SIM call');
    } finally {
      setCalling(false);
    }
  }
  return <>
    <PageTitle eyebrow="GSM hardware" title="Dongle diagnostics" detail="Monitor dongle0 state and run explicit, bounded device actions." action={<button className="btn" onClick={() => void refresh()}><RefreshCw size={14} /> Refresh</button>} />
    {error && <Alert text={error} />}{output && <Success text={output} />}
    <div className="grid gap-5 xl:grid-cols-[1.1fr_.9fr]">
      <Card><CardHeading title="dongle0 status" detail="Data supplied by chan_dongle AMI CLI." action={<Radio size={16} className="text-primary" />} />
        <pre className="scrollbar m-5 overflow-auto rounded-xl bg-[#17243a] p-5 text-xs leading-6 text-blue-100">{status || 'No device status returned yet.'}</pre>
        <div className="mx-5 mb-5 rounded-lg border border-amber-200 bg-amber-50 p-3 text-[11px] leading-5 text-amber-900">Port mappings are not editable here. This dashboard never changes audio=/dev/ttyUSB1 or data=/dev/ttyUSB2.</div>
        <div className="border-t border-slate-100 p-5"><button className="btn btn-danger disabled:cursor-not-allowed disabled:opacity-50" disabled={!liveActionsEnabled} title={liveActionsEnabled ? 'Reset dongle0' : 'Disabled in read-only mode'} onClick={() => { if (window.confirm('Reset dongle0? Active calls or SMS may be interrupted.')) void action('reset', '', true); }}><RefreshCw size={14} /> Reset dongle0</button></div>
      </Card>
      <div className="space-y-5">
        <Card><CardHeading title="SIM dial pad" detail="Place an outbound call through dongle0 using a PJSIP phone." />
          <div className="space-y-4 p-5">
            {!liveActionsEnabled && <p role="status" className="rounded-lg border border-blue-200 bg-blue-50 p-3 text-xs leading-5 text-blue-900">Calling is disabled. Set PBIX_LIVE_ACTIONS_ENABLED=1 after reviewing the AMI originate permissions and outbound call policy.</p>}
            <label className="block text-xs font-semibold text-slate-600">PJSIP phone to ring first
              <select className="field mt-1.5" value={selectedExtension} onChange={event => setSelectedExtension(event.target.value)} disabled={!registeredExtensions.length}>
                {!registeredExtensions.length && <option value="">No registered PJSIP phones</option>}
                {registeredExtensions.map(extension => <option key={extension.number} value={extension.number}>{extension.number} · {extension.display_name}</option>)}
              </select>
            </label>
            <label className="block text-xs font-semibold text-slate-600">Destination phone number
              <input className="field mt-1.5 font-mono text-lg" type="tel" inputMode="tel" value={dialNumber} onChange={event => setDialNumber(event.target.value)} placeholder="+8801XXXXXXXXX" maxLength={17} />
            </label>
            <div className="grid grid-cols-3 gap-2">{['1', '2', '3', '4', '5', '6', '7', '8', '9', '+', '0'].map(key => <button key={key} type="button" className="btn justify-center py-3 text-base" onClick={() => pressDialKey(key)}>{key}</button>)}
              <button type="button" aria-label="Delete last digit" className="btn justify-center py-3" onClick={() => setDialNumber(current => current.slice(0, -1))}><Delete size={18} /></button>
            </div>
            <button type="button" className="btn btn-primary w-full justify-center disabled:cursor-not-allowed disabled:opacity-50" disabled={!liveActionsEnabled || !registeredExtensions.some(extension => extension.number === selectedExtension) || !/^\+?[0-9]{7,16}$/.test(dialNumber) || calling} onClick={() => void callThroughSim()}><Phone size={15} />{calling ? 'Starting call…' : 'Call through SIM'}</button>
            <p className="text-[11px] leading-5 text-slate-400">Asterisk first rings the selected registered PJSIP phone. After you answer, it dials the destination through the SIM and bridges the audio to that phone. Call charges may apply.</p>
          </div>
        </Card>
        <Card><CardHeading title="USSD request" detail="Run an operator service code and inspect the modem reply." />
          <div className="flex gap-2 p-5"><input className="field min-w-0 flex-1 font-mono" value={ussd} onChange={e => setUssd(e.target.value)} placeholder="Enter your operator's USSD code" /><button className="btn btn-primary shrink-0 disabled:cursor-not-allowed disabled:opacity-50" disabled={!liveActionsEnabled || !ussd} title={liveActionsEnabled ? 'Run USSD request' : 'Disabled in read-only mode'} onClick={() => void action('ussd', ussd)}>Run USSD</button></div>
          <div className="px-5 pb-5 text-[11px] leading-5 text-slate-400">Examples: *124# balance · *511# own number. Package codes and multi-step menus depend on the SIM operator; confirm the code with your operator before running it.</div>
        </Card>
        <Card><CardHeading title="Audio gain" detail="Changes runtime values only; dongle.conf is never written." />
          <div className="space-y-5 p-5">{(['rxgain', 'txgain'] as const).map((field) => {
            const value = field === 'rxgain' ? rxgain : txgain;
            const setter = field === 'rxgain' ? setRxgain : setTxgain;
            return <div key={field}><div className="mb-2 flex justify-between text-xs font-semibold"><span>{field.toUpperCase()}</span><span>{value} dB</span></div><input className="w-full accent-primary" type="range" min="-10" max="10" step=".5" value={value} onChange={e => setter(e.target.value)} /><button className="btn mt-2 py-1.5 text-[11px] disabled:cursor-not-allowed disabled:opacity-50" disabled={!liveActionsEnabled} title={liveActionsEnabled ? `Apply ${field}` : 'Disabled in read-only mode'} onClick={() => void action(field, value)}>Apply {field}</button></div>;
          })}</div>
        </Card>
      </div>
    </div>
  </>;
}

function AnalyticsPage() {
  const [analytics, setAnalytics] = useState<CallAnalytics | null>(null);
  const [days, setDays] = useState(30);
  const [error, setError] = useState('');
  const refresh = useCallback(async () => {
    try {
      setAnalytics(await api<CallAnalytics>(`/api/cdr/analytics?days=${days}`));
      setError('');
    }
    catch (e) { setError(e instanceof Error ? e.message : 'Could not load call analytics'); }
  }, [days]);
  useEffect(() => { void refresh(); }, [refresh]);

  return <>
    <PageTitle eyebrow="Telephony analytics" title="Call analytics" detail="Explore call volume, answer rates, busy hours, and inbound number-prefix distribution." action={<div className="flex items-center gap-2"><select aria-label="Analytics date range" className="field w-auto py-2" value={days} onChange={e => setDays(Number(e.target.value))}><option value={7}>7 days</option><option value={30}>30 days</option><option value={90}>90 days</option></select><button className="btn" onClick={() => void refresh()}><RefreshCw size={14} /> Refresh</button></div>} />
    {error && <Alert text={error} />}
    {analytics && <>
      <div className="mb-5 grid gap-4 sm:grid-cols-3">
        <StatCard label="Calls in range" value={analytics.total_calls} icon={Activity} tone="blue" caption={`${analytics.days} day reporting window`} />
        <StatCard label="Answered" value={analytics.answered_calls} icon={Check} tone="green" caption="Based on CDR disposition" />
        <StatCard label="Talk time" value={`${Math.floor(analytics.total_talk_seconds / 3600)}h ${Math.floor((analytics.total_talk_seconds % 3600) / 60)}m`} icon={Clock3} tone="violet" caption="Sum of recorded call duration" />
      </div>
      <div className="mb-5 grid gap-5 xl:grid-cols-2">
        <Card><CardHeading title="Calls by hour" detail="00–23 UTC · volume and answered calls" />
          <div className="flex h-56 items-end gap-1 px-5 pt-5">{analytics.hourly.map(item => {
            const max = Math.max(1, ...analytics.hourly.map(hour => hour.calls));
            const height = Math.max(3, item.calls / max * 142);
            const answeredHeight = item.calls ? item.answered / item.calls * height : 0;
            return <div key={item.hour} className="group relative flex h-full flex-1 flex-col items-center justify-end">
              <div className="relative w-full max-w-5 rounded-t bg-blue-100" style={{ height }}>
                <div className="absolute inset-x-0 bottom-0 rounded-t bg-primary" style={{ height: answeredHeight }} />
                <span className="pointer-events-none absolute -top-8 left-1/2 z-10 hidden -translate-x-1/2 whitespace-nowrap rounded bg-slate-900 px-2 py-1 text-[10px] text-white group-hover:block">{item.calls} calls · {item.answered} answered</span>
              </div><span className="mt-2 text-[9px] text-slate-400">{item.hour % 3 === 0 ? String(item.hour).padStart(2, '0') : ''}</span>
            </div>;
          })}</div>
          <div className="flex gap-4 px-5 pb-4 text-[10px] text-slate-500"><span><i className="mr-1 inline-block h-2 w-2 rounded-sm bg-blue-100" />Total calls</span><span><i className="mr-1 inline-block h-2 w-2 rounded-sm bg-primary" />Answered</span><span>UTC</span></div>
        </Card>
        <Card><CardHeading title="Inbound callers by country prefix" detail="Prefix classification only; this does not identify caller location." />
          <div className="space-y-4 p-5">{analytics.countries.slice(0, 7).map(item => {
            const max = Math.max(1, ...analytics.countries.map(country => country.calls));
            return <div key={item.country}><div className="mb-1 flex justify-between text-xs"><span className="font-semibold text-slate-700">{item.country}</span><span className="text-slate-400">{item.calls}</span></div><div className="h-2 overflow-hidden rounded-full bg-slate-100"><div className="h-full rounded-full bg-violet-500" style={{ width: `${item.calls / max * 100}%` }} /></div></div>;
          })}{!analytics.countries.length && <Empty>No inbound caller data in this range.</Empty>}</div>
        </Card>
        <Card><CardHeading title="Daily call volume" detail="All recorded calls · answered portion shown in blue" />
          <div className="flex h-48 items-end gap-1 overflow-x-auto px-5 pt-5">{analytics.daily.map(item => {
            const max = Math.max(1, ...analytics.daily.map(day => day.calls));
            const height = Math.max(3, item.calls / max * 112);
            return <div key={item.date} className="group relative flex h-full min-w-2 flex-1 flex-col items-center justify-end">
              <div className="relative w-full max-w-4 rounded-t bg-emerald-100" style={{ height }}>
                <div className="absolute inset-x-0 bottom-0 rounded-t bg-emerald-500" style={{ height: item.calls ? item.answered / item.calls * height : 0 }} />
                <span className="pointer-events-none absolute -top-8 left-1/2 z-10 hidden -translate-x-1/2 whitespace-nowrap rounded bg-slate-900 px-2 py-1 text-[10px] text-white group-hover:block">{item.date}: {item.calls} calls</span>
              </div>
            </div>;
          })}</div><div className="flex justify-between px-5 pb-4 text-[10px] text-slate-400"><span>{analytics.daily[0]?.date}</span><span>{analytics.daily[analytics.daily.length - 1]?.date}</span></div>
        </Card>
        <Card><CardHeading title="Weekday × hour activity" detail="UTC · darker cells indicate busier periods" />
          <div className="overflow-x-auto p-5"><div className="min-w-[590px]">
            <div className="mb-1 flex"><span className="w-9" />{Array.from({ length: 24 }, (_, hour) => <span key={hour} className="flex-1 text-center text-[8px] text-slate-400">{hour % 6 === 0 ? String(hour).padStart(2, '0') : ''}</span>)}</div>
            {analytics.weekday_hour.map(row => {
              const max = Math.max(1, ...analytics.weekday_hour.flatMap(day => day.hours));
              return <div key={row.weekday} className="mb-1 flex items-center"><span className="w-9 text-[10px] text-slate-500">{row.label}</span>{row.hours.map((count, hour) => <span key={hour} title={`${row.label} ${String(hour).padStart(2, '0')}:00 UTC · ${count} calls`} className="mx-px h-4 flex-1 rounded-[2px]" style={{ backgroundColor: count ? `rgba(36, 87, 230, ${0.12 + count / max * 0.78})` : '#f1f4f9' }} />)}</div>;
            })}
          </div></div>
        </Card>
      </div>
      <p className="mb-5 text-[11px] text-slate-400">Analytics use available CDR rows only. Country labels are inferred from international dialing prefixes; unknown prefixes are grouped as Unknown.</p>
    </>}
    {!analytics && !error && <Card><Empty>Loading call analytics…</Empty></Card>}
  </>;
}

function CallsPage({ go, liveActionsEnabled }: { go: (page: PageId) => void; liveActionsEnabled: boolean }) {
  const [channels, setChannels] = useState('');
  const [notice, setNotice] = useState('');
  const [cdr, setCdr] = useState<{ id: number; started_at: string; caller: string; destination: string; direction: string; duration_seconds: number; disposition: string }[]>([]);
  const [recordings, setRecordings] = useState<Recording[]>([]);
  const [query, setQuery] = useState('');
  const [recordingQuery, setRecordingQuery] = useState('');
  const [error, setError] = useState('');
  const [recordingError, setRecordingError] = useState('');
  const refresh = useCallback(async () => {
    try {
      const [live, rows] = await Promise.all([
        api<{ channels: string }>('/api/calls'),
        api<typeof cdr>(`/api/cdr?q=${encodeURIComponent(query)}`),
      ]);
      setChannels(live.channels); setCdr(rows); setError('');
    }
    catch (e) { setError(e instanceof Error ? e.message : 'Could not load call data'); }
  }, [query]);
  useEffect(() => { void refresh(); }, [refresh]);
  const refreshRecordings = useCallback(async () => {
    try { setRecordings(await api<Recording[]>('/api/recordings')); setRecordingError(''); }
    catch (e) { setRecordingError(e instanceof Error ? e.message : 'Could not load call recordings'); }
  }, []);
  useEffect(() => { void refreshRecordings(); }, [refreshRecordings]);
  async function callAction(path: string, channel: string) {
    try {
      await api(path, json('POST', { channel }));
      setNotice('Action completed.');
      await Promise.all([
        refresh(),
        ...(path === '/api/calls/record' ? [refreshRecordings()] : []),
      ]);
    }
    catch (e) { setError(e instanceof Error ? e.message : 'Call action failed'); }
  }
  return <>
    <PageTitle eyebrow="Telephony" title="Calls & CDR" detail="Monitor active channels and search dashboard call records." action={<div className="flex items-center gap-2"><button className="btn btn-primary" onClick={() => go('analytics')}><BarChart3 size={14} /> Call analytics</button><button className="btn" onClick={() => void refresh()}><RefreshCw size={14} /> Refresh</button></div>} />
    {error && <Alert text={error} />}{notice && <Success text={notice} />}
    <Card className="mb-5"><CardHeading title="Active channels" detail="Hangup and MixMonitor are sent to Asterisk through AMI." />
      {channels.split('\n').filter(Boolean).map((channel, index) => {
        const name = channel.split('!')[0] || channel;
        return <div key={`${channel}-${index}`} className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 px-5 py-3"><code className="text-xs text-slate-600">{channel}</code><div className="flex gap-2"><button className="btn py-1.5 text-[11px] disabled:cursor-not-allowed disabled:opacity-50" disabled={!liveActionsEnabled} title={liveActionsEnabled ? 'Record call' : 'Disabled in read-only mode'} onClick={() => void callAction('/api/calls/record', name)}>Record</button><button className="btn btn-danger py-1.5 text-[11px] disabled:cursor-not-allowed disabled:opacity-50" disabled={!liveActionsEnabled} title={liveActionsEnabled ? 'Hang up call' : 'Disabled in read-only mode'} onClick={() => { if (window.confirm(`Hang up ${name}?`)) void callAction('/api/calls/hangup', name); }}>Hang up</button></div></div>;
      })}
      {!channels.trim() && <Empty>No active channels.</Empty>}
    </Card>
    <Card><CardHeading title="Call detail records" detail="Records appear when populated by the configured CDR integration." action={<div className="flex items-center gap-2"><Search size={14} className="text-slate-400" /><input className="field w-48 py-2" value={query} onChange={e => setQuery(e.target.value)} placeholder="Search caller or extension" /></div>} />
      <div className="table-wrap"><table><thead><tr><th>Started</th><th>Direction</th><th>Caller</th><th>Destination</th><th>Duration</th><th>Status</th></tr></thead><tbody>
        {cdr.map(row => <tr key={row.id}><td>{new Date(row.started_at).toLocaleString()}</td><td>{row.direction}</td><td>{row.caller}</td><td>{row.destination}</td><td>{row.duration_seconds}s</td><td>{row.disposition}</td></tr>)}
      </tbody></table>{!cdr.length && <Empty>No CDR entries found in the configured Asterisk source.</Empty>}</div>
    </Card>
    <Card className="mt-5">
      <CardHeading title="Call recordings" detail="Audio files stored in the configured Asterisk monitor directory." action={<div className="flex flex-wrap items-center gap-2"><div className="flex items-center gap-2"><Search size={14} className="text-slate-400" /><input className="field w-48 py-2" value={recordingQuery} onChange={e => setRecordingQuery(e.target.value)} placeholder="Caller, callee, or filename" /></div><button className="btn" onClick={() => void refreshRecordings()}><RefreshCw size={14} /> Refresh</button></div>} />
      {recordingError && <div className="p-5 pb-0"><Alert text={`${recordingError}. Check the server's recordings directory and permissions.`} /></div>}
      <div className="table-wrap"><table><thead><tr><th>Filename</th><th>Caller</th><th>Callee</th><th>Date / time</th><th>Size</th><th>Playback / download</th></tr></thead><tbody>
        {recordings.filter(item => `${item.filename} ${item.caller ?? ''} ${item.callee ?? ''}`.toLowerCase().includes(recordingQuery.toLowerCase())).map(item => <tr key={item.id}>
          <td className="max-w-64 break-all font-mono text-xs">{item.filename}</td><td>{item.caller || '—'}</td><td>{item.callee || '—'}</td>
          <td>{new Date(item.timestamp || item.modified_at).toLocaleString()}</td><td>{(item.size_bytes / 1024).toFixed(1)} KB</td>
          <td><div className="flex min-w-64 items-center gap-3"><audio controls preload="none" src={`/api/recordings/stream?file=${encodeURIComponent(item.path)}`} /><a className="text-xs font-semibold text-primary hover:underline" href={`/api/recordings/stream?file=${encodeURIComponent(item.path)}`} download={item.filename}><ArrowDownToLine size={13} className="mr-1 inline" />Download</a></div></td>
        </tr>)}
      </tbody></table>{!recordingError && recordings.filter(item => `${item.filename} ${item.caller ?? ''} ${item.callee ?? ''}`.toLowerCase().includes(recordingQuery.toLowerCase())).length === 0 && <Empty>{recordings.length ? 'No recordings match your search.' : 'No call recordings found yet.'}</Empty>}</div>
    </Card>
  </>;
}

function BackupsPage({ configWritesEnabled }: { configWritesEnabled: boolean }) {
  const [backups, setBackups] = useState<{ name: string; size: number; modified: number }[]>([]);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const refresh = useCallback(async () => { try { setBackups(await api('/api/backups')); setError(''); } catch (e) { setError(e instanceof Error ? e.message : 'Could not load backups'); } }, []);
  useEffect(() => { void refresh(); }, [refresh]);
  async function restore(name: string) {
    if (!window.confirm(`Restore ${name}? A new backup will be created before writing.`)) return;
    try {
      await api(`/api/backups/${encodeURIComponent(name)}/restore`, json('POST'));
      setNotice(`Restored ${name}.`);
      await refresh();
    }
    catch (e) { setError(e instanceof Error ? e.message : 'Restore failed'); }
  }
  return <>
    <PageTitle eyebrow="Recovery" title="Backups & rollback" detail="Timestamped snapshots of Asterisk configuration files." action={<button className="btn" onClick={() => void refresh()}><RefreshCw size={14} /> Refresh</button>} />
    {error && <Alert text={error} />}{notice && <Success text={notice} />}
    <Card><CardHeading title="Configuration snapshots" detail="Restoration is atomic and reloads the relevant subsystem through AMI." />
      <div className="table-wrap"><table><thead><tr><th>Snapshot</th><th>Size</th><th>Created</th><th></th></tr></thead><tbody>
        {backups.map(item => <tr key={item.name}><td className="font-mono text-xs">{item.name}</td><td>{(item.size / 1024).toFixed(1)} KB</td><td>{new Date(item.modified * 1000).toLocaleString()}</td><td><button className="btn btn-danger py-1.5 text-[11px] disabled:cursor-not-allowed disabled:opacity-50" disabled={!configWritesEnabled} title={configWritesEnabled ? 'Restore this Asterisk snapshot' : 'Asterisk configuration writes are disabled'} onClick={() => void restore(item.name)}><ArrowDownToLine size={13} /> Restore</button></td></tr>)}
      </tbody></table>{!backups.length && <Empty>No backups yet. A snapshot is created before the first managed config write.</Empty>}</div>
    </Card>
    <div className="mt-5 rounded-xl border border-slate-200 bg-white p-4 text-xs leading-5 text-slate-500"><strong className="text-ink">Restore note:</strong> Asterisk is not restarted. The dashboard requests a PJSIP or dialplan reload through AMI after restoring.</div>
  </>;
}

function Alert({ text }: { text: string }) {
  return <div className="mb-4 flex items-center gap-2 rounded-lg border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800"><Siren size={15} />{text}</div>;
}
function Success({ text }: { text: string }) {
  return <div className="mb-4 flex items-center gap-2 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800"><BadgeCheck size={15} />{text}</div>;
}

export default function App() {
  const [authenticated, setAuthenticated] = useState<boolean | null>(null);
  const [liveActionsEnabled, setLiveActionsEnabled] = useState(false);
  const [smsSendEnabled, setSmsSendEnabled] = useState(false);
  const [configWritesEnabled, setConfigWritesEnabled] = useState(false);
  const [endpointCreateEnabled, setEndpointCreateEnabled] = useState(false);
  const [reloadEnabled, setReloadEnabled] = useState(false);
  const [demoMode, setDemoMode] = useState(false);
  const [page, setPage] = useState<PageId>('overview');
  const [mobileMenu, setMobileMenu] = useState(false);
  useEffect(() => { void api<{ authenticated: boolean; live_actions_enabled: boolean; sms_send_enabled: boolean; config_writes_enabled: boolean; endpoint_creation_enabled: boolean; reload_enabled: boolean; demo_mode: boolean }>('/api/session').then(s => { setAuthenticated(s.authenticated); setLiveActionsEnabled(s.live_actions_enabled); setSmsSendEnabled(s.sms_send_enabled); setConfigWritesEnabled(s.config_writes_enabled); setEndpointCreateEnabled(s.endpoint_creation_enabled); setReloadEnabled(s.reload_enabled); setDemoMode(s.demo_mode); }).catch(() => setAuthenticated(false)); }, []);
  async function logout() { await api('/api/logout', json('POST')); setAuthenticated(false); }
  if (authenticated === null) return <div className="grid min-h-screen place-items-center text-sm text-muted">Loading PBIX Server…</div>;
  if (!authenticated) return <Login onLogin={() => setAuthenticated(true)} />;
  const active = navigation.find(item => item.id === page);
  const pages: Record<PageId, React.ReactNode> = {
    overview: <OverviewPage go={setPage} reloadEnabled={reloadEnabled} />,
    users: <UsersPage liveActionsEnabled={liveActionsEnabled} configWritesEnabled={configWritesEnabled} endpointCreateEnabled={endpointCreateEnabled} />,
    routing: <RoutingPage configWritesEnabled={configWritesEnabled} />,
    network: <NetworkPage configWritesEnabled={configWritesEnabled} />,
    sms: <SMSPage smsSendEnabled={smsSendEnabled} />,
    broadcasts: <BroadcastPage smsSendEnabled={smsSendEnabled} />,
    dongle: <DonglePage liveActionsEnabled={liveActionsEnabled} />,
    calls: <CallsPage go={setPage} liveActionsEnabled={liveActionsEnabled} />,
    analytics: <AnalyticsPage />,
    backups: <BackupsPage configWritesEnabled={configWritesEnabled} />,
  };
  return <div className="min-h-screen bg-canvas">
    <aside className={`fixed inset-y-0 left-0 z-30 flex w-[248px] flex-col bg-[#101c31] px-4 py-5 text-white transition-transform lg:translate-x-0 ${mobileMenu ? 'translate-x-0' : '-translate-x-full'}`}>
      <div className="mb-8 flex items-center gap-3 px-2"><div className="grid h-9 w-9 place-items-center rounded-xl bg-primary"><Radio size={19} /></div><div><div className="text-sm font-bold">PBIX Server</div><div className="text-[10px] text-slate-400">ASTERISK CONTROL PLANE</div></div><button className="ml-auto text-slate-400 lg:hidden" onClick={() => setMobileMenu(false)}><X size={18} /></button></div>
      {['Workspace', 'Configuration', 'Devices', 'System'].map(section => <div key={section} className="mb-5"><div className="mb-2 px-3 text-[9px] font-bold uppercase tracking-[.17em] text-slate-500">{section}</div>
        <nav className="space-y-1">{navigation.filter(item => item.section === section).map(item => { const Icon = item.icon; return <button key={item.id} className={`nav-item ${page === item.id ? 'active' : ''}`} onClick={() => { setPage(item.id); setMobileMenu(false); }}><Icon size={16} />{item.label}</button>; })}</nav></div>)}
      <div className="mt-auto rounded-xl border border-white/10 bg-white/5 p-3"><div className="flex items-center gap-2 text-xs font-semibold"><span className={`h-2 w-2 rounded-full ${demoMode ? 'bg-amber-400' : 'bg-emerald-400'}`} />{demoMode ? 'Demo safety mode' : 'Production controls'}</div><p className="mt-1.5 text-[10px] leading-4 text-slate-400">{demoMode ? 'PBX changes and live actions are disabled; no sample PBX records are loaded.' : 'PBX operations are controlled by server settings.'}</p></div>
      <footer className="mt-4 px-2 text-center text-[10px] text-slate-500">Developed by <span className="font-semibold text-slate-300">Md Omor Faruk</span></footer>
    </aside>
    {mobileMenu && <button aria-label="Close navigation" className="fixed inset-0 z-20 bg-slate-900/40 lg:hidden" onClick={() => setMobileMenu(false)} />}
    <div className="lg:pl-[248px]">
      <header className="sticky top-0 z-10 flex h-[68px] items-center justify-between border-b border-slate-200/80 bg-white/90 px-5 backdrop-blur md:px-8">
        <div className="flex items-center gap-3"><button className="rounded-lg p-2 text-slate-500 hover:bg-slate-100 lg:hidden" onClick={() => setMobileMenu(true)}><ChevronDown size={18} className="-rotate-90" /></button><div className="text-xs text-slate-400">PBIX / <span className="font-semibold text-ink">{active?.label}</span></div></div>
        <div className="flex items-center gap-3"><span className="hidden items-center gap-1.5 text-[11px] font-semibold text-emerald-700 sm:flex"><span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />Dashboard online</span><button title="Notifications" className="rounded-lg p-2 text-slate-400 hover:bg-slate-100"><Bell size={16} /></button><div className="h-7 w-px bg-slate-200" /><div className="grid h-8 w-8 place-items-center rounded-full bg-blue-50 text-xs font-bold text-primary">A</div><button onClick={() => void logout()} title="Sign out" className="rounded-lg p-2 text-slate-400 hover:bg-slate-100"><LogOut size={15} /></button></div>
      </header>
      {!liveActionsEnabled && <div role="status" className="border-b border-blue-200 bg-blue-50 px-5 py-2 text-center text-xs font-semibold text-blue-900 md:px-8">PBX call and device actions are disabled. Outbound SMS and configuration writes are controlled separately.</div>}
      <main className="mx-auto max-w-[1500px] px-5 py-7 md:px-8">{pages[page]}</main>
    </div>
  </div>;
}
