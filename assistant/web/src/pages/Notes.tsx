import { useState } from 'react';
import { ApiError, post, type AnalystNote, type NoteMerge, type NoteProposal, type NoteScope, type NotesView } from '../api';
import { ErrorBox, KibanaButton, Loading, Section, Time, Untrusted, useApi, usePaged } from '../ui';

// Analyst notes: context analysts give the AI investigator, such as an
// authorized test or a known-good tool. A note lasts until it is removed (or
// its end date) and is given only to the hosts and alerts it is about.
// Closed cases propose notes, and similar notes are suggested for merging;
// nothing changes until an analyst accepts it.

interface Draft { text: string; hosts: string; networks: string; sources: string; alerts: string; until: string }
const EMPTY: Draft = { text: '', hosts: '', networks: '', sources: '', alerts: '', until: '' };
// move: the host ranges that hold no known host go to the traffic addresses
const draftOf = (n: NoteScope & { text: string }, move = false): Draft => {
  const out = move ? n.unmatched_networks ?? [] : [];
  return { text: n.text, hosts: n.hosts.join(', '), networks: n.networks.filter((x) => !out.includes(x)).join(', '),
           sources: [...(n.sources ?? []), ...out].join(', '), alerts: n.alerts.join('\n'), until: (n.expires_at || '').slice(0, 10) };
};
const items = (v: string, sep: RegExp) => v.split(sep).map((x) => x.trim()).filter(Boolean);
const bodyOf = (d: Draft) => ({ text: d.text, hosts: items(d.hosts, /[,\n]/), networks: items(d.networks, /[,\n]/),
                                sources: items(d.sources, /[,\n]/), alerts: items(d.alerts, /\n/), expires_at: d.until || null });
const scopeOf = (n: NoteScope) => (([...n.hosts, ...n.networks].join(', ') || 'All hosts')
  + (n.sources?.length ? ` · traffic with: ${n.sources.join(', ')}` : '')
  + (n.alerts.length ? ` · alerts: ${n.alerts.join('; ')}` : ''));

// Host ranges that hold none of the hosts triage reported on lately: most
// likely addresses the hosts talk to, typed in the wrong field
function Unmatched({ n, onMove }: { n: NoteScope; onMove?: () => void }) {
  const nets = n.unmatched_networks ?? [];
  if (!nets.length) return null;
  return (
    <p className="warn small">No host triage reported on in the last 30 days is in {nets.join(', ')}, so this note reaches no host
      through {nets.length === 1 ? 'that range' : 'those ranges'}. If {nets.length === 1 ? 'it is an address' : 'they are addresses'} the hosts
      talk to (a scanner, a penetration-test box, a VPN), {nets.length === 1 ? 'it belongs' : 'they belong'} under Traffic with these addresses.
      {onMove && <> <button type="button" className="link" onClick={onMove}>Move to traffic addresses</button></>}</p>
  );
}
const until = (v: string | null) => (v ? `until ${v.slice(0, 10)}` : 'no end date');
// A note that mentions a date or a period, but has no end date
const TIMED = /\b(until|through|till|this (week|month)|next (week|month)|today|tomorrow|temporar\w*|20\d\d-\d\d-\d\d|\d{1,2} (jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\w*|(january|february|march|april|june|july|august|september|october|november|december) \d{1,2})\b/i;
const asError = (e: unknown) => (e instanceof ApiError ? e : new ApiError(0, String(e)));

export default function AnalystNotes() {
  const { data, error, reload } = useApi<NotesView>('/api/notes');
  const [err, setErr] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState<string | null>(null);   // 'new', a note ID or a proposal key
  const [move, setMove] = useState(false);                  // the open form starts with the ranges moved
  const [old, setOld] = useState(false);
  const active = (data?.notes ?? []).filter((n) => n.active);
  const inactive = (data?.notes ?? []).filter((n) => !n.active);
  const paged = usePaged(old ? [...active, ...inactive] : active);

  if (error) return <Section title="Analyst Notes"><ErrorBox error={error} /></Section>;
  if (!data) return <Section title="Analyst Notes"><Loading what="notes" /></Section>;

  const act = async (path: string, body?: unknown) => {
    setBusy(true); setErr(null);
    try { await post(path, body); setOpen(null); reload(); return true; }
    catch (e) { setErr(asError(e)); return false; } finally { setBusy(false); }
  };
  const remove = (n: AnalystNote) => {
    if (window.confirm('Remove this note? The AI stops reading it. You can restore it later.')) act(`/api/notes/${encodeURIComponent(n.id)}/remove`);
  };
  const mine = (n: AnalystNote) => data.can_add && (n.created_by === data.me || data.is_admin);
  const byId = new Map(data.notes.map((n) => [n.id, n]));
  const errorBox = <ErrorBox error={err} />;

  return (
    <>
      {data.proposals.length > 0 && (
        <Section title={`Proposed Notes (${data.proposals.length})`}>
          <p className="muted small">Written from the comments on AI cases analysts closed. Accept a note to keep it for later alerts, or
            dismiss it. Some update a note you already have. Until then, the AI reads the closing comments for that host for a few days only.</p>
          {!open || open === 'new' ? errorBox : null}
          {data.proposals.map((p) => (
            <Proposal key={p.key} p={p} old={p.updates ? byId.get(p.updates) : undefined}
                      mayUpdate={!!p.updates && byId.has(p.updates) && mine(byId.get(p.updates)!)} editing={open === p.key} busy={busy} error={open === p.key ? err : null} canAdd={data.can_add}
                      move={move} onEdit={(m) => { setErr(null); setMove(m); setOpen(p.key); }} onCancel={() => setOpen(null)}
                      onSave={(d, update) => act(update ? `/api/notes/${encodeURIComponent(p.updates!)}/edit` : '/api/notes', { ...bodyOf(d), closure: p.key })}
                      onDismiss={() => act('/api/notes/dismiss', { closure: p.key })} />
          ))}
        </Section>
      )}
      {data.merges.length > 0 && (
        <Section title={`Suggested Merges (${data.merges.length})`}>
          <p className="muted small">Notes the AI thinks say the same. A merged note never covers more hosts, alerts or time than the notes
            it replaces, and those can be restored.</p>
          {data.merges.map((m) => <Merge key={m.id} m={m} notes={m.ids.map((i) => byId.get(i)).filter((n): n is AnalystNote => !!n)}
                                         busy={busy} canAdd={data.can_add} onAct={(a) => act(`/api/notes/merges/${m.id}/${a}`)} />)}
        </Section>
      )}
      <Section title={`Analyst Notes (${active.length})`} actions={inactive.length
        ? <label className="check small"><input type="checkbox" checked={old} onChange={(e) => setOld(e.target.checked)} /> Show removed and expired</label> : undefined}>
        <p className="muted small">What you want the AI investigator to know: an authorized test, a known-good tool, an expected change.
          Triage and investigation read the notes about the host and alerts at hand; chat reads them all. A note outranks earlier AI
          verdicts, but not new evidence it does not cover.</p>
        {!data.enabled && <div className="error" role="alert">{data.reason}</div>}
        {data.stale && data.enabled && <p className="warn small">The list may be out of date: the settings service has not answered.</p>}
        {open === null && errorBox}
        {active.length === 0 && <p className="muted">No notes.</p>}
        {paged.shown.filter((n) => n.active).map((n) => (
          <article key={n.id} className="comment">
            <header><strong>{scopeOf(n)}</strong> · {until(n.expires_at)} · {n.created_by}{n.edited_by && n.edited_by !== n.created_by ? ` (edited by ${n.edited_by})` : ''} · <Time value={n.created_at} />
              {n.source && <> · from <a href={`#/cases/${encodeURIComponent(n.source.case_id)}`}>a closed case</a></>}
              {mine(n) && <> · <button type="button" className="link" onClick={() => { setErr(null); setMove(false); setOpen(n.id); }}>edit</button>
                {' '}· <button type="button" className="link" disabled={busy} onClick={() => remove(n)}>remove</button></>}</header>
            {open === n.id
              ? <NoteForm initial={draftOf(n, move)} busy={busy} error={err} save="Save note" onCancel={() => setOpen(null)}
                          onSave={(d) => act(`/api/notes/${encodeURIComponent(n.id)}/edit`, bodyOf(d))} />
              : <><p className="note-text">{n.text}</p>
                  <Unmatched n={n} onMove={mine(n) ? () => { setErr(null); setMove(true); setOpen(n.id); } : undefined} /></>}
            {n.applied !== null && <p className="muted small">{n.applied === 0 ? 'No verdict has rested on it yet.'
              : <>{n.applied.toLocaleString()} {n.applied === 1 ? 'verdict' : 'verdicts'} rested on it, last <Time value={n.last_applied} />.</>}
              {n.review && <strong className="warn"> Unused for {data.review_days} days: is it still needed?</strong>}</p>}
          </article>
        ))}
        {paged.shown.filter((n) => !n.active).map((n) => (
          <article key={n.id} className="comment muted">
            <header><strong>{scopeOf(n)}</strong> · {n.state === 'active' ? `expired ${(n.expires_at || '').slice(0, 10)}` : n.state}
              {n.changed_by && ` by ${n.changed_by}`} {n.changed_at && <Time value={n.changed_at} />}
              {mine(n) && (n.state === 'removed' || n.state === 'merged') &&
                <> · <button type="button" className="link" disabled={busy} onClick={() => act(`/api/notes/${encodeURIComponent(n.id)}/restore`)}>restore</button></>}</header>
            <p className="note-text">{n.text}</p>
          </article>
        ))}
        {paged.pager}
        {data.can_add ? (open === 'new'
          ? <NoteForm initial={EMPTY} busy={busy} error={err} save="Save note" onCancel={() => setOpen(null)} onSave={(d) => act('/api/notes', bodyOf(d))} />
          : <p className="add-note"><button type="button" onClick={() => { setErr(null); setMove(false); setOpen('new'); }}>Add a note</button></p>)
          : data.enabled && <p className="muted small">Adding notes requires an Elastic role that can close alerts.</p>}
      </Section>
    </>
  );
}

function NoteForm({ initial, busy, error, save, onSave, onCancel }: { initial: Draft; busy: boolean; error: ApiError | null; save: string;
  onSave: (d: Draft) => void; onCancel: () => void }) {
  const [d, setD] = useState(initial);
  const set = (k: keyof Draft) => (e: { target: { value: string } }) => setD({ ...d, [k]: e.target.value });
  const wide = !d.hosts.trim() && !d.networks.trim() && !d.sources.trim() && !d.alerts.trim();
  return (
    <div className="note-form">
      <label className="block">Note
        <textarea rows={3} maxLength={1500} value={d.text} onChange={set('text')}
                  placeholder="For example: The backup job on the file servers copies to the NAS every night at 02:00." />
      </label>
      <label className="block">Hosts (names or IP addresses of the hosts the note is about, separated by commas; empty: all hosts)
        <input value={d.hosts} onChange={set('hosts')} placeholder="All hosts" /></label>
      <label className="block">IP ranges of the hosts this note is about (hosts in these ranges count too)
        <input value={d.networks} onChange={set('networks')} placeholder="For example 192.0.2.0/24" /></label>
      <label className="block">Traffic with these addresses (the other side: a scanner, a penetration-test box, a VPN range; empty: any)
        <input value={d.sources} onChange={set('sources')} placeholder="For example 198.51.100.7, 203.0.113.0/28" /></label>
      <label className="block">Alert names (one per line, * is a wildcard; empty: any alert)
        <textarea rows={2} value={d.alerts} onChange={set('alerts')} placeholder="Any alert" /></label>
      <label className="block">End date (empty: until removed)
        <input type="date" value={d.until} onChange={set('until')} /></label>
      {!d.until && TIMED.test(d.text) && <p className="warn small">The note mentions a date or a period. Does it need an end date?</p>}
      {wide && d.text.trim().length >= 5 && <p className="muted small">This note goes into every report. Naming hosts, traffic addresses or alerts keeps it to the ones it is about.</p>}
      <ErrorBox error={error} />
      <span className="actions">
        <button type="button" className="secondary" onClick={onCancel}>Cancel</button>
        <button type="button" disabled={busy || d.text.trim().length < 5} onClick={() => onSave(d)}>{busy ? 'Saving…' : save}</button>
      </span>
    </div>
  );
}

// A proposal with `old` rewrites that note. Only its author or a superuser may
// change it (mayUpdate); others can add the proposal as a note of its own.
function Proposal({ p, old, mayUpdate, editing, move, busy, error, canAdd, onEdit, onCancel, onSave, onDismiss }: { p: NoteProposal; old?: AnalystNote;
  mayUpdate: boolean; editing: boolean; move: boolean; busy: boolean; error: ApiError | null; canAdd: boolean; onEdit: (move: boolean) => void; onCancel: () => void;
  onSave: (d: Draft, update: boolean) => void; onDismiss: () => void }) {
  const accept = mayUpdate ? 'Update note' : old ? 'Add as a new note' : 'Accept';
  return (
    <article className="comment">
      <header><strong>{scopeOf(p)}</strong> · {until(p.expires_at)} · from <a href={`#/cases/${encodeURIComponent(p.case_id)}`}>{p.title || 'a closed case'}</a>,
        closed by {p.closed_by || 'an analyst'} <Time value={p.closed_at} /> <KibanaButton href={p.url} /></header>
      {editing ? <NoteForm initial={draftOf(p, move)} busy={busy} error={error} save={accept} onCancel={onCancel} onSave={(d) => onSave(d, mayUpdate)} /> : (
        <>
          {old && <>
            <p className="small"><strong>Updates this note</strong></p>
            <ul><li><span className="muted small">{scopeOf(old)} · {until(old.expires_at)} · {old.created_by}</span><br />{old.text}</li></ul>
            <p className="small"><strong>To</strong></p>
          </>}
          <p className="note-text">{p.text}</p>
          <Unmatched n={p} onMove={canAdd ? () => onEdit(true) : undefined} />
          {p.scope_repaired?.length ? <p className="muted small">The model's scope missed the case it came from and was corrected: {p.scope_repaired.join('; ')}.</p> : null}
          {old && !mayUpdate && canAdd && <p className="muted small">Only the note's author or an Elastic superuser can update it.</p>}
          {!p.by_model && <p className="muted small">The model could not write this note, so it holds the comments as they are.</p>}
          <details><summary className="small">Closing comments</summary>
            {p.comments.map((c, i) => <Untrusted key={i} text={`${c.author} (${c.at}): ${c.text}`} label="Analyst comment" />)}</details>
          {canAdd && <span className="actions">
            <button type="button" className="secondary" disabled={busy} onClick={onDismiss}>Dismiss</button>
            <button type="button" className="secondary" disabled={busy} onClick={() => onEdit(false)}>Edit</button>
            <button type="button" disabled={busy} onClick={() => onSave(draftOf(p), mayUpdate)}>{accept}</button>
          </span>}
        </>
      )}
    </article>
  );
}

function Merge({ m, notes, busy, canAdd, onAct }: { m: NoteMerge; notes: AnalystNote[]; busy: boolean; canAdd: boolean; onAct: (a: 'apply' | 'dismiss') => void }) {
  return (
    <article className="comment">
      {m.reason && <header>{m.reason}</header>}
      <p className="small"><strong>Now ({notes.length} notes)</strong></p>
      <ul>{notes.map((n) => <li key={n.id}><span className="muted small">{scopeOf(n)} · {until(n.expires_at)} · {n.created_by}</span><br />{n.text}</li>)}</ul>
      <p className="small"><strong>Merged</strong></p>
      <ul><li><span className="muted small">{scopeOf(m)} · {until(m.expires_at)}</span><br />{m.text}</li></ul>
      {canAdd && <span className="actions">
        <button type="button" className="secondary" disabled={busy} onClick={() => onAct('dismiss')}>Keep separate</button>
        <button type="button" disabled={busy} onClick={() => onAct('apply')}>Merge</button>
      </span>}
    </article>
  );
}
