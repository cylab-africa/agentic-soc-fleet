import { useState } from 'react';
import { ApiError, post, type NotesView } from '../api';
import { ErrorBox, Loading, Section, Time, useApi } from '../ui';

// Standing notes: context analysts record for the AI investigator, such as an
// authorized test window or a known-good tool. Triage, investigation and chat
// read every active note (for its host, or for all hosts) until it expires.

const DAYS = [7, 30, 90, 180, 365];

export default function StandingNotes() {
  const { data, error, reload } = useApi<NotesView>('/api/notes');
  const [text, setText] = useState('');
  const [host, setHost] = useState('');
  const [days, setDays] = useState(30);
  const [preview, setPreview] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<ApiError | null>(null);
  const [showExpired, setShowExpired] = useState(false);

  if (error) return <Section title="Standing notes"><ErrorBox error={error} /></Section>;
  if (!data) return <Section title="Standing notes"><Loading what="notes" /></Section>;

  const save = async () => {
    setBusy(true); setErr(null);
    try {
      await post('/api/notes', { text, host: host.trim() || null, expires_days: days });
      setText(''); setHost(''); setPreview(false); reload();
    } catch (e) { setErr(e instanceof ApiError ? e : new ApiError(0, String(e))); } finally { setBusy(false); }
  };
  const remove = async (id: string) => {
    if (!window.confirm('Remove this note? The AI stops reading it from the next run.')) return;
    setErr(null);
    try { await post(`/api/notes/${encodeURIComponent(id)}/remove`); reload(); }
    catch (e) { setErr(e instanceof ApiError ? e : new ApiError(0, String(e))); }
  };
  const until = new Date(Date.now() + days * 86400e3).toISOString().slice(0, 10);
  const shown = data.notes.filter((n) => showExpired || n.active);

  return (
    <Section title="Standing notes" actions={data.notes.some((n) => !n.active)
      ? <label className="check small"><input type="checkbox" checked={showExpired} onChange={(e) => setShowExpired(e.target.checked)} /> Show expired</label> : undefined}>
      <p className="muted small">Context you want the AI investigator to know, such as an authorized test, a known-good tool or
        an expected change. Triage, investigation and chat read each active note, for its host or for all hosts, until it
        expires. Like analyst decisions, a note outranks earlier AI verdicts, but not new evidence it does not cover.</p>
      {!data.enabled && <div className="error" role="alert">{data.reason}</div>}
      <ErrorBox error={err} />
      {shown.length === 0 ? <p className="muted">No {showExpired ? '' : 'active '}notes.</p> : shown.map((n) => (
        <article key={n.id} className={`comment${n.active ? '' : ' muted'}`}>
          <header><strong>{n.host || 'All hosts'}</strong> · {n.created_by} · <Time value={n.created_at} /> ·{' '}
            {n.active ? <>until <Time value={n.expires_at} /></> : 'expired'}
            {(n.created_by === data.me || data.is_admin) && n.active &&
              <> · <button type="button" className="link" onClick={() => remove(n.id)}>remove</button></>}</header>
          <p className="note-text">{n.text}</p>
        </article>
      ))}
      {data.can_add ? (
        <div className="note-form">
          {!preview ? (
            <>
              <label>New note
                <textarea rows={2} maxLength={1000} value={text} onChange={(e) => setText(e.target.value)}
                          placeholder="For example: 192.0.2.100 is the authorized penetration-test box until 15 December." />
              </label>
              <div className="toolbar">
                <label>Host <input value={host} onChange={(e) => setHost(e.target.value)} placeholder="All hosts" aria-label="Host (empty: all hosts)" /></label>
                <label>Expires after <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
                  {DAYS.map((d) => <option key={d} value={d}>{d} days</option>)}</select></label>
                <button type="button" disabled={text.trim().length < 5} onClick={() => setPreview(true)}>Preview</button>
              </div>
            </>
          ) : (
            <div className="review">
              <strong>The AI will read this note until {until}:</strong>
              <pre className="preview">- [{host.trim() || 'all hosts'}] {text.replace(/\s+/g, ' ').trim()} (by {data.me}, until {until})</pre>
              <p className="muted small">It applies from the next triage or investigation run, and to chat at once.</p>
              <span className="actions">
                <button type="button" className="secondary" onClick={() => setPreview(false)}>Back</button>
                <button type="button" disabled={busy} onClick={save}>{busy ? 'Saving…' : 'Save note'}</button>
              </span>
            </div>
          )}
        </div>
      ) : data.enabled && <p className="muted small">Adding notes requires an Elastic role that can close alerts.</p>}
    </Section>
  );
}
