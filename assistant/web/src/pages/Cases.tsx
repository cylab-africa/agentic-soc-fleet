import { useEffect, useState } from 'react';
import { ApiError, post, type CaseDetail, type CaseSummary } from '../api';
import { Badge, ErrorBox, KibanaButton, Loading, Pager, Section, Time, Untrusted, tagValue, useApi, usePageState, who } from '../ui';

const STATUSES = ['open', 'in-progress', 'closed'];

export default function CasesPage({ caseId }: { caseId?: string }) {
  return caseId ? <CaseView id={caseId} /> : <CaseList />;
}

function CaseList() {
  const [status, setStatus] = useState('open');
  const [search, setSearch] = useState('');
  const [query, setQuery] = useState('');
  const [total, setTotal] = useState<number>();
  const { page, setPage, perPage, setPerPage } = usePageState(total);
  const path = `/api/cases?status=${status}&page=${page}&per_page=${perPage}${query ? `&search=${encodeURIComponent(query)}` : ''}`;
  const { data, error, loading, reload } = useApi<{ total: number; page: number; per_page: number; cases: CaseSummary[] }>(path);
  useEffect(() => { if (data) setTotal(data.total); }, [data]);
  const refresh = <button type="button" className="link" onClick={reload} disabled={loading}>Refresh</button>;

  return (
    <Section title="AI Investigation Cases" actions={refresh}>
      <div className="toolbar">
        <div role="tablist" aria-label="Case status">
          {STATUSES.map((s) => (
            <button key={s} type="button" role="tab" aria-selected={status === s}
                    className={status === s ? 'tab active' : 'tab'} onClick={() => { setStatus(s); setPage(1); }}>{s}</button>
          ))}
        </div>
        <form onSubmit={(e) => { e.preventDefault(); setQuery(search); setPage(1); }}>
          <input type="search" placeholder="Search titles and descriptions" value={search}
                 onChange={(e) => setSearch(e.target.value)} aria-label="Search cases" />
        </form>
      </div>
      <ErrorBox error={error} />
      {loading && !data && <Loading what="cases" />}
      {data && (data.cases.length === 0 ? <p className="muted">No {status} AI cases.</p> : (
        <table>
          <thead><tr><th>Case</th><th>Host</th><th>Verdict</th><th>Severity</th><th>Alerts</th><th>Comments</th><th>Updated</th></tr></thead>
          <tbody>
            {data.cases.map((c) => (
              <tr key={c.id}>
                <td><a href={`#/cases/${encodeURIComponent(c.id)}`}>{c.title}</a></td>
                <td>{tagValue(c.tags, 'host:') || '—'}</td>
                <td><Badge value={tagValue(c.tags, 'verdict:')} kind="verdict" /></td>
                <td><Badge value={c.severity} kind="severity" /></td>
                <td>{c.totalAlerts}</td><td>{c.totalComment}</td>
                <td><Time value={c.updated_at || c.created_at} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      ))}
      {data && <Pager page={page} perPage={perPage} total={data.total} busy={loading} onPage={setPage} onPerPage={setPerPage} />}
    </Section>
  );
}

function CaseView({ id }: { id: string }) {
  const { data, error, loading, reload } = useApi<CaseDetail>(`/api/cases/${encodeURIComponent(id)}`);
  if (error) return <><a href="#/cases">← Cases</a><ErrorBox error={error} /></>;
  if (!data) return <Loading what="case" />;
  const c = data.case;
  return (
    <>
      <a href="#/cases">← Cases</a>
      <Section title={c.title} actions={<div className="actions"><button type="button" className="link" onClick={reload} disabled={loading}>Refresh</button><a className="button-link secondary-link" href={`#/chat/case/${encodeURIComponent(c.id)}`}>Ask about this case</a><KibanaButton href={data.kibana_url} /></div>}>
        <dl className="facts">
          <dt>Status</dt><dd><Badge value={c.status} kind="status" /></dd>
          <dt>Verdict</dt><dd><Badge value={tagValue(c.tags, 'verdict:')} kind="verdict" /></dd>
          <dt>Severity</dt><dd><Badge value={c.severity} kind="severity" /></dd>
          <dt>Host</dt><dd>{tagValue(c.tags, 'host:') || '—'}</dd>
          <dt>Opened</dt><dd><Time value={c.created_at} /> by {who(c.created_by)}</dd>
          {c.closed_at && <><dt>Closed</dt><dd><Time value={c.closed_at} /> by {who(c.closed_by)}</dd></>}
          <dt>Alerts attached</dt><dd>{data.alerts ? data.alerts.length : c.totalAlerts}</dd>
          <dt>Alert status sync</dt><dd>{c.settings?.syncAlerts ? 'on' : 'off'}</dd>
        </dl>
      </Section>
      <CaseActions detail={data} onDone={reload} />
      <Section title="AI Fleet Investigations">
        {data.fleet_tasks.length === 0 ? <p className="muted">Not dispatched to a node.</p> : (
          <ul>{data.fleet_tasks.map((t) => (
            <li key={t.task_id}><a href={`#/reports/${encodeURIComponent(t.task_id)}`} className="mono">{t.task_id}</a>
              {' '}on {t.node}{t.severity ? <>, <Badge value={t.severity} kind="severity" /></> : null} — {t.rules.join(', ')}</li>))}</ul>
        )}
      </Section>
      <Section title="AI Report"><Untrusted text={c.description} label="AI investigator report (quotes SIEM data), shown as plain text" /></Section>
      <Section title={`Comments (${data.comments.length})`}>
        {data.comments.length === 0 ? <p className="muted">No comments.</p> : data.comments.map((m) => (
          <article key={m.id} className="comment">
            <header><strong>{who(m.created_by)}</strong> <span className="muted">(<span className="mono">{m.created_by?.username || '?'}</span>)</span> · <Time value={m.created_at} /></header>
            <Untrusted text={m.comment} label="Comment, shown as plain text" />
          </article>
        ))}
      </Section>
    </>
  );
}

// Dispositions for closing an AI case: one disposition:<value> tag each (the
// evaluation's E5 convention). Keep in step with DISPOSITIONS in
// assistant/backend/soc_assistant.py, which also writes the comment line.
const DISPOSITIONS: { value: string; label: string }[] = [
  { value: 'true-positive', label: 'True positive (malicious or unauthorized activity)' },
  { value: 'authorized', label: 'Authorized (real activity, but authorized: a penetration test, admin work, a deployment)' },
  { value: 'false-positive', label: 'False positive (the detection logic misfired)' },
  { value: 'benign', label: 'Benign (normal activity)' },
  { value: 'undetermined', label: 'Undetermined (could not be decided)' },
];

// Comment on or close the case with the analyst's own Elastic key, after a
// preview of exactly what is posted and what else changes.
function CaseActions({ detail, onDone }: { detail: CaseDetail; onDone: () => void }) {
  const c = detail.case;
  const host = tagValue(c.tags, 'host:');
  const node = detail.directive_node;     // set only when the host is enrolled with this orchestrator
  const [mode, setMode] = useState<'comment' | 'close' | null>(null);
  const [text, setText] = useState('');
  const [disposition, setDisposition] = useState('');
  const [preview, setPreview] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<ApiError | null>(null);
  const [done, setDone] = useState('');
  const alerts = detail.alerts ? detail.alerts.length : c.totalAlerts;
  const closed = c.status === 'closed';

  const start = (m: 'comment' | 'close') => { setMode(m); setDisposition(''); setPreview(false); setErr(null); setDone(''); };
  const dispLabel = DISPOSITIONS.find((d) => d.value === disposition)?.label;
  const posted = mode === 'close' && dispLabel ? `${text.trim()}\n\nDisposition: ${dispLabel}` : text.trim();
  const send = async () => {
    setBusy(true); setErr(null);
    try {
      await post(`/api/cases/${encodeURIComponent(c.id)}/${mode}`,
                 mode === 'close' ? { comment: text, disposition } : { comment: text });
      setDone(mode === 'close' ? 'Case closed with your comment and disposition.' : 'Comment posted.');
      setMode(null); setText(''); setDisposition(''); setPreview(false); onDone();
    } catch (e) { setErr(e instanceof ApiError ? e : new ApiError(0, String(e))); } finally { setBusy(false); }
  };

  return (
    <Section title="Actions">
      <p className="muted small">These act with your own Elastic account, as if you used Kibana. When you close an AI case,
        your comments are proposed as an analyst note on the <a href="#/memory">Memory</a> page.</p>
      {done && <div className="notice" role="status">{done}</div>}
      <ErrorBox error={err} />
      {!mode && (
        <div className="actions">
          <button type="button" onClick={() => start('comment')}>Comment</button>
          {!closed && <button type="button" onClick={() => start('close')}>Close case</button>}
          {node && <a className="button-link secondary-link" href={`#/directive/${encodeURIComponent(node.node_uid)}/${encodeURIComponent(c.id)}`}>Send to node {node.name}</a>}
          {node && detail.remediation_on && <a className="button-link secondary-link" href={`#/remediate/${encodeURIComponent(node.node_uid)}/${encodeURIComponent(c.id)}`}>Remediate {node.name}</a>}
        </div>
      )}
      {mode && !preview && (
        <div className="note-form">
          {mode === 'close' && (
            <label className="block">Disposition (required; saved as a case tag)
              <select value={disposition} onChange={(e) => setDisposition(e.target.value)}>
                <option value="">Choose…</option>
                {DISPOSITIONS.map((d) => <option key={d.value} value={d.value}>{d.label}</option>)}
              </select>
            </label>
          )}
          <label className="block">{mode === 'close' ? 'Why are you closing this case? (required; the AI reads it)' : 'Comment'}
            <textarea rows={4} maxLength={10000} value={text} onChange={(e) => setText(e.target.value)}
                      placeholder={mode === 'close' ? 'For example: Authorized penetration test by the red team, 25 to 26 November.' : ''} />
          </label>
          <span className="actions">
            <button type="button" className="secondary" onClick={() => setMode(null)}>Cancel</button>
            <button type="button" disabled={!text.trim() || (mode === 'close' && !disposition)} onClick={() => setPreview(true)}>Preview</button>
          </span>
        </div>
      )}
      {mode && preview && (
        <div className="review">
          <strong>{mode === 'close' ? 'Close this case with this comment?' : 'Post this comment?'}</strong>
          <pre className="preview">{posted}</pre>
          {mode === 'close' && (
            <ul className="small">
              <li>The case status becomes closed and it is tagged <span className="mono">disposition:{disposition}</span>.</li>
              {c.settings?.syncAlerts
                ? <li className="warn">Alert status sync is on: the {alerts} attached alert{alerts === 1 ? '' : 's'} will be closed too.</li>
                : <li>Alert status sync is off: the attached alerts keep their status.</li>}
              <li>Within about 15 minutes, your comment is proposed as a note on the Memory page, where you can accept it for later
                alerts. Until then, the AI investigator reads it for {host || 'this host'}.</li>
            </ul>
          )}
          <span className="actions">
            <button type="button" className="secondary" onClick={() => setPreview(false)}>Back</button>
            <button type="button" disabled={busy} onClick={send}>{busy ? 'Sending…' : mode === 'close' ? 'Close case' : 'Post comment'}</button>
          </span>
        </div>
      )}
    </Section>
  );
}
