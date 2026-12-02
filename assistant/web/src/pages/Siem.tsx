import { useState } from 'react';
import { ApiError, post, type RunIndex, type RunStatus, type SiemDoc } from '../api';
import { Badge, ErrorBox, Loading, Section, Time, Untrusted, useApi } from '../ui';

const PAGE_SIZES = [10, 20, 50, 100];
interface DocPage { items: SiemDoc[]; total: number; from: number; size: number; max_from: number }

// "triage" is the correlation stage (correlate.py, index siem-host-correlations)
export type Kind = 'triage' | 'investigations';
const apiKind = (k: Kind) => (k === 'triage' ? 'correlations' : 'investigations');
const LABEL: Record<Kind, string> = { investigations: 'Investigations', triage: 'Triage' };
const s = (v: unknown) => (v === null || v === undefined ? '' : typeof v === 'string' ? v : JSON.stringify(v));
const host = (d: SiemDoc) => s((d.host as { name?: string } | undefined)?.name);

export default function SiemPage({ kind, docId }: { kind: Kind; docId?: string }) {
  // key: switching between Investigations and Triage starts again on page 1
  return docId ? <DocView kind={kind} id={docId} /> : <DocList key={kind} kind={kind} />;
}

function DocList({ kind }: { kind: Kind }) {
  const [hostInput, setHostInput] = useState('');
  const [hostFilter, setHostFilter] = useState('');
  const [verdict, setVerdict] = useState('');
  const [perPage, setPerPage] = useState(PAGE_SIZES[0]);
  const [page, setPage] = useState(1);
  const path = `/api/siem/${apiKind(kind)}?size=${perPage}&from=${(page - 1) * perPage}`
    + `${hostFilter ? `&host=${encodeURIComponent(hostFilter)}` : ''}${verdict ? `&verdict=${verdict}` : ''}`;
  const { data, error, loading, reload } = useApi<DocPage>(path);
  // Elasticsearch pages no further than its result window (10,000 by default)
  const reachable = data ? Math.min(data.total, data.max_from + data.size) : 0;
  const pages = data ? Math.max(1, Math.ceil(reachable / perPage)) : 1;
  const refresh = <button type="button" className="link" onClick={reload} disabled={loading}>Refresh</button>;

  return (
    <Section title="AI investigator reports" actions={refresh}>
      <div className="toolbar">
        <div role="tablist" aria-label="Report type">
          {(['investigations', 'triage'] as Kind[]).map((k) => (
            <a key={k} role="tab" aria-selected={kind === k} className={kind === k ? 'tab active' : 'tab'} href={`#/siem/${k}`}>{LABEL[k]}</a>
          ))}
        </div>
        <form onSubmit={(e) => { e.preventDefault(); setHostFilter(hostInput.trim()); setPage(1); }}>
          <input placeholder="Host name (exact)" value={hostInput} onChange={(e) => setHostInput(e.target.value)} aria-label="Host filter" />
        </form>
        <select value={verdict} onChange={(e) => { setVerdict(e.target.value); setPage(1); }} aria-label="Verdict filter">
          <option value="">Any verdict</option>
          {['malicious', 'likely_malicious', 'inconclusive', 'benign', 'false_positive'].map((v) =>
            <option key={v} value={v}>{v.replace('_', ' ')}</option>)}
        </select>
      </div>
      <p className="muted small">Queried with your own Elastic permissions.</p>
      <ErrorBox error={error} />
      {loading && !data && <Loading what={LABEL[kind].toLowerCase()} />}
      {data && (data.items.length === 0 ? <p className="muted">No reports match.</p> : (
        <table>
          <thead><tr><th>Time</th><th>Host</th><th>Verdict</th><th>Confidence</th><th>Status</th><th>{kind === 'investigations' ? 'Title' : 'Alerts'}</th></tr></thead>
          <tbody>
            {data.items.map((d) => (
              <tr key={d._id}>
                <td><a href={`#/siem/${kind}/${encodeURIComponent(d._id)}`}><Time value={s(d['@timestamp'])} /></a></td>
                <td>{host(d)}</td>
                <td><Badge value={s(d.verdict)} kind="verdict" /></td>
                <td>{s(d.confidence)}</td>
                <td>{s(d.status)}</td>
                <td>{kind === 'investigations' ? s(d.title) : s(d.alerts_analyzed)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ))}
      {data && data.total > 0 && (
        <div className="pager">
          <button type="button" disabled={page <= 1 || loading} onClick={() => setPage(page - 1)}>Previous</button>
          <span>Page {page} of {pages}</span>
          <button type="button" disabled={page >= pages || loading} onClick={() => setPage(page + 1)}>Next</button>
          <span className="muted small">
            {data.from + 1}–{data.from + data.items.length} of {data.total.toLocaleString()}
            {reachable < data.total ? ` (the first ${reachable.toLocaleString()} can be paged; filter to narrow)` : ''}
          </span>
          <label className="small">Per page{' '}
            <select value={perPage} onChange={(e) => { setPerPage(Number(e.target.value)); setPage(1); }}>
              {PAGE_SIZES.map((n) => <option key={n} value={n}>{n}</option>)}
            </select>
          </label>
        </div>
      )}
    </Section>
  );
}

const SKIP = new Set(['_id', 'report_markdown', 'summary', 'case_file', 'evidence', 'timeline_text']);

function DocView({ kind, id }: { kind: Kind; id: string }) {
  const { data, error, loading, reload } = useApi<SiemDoc>(`/api/siem/${apiKind(kind)}/${encodeURIComponent(id)}`);
  const back = <a href={`#/siem/${kind}`}>← {LABEL[kind]}</a>;
  if (error) return <>{back}<ErrorBox error={error} /></>;
  if (!data) return <Loading what="report" />;
  const c = data.case as { url?: string; id?: string; action?: string } | undefined;
  const requested = data.requested_case as { id?: string; status?: string } | null | undefined;
  const inv = data.investigation_status as { state?: string; text?: string; investigation_id?: string | null } | undefined;
  return (
    <>
      {back}
      <Section title={s(data.title) || `${kind === 'triage' ? 'Triage' : 'Investigation'} for ${host(data)}`}
               actions={<div className="actions"><button type="button" className="link" onClick={reload} disabled={loading}>Refresh</button><a className="button-link secondary-link" href={`#/chat/${apiKind(kind)}/${encodeURIComponent(id)}`}>Ask about this report</a></div>}>
        <dl className="facts">
          <dt>Host</dt><dd>{host(data)}</dd>
          <dt>Time</dt><dd><Time value={s(data['@timestamp'])} /></dd>
          <dt>Verdict</dt><dd><Badge value={s(data.verdict)} kind="verdict" /> {s(data.confidence)}</dd>
          {c?.id && <><dt>Case</dt><dd><a href={`#/cases/${encodeURIComponent(c.id)}`}>open case</a></dd></>}
          {!c?.id && requested?.id && <><dt>Case</dt><dd><a href={`#/cases/${encodeURIComponent(requested.id)}`}>open case</a> <span className="muted small">(opened on request)</span></dd></>}
          {kind === 'triage' && inv?.text && <><dt>Investigation</dt><dd>
            {inv.investigation_id
              ? <><a href={`#/siem/investigations/${encodeURIComponent(inv.investigation_id)}`}>{inv.state === 'investigated' ? 'open investigation' : 'open record'}</a>{' '}<span className={inv.state === 'investigated' ? 'muted small' : 'small'}>{inv.text}</span></>
              : <span className={inv.state === 'waiting' ? 'small' : 'muted small'}>{inv.text}</span>}
          </dd></>}
          {!c?.id && !requested?.id && kind === 'investigations' && <><dt>Case</dt><dd className="muted">{c?.action === 'held_by_analyst_closure'
            ? 'none: held back because an analyst closed an AI case for this host recently' : 'none'}</dd></>}
        </dl>
        {kind === 'triage' && <InvestigateReport id={id} hostName={host(data)} />}
        {kind === 'investigations' && !c?.id && !requested?.id && <OpenCaseForInvestigation id={id} hostName={host(data)} />}
      </Section>
      <Section title="Report">
        <Untrusted text={s(data.report_markdown) || s(data.summary)} label="AI report (quotes SIEM data), shown as plain text" />
      </Section>
      <Section title="All fields">
        <details><summary>Show the stored document</summary>
          <Untrusted text={JSON.stringify(Object.fromEntries(Object.entries(data).filter(([k]) => !SKIP.has(k))), null, 2)}
                     label="Stored fields, shown as plain text" />
        </details>
      </Section>
    </>
  );
}

// Investigate one triage report now: the same as investigate.py --report,
// whatever the report's verdict, confidence or the hourly checkpoint. The run
// happens in the run service, under the investigator's own account.
function InvestigateReport({ id, hostName }: { id: string; hostName: string }) {
  const runs = useApi<RunIndex>('/api/runs');
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<ApiError | null>(null);
  const r = runs.data;
  if (!r) return null;
  const start = async () => {
    setBusy(true); setErr(null);
    try {
      const run = await post<RunStatus>('/api/runs', { job: 'report', report_id: id });
      window.location.hash = `#/run/${encodeURIComponent(run.id)}`;
    } catch (e) { setErr(e instanceof ApiError ? e : new ApiError(0, String(e))); setConfirm(false); runs.reload(); }
    finally { setBusy(false); }
  };
  return (
    <div className="report-action">
      <ErrorBox error={err} />
      {!r.enabled ? <p className="muted small">{r.reason}</p>
        : !r.can_run ? <p className="muted small">Investigating a report on demand requires {r.required}.</p>
        : confirm ? (
          <div className="confirm">
            <p className="small">Runs <span className="mono">investigate.py -v --report {id}</span> as the investigator's account:
              it investigates this report on {hostName} whatever its verdict, confidence or the hourly checkpoint, and opens or
              updates a Kibana case if the result calls for one. The run is recorded under your name.</p>
            <button type="button" disabled={busy} onClick={start}>{busy ? 'Starting…' : 'Investigate now'}</button>
            <button type="button" className="secondary" onClick={() => setConfirm(false)}>Cancel</button>
          </div>
        ) : (
          <button type="button" disabled={r.busy} onClick={() => setConfirm(true)}
                  title={r.busy ? 'A run is already queued or in progress' : undefined}>Investigate this report</button>
        )}
      {r.enabled && r.can_run && r.busy && !confirm && <span className="muted small"> A run is already queued or in progress.</span>}
    </div>
  );
}

// Have the investigator open a case for an investigation that opened none
// (most often one held back by a recent analyst closure). The investigator
// opens it with its own account, as it opens its other cases, so the case
// dispatcher sends it to the host's node; a case opened with the analyst's own
// account would not be dispatched. The run is recorded under the analyst's name.
function OpenCaseForInvestigation({ id, hostName }: { id: string; hostName: string }) {
  const runs = useApi<RunIndex>('/api/runs');
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<ApiError | null>(null);
  const r = runs.data;
  if (!r) return null;
  const start = async () => {
    setBusy(true); setErr(null);
    try {
      const run = await post<RunStatus>('/api/runs', { job: 'case', report_id: id });
      window.location.hash = `#/run/${encodeURIComponent(run.id)}`;
    } catch (e) { setErr(e instanceof ApiError ? e : new ApiError(0, String(e))); setConfirm(false); runs.reload(); }
    finally { setBusy(false); }
  };
  return (
    <div className="report-action">
      <ErrorBox error={err} />
      {!r.enabled ? <p className="muted small">{r.reason}</p>
        : !r.can_run ? <p className="muted small">Opening a case on request requires {r.required}.</p>
        : confirm ? (
          <div className="confirm">
            <p className="small">Runs <span className="mono">investigate.py -v --open-case {id}</span> as the investigator's account:
              it opens a Kibana case for {hostName} from this report, with its alerts attached (or adds the report to the host's
              open AI case), recorded under your name. If {hostName} is an enrolled node, the case dispatcher sends it to the
              node within a few minutes.</p>
            <button type="button" disabled={busy} onClick={start}>{busy ? 'Starting…' : 'Open case'}</button>
            <button type="button" className="secondary" onClick={() => setConfirm(false)}>Cancel</button>
          </div>
        ) : (
          <button type="button" disabled={r.busy} onClick={() => setConfirm(true)}
                  title={r.busy ? 'A run is already queued or in progress' : undefined}>Open case…</button>
        )}
      {r.enabled && r.can_run && r.busy && !confirm && <span className="muted small"> A run is already queued or in progress.</span>}
    </div>
  );
}
