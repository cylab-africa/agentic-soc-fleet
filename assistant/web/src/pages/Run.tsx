import { Fragment, useEffect, useRef, useState } from 'react';
import { ApiError, get, post, type QueueEntry, type QueueView, type RunIndex, type RunJob, type RunLog, type RunStatus } from '../api';
import { Badge, ErrorBox, Loading, Section, Time, useApi, usePaged } from '../ui';

// Start the SIEM AI investigator on demand (the same commands as the scheduled
// jobs, with -v) and follow its output. The run itself happens in a separate
// service on the orchestrator, under the investigator's own account.

const JOBS: { id: RunJob; title: string; command: string; effect: string }[] = [
  { id: 'triage', title: 'Triage', command: 'correlate.py -v',
    effect: 'Groups new alerts by host and asks the model for a verdict. Closes alerts it judges benign or false positive.' },
  { id: 'investigate', title: 'Investigation', command: 'investigate.py -v',
    effect: 'Works through the investigation queue below, the most urgent host first, and opens Kibana cases.' },
  { id: 'both', title: 'Triage, Then Investigation', command: 'correlate.py -v; investigate.py -v',
    effect: 'Both stages, one after the other.' },
];
const ACTIVE = (r: RunStatus) => r.state === 'queued' || r.state === 'running';
// "report" runs start from a triage report (Investigate this report), "case"
// runs from an investigation (Open case), and "now" runs from the queue below
const FROM_REPORT = (j: string) => j === 'report' || j === 'case' || j === 'now';
const jobTitle = (j: string, r?: RunStatus) =>
  j === 'report' ? `Investigate One Report${r?.report_host ? ` (${r.report_host})` : ''}`
  : j === 'now' ? `Investigate Now${r?.report_host ? ` (${r.report_host})` : ''}`
  : j === 'case' ? `Open a Case${r?.report_host ? ` (${r.report_host})` : ''}`
  : JOBS.find((x) => x.id === j)?.title ?? j;
const sourceLink = (r: RunStatus) =>
  r.job === 'report' || r.job === 'now' ? `#/siem/triage/${encodeURIComponent(r.report_id || '')}`
  : `#/siem/investigations/${encodeURIComponent(r.report_id || '')}`;

export default function RunPage({ runId }: { runId?: string }) {
  return runId ? <RunView id={runId} /> : <RunHome />;
}

function RunHome() {
  const { data, error, reload } = useApi<RunIndex>('/api/runs');
  const [confirm, setConfirm] = useState<RunJob | null>(null);
  const [startError, setStartError] = useState<ApiError | null>(null);
  const [starting, setStarting] = useState(false);
  const recent = usePaged(data?.runs ?? []);

  // Refresh while a run is queued or running
  useEffect(() => {
    if (!data?.runs.some(ACTIVE)) return;
    const t = window.setInterval(reload, 5000);
    return () => window.clearInterval(t);
  }, [data, reload]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading what="runs" />;

  const start = async (job: RunJob) => {
    setStarting(true); setStartError(null);
    try {
      const r = await post<RunStatus>('/api/runs', { job });
      window.location.hash = `#/run/${encodeURIComponent(r.id)}`;
    } catch (e) {
      setStartError(e instanceof ApiError ? e : new ApiError(0, String(e)));
      setConfirm(null); reload();
    } finally { setStarting(false); }
  };

  return (
    <>
      <Section title="Run the AI Investigator Now">
        <p>Runs the same commands as the scheduled jobs (triage every hour, investigation every 5 minutes), with detailed output (<span className="mono">-v</span>).
          A run has the same effect: triage closes the alerts it judges benign or false positive,
          and investigations open Kibana cases. Each run is recorded with your username.</p>
        {!data.enabled && <div className="error" role="alert">{data.reason || 'Runs are not set up on this orchestrator.'}</div>}
        {data.enabled && !data.can_run && (
          <div className="error" role="alert">Your Elastic role does not permit starting runs. It requires {data.required}.</div>
        )}
        {data.enabled && data.busy && <p className="warn">A run is already queued or in progress. Wait for it to finish.</p>}
        <ErrorBox error={startError} />
        <div className="jobs">
          {JOBS.map((j) => (
            <article key={j.id} className="job">
              <h3>{j.title}</h3>
              <p className="mono small">{j.command}</p>
              <p className="small">{j.effect}</p>
              {confirm === j.id ? (
                <div className="confirm">
                  <span>Start {j.title.toLowerCase()} now?</span>
                  <button type="button" disabled={starting} onClick={() => start(j.id)}>{starting ? 'Starting…' : 'Start'}</button>
                  <button type="button" className="secondary" onClick={() => setConfirm(null)}>Cancel</button>
                </div>
              ) : (
                <button type="button" disabled={!data.enabled || !data.can_run || data.busy}
                        onClick={() => setConfirm(j.id)}>Run {j.title.toLowerCase()}</button>
              )}
            </article>
          ))}
        </div>
      </Section>
      <Queue canRun={data.enabled && data.can_run} onStarted={reload} />
      <Section title="Recent Runs">
        {data.runs.length === 0 ? <p className="muted">No runs started from this page yet.</p> : (<>
          <table>
            <thead><tr><th>Requested</th><th>Job</th><th>By</th><th>State</th><th>Finished</th></tr></thead>
            <tbody>
              {recent.shown.map((r) => (
                <tr key={r.id}>
                  <td><a href={`#/run/${encodeURIComponent(r.id)}`}><Time value={r.requested_at} /></a></td>
                  <td>{FROM_REPORT(r.job) && r.report_id
                    ? <a href={sourceLink(r)}>{jobTitle(r.job, r)}</a>
                    : jobTitle(r.job, r)}</td><td>{r.requested_by}</td>
                  <td><Badge value={r.state} kind="status" />{r.state === 'refused' && r.note && <div className="muted small">{r.note}</div>}</td>
                  <td><Time value={r.finished_at} /></td>
                </tr>
              ))}
            </tbody>
          </table>
          {recent.pager}
        </>)}
        <p className="muted small">Runs started from the assistant, kept for 90 days (RUN_KEEP_DAYS).</p>
      </Section>
    </>
  );
}

// Reports waiting for an investigation, most urgent first (the investigator
// writes this list; it runs one investigation at a time)
function Queue({ canRun, onStarted }: { canRun: boolean; onStarted: () => void }) {
  const { data, error, loading, reload } = useApi<QueueView>('/api/queue');
  const [confirm, setConfirm] = useState<string | null>(null);
  const [started, setStarted] = useState<string[]>([]);   // gone from the queue at once
  const [busy, setBusy] = useState(false);
  const [nowError, setNowError] = useState<ApiError | null>(null);
  useEffect(() => { const t = window.setInterval(reload, 30000); return () => window.clearInterval(t); }, [reload]);
  const first = (e: QueueEntry) => e.report_ids[0];
  const investigateNow = async (e: QueueEntry) => {
    setBusy(true); setNowError(null);
    try {
      await post<RunStatus>('/api/runs', { job: 'now', report_id: first(e) });
      setStarted((s) => [...s, first(e)]); setConfirm(null); onStarted();
    } catch (err) {
      setNowError(err instanceof ApiError ? err : new ApiError(0, String(err))); setConfirm(null);
    } finally { setBusy(false); reload(); }
  };
  const entries = (data?.entries ?? []).filter((e) => !(e.state === 'queued' && started.includes(first(e))));
  const reports = (e: QueueEntry) => e.report_ids.slice(0, 5).map((id, i) => (
    <Fragment key={id}>{i > 0 && ', '}<a href={`#/siem/triage/${encodeURIComponent(id)}`}>{i + 1}</a></Fragment>));
  const state = (e: QueueEntry) => e.state === 'running' ? <>investigating since <Time value={e.started_at} /></>
    : e.ready === false ? <>waits until <Time value={e.not_before} />{e.note ? ` (${e.note})` : ' (investigated recently)'}</> : 'next when its turn comes';
  return (
    <Section title="Investigation Queue" actions={<button type="button" className="link" onClick={reload} disabled={loading}>Refresh</button>}>
      <ErrorBox error={error} />
      <ErrorBox error={nowError} />
      {data?.missing && <p className="muted">The queue appears here after the investigator's next run.</p>}
      {data && !data.missing && (entries.length === 0 ? <p className="muted">Nothing is waiting.</p> : (
        <table>
          <thead><tr><th>#</th><th>Host</th><th>State</th><th>Priority</th><th>Reports</th><th>Queued</th>{canRun && <th></th>}</tr></thead>
          <tbody>{entries.map((e, i) => (
            <tr key={`${e.host}-${e.state}-${i}`}>
              <td>{e.position ?? '—'}</td><td>{e.host}</td><td>{state(e)}</td>
              <td>{e.requested_by ? `requested by ${e.requested_by}` : e.urgent ? 'urgent' : e.score !== undefined ? Math.round(e.score) : '—'}</td>
              <td>{reports(e)}</td><td><Time value={e.queued_at} /></td>
              {canRun && <td>{e.state === 'queued' && e.report_ids.length > 0 && (confirm === first(e) ? (
                <span className="confirm">
                  <button type="button" disabled={busy} onClick={() => investigateNow(e)}>{busy ? 'Starting…' : 'Start'}</button>
                  <button type="button" className="secondary" onClick={() => setConfirm(null)}>Cancel</button>
                </span>
              ) : (
                <button type="button" className="secondary" onClick={() => setConfirm(first(e))}
                        title="Investigate this host now, ahead of the queue">Investigate now</button>
              ))}</td>}
            </tr>))}</tbody>
        </table>
      ))}
      {data && !data.missing && <p className="muted small">One investigation at a time, the most urgent first, at most {data.max_per_hour ?? 3} an hour; an analyst's
        request goes first. Reports on a host that is already waiting join its entry. <b>Investigate now</b> starts one at once, unless an investigation
        is running; it then shows under Recent Runs. Updated <Time value={data.updated ?? null} />.</p>}
    </Section>
  );
}

function RunView({ id }: { id: string }) {
  const [run, setRun] = useState<RunStatus | null>(null);
  const [log, setLog] = useState('');
  const [truncated, setTruncated] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const offset = useRef(0);
  const pre = useRef<HTMLPreElement>(null);
  const follow = useRef(true);

  useEffect(() => {
    let live = true; let timer = 0;
    offset.current = 0; setLog(''); setRun(null); setError(null);
    const poll = async () => {
      try {
        const r = await get<RunLog>(`/api/runs/${encodeURIComponent(id)}?offset=${offset.current}`);
        if (!live) return;
        setRun(r.run);
        if (r.truncated) setTruncated(true);
        if (r.log) setLog((prev) => prev + r.log);
        offset.current = r.offset;
        if (ACTIVE(r.run) || r.log) timer = window.setTimeout(poll, ACTIVE(r.run) ? 2000 : 0);
      } catch (e) {
        if (live) setError(e instanceof ApiError ? e : new ApiError(0, String(e)));
      }
    };
    poll();
    return () => { live = false; window.clearTimeout(timer); };
  }, [id]);

  // Keep the newest output in view unless the reader scrolled up
  useEffect(() => {
    const el = pre.current;
    if (el && follow.current) el.scrollTop = el.scrollHeight;
  }, [log]);

  const back = <a href="#/run">← Runs</a>;
  if (error) return <>{back}<ErrorBox error={error} /></>;
  if (!run) return <>{back}<Loading what="run" /></>;
  return (
    <>
      {back}
      <Section title={`${jobTitle(run.job, run)} Run`}>
        <dl className="facts">
          {FROM_REPORT(run.job) && run.report_id && <><dt>{run.job === 'case' ? 'Investigation' : 'Triage report'}</dt><dd>
            <a href={sourceLink(run)} className="mono">{run.report_id}</a></dd></>}
          <dt>State</dt><dd><Badge value={run.state} kind="status" />{run.note && <span className="muted"> — {run.note}</span>}</dd>
          <dt>Requested</dt><dd><Time value={run.requested_at} /> by {run.requested_by}</dd>
          <dt>Started</dt><dd><Time value={run.started_at} /></dd>
          <dt>Finished</dt><dd><Time value={run.finished_at} /></dd>
          {run.steps.map((s) => (
            <Fragment key={s.script}><dt className="mono">{s.script}</dt>
              <dd>{s.exit_code === null ? (s.started_at ? 'running' : 'waiting') : `exit code ${s.exit_code}`}</dd></Fragment>
          ))}
        </dl>
      </Section>
      <Section title="Output">
        {truncated && <p className="muted small">The start of the output is not shown (only the most recent part of a long log is loaded).</p>}
        <figure className="untrusted">
          <figcaption>Script output (quotes SIEM data), shown as plain text</figcaption>
          <pre ref={pre} className="runlog" onScroll={(e) => {
            const el = e.currentTarget; follow.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
          }}>{log || (ACTIVE(run) ? 'Waiting for output…' : 'No output.')}</pre>
        </figure>
      </Section>
    </>
  );
}
