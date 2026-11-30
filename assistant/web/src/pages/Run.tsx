import { Fragment, useEffect, useRef, useState } from 'react';
import { ApiError, get, post, type RunIndex, type RunJob, type RunLog, type RunStatus } from '../api';
import { Badge, ErrorBox, Loading, Section, Time, useApi } from '../ui';

// Start the SIEM AI investigator on demand (the same commands as the hourly
// job, with -v) and follow its output. The run itself happens in a separate
// service on the orchestrator, under the investigator's own account.

const JOBS: { id: RunJob; title: string; command: string; effect: string }[] = [
  { id: 'triage', title: 'Triage', command: 'correlate.py -v',
    effect: 'Groups new alerts by host and asks the model for a verdict. Closes alerts it judges benign or false positive.' },
  { id: 'investigate', title: 'Investigation', command: 'investigate.py -v',
    effect: 'Investigates hosts that triage found malicious or inconclusive, and opens a Kibana case for each.' },
  { id: 'both', title: 'Triage, then investigation', command: 'correlate.py -v; investigate.py -v',
    effect: 'Both stages in order, exactly as the hourly job runs them.' },
];
const ACTIVE = (r: RunStatus) => r.state === 'queued' || r.state === 'running';
// "report" runs start from a triage report (Investigate this report) and "case"
// runs from an investigation (Open case), not from this page
const jobTitle = (j: string, r?: RunStatus) =>
  j === 'report' ? `Investigate one report${r?.report_host ? ` (${r.report_host})` : ''}`
  : j === 'case' ? `Open a case${r?.report_host ? ` (${r.report_host})` : ''}`
  : JOBS.find((x) => x.id === j)?.title ?? j;
const sourceLink = (r: RunStatus) =>
  r.job === 'report' ? `#/siem/triage/${encodeURIComponent(r.report_id || '')}`
  : `#/siem/investigations/${encodeURIComponent(r.report_id || '')}`;

export default function RunPage({ runId }: { runId?: string }) {
  return runId ? <RunView id={runId} /> : <RunHome />;
}

function RunHome() {
  const { data, error, reload } = useApi<RunIndex>('/api/runs');
  const [confirm, setConfirm] = useState<RunJob | null>(null);
  const [startError, setStartError] = useState<ApiError | null>(null);
  const [starting, setStarting] = useState(false);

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
      <Section title="Run the AI investigator now">
        <p>Runs the same commands as the hourly scheduled job, with detailed output (<span className="mono">-v</span>).
          A run has the same effect as the scheduled job: triage closes the alerts it judges benign or false positive,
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
      <Section title="Recent runs">
        {data.runs.length === 0 ? <p className="muted">No runs started from this page yet.</p> : (
          <table>
            <thead><tr><th>Requested</th><th>Job</th><th>By</th><th>State</th><th>Finished</th></tr></thead>
            <tbody>
              {data.runs.map((r) => (
                <tr key={r.id}>
                  <td><a href={`#/run/${encodeURIComponent(r.id)}`}><Time value={r.requested_at} /></a></td>
                  <td>{(r.job === 'report' || r.job === 'case') && r.report_id
                    ? <a href={sourceLink(r)}>{jobTitle(r.job, r)}</a>
                    : jobTitle(r.job, r)}</td><td>{r.requested_by}</td>
                  <td><Badge value={r.state} kind="status" /></td><td><Time value={r.finished_at} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>
    </>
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
      <Section title={`${jobTitle(run.job, run)} run`}>
        <dl className="facts">
          {(run.job === 'report' || run.job === 'case') && run.report_id && <><dt>{run.job === 'case' ? 'Investigation' : 'Triage report'}</dt><dd>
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
