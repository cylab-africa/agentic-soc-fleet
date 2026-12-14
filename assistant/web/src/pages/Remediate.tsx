import { useState } from 'react';
import { ApiError, post, type ExecStatus, type RemediationPreview, type RemediationRecord,
         type RemediationResult, type RemediationView } from '../api';
import { Ago, ErrorBox, Loading, Section, Time, useApi } from '../ui';

// Remediate one enrolled node: contain or release the host, block an IP
// address, kill a process or disable a service. Requires the Elastic role
// agentic-fleet-remediator (superusers need none). The orchestrator mints a
// single-use approval for exactly this action; the node's executor checks it
// and its own policy again, and changes nothing while it is in dry-run mode.

export const OP_LABELS: Record<string, string> = {
  contain_host: 'Contain host', release_host: 'Release host', block_ip: 'Block IP address',
  kill_process: 'Kill process', disable_service: 'Disable service',
};
const opLabel = (op: string) => OP_LABELS[op] || op;

export function ExecBadges({ st }: { st: ExecStatus | null | undefined }) {
  if (!st) return <span className="small muted" title="The node has not reported its remediation executor">executor not reported</span>;
  return (
    <>
      {st.contained && <span className="badge sev-critical" title={st.contained_since ? `since ${st.contained_since}` : undefined}>contained</span>}
      {' '}<span className={`badge ${st.live ? 'sev-high' : ''}`}
                 title={st.live ? 'Approved actions change the host' : 'Approved actions are only described, nothing changes'}>
        {st.live ? 'live' : 'dry-run'}</span>
      {st.contained && st.confirmed === false && <div className="small warn">not yet confirmed reachable after containment</div>}
      {st.auto_released_at && !st.contained && <div className="small warn">auto-released <Time value={st.auto_released_at} /> (orchestrator unreachable)</div>}
    </>
  );
}

const STATE_TEXT: Record<RemediationRecord['state'], string> = {
  approving: 'being approved', refused: 'refused', queued: 'queued for the next poll', delivered: 'delivered, awaiting result',
  done: 'done', expired: 'expired (the node did not fetch it)', unknown: 'unknown',
};

export function RemediationHistory({ rows, showNode }: { rows: RemediationRecord[]; showNode?: boolean }) {
  if (rows.length === 0) return <p className="muted">No remediation requested yet.</p>;
  return (
    <table>
      <thead><tr><th>Requested</th>{showNode && <th>Node</th>}<th>Action</th><th>By</th><th>Status</th><th>Result</th></tr></thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.id}>
            <td><Time value={r.requested_at} /><div className="small mono muted">{r.id}</div></td>
            {showNode && <td>{r.hostname}</td>}
            <td>{opLabel(r.op)}{Object.keys(r.args).length > 0 &&
              <div className="small mono">{Object.entries(r.args).map(([k, v]) => `${k}=${v}`).join(' ')}</div>}
              <div className="small muted wrap" title="Reason">{r.reason}</div>
              {r.case_id && <div className="small"><a href={`#/cases/${encodeURIComponent(r.case_id)}`}>case</a></div>}</td>
            <td>{r.requested_by}</td>
            <td className={r.state === 'refused' || r.state === 'expired' ? 'bad' : ''}>{STATE_TEXT[r.state] || r.state}
              {r.error && <div className="small wrap">{r.error}</div>}</td>
            <td>{r.result ? (
              <>
                <span className={r.result.code === 0 ? 'ok' : 'bad'}>{r.result.outcome || `code ${r.result.code}`}</span>
                <div className="small wrap">{r.result.message}</div>
                <div className="small muted"><Time value={r.result_at} /></div>
              </>) : <span className="muted">—</span>}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export default function RemediatePage({ node, caseId }: { node: string; caseId?: string }) {
  const view = useApi<RemediationView>(`/api/remediation?node=${encodeURIComponent(node)}`);
  const [op, setOp] = useState('');
  const [args, setArgs] = useState<Record<string, string>>({});
  const [reason, setReason] = useState('');
  const [preview, setPreview] = useState<RemediationPreview | null>(null);
  const [done, setDone] = useState<RemediationResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<ApiError | null>(null);
  const back = caseId ? <a href={`#/cases/${encodeURIComponent(caseId)}`}>← Case</a> : <a href="#/fleet">← Fleet</a>;

  if (view.error) return <>{back}<ErrorBox error={view.error} /></>;
  if (!view.data) return <>{back}<Loading /></>;
  const v = view.data;
  const n = v.nodes.find((x) => x.node_uid === node);
  const hostname = n ? n.hostname : node;
  const action = v.actions.find((a) => a.op === op);
  const body = { node_uid: node, op, args, reason, case_id: caseId || null };
  const ready = !!action && reason.trim().length >= 10 && action.args.every((a) => (args[a.name] || '').trim() !== '');

  const call = async (path: string) => {
    setBusy(true); setErr(null);
    try {
      if (path.endsWith('preview')) setPreview(await post<RemediationPreview>(path, body));
      else { setDone(await post<RemediationResult>(path, body)); setPreview(null); view.reload(); }
    } catch (e) { setErr(e instanceof ApiError ? e : new ApiError(0, String(e))); } finally { setBusy(false); }
  };
  const choose = (o: string) => { setOp(o); setArgs({}); setPreview(null); setDone(null); setErr(null); };
  // Contain or release, whichever applies (both while the node has not reported)
  const contained = n?.exec_status ? !!n.exec_status.contained : null;
  const shown = (o: string) => !(o === 'contain_host' && contained === true) && !(o === 'release_host' && contained === false);

  return (
    <>
      {back}
      <Section title={`Remediate ${hostname}`} actions={<button type="button" className="link" onClick={view.reload}>Refresh</button>}>
        {!v.enabled && <div className="error" role="alert">{v.reason}</div>}
        {v.enabled && !v.can_remediate && <div className="error" role="alert">
          Your Elastic account cannot request remediation. An administrator can assign the role <span className="mono">{v.role}</span> in
          addition to your usual roles (superusers need none).</div>}
        {v.enabled && !n && <div className="error" role="alert">No enrolled node {node}.</div>}
        {n && (
          <p>Executor: <ExecBadges st={n.exec_status} /> <span className="muted small">· last poll <Ago value={n.last_seen} /></span></p>
        )}
        <p className="muted small">The node fetches the request on its next poll (every 5 minutes by default) and reports the result
          on the poll after that. The orchestrator approves exactly the action you preview, once; the node's executor checks
          the approval and its own policy again. The ledger records the request with your name and reason.</p>
        <ErrorBox error={err} />
        {v.enabled && n && v.can_remediate && (done ? (
          <div className={done.state === 'refused' ? 'error' : 'notice'} role="status">
            {done.state === 'refused'
              ? <>Refused: {done.error}</>
              : <>{opLabel(done.op)} for {done.hostname} is {STATE_TEXT[done.state]}{done.expires_at && <> (expires <Time value={done.expires_at} /> if not fetched)</>}.
                 The result appears in the history below once the node reports it.</>}
            {' '}<button type="button" className="link" onClick={() => choose('')}>Request another action</button>
          </div>
        ) : !preview ? (
          <>
            <div className="toolbar">
              {v.actions.filter((a) => shown(a.op)).map((a) => (
                <button type="button" key={a.op} className={op === a.op ? (a.op === 'contain_host' ? 'danger' : '') : 'secondary'}
                        onClick={() => choose(a.op)}>{opLabel(a.op)}</button>
              ))}
            </div>
            {action && (
              <div className="review">
                <strong>{opLabel(action.op)}</strong>
                <p className="small">{action.describe}</p>
                {action.op === 'contain_host' && (
                  <p className="small">Besides the orchestrator, the node's model endpoint, DNS and DHCP, a contained node can reach:{' '}
                    <span className="mono">{v.contain_allow || 'nothing else'}</span> (set when the orchestrator was installed).</p>
                )}
                {action.args.map((a) => (
                  <label className="block" key={a.name}>{a.label}
                    {a.choices ? (
                      <select value={args[a.name] || ''} onChange={(e) => setArgs({ ...args, [a.name]: e.target.value })}>
                        <option value="">Choose…</option>
                        {a.choices.map((c) => <option key={c} value={c}>{c}</option>)}
                      </select>
                    ) : (
                      <input type="text" value={args[a.name] || ''} maxLength={64} inputMode={a.type === 'int' ? 'numeric' : undefined}
                             onChange={(e) => setArgs({ ...args, [a.name]: e.target.value })} />
                    )}
                  </label>
                ))}
                <label className="block">Reason (recorded in the ledger with your name)
                  <textarea rows={3} maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)}
                            placeholder="For example: Confirmed C2 beaconing to 203.0.113.9 in case 'Suspicious PowerShell'; contain until reimaged." />
                </label>
                <span className="actions">
                  <button type="button" className="secondary" onClick={() => choose('')}>Cancel</button>
                  <button type="button" disabled={busy || !ready} onClick={() => call('/api/remediation/preview')}>{busy ? 'Checking…' : 'Preview'}</button>
                </span>
              </div>
            )}
          </>
        ) : (
          <div className="review">
            <strong>{opLabel(preview.op)} on {preview.hostname}?</strong>
            {Object.keys(preview.args).length > 0 && <p className="mono small">{Object.entries(preview.args).map(([k, a]) => `${k}=${a}`).join('  ')}</p>}
            <p className="small">{preview.describe}</p>
            {preview.contain_allow !== null && <p className="small">Allowlist: <span className="mono">{preview.contain_allow || 'none beyond the orchestrator and model'}</span></p>}
            <p className="small">Mode: {preview.live === null ? 'unknown' : preview.live ? <strong>live: the host changes</strong> : 'dry-run: nothing changes on the host'}</p>
            {preview.warnings.map((w) => <p key={w} className="warn small">{w}</p>)}
            <p className="small muted">Reason: {preview.reason}</p>
            <span className="actions">
              <button type="button" className="secondary" onClick={() => setPreview(null)}>Back</button>
              <button type="button" className={preview.op === 'contain_host' ? 'danger' : ''} disabled={busy} onClick={() => call('/api/remediation')}>
                {busy ? 'Requesting…' : `Request ${opLabel(preview.op).toLowerCase()}`}</button>
            </span>
          </div>
        ))}
      </Section>
      <Section title={`Remediation History for ${hostname}`}>
        <RemediationHistory rows={v.history} />
      </Section>
    </>
  );
}
