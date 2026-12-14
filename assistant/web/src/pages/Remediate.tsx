import { useEffect, useState } from 'react';
import { ApiError, post, type ExecStatus, type NodeVersion, type RemediationAction, type RemediationArg, type RemediationPreview,
         type RemediationRecord, type RemediationResult, type RemediationSettings, type RemediationView } from '../api';
import { Ago, ErrorBox, Loading, Section, Time, useApi } from '../ui';

// Remediate one enrolled node with an action from the node's catalogue
// (policy version 3): contain or release the host, block an address or a
// domain, stop a process, disable a service, account, key, task or autorun
// entry, quarantine a file, or restore a security agent or the audit policy.
// Requires the Elastic role agentic-fleet-remediator (superusers need none).
// The orchestrator mints a single-use approval for exactly this action; the
// node's executor checks it and its own policy again, refuses protected
// objects, records the prior state as evidence, and changes nothing while it
// is in dry-run mode. Each finished change offers Request undo, which
// pre-fills its inverse; the undo needs its own approval and reason.

export const OP_LABELS: Record<string, string> = {
  contain_host: 'Contain host', release_host: 'Release host',
  block_ip: 'Block IP address', unblock_ip: 'Unblock IP address',
  block_domain: 'Block domain', unblock_domain: 'Unblock domain',
  kill_process: 'Stop process', end_user_sessions: 'End user sessions',
  disable_service: 'Disable service', enable_service: 'Enable service',
  quarantine_file: 'Quarantine file', restore_file: 'Restore file',
  disable_local_account: 'Disable local account', enable_local_account: 'Enable local account',
  remove_group_member: 'Remove administrator rights', add_group_member: 'Restore administrator rights',
  require_password_change: 'Require password change', cancel_password_change: 'Cancel password change',
  revoke_ssh_key: 'Revoke SSH key', restore_ssh_key: 'Restore SSH key',
  disable_scheduled_task: 'Disable scheduled task', enable_scheduled_task: 'Enable scheduled task',
  disable_launch_item: 'Disable launch item', enable_launch_item: 'Enable launch item',
  disable_autorun_entry: 'Disable autorun entry', restore_autorun_entry: 'Restore autorun entry',
  restore_security_agent: 'Restore security agent', restore_audit_policy: 'Restore audit policy',
  revert_audit_policy: 'Revert audit policy',
};
export const opLabel = (op: string) => OP_LABELS[op] || op;

const CATEGORY_LABELS: Record<string, string> = {
  network: 'Network', execution: 'Processes and files', persistence: 'Persistence',
  accounts: 'Accounts and access', 'defense-evasion': 'Security controls',
};
// Placeholders that show the expected form of each argument type
const TYPE_HINTS: Record<string, string> = {
  ipnet: '203.0.113.9, 198.51.100.0/24 or 2001:db8::/48', pid: '4242', int: '501',
  timestamp: '2026-12-14T11:50:00Z', sha256: '64 hex characters', fingerprint: 'SHA256:…',
  username: 'jsmith', token: 'name', domain: 'bad.example.com', label: 'com.example.agent',
  taskname: '\\Folder\\Task or name.timer', entryname: 'Updater', filepath: '/tmp/x or C:\\Users\\Public\\x.exe',
  evidence: 'rem-…',
};
const FINISHED = ['executed', 'partial'];

// The version of the code a node runs, as it reports it on each poll
export function NodeVersionText({ v }: { v: NodeVersion | null | undefined }) {
  if (!v) return <span className="small muted" title="The node has not reported a version (code older than v0.3.0)">not reported</span>;
  const title = v.source === 'install'
    ? 'From the node\'s last finished install or upgrade (its poll client reports its version from v0.3.1 on)'
    : v.built ? `Reported by the node; built ${v.built}` : 'Reported by the node';
  return <span className="mono small" title={title}>{v.version}</span>;
}

// The executor's effective mode: live or dry-run for a host that follows the
// orchestrator (the fleet setting), or dry-run pinned on the host
export function ExecBadges({ st, live }: { st: ExecStatus | null | undefined; live?: boolean | null }) {
  if (!st) return <span className="small muted" title="The node has not reported its remediation executor">executor not reported</span>;
  // A host that follows the orchestrator is live only if the fleet is (unknown until loaded)
  const isLive = live ?? (st.exec_mode ? false : !!st.live);
  const title = st.exec_mode === 'dry-run' ? 'Pinned to dry-run on this host (node installer --exec-dry-run)'
    : st.exec_mode === 'orchestrator' ? `Follows the orchestrator's setting (Settings tab): ${isLive ? 'approved actions change the host' : 'nothing changes'}`
    : isLive ? 'Older executor, live on the host' : 'Older executor, dry-run on the host';
  return (
    <>
      {st.contained && <span className="badge sev-critical" title={st.contained_since ? `since ${st.contained_since}` : undefined}>contained</span>}
      {' '}<span className={`badge ${isLive ? 'sev-high' : ''}`} title={title}>
        {isLive ? 'live' : st.exec_mode === 'dry-run' ? 'dry-run (pinned)' : 'dry-run'}</span>
      {st.contained && st.confirmed === false && <div className="small warn">not yet confirmed reachable after containment</div>}
      {st.auto_released_at && !st.contained && <div className="small warn">auto-released <Time value={st.auto_released_at} /> (orchestrator unreachable)</div>}
    </>
  );
}

// Settings tab: administrators turn remediation on or off, and live or
// dry-run, for every node that follows the orchestrator
export function RemediationSettingsSection() {
  const view = useApi<RemediationSettings>('/api/remediation/settings');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<ApiError | null>(null);
  if (view.error) return <ErrorBox error={view.error} />;
  if (!view.data) return <Loading what="remediation settings" />;
  const v = view.data;
  const change = async (body: { enabled?: boolean; live?: boolean }, question: string) => {
    if (!window.confirm(question)) return;
    setBusy(true); setErr(null);
    try { await post('/api/remediation/settings', body); view.reload(); }
    catch (x) { setErr(x instanceof ApiError ? x : new ApiError(0, String(x))); } finally { setBusy(false); }
  };
  if (!v.available) return (
    <Section title="Remediation">
      <p><strong>Not available.</strong> {v.reason}</p>
      <p className="small muted">A read-only deployment (orchestrator installer <span className="mono">--no-remediation</span>) cannot
        be turned on here, so a compromised account cannot enable it.</p>
    </Section>
  );
  return (
    <Section title="Remediation" actions={
      <button type="button" className="secondary" disabled={busy}
              onClick={() => change({ enabled: !v.enabled }, v.enabled
                ? 'Turn remediation off? Analysts can no longer request it, and nodes receive no remediation (even requests already approved). AI Fleet nodes keep investigating.'
                : 'Turn remediation on? Analysts with the remediator role can request actions again.')}>
        {v.enabled ? 'Turn off' : 'Turn on'}</button>}>
      <p>{v.enabled
        ? <><strong>On.</strong> Analysts with the remediator role can request actions on AI Fleet nodes.</>
        : <><strong className="warn">Off.</strong> Nothing is requested, approved or delivered; nodes only investigate.</>}
        {v.changed_by && <span className="small muted"> Last changed by {v.changed_by}, <Time value={v.changed_at} />.</span>}</p>
      {v.enabled && (
        <>
          <h3 className="subhead">Execution</h3>
          <p>{v.live
            ? <><strong className="warn">Live.</strong> Approved actions change the hosts that follow the orchestrator.</>
            : <><strong>Dry-run.</strong> Approved actions are checked and described (commands and current state); nothing changes on any host.</>}
            {' '}<button type="button" className={v.live ? 'secondary' : 'danger'} disabled={busy}
                         onClick={() => change({ live: !v.live }, v.live
                           ? 'Switch remediation to dry-run? Approved actions will only be described; nothing changes on any host.'
                           : 'Turn remediation live? Approved actions will change hosts that follow the orchestrator. Each still needs an analyst with the remediator role, a reason and a single-use approval.')}>
              {v.live ? 'Switch to dry-run' : 'Turn live'}</button></p>
          <p className="small muted">Applies to every node whose executor follows the orchestrator (the default). The setting is
            signed into each approval when it is minted, so a request keeps the mode it was approved with. Hosts pinned to dry-run
            with the node installer's <span className="mono">--exec-dry-run</span> never change{v.nodes_pinned > 0 && <> ({v.nodes_pinned} pinned)</>}
            {v.nodes_older > 0 && <>; {v.nodes_older === 1 ? '1 node on an older executor keeps its' : `${v.nodes_older} nodes on an older executor keep their`} own setting until upgraded</>}.</p>
        </>
      )}
      <p className="small muted">Only administrators (Elastic superusers) can change these. A read-only deployment
        (orchestrator installer <span className="mono">--no-remediation</span>) cannot be turned on here.</p>
      <ErrorBox error={err} />
    </Section>
  );
}

const STATE_TEXT: Record<RemediationRecord['state'], string> = {
  approving: 'being approved', refused: 'refused', queued: 'queued for the next poll', delivered: 'delivered, awaiting result',
  done: 'done', expired: 'expired (the node did not fetch it)', unknown: 'unknown',
};

export function RemediationHistory({ rows, showNode, actions, nodeActions }:
  { rows: RemediationRecord[]; showNode?: boolean; actions?: RemediationAction[]; nodeActions?: (nodeUid: string) => string[] }) {
  if (rows.length === 0) return <p className="muted">No remediation requested yet.</p>;
  const undoOf = (r: RemediationRecord) => {
    const act = actions?.find((a) => a.op === r.op);
    const u = act && !act.is_undo ? act.undo : null;
    if (!u || r.op === 'contain_host' || !r.result || !FINISHED.includes(r.result.outcome)) return null;
    if (nodeActions && !nodeActions(r.node_uid).includes(u)) return null;
    return u;
  };
  return (
    <table>
      <thead><tr><th>Requested</th>{showNode && <th>Node</th>}<th>Action</th><th>By</th><th>Status</th><th>Result</th></tr></thead>
      <tbody>
        {rows.map((r) => {
          const u = undoOf(r);
          return (
            <tr key={r.id}>
              <td><Time value={r.requested_at} /><div className="small mono muted">{r.id}</div></td>
              {showNode && <td>{r.hostname}</td>}
              <td>{opLabel(r.op)}{Object.keys(r.args).length > 0 &&
                <div className="small mono wrap">{Object.entries(r.args).map(([k, v]) => `${k}=${v}`).join(' ')}</div>}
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
                  {u && <div className="small"><a href={`#/remediate/${encodeURIComponent(r.node_uid)}/${r.case_id ? `${encodeURIComponent(r.case_id)}/` : ''}undo:${encodeURIComponent(r.id)}`}
                           title={`Pre-fills ${opLabel(u)} for this change; it needs its own approval and reason`}>Request undo ({opLabel(u).toLowerCase()})</a></div>}
                </>) : <span className="muted">—</span>}</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

function ArgInput({ a, value, onChange }: { a: RemediationArg; value: string; onChange: (v: string) => void }) {
  if (a.type === 'bool') {
    return (
      <label className="block checkbox"><input type="checkbox" checked={value === 'true'} onChange={(e) => onChange(e.target.checked ? 'true' : '')} />
        {' '}{a.label}</label>
    );
  }
  return (
    <label className="block">{a.label}{a.optional && <span className="muted small"> (optional)</span>}
      {a.choices ? (
        <select value={value} onChange={(e) => onChange(e.target.value)}>
          <option value="">{a.optional ? '(default)' : 'Choose…'}</option>
          {a.choices.map((c) => <option key={c} value={c}>{c}</option>)}
        </select>
      ) : (
        <input type="text" value={value} maxLength={a.type === 'filepath' ? 4096 : 256} spellCheck={false}
               className={['filepath', 'sha256', 'fingerprint', 'evidence', 'timestamp'].includes(a.type) ? 'mono' : undefined}
               placeholder={TYPE_HINTS[a.type]} readOnly={a.type === 'evidence'}
               inputMode={a.type === 'int' || a.type === 'pid' ? 'numeric' : undefined}
               onChange={(e) => onChange(e.target.value)} />
      )}
    </label>
  );
}

export default function RemediatePage({ node, caseId, undo }: { node: string; caseId?: string; undo?: string }) {
  const view = useApi<RemediationView>(`/api/remediation?node=${encodeURIComponent(node)}`);
  const [op, setOp] = useState('');
  const [args, setArgs] = useState<Record<string, string>>({});
  const [reason, setReason] = useState('');
  const [preview, setPreview] = useState<RemediationPreview | null>(null);
  const [done, setDone] = useState<RemediationResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<ApiError | null>(null);
  const [undoFor, setUndoFor] = useState<string | null>(null);
  const [dryRun, setDryRun] = useState(false);
  const back = caseId ? <a href={`#/cases/${encodeURIComponent(caseId)}`}>← Case</a> : <a href="#/fleet">← AI Fleet</a>;

  // Request undo: pre-fill the inverse of the recorded request, once the view has loaded
  useEffect(() => {
    if (!undo || undoFor === undo || !view.data) return;
    const rec = view.data.history.find((h) => h.id === undo);
    const inv = rec && view.data.actions.find((a) => a.op === rec.op)?.undo;
    if (inv) { setOp(inv); setArgs({ evidence_id: undo }); setReason(''); setPreview(null); setDone(null); setErr(null); }
    setUndoFor(undo);
  }, [undo, undoFor, view.data]);

  if (view.error) return <>{back}<ErrorBox error={view.error} /></>;
  if (!view.data) return <>{back}<Loading /></>;
  const v = view.data;
  const n = v.nodes.find((x) => x.node_uid === node);
  const hostname = n ? n.hostname : node;
  const runs = n?.actions || ['contain_host', 'release_host'];
  const action = v.actions.find((a) => a.op === op);
  const undone = undo ? v.history.find((h) => h.id === undo) : undefined;
  const sentArgs: Record<string, string> = {};
  for (const [k, x] of Object.entries(args)) if (x.trim() !== '') sentArgs[k] = x.trim();
  const body = { node_uid: node, op, args: sentArgs, reason, case_id: caseId || null, dry_run: dryRun };
  const ready = !!action && reason.trim().length >= 10 &&
    action.args.every((a) => a.optional || a.type === 'bool' || (args[a.name] || '').trim() !== '');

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
  // Inverse actions are reached through Request undo in the history (release_host stays offered)
  const shown = (a: RemediationAction) => runs.includes(a.op) && (!a.is_undo || a.op === 'release_host') &&
    !(a.op === 'contain_host' && contained === true) && !(a.op === 'release_host' && contained === false);
  const groups: [string, RemediationAction[]][] = [];
  for (const a of v.actions.filter(shown)) {
    const c = a.category || 'other';
    const g = groups.find(([k]) => k === c);
    if (g) g[1].push(a); else groups.push([c, [a]]);
  }
  const older = !!n && n.policy_version == null && !!n.exec_status;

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
          <p>Executor: <ExecBadges st={n.exec_status} live={n.effective_live} /> <span className="muted small">· version </span>
            <NodeVersionText v={n.version} /> <span className="muted small">· last poll <Ago value={n.last_seen} /></span></p>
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
            {older && <p className="warn small">This node's remediation executor has not reported its actions
              ({n?.version ? `the node runs ${n.version.version}` : 'the node runs code older than v0.3.0'}), so only containment is
              offered. Re-run the node installer to upgrade it, and check that its executor is running.</p>}
            <div className="action-groups">
              {groups.map(([c, acts]) => (
                <fieldset className="action-group" key={c}>
                  <legend>{CATEGORY_LABELS[c] || c}</legend>
                  <div className="toolbar">
                    {acts.map((a) => (
                      <button type="button" key={a.op} className={op === a.op ? (a.op === 'contain_host' ? 'danger' : '') : 'secondary'}
                              title={a.describe} onClick={() => choose(a.op)}>{opLabel(a.op)}</button>
                    ))}
                  </div>
                </fieldset>
              ))}
            </div>
            {action && (
              <div className="review">
                <strong>{opLabel(action.op)}</strong>
                {action.mitre && <p className="small muted">MITRE ATT&amp;CK {action.mitre}</p>}
                {undone && args.evidence_id === undone.id && (
                  <p className="small">Undoes <strong>{opLabel(undone.op)}</strong>{' '}
                    <span className="mono">{Object.entries(undone.args).map(([k, x]) => `${k}=${x}`).join(' ')}</span>, requested by {undone.requested_by}{' '}
                    <Time value={undone.requested_at} /> (<span className="mono">{undone.id}</span>). The node restores the state it recorded then.</p>
                )}
                <p className="small">{action.describe}</p>
                {!action.is_undo && <p className="small muted">{action.undo
                  ? <>Undo: {opLabel(action.undo)}, offered in the history once this has run.</>
                  : <>This action cannot be undone from here.</>}</p>}
                {action.op === 'contain_host' && (
                  <p className="small">Besides the orchestrator, the node's model endpoint, DNS and DHCP, a contained node can reach:{' '}
                    <span className="mono">{v.contain_allow || 'nothing else'}</span> (set when the orchestrator was installed).</p>
                )}
                {action.args.map((a) => (
                  <ArgInput key={a.name} a={a} value={args[a.name] || ''} onChange={(x) => setArgs({ ...args, [a.name]: x })} />
                ))}
                {n?.effective_live && (
                  <label className="block checkbox"><input type="checkbox" checked={dryRun} onChange={(e) => setDryRun(e.target.checked)} />
                    {' '}Dry run only: describe what would change, change nothing</label>
                )}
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
            {preview.undoes && <p className="small">Undoes {opLabel(preview.undoes.op)} <span className="mono">{preview.undoes.id}</span>.</p>}
            {preview.commands && preview.commands.length > 0 && (
              <>
                <p className="small">On {preview.platform === 'win32' ? 'Windows' : preview.platform === 'darwin' ? 'macOS' : preview.platform === 'linux' ? 'Linux' : 'the node'}, the executor:</p>
                <ul className="small mono">{preview.commands.map((c) => <li key={c}>{c}</li>)}</ul>
                <p className="small muted">It records the prior state first (shown in the result), refuses protected accounts, services,
                  addresses and files, and checks the result afterwards.</p>
              </>
            )}
            <p className="small">Mode: {preview.live == null ? 'unknown' : preview.live ? <strong>live: the host changes</strong> : 'dry-run: nothing changes on the host; the result lists the commands and the current state'}</p>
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
        <RemediationHistory rows={v.history} actions={v.actions} nodeActions={() => runs} />
      </Section>
    </>
  );
}
