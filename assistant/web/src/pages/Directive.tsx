import { useState } from 'react';
import { ApiError, post, type DirectivePreview, type DirectiveResult } from '../api';
import type { Fleet } from '../api';
import { ErrorBox, Loading, Section, Time, useApi } from '../ui';

// Send an investigation directive to an enrolled node: write the objective,
// preview the exact text the node's agent receives, then queue it. The ledger
// records it under the analyst's name. Directives are always read-only.

const TTLS = [4, 12, 24, 48, 72];

// `node` is the node ID (node-...). Directives go to the node ID, so a rename of
// the host between opening this page and sending does not redirect them.
export default function DirectivePage({ node, caseId }: { node: string; caseId?: string }) {
  const status = useApi<{ enabled: boolean; reason: string | null; can_send: boolean }>('/api/directives');
  const fleet = useApi<Fleet>('/api/fleet');
  const known = fleet.data?.nodes.find((n) => n.node_uid === node);
  const hostname = known ? known.hostname : node;
  const [objective, setObjective] = useState('');
  const [ttl, setTtl] = useState(24);
  const [preview, setPreview] = useState<DirectivePreview | null>(null);
  const [done, setDone] = useState<DirectiveResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<ApiError | null>(null);
  const body = { node_uid: node, objective, ttl_hours: ttl, case_id: caseId || null };
  const back = caseId ? <a href={`#/cases/${encodeURIComponent(caseId)}`}>← Case</a> : <a href="#/fleet">← Fleet</a>;

  const call = async (path: string) => {
    setBusy(true); setErr(null);
    try {
      if (path.endsWith('preview')) setPreview(await post<DirectivePreview>(path, body));
      else { setDone(await post<DirectiveResult>(path, body)); setPreview(null); }
    } catch (e) { setErr(e instanceof ApiError ? e : new ApiError(0, String(e))); } finally { setBusy(false); }
  };

  if (status.error) return <>{back}<ErrorBox error={status.error} /></>;
  if (!status.data) return <>{back}<Loading /></>;
  const s = status.data;

  return (
    <>
      {back}
      <Section title={`Send a Directive to ${hostname}`}>
        <p className="muted small">The node's AI agent investigates its own host and reports back; the report appears under
          Node Reports{caseId ? ' and as a comment on the case' : ''}. Directives are read-only: the agent is told not to
          change the host or remediate. The ledger records the directive under your name.</p>
        {!s.enabled && <div className="error" role="alert">{s.reason}</div>}
        {s.enabled && !s.can_send && <div className="error" role="alert">Your Elastic role does not permit sending directives (it requires a role that can close alerts).</div>}
        {caseId && <p className="focus">The directive carries this case's title and AI report, marked as untrusted data for the agent.</p>}
        <ErrorBox error={err} />
        {done ? (
          <div className="notice" role="status">
            Queued <span className="mono">{done.task_id}</span> for {done.node}; it expires <Time value={done.expires_at} /> if the
            node does not fetch it ({done.depth} waiting for this node). <a href="#/reports">Node Reports</a>
          </div>
        ) : !preview ? (
          <>
            <label className="block">What should the node investigate?
              <textarea rows={5} maxLength={4000} value={objective} onChange={(e) => setObjective(e.target.value)}
                        disabled={!s.enabled || !s.can_send}
                        placeholder="For example: Check whether the scheduled task PLUGScheduler was created by an installer or by hand, and which account and process created it." />
            </label>
            <div className="toolbar">
              <label>Expires if not fetched within <select value={ttl} onChange={(e) => setTtl(Number(e.target.value))}>
                {TTLS.map((h) => <option key={h} value={h}>{h} hours</option>)}</select></label>
              <button type="button" disabled={busy || !s.can_send || objective.trim().length < 10} onClick={() => call('/api/directives/preview')}>
                {busy ? 'Preparing…' : 'Preview'}</button>
            </div>
          </>
        ) : (
          <div className="review">
            <strong>Queue this directive for {preview.node}?</strong> <span className="muted small">(last poll <Time value={preview.last_seen} />;
              expires after {preview.ttl_hours} hours if not fetched)</span>
            <figure className="untrusted"><figcaption>The exact text the node's agent receives</figcaption><pre>{preview.directive}</pre></figure>
            <span className="actions">
              <button type="button" className="secondary" onClick={() => setPreview(null)}>Back</button>
              <button type="button" disabled={busy} onClick={() => call('/api/directives')}>{busy ? 'Queueing…' : 'Queue directive'}</button>
            </span>
          </div>
        )}
      </Section>
    </>
  );
}
