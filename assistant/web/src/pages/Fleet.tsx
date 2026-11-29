import type { Fleet } from '../api';
import { Ago, Badge, ErrorBox, Loading, Section, Time, useApi } from '../ui';

const STALE_MIN = 15;   // a node polls every 5 minutes by default

export default function FleetPage() {
  const { data, error, loading, reload } = useApi<Fleet>('/api/fleet');
  const refresh = <button type="button" className="link" onClick={reload} disabled={loading}>Refresh</button>;
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading what="fleet state" />;
  // No time, an unparseable time, or an old one: the node is not polling
  const stale = (t: string | null) => {
    const ms = t ? new Date(t).getTime() : NaN;
    return !Number.isFinite(ms) || Date.now() - ms > STALE_MIN * 60e3;
  };

  return (
    <>
      <Section title="Nodes" actions={refresh}>
        {data.nodes.length === 0 ? <p className="muted">No enrolled nodes.</p> : (
          <table>
            <thead><tr><th>Node</th><th>IP addresses</th><th>Last poll</th><th>Waiting</th><th>In progress</th><th>Oldest queued</th><th></th></tr></thead>
            <tbody>
              {data.nodes.map((n) => (
                <tr key={n.node_uid}>
                  <td><strong>{n.hostname}</strong><div className="muted small">{n.node_uid}</div></td>
                  <td>{n.ips.join(', ') || '—'}</td>
                  <td className={stale(n.last_seen) ? 'warn' : ''}><Ago value={n.last_seen} />
                    {stale(n.last_seen) && <div className="small">not polling</div>}</td>
                  <td>{n.waiting}</td>
                  <td>{n.in_progress}</td>
                  <td><Time value={n.oldest_queued} /></td>
                  <td><a className="button-link secondary-link" href={`#/directive/${encodeURIComponent(n.hostname)}`}>Send directive</a></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>

      <Section title="Audit ledger">
        <p>
          {data.ledger.ok
            ? <span className="ok">Hash chain intact</span>
            : <span className="bad">Hash chain broken at entry {data.ledger.broken_seq}: the ledger was altered out of band</span>}
          {' '}<span className="muted">({data.ledger.entries} entries)</span>
        </p>
        <details>
          <summary>Latest 50 entries</summary>
          <table>
            <thead><tr><th>#</th><th>Time</th><th>Event</th><th>Node</th><th>Task</th><th>Data</th></tr></thead>
            <tbody>
              {data.ledger.recent.map((r) => (
                <tr key={r.seq}><td>{r.seq}</td><td><Time value={r.ts} /></td><td>{r.event}</td>
                  <td className="small">{r.node_uid || '—'}</td><td className="small mono">{r.task_id || '—'}</td>
                  <td className="small mono wrap">{r.data || ''}</td></tr>
              ))}
            </tbody>
          </table>
        </details>
      </Section>

      <Section title="Case dispatches">
        {data.case_tasks.length === 0 ? <p className="muted">No case dispatches yet.</p> : (
          <table>
            <thead><tr><th>Task</th><th>Case</th><th>Node</th><th>Severity</th><th>Alerts</th><th>Last dispatched</th><th>Expired</th></tr></thead>
            <tbody>
              {data.case_tasks.map((t) => (
                <tr key={t.task_id}>
                  <td className="mono small"><a href={`#/reports/${encodeURIComponent(t.task_id)}`}>{t.task_id}</a></td>
                  <td><a href={`#/cases/${encodeURIComponent(t.case_id)}`}>open case</a></td>
                  <td>{t.node}</td><td><Badge value={t.severity} kind="severity" /></td><td>{t.alerts}</td>
                  <td><Time value={t.last_dispatched_at} /></td><td>{t.expiry_reported ? <span className="bad">yes</span> : 'no'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>

      <Section title="Expired directives">
        {data.expired.length === 0 ? <p className="muted">None. Every queued investigation was fetched in time.</p> : (
          <>
            <p className="muted">A node did not fetch these before they expired, so it did not investigate them.</p>
            <table>
              <thead><tr><th>Task</th><th>Node</th><th>Queued</th><th>Expired</th></tr></thead>
              <tbody>{data.expired.map((e) => (
                <tr key={e.id}><td className="mono small">{e.id}</td><td>{e.hostname || '—'}</td>
                  <td><Time value={e.enqueued_at} /></td><td><Time value={e.expired_at} /></td></tr>))}</tbody>
            </table>
          </>
        )}
      </Section>
    </>
  );
}
