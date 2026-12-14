import { useMemo, useState } from 'react';
import type { Fleet, FleetNetwork, FleetNode, RemediationView } from '../api';
import { Ago, Badge, ErrorBox, Loading, Section, Time, useApi, usePaged } from '../ui';
import { ExecBadges, NodeVersionText, RemediationHistory } from './Remediate';
import AddNodeSection from './AddNode';

const STALE_MIN = 15;   // a node polls every 5 minutes by default

export default function FleetPage() {
  const { data, error, loading, reload } = useApi<Fleet>('/api/fleet');
  const [desc, setDesc] = useState(false);
  // Nodes by name, A to Z by default (the Node header reverses it)
  const sorted = useMemo(() => [...(data?.nodes ?? [])].sort((a, b) =>
    (desc ? -1 : 1) * a.hostname.localeCompare(b.hostname, undefined, { sensitivity: 'base', numeric: true })), [data, desc]);
  const nodes = usePaged(sorted);
  const tasks = usePaged(data?.case_tasks ?? []);
  const rem = useApi<RemediationView>('/api/remediation');
  const refresh = <button type="button" className="link" onClick={reload} disabled={loading}>Refresh</button>;
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading what="AI Fleet state" />;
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
            <thead><tr><th aria-sort={desc ? 'descending' : 'ascending'}>
              <button type="button" className="link" onClick={() => setDesc(!desc)} title="Sort by node name">
                Node {desc ? '▼' : '▲'}</button></th><th>Version</th><th>IP addresses</th><th>Last poll</th><th>Waiting</th><th>In progress</th><th>Oldest queued</th><th>Remediation</th><th></th></tr></thead>
            <tbody>
              {nodes.shown.map((n) => (
                <tr key={n.node_uid}>
                  <td><strong>{n.hostname}</strong><div className="muted small">{n.node_uid}</div>
                    {n.enrolled_as && n.enrolled_as !== n.hostname && <div className="small">enrolled as {n.enrolled_as}</div>}
                    <HostId n={n} /></td>
                  <td><NodeVersionText v={n.version} /></td>
                  <td>{n.ips.join(', ') || '—'}</td>
                  <td className={stale(n.last_seen) ? 'warn' : ''}><Ago value={n.last_seen} />
                    {stale(n.last_seen) && <div className="small">not polling</div>}</td>
                  <td>{n.waiting}</td>
                  <td>{n.in_progress}</td>
                  <td><Time value={n.oldest_queued} /></td>
                  <td><ExecBadges st={n.exec_status} live={rem.data?.nodes.find((x) => x.node_uid === n.node_uid)?.effective_live} /></td>
                  <td><a className="button-link secondary-link" href={`#/directive/${encodeURIComponent(n.node_uid)}`}>Send directive</a>
                    {rem.data?.enabled && <> <a className="button-link secondary-link" href={`#/remediate/${encodeURIComponent(n.node_uid)}`}>Remediate</a></>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {nodes.pager}
      </Section>

      <AddNodeSection />

      {rem.data && !rem.data.enabled && (
        <Section title="Remediation">
          <p className="muted small">{rem.data.reason}</p>
        </Section>
      )}
      {rem.data?.enabled && (
        <Section title="Remediation">
          <p className="muted small">Analysts with the Elastic role <span className="mono">{rem.data.role}</span> (or superusers) can act on a
            host from its Remediate page: contain it, block addresses or domains, stop processes, quarantine files, and disable
            accounts, keys, services, tasks and autoruns, each with an undo.
            {!rem.data.can_remediate && ' Your account does not have that role.'}</p>
          <RemediationHistory rows={rem.data.history} showNode actions={rem.data.actions}
                              nodeActions={(uid) => rem.data?.nodes.find((x) => x.node_uid === uid)?.actions || []} />
        </Section>
      )}

      {data.network && <NetworkSection net={data.network} />}

      <Section title="Audit Ledger">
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

      <Section title="Case Dispatches">
        {data.case_tasks.length === 0 ? <p className="muted">No case dispatches yet.</p> : (
          <table>
            <thead><tr><th>Task</th><th>Case</th><th>Node</th><th>Severity</th><th>Alerts</th><th>Last dispatched</th><th>Expired</th></tr></thead>
            <tbody>
              {tasks.shown.map((t) => (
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
        {tasks.pager}
      </Section>

      <Section title="Expired Directives">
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

// Read-only: changing who may reach the AI Fleet ports needs sudo on the orchestrator.
function NetworkSection({ net }: { net: FleetNetwork }) {
  const off = net.ufw_installed && net.ufw_enabled === false;
  return (
    <Section title="Fleet Network Access">
      <p className="muted small">
        Networks allowed to reach the AI Fleet ports (tcp {net.ports.join(', ')}): the subnets of local nodes
        and, for remote nodes, the address a proxy or VPN connects from. To change them, run one of these
        on the orchestrator (a bare address means that one host):
      </p>
      <ul className="muted small">
        <li><span className="mono">sudo agentic-fleet-firewall add 192.0.2.0/24</span>: allow another network</li>
        <li><span className="mono">sudo agentic-fleet-firewall remove 192.0.2.0/24</span>: stop allowing a network</li>
        <li><span className="mono">sudo agentic-fleet-firewall set 192.0.2.0/24,198.51.100.7</span>: replace the
          whole list with these networks</li>
      </ul>
      {!net.ufw_installed && <p className="bad">ufw is not installed: nothing limits who can reach the AI Fleet ports.</p>}
      {off && <p className="bad">The firewall (ufw) is off: these rules are saved but not enforced, so any host that
        can route to the orchestrator reaches the AI Fleet ports.</p>}
      {net.ufw_enabled && <p className="ok">Firewall (ufw) on.</p>}
      {net.networks.length === 0 ? <p className="muted">No AI Fleet networks saved.</p> : (
        <table>
          <thead><tr><th>Network</th><th>Firewall rules</th></tr></thead>
          <tbody>
            {net.networks.map((n) => (
              <tr key={n.cidr}>
                <td className="mono">{n.cidr}</td>
                <td>{n.rules === null ? <span className="muted">not checked yet</span>
                  : n.rules ? 'present' : <span className="bad">missing</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {net.other_rules.length > 0 && <p className="warn small">Also allowed by rules not in the list: {net.other_rules.join('; ')}</p>}
      {net.open_to_anyone.length > 0 && <p className="bad small">Rules that open an AI Fleet port to anyone: {net.open_to_anyone.join('; ')}</p>}
      <p className="muted small">
        {net.checked_at ? <>Rules last checked <Time value={net.checked_at} /> (sudo agentic-fleet-firewall show checks again).</>
          : <>Rules not checked yet: run sudo agentic-fleet-firewall show on the orchestrator.</>}
      </p>
    </Section>
  );
}

// The machine ID (Elastic's host.id) routes cases to this node; names are the fallback.
function HostId({ n }: { n: FleetNode }) {
  if (!n.host_id) return <div className="small warn" title="Cases reach this node by name only, until it polls with a newer client">no machine ID yet</div>;
  return (
    <>
      <div className="small mono muted" title="Machine ID (the SIEM's host.id): cases are routed by it">id {n.host_id}</div>
      {n.host_id_shared && <div className="small bad">machine ID shared with another node (cloned image): cases for it are not routed</div>}
      {n.host_id_reported && <div className="small bad">now reports machine ID {n.host_id_reported}: kept the enrolled one; re-enroll if it really changed</div>}
    </>
  );
}
