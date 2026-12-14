import { useState } from 'react';
import { ApiError, post } from '../api';
import { ErrorBox, Section, Time, useApi } from '../ui';

// AI Fleet tab: add a node. The node installer packages this orchestrator
// carries (from its install bundle), their SHA-256, the steps for each
// operating system, and, for administrators, the enrollment secret the
// installer asks for.

interface NodePackage { name: string; os: string; size: number; sha256: string | null; url: string }
interface Downloads { packages: NodePackage[]; version: string | null }
interface Enrollment { available: boolean; reason: string | null; secret: string | null; changed_at: string | null; file: string }

const STEPS: Record<string, string> = {
  Linux: `sha256sum ubuntu-node.tgz        # compare with the SHA-256 above
mkdir -p ~/fleet-install && tar -xzf ubuntu-node.tgz -C ~/fleet-install && cd ~/fleet-install
./deploy/install-node-linux.sh`,
  macOS: `shasum -a 256 macos-node.tgz     # compare with the SHA-256 above
mkdir -p ~/fleet-install && tar -xzf macos-node.tgz -C ~/fleet-install && cd ~/fleet-install
./deploy/install-node-macos.sh`,
  Windows: `Get-FileHash .\\windows-node.zip -Algorithm SHA256     # compare with the SHA-256 above
Expand-Archive .\\windows-node.zip -DestinationPath C:\\fleet-install
cd C:\\fleet-install
powershell -ExecutionPolicy Bypass -File .\\deploy\\install-node-windows.ps1     # in an elevated PowerShell`,
};

const kib = (n: number) => `${Math.round(n / 1024).toLocaleString()} KiB`;

function EnrollmentSecret() {
  const [view, setView] = useState<Enrollment | null>(null);
  const [err, setErr] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState('');
  const asErr = (x: unknown) => (x instanceof ApiError ? x : new ApiError(0, String(x)));
  const show = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await fetch('/api/fleet/enrollment', { credentials: 'same-origin' });
      const body = await r.json();
      if (!r.ok) throw new ApiError(r.status, body.error || `HTTP ${r.status}`);
      setView(body);
    } catch (x) { setErr(asErr(x)); } finally { setBusy(false); }
  };
  const change = async (body: { generate?: boolean; secret?: string }, question: string) => {
    if (!window.confirm(question)) return;
    setBusy(true); setErr(null);
    try { setView(await post<Enrollment>('/api/fleet/enrollment', body)); setEditing(false); setValue(''); }
    catch (x) { setErr(asErr(x)); } finally { setBusy(false); }
  };
  const ask = 'Replace the enrollment secret? Nodes already enrolled keep working; new nodes, and nodes re-enrolling, need the new one.';
  return (
    <>
      <h3 className="subhead">Enrollment secret</h3>
      <p className="small">The node installer asks for it once, at enrollment. Pass it over a trusted channel. Only administrators
        (Elastic superusers) can see or change it, and each time it is shown is logged.</p>
      {!view ? (
        <button type="button" className="secondary" disabled={busy} onClick={show}>{busy ? 'Loading…' : 'Show the enrollment secret'}</button>
      ) : !view.available ? (
        <p className="warn small">{view.reason}</p>
      ) : (
        <>
          <p className="mono secret-key wrap">{view.secret}</p>
          <p className="small muted">Last changed <Time value={view.changed_at} /> · stored in <span className="mono">{view.file}</span></p>
          {!editing ? (
            <span className="actions">
              <button type="button" className="secondary" onClick={() => setView(null)}>Hide</button>
              <button type="button" className="secondary" disabled={busy} onClick={() => change({ generate: true }, ask)}>Generate a new one</button>
              <button type="button" className="secondary" disabled={busy} onClick={() => setEditing(true)}>Set one…</button>
            </span>
          ) : (
            <>
              <label className="block">New enrollment secret (32 to 256 characters)
                <input type="text" className="mono" value={value} maxLength={256} spellCheck={false} autoComplete="off"
                       onChange={(e) => setValue(e.target.value)} />
              </label>
              <span className="actions">
                <button type="button" className="secondary" onClick={() => { setEditing(false); setValue(''); }}>Cancel</button>
                <button type="button" disabled={busy || value.trim().length < 32} onClick={() => change({ secret: value.trim() }, ask)}>Save</button>
              </span>
            </>
          )}
        </>
      )}
      <ErrorBox error={err} />
    </>
  );
}

export default function AddNodeSection() {
  const dl = useApi<Downloads>('/api/downloads');
  const [os, setOs] = useState('');
  if (dl.error) return null;
  const pkgs = dl.data?.packages ?? [];
  const chosen = os || pkgs[0]?.os || '';
  return (
    <Section title="Add a Node">
      {pkgs.length === 0 ? (
        <p className="muted small">This orchestrator has no node packages to offer (it was installed from a repository copy). Download them
          from the project's GitHub releases instead.</p>
      ) : (
        <>
          <p className="small">Download the package for the host's operating system{dl.data?.version && <>, version <span className="mono">{dl.data.version}</span></>},
            copy it to the host, check its SHA-256, and run its installer. It asks for this orchestrator's address
            (<span className="mono">{window.location.hostname}</span>) and the enrollment secret.</p>
          <table className="small">
            <thead><tr><th>Operating system</th><th>Package</th><th>Size</th><th>SHA-256</th></tr></thead>
            <tbody>
              {pkgs.map((p) => (
                <tr key={p.name}>
                  <td>{p.os}</td>
                  <td><a href={p.url} download={p.name}>{p.name}</a></td>
                  <td>{kib(p.size)}</td>
                  <td className="mono wrap">{p.sha256 || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="toolbar" role="tablist" aria-label="Installation steps">
            {pkgs.map((p) => (
              <button type="button" key={p.os} role="tab" aria-selected={chosen === p.os}
                      className={chosen === p.os ? '' : 'secondary'} onClick={() => setOs(p.os)}>{p.os}</button>
            ))}
          </div>
          {STEPS[chosen] && <pre className="mono small">{STEPS[chosen]}</pre>}
        </>
      )}
      <EnrollmentSecret />
    </Section>
  );
}
