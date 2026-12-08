import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { ApiError, get } from './api';

// Load a JSON endpoint; reload when `path` changes or reload() is called.
export function useApi<T>(path: string | null) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(false);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    if (!path) return;
    let live = true;
    setLoading(true); setError(null);
    get<T>(path)
      .then((d) => { if (live) setData(d); })
      .catch((e) => { if (live) { setData(null); setError(e instanceof ApiError ? e : new ApiError(0, String(e))); } })
      .finally(() => { if (live) setLoading(false); });
    return () => { live = false; };
  }, [path, tick]);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { data, error, loading, reload };
}

export function Loading({ what }: { what?: string }) {
  return <p className="muted">Loading{what ? ` ${what}` : ''}…</p>;
}

export function ErrorBox({ error }: { error: ApiError | null }) {
  if (!error) return null;
  return <div className="error" role="alert">{error.message}</div>;
}

// Text from the SIEM, the AI reports, node findings or memory can contain
// attacker-controlled content. It is always shown as plain text, never as HTML.
export function Untrusted({ text, label }: { text: string | null | undefined; label?: string }) {
  if (!text) return <p className="muted">None recorded.</p>;
  return (
    <figure className="untrusted">
      <figcaption>{label || 'SIEM-derived text, shown as plain text'}</figcaption>
      <pre>{text}</pre>
    </figure>
  );
}

export function Time({ value }: { value: string | null | undefined }) {
  if (!value) return <span className="muted">—</span>;
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return <span>{value}</span>;
  return <time dateTime={value} title={value}>{d.toISOString().replace('T', ' ').slice(0, 16)} UTC</time>;
}

export function Ago({ value }: { value: string | null | undefined }) {
  if (!value) return <span className="muted">never</span>;
  const s = (Date.now() - new Date(value).getTime()) / 1000;
  if (!Number.isFinite(s)) return <span title={value}>unknown</span>;
  const txt = s < 90 ? `${Math.round(s)} s ago` : s < 5400 ? `${Math.round(s / 60)} min ago`
    : s < 172800 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} d ago`;
  return <time dateTime={value} title={value}>{txt}</time>;
}

const SEVERITY = ['critical', 'high', 'medium', 'low'];
export function Badge({ value, kind }: { value: string | null | undefined; kind?: 'severity' | 'status' | 'verdict' }) {
  if (!value) return <span className="muted">—</span>;
  const v = value.toLowerCase();
  const cls = kind === 'severity' && SEVERITY.includes(v) ? `sev-${v}`
    : kind === 'verdict' ? `verdict-${v.replace(/[^a-z_]/g, '')}` : kind === 'status' ? `status-${v.replace(/[^a-z-]/g, '')}` : '';
  return <span className={`badge ${cls}`}>{value.replace(/_/g, ' ')}</span>;
}

export function Section({ title, actions, children }: { title: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <section className="card">
      <header className="card-head"><h2>{title}</h2>{actions}</header>
      {children}
    </section>
  );
}

export const PAGE_SIZES = [10, 20, 50, 100];

// Previous and Next, the range shown, and a page size. Hidden while everything
// fits on the smallest page.
export function Pager({ page, perPage, total, reachable = total, busy, onPage, onPerPage, note }: { page: number; perPage: number;
  total: number; reachable?: number; busy?: boolean; onPage: (p: number) => void; onPerPage: (n: number) => void; note?: string }) {
  if (total <= PAGE_SIZES[0]) return null;
  const pages = Math.max(1, Math.ceil(reachable / perPage));
  const from = (page - 1) * perPage;
  return (
    <div className="pager">
      <button type="button" disabled={busy || page <= 1} onClick={() => onPage(page - 1)}>Previous</button>
      <span>Page {page} of {pages}</span>
      <button type="button" disabled={busy || page >= pages} onClick={() => onPage(page + 1)}>Next</button>
      <span className="muted small">{Math.min(from + 1, total).toLocaleString()}–{Math.min(from + perPage, total).toLocaleString()} of {total.toLocaleString()}{note}</span>
      <label className="small">Per page{' '}
        <select value={perPage} onChange={(e) => { onPerPage(Number(e.target.value)); onPage(1); }}>
          {PAGE_SIZES.map((n) => <option key={n} value={n}>{n}</option>)}
        </select>
      </label>
    </div>
  );
}

// Pages of a list that came in one response.
export function usePaged<T>(items: T[]) {
  const [perPage, setPerPage] = useState(PAGE_SIZES[0]);
  const [wanted, setPage] = useState(1);
  const page = Math.min(wanted, Math.max(1, Math.ceil(items.length / perPage)));
  return { shown: items.slice((page - 1) * perPage, page * perPage), setPage,
           pager: <Pager page={page} perPage={perPage} total={items.length} onPage={setPage} onPerPage={setPerPage} /> };
}

// Page and page size of a list the server pages. When the list shrinks, the
// last page that still exists is shown.
export function usePageState(total: number | undefined) {
  const [perPage, setPerPage] = useState(PAGE_SIZES[0]);
  const [page, setPage] = useState(1);
  const pages = total === undefined ? null : Math.max(1, Math.ceil(total / perPage));
  useEffect(() => { if (pages !== null && page > pages) setPage(pages); }, [page, pages]);
  return { page, setPage, perPage, setPerPage };
}

// A clearly visible link out to Kibana, styled as a button.
export function KibanaButton({ href, label = 'Open in Kibana' }: { href: string | null | undefined; label?: string }) {
  if (!href) return null;
  return (
    <a className="button-link" href={href} target="_blank" rel="noreferrer noopener">
      {label} <span aria-hidden="true">↗</span><span className="sr-only"> (opens in a new tab)</span>
    </a>
  );
}

export const tagValue = (tags: string[] | undefined, prefix: string) =>
  (tags || []).find((t) => t.startsWith(prefix))?.slice(prefix.length) ?? null;

export const who = (u: { username?: string | null; full_name?: string | null } | null | undefined) =>
  u ? (u.full_name || u.username || 'unknown') : 'unknown';
