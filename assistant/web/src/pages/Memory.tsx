import { useState } from 'react';
import type { MemoryIndex } from '../api';
import { ErrorBox, KibanaButton, Loading, Section, Time, Untrusted, useApi } from '../ui';
import StandingNotes from './Notes';

const PAGE_SIZES = [10, 20, 50, 100];

export default function MemoryPage({ day }: { day?: string }) {
  const index = useApi<MemoryIndex>('/api/memory');
  const dayDoc = useApi<{ day: string; text: string }>(day ? `/api/memory/${encodeURIComponent(day)}` : null);
  // Analyst decisions come in one response; they are paged here so a long
  // list does not push the memory files down the page
  const [perPage, setPerPage] = useState(PAGE_SIZES[0]);
  const [page, setPage] = useState(1);
  if (index.error) return <ErrorBox error={index.error} />;
  if (!index.data) return <Loading what="memory" />;
  const m = index.data;
  const total = m.analyst_decisions.length;
  const pages = Math.max(1, Math.ceil(total / perPage));
  const current = Math.min(page, pages);
  const from = (current - 1) * perPage;
  const shown = m.analyst_decisions.slice(from, from + perPage);

  return (
    <div className="split">
      <aside className="card">
        <h2>Memory files</h2>
        <p className="muted small">The SIEM AI investigator's memory, shared by both of its stages.</p>
        <ul className="plain">
          <li><a href="#/memory" className={!day ? 'active' : ''}>Today (MEMORY.md)</a></li>
          {m.days.map((d) => <li key={d}><a href={`#/memory/${d}`} className={day === d ? 'active' : ''}>{d}</a></li>)}
        </ul>
      </aside>
      <div>
        <StandingNotes />
        <Section title="Analyst decisions in effect">
          {total === 0 ? <p className="muted">No AI case closed by an analyst in the decision window.</p> : (
            shown.map((n) => (
              <article key={n.case_id} className="comment">
                <header><strong>{n.host}</strong> · closed by {n.closed_by || 'an analyst'} at <Time value={n.closed_at} />
                  {' '}· AI verdict {n.ai_verdict?.replace('_', ' ') || 'not recorded'} · <a href={`#/cases/${encodeURIComponent(n.case_id)}`}>case</a>
                  {' '}<KibanaButton href={n.url} /></header>
                {n.comments.length === 0 ? <p className="muted">Closed without a comment.</p>
                  : n.comments.map((c, i) => <Untrusted key={i} text={`${c.author} (${c.at}): ${c.text}`} label="Analyst comment" />)}
              </article>
            ))
          )}
          {total > PAGE_SIZES[0] && (
            <div className="pager">
              <button type="button" disabled={current <= 1} onClick={() => setPage(current - 1)}>Previous</button>
              <span>Page {current} of {pages}</span>
              <button type="button" disabled={current >= pages} onClick={() => setPage(current + 1)}>Next</button>
              <span className="muted small">{from + 1}–{from + shown.length} of {total.toLocaleString()}</span>
              <label className="small">Per page{' '}
                <select value={perPage} onChange={(e) => { setPerPage(Number(e.target.value)); setPage(1); }}>
                  {PAGE_SIZES.map((n) => <option key={n} value={n}>{n}</option>)}
                </select>
              </label>
            </div>
          )}
        </Section>
        <Section title={day ? `memory/${day}.md` : 'MEMORY.md (current day)'}>
          <ErrorBox error={dayDoc.error} />
          {day ? (dayDoc.data ? <Untrusted text={dayDoc.data.text} label="Memory entries (quote SIEM data), shown as plain text" /> : !dayDoc.error && <Loading />)
               : <Untrusted text={m.current} label="Memory entries (quote SIEM data), shown as plain text" />}
        </Section>
      </div>
    </div>
  );
}
