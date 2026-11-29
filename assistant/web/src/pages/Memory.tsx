import type { MemoryIndex } from '../api';
import { ErrorBox, KibanaButton, Loading, Section, Time, Untrusted, useApi } from '../ui';
import StandingNotes from './Notes';

export default function MemoryPage({ day }: { day?: string }) {
  const index = useApi<MemoryIndex>('/api/memory');
  const dayDoc = useApi<{ day: string; text: string }>(day ? `/api/memory/${encodeURIComponent(day)}` : null);
  if (index.error) return <ErrorBox error={index.error} />;
  if (!index.data) return <Loading what="memory" />;
  const m = index.data;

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
          {m.analyst_decisions.length === 0 ? <p className="muted">No AI case closed by an analyst in the decision window.</p> : (
            m.analyst_decisions.map((n) => (
              <article key={n.case_id} className="comment">
                <header><strong>{n.host}</strong> · closed by {n.closed_by || 'an analyst'} at <Time value={n.closed_at} />
                  {' '}· AI verdict {n.ai_verdict?.replace('_', ' ') || 'not recorded'} · <a href={`#/cases/${encodeURIComponent(n.case_id)}`}>case</a>
                  {' '}<KibanaButton href={n.url} /></header>
                {n.comments.length === 0 ? <p className="muted">Closed without a comment.</p>
                  : n.comments.map((c, i) => <Untrusted key={i} text={`${c.author} (${c.at}): ${c.text}`} label="Analyst comment" />)}
              </article>
            ))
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
