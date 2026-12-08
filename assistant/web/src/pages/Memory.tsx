import { useState, type ReactNode } from 'react';
import type { MemoryIndex } from '../api';
import { ErrorBox, KibanaButton, Loading, Section, Time, Untrusted, useApi, usePaged } from '../ui';
import AnalystNotes from './Notes';

const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
const monthName = (m: string) => MONTHS[Number(m) - 1] ?? m;

// The daily files as year > month > day, newest first. The branch holding the
// file on screen (or the newest file) starts open.
function DayTree({ days, day }: { days: string[]; day?: string }) {
  const [toggled, setToggled] = useState<Record<string, boolean>>({});
  const sorted = [...days].sort().reverse();
  const current = day ?? sorted[0] ?? '';
  const branch = (key: string, label: string, children: ReactNode) => {
    const open = toggled[key] ?? current.startsWith(`${key}-`);
    return (
      <li key={key}>
        <button type="button" className="branch" aria-expanded={open} onClick={() => setToggled({ ...toggled, [key]: !open })}>
          <span className="chevron" aria-hidden="true">›</span>{label}</button>
        {open && <ul className="plain nested">{children}</ul>}
      </li>
    );
  };
  const group = (list: string[], len: number) => [...new Set(list.map((d) => d.slice(0, len)))];
  return <>{group(sorted, 4).map((y) => branch(y, y,
    group(sorted.filter((d) => d.startsWith(`${y}-`)), 7).map((m) => branch(m, monthName(m.slice(5)),
      sorted.filter((d) => d.startsWith(`${m}-`)).map((d) => (
        <li key={d}><a href={`#/memory/${d}`} className={day === d ? 'active' : ''} aria-label={d}>{Number(d.slice(8))}</a></li>)))))) }</>;
}

export default function MemoryPage({ day }: { day?: string }) {
  const index = useApi<MemoryIndex>('/api/memory');
  const dayDoc = useApi<{ day: string; text: string }>(day ? `/api/memory/${encodeURIComponent(day)}` : null);
  const closed = usePaged(index.data?.analyst_decisions ?? []);
  if (index.error) return <ErrorBox error={index.error} />;
  if (!index.data) return <Loading what="memory" />;
  const m = index.data;

  return (
    <div className="split">
      <aside className="card">
        <h2>Memory Files</h2>
        <p className="muted small">The SIEM AI investigator's memory, shared by both of its stages.</p>
        <ul className="plain">
          <li><a href="#/memory" className={!day ? 'active' : ''}>Today (MEMORY.md)</a></li>
          <DayTree days={m.days} day={day} />
        </ul>
      </aside>
      <div>
        <AnalystNotes />
        <Section title="Recently Closed Cases">
          {m.analyst_decisions.length === 0 ? <p className="muted">No AI case closed by an analyst recently.</p> : (
            closed.shown.map((n) => (
              <article key={n.case_id} className="comment">
                <header><strong>{n.host}</strong> · closed by {n.closed_by || 'an analyst'} at <Time value={n.closed_at} />
                  {' '}· AI verdict {n.ai_verdict?.replace('_', ' ') || 'not recorded'} · <a href={`#/cases/${encodeURIComponent(n.case_id)}`}>case</a>
                  {' '}<KibanaButton href={n.url} /></header>
                {n.comments.length === 0 ? <p className="muted">Closed without a comment.</p>
                  : n.comments.map((c, i) => <Untrusted key={i} text={`${c.author} (${c.at}): ${c.text}`} label="Analyst comment" />)}
              </article>
            ))
          )}
          {closed.pager}
        </Section>
        <Section title={day ? `memory/${day}.md` : 'MEMORY.md (Current Day)'}>
          <ErrorBox error={dayDoc.error} />
          {day ? (dayDoc.data ? <Untrusted text={dayDoc.data.text} label="Memory entries (quote SIEM data), shown as plain text" /> : !dayDoc.error && <Loading />)
               : <Untrusted text={m.current} label="Memory entries (quote SIEM data), shown as plain text" />}
        </Section>
      </div>
    </div>
  );
}
