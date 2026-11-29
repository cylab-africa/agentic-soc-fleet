import { useCallback, useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from 'react';
import { ApiError, get, post, type ChatEvent, type ChatFocus, type ChatPoll, type ChatState, type ChatTurn } from '../api';
import { ErrorBox, Loading, Section, Time } from '../ui';

// Ask questions about the SIEM data. Each question is answered by the model
// with the SIEM AI investigator's read-only query tools, run with the
// analyst's own Elastic permissions. Answers are model output that quotes
// SIEM data, so they are shown as plain text, never as HTML.

const argText = (a: Record<string, unknown>) =>
  Object.entries(a).map(([k, v]) => `${k}=${typeof v === 'string' ? v : JSON.stringify(v)}`).join(' ');

const FOCUS_LABEL: Record<ChatFocus['kind'], string> = {
  case: 'AI case', investigations: 'Investigation report', correlations: 'Triage report',
};

export default function ChatPage({ focus }: { focus: ChatFocus | null }) {
  const [state, setState] = useState<ChatState | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [question, setQuestion] = useState('');
  const [pending, setPending] = useState<{ id: string; question: string } | null>(null);
  const [events, setEvents] = useState<ChatEvent[]>([]);
  const [useFocus, setUseFocus] = useState(true);
  const after = useRef(0);
  const bottom = useRef<HTMLDivElement>(null);

  const load = useCallback(async () => {
    try {
      const st = await get<ChatState>('/api/chat');
      setState(st);
      if (st.running) setPending(st.running);
    } catch (e) { setError(e instanceof ApiError ? e : new ApiError(0, String(e))); }
  }, []);
  useEffect(() => { load(); }, [load]);
  useEffect(() => { setUseFocus(true); }, [focus?.kind, focus?.id]);

  // Follow the running question until it is answered
  useEffect(() => {
    if (!pending) return;
    let live = true; let timer = 0;
    after.current = 0; setEvents([]);
    const poll = async () => {
      try {
        const r = await get<ChatPoll>(`/api/chat/${encodeURIComponent(pending.id)}?after=${after.current}`);
        if (!live) return;
        if (r.events.length) setEvents((prev) => [...prev, ...r.events]);
        after.current = r.next;
        if (r.done) {
          const failed = r.events.concat().reverse().find((e) => e.type === 'error');
          if (failed && failed.type === 'error') setError(new ApiError(0, `No answer: ${failed.message}.`));
          setPending(null); await load(); return;
        }
        timer = window.setTimeout(poll, 1500);
      } catch (e) {
        if (live) { setError(e instanceof ApiError ? e : new ApiError(0, String(e))); setPending(null); }
      }
    };
    poll();
    return () => { live = false; window.clearTimeout(timer); };
  }, [pending, load]);

  useEffect(() => { bottom.current?.scrollIntoView({ block: 'end' }); }, [events, state?.history.length]);

  const ask = async (text: string) => {
    const q = text.trim();
    if (!q || pending) return;
    setError(null);
    try {
      const r = await post<{ id: string }>('/api/chat', { question: q, focus: focus && useFocus ? focus : null });
      setQuestion('');
      setPending({ id: r.id, question: q });
    } catch (e) { setError(e instanceof ApiError ? e : new ApiError(0, String(e))); }
  };
  const submit = (e: FormEvent) => { e.preventDefault(); ask(question); };
  const onKey = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); ask(question); }
  };
  const stop = async () => { if (pending) { try { await post(`/api/chat/${encodeURIComponent(pending.id)}/cancel`); } catch { /* ignore */ } } };
  const reset = async () => {
    try { await post('/api/chat/reset'); await load(); } catch (e) { setError(e instanceof ApiError ? e : new ApiError(0, String(e))); }
  };

  if (!state && !error) return <Loading what="chat" />;
  const history = state?.history ?? [];

  return (
    <>
      <Section title="Ask the SIEM AI Assistant" actions={history.length > 0 && !pending
        ? <button type="button" className="secondary" onClick={reset}>New conversation</button> : undefined}>
        <p className="muted small">Answers come from read-only queries run with your own Elastic permissions and cite the
          query behind each statement (Q1, Q2…). The assistant cannot change alerts, cases or hosts. Check the cited
          queries before acting. The conversation is kept only until you sign out.</p>
        {state && !state.enabled && <div className="error" role="alert">{state.reason}</div>}
        {focus && (
          <div className="focus">
            {useFocus ? <>Asking about the {FOCUS_LABEL[focus.kind].toLowerCase()} you opened.
              {' '}<button type="button" className="link" onClick={() => setUseFocus(false)}>Ask without it</button></>
              : <>Not using the {FOCUS_LABEL[focus.kind].toLowerCase()} you opened.
              {' '}<button type="button" className="link" onClick={() => setUseFocus(true)}>Use it again</button></>}
          </div>
        )}
      </Section>

      <div className="chat">
        {history.length === 0 && !pending && (
          <div className="card muted">
            <p>Examples:</p>
            <ul className="examples">
              {['Which hosts made outbound connections to rare external addresses in the last 24 hours?',
                'Summarize authentication failures for the last day and the accounts involved.',
                'Which AI cases are open, and what should I look at first?'].map((ex) => (
                <li key={ex}><button type="button" className="link" onClick={() => setQuestion(ex)}>{ex}</button></li>
              ))}
            </ul>
          </div>
        )}
        {history.map((t, i) => <Turn key={i} turn={t} onFollowUp={(q) => setQuestion(q)} />)}
        {pending && (
          <article className="turn">
            <div className="q">{pending.question}</div>
            <div className="a working">
              <Progress events={events} />
              <button type="button" className="secondary" onClick={stop}>Stop</button>
            </div>
          </article>
        )}
        <div ref={bottom} />
      </div>

      <ErrorBox error={error} />
      <form className="card ask" onSubmit={submit}>
        <label htmlFor="chat-q" className="sr-only">Your question</label>
        <textarea id="chat-q" rows={3} maxLength={2000} placeholder="Ask about alerts, hosts, users, processes or network activity… (Enter to send, Shift+Enter for a new line)"
                  value={question} onChange={(e) => setQuestion(e.target.value)} onKeyDown={onKey}
                  disabled={!state?.enabled} />
        <button type="submit" disabled={!state?.enabled || !!pending || !question.trim()}>{pending ? 'Answering…' : 'Ask'}</button>
      </form>
    </>
  );
}

function Progress({ events }: { events: ChatEvent[] }) {
  const step = [...events].reverse().find((e) => e.type === 'step');
  const tools = events.filter((e) => e.type === 'tool');
  return (
    <div>
      <p className="muted">{step && step.type === 'step' ? `Working: step ${step.n} of ${step.of}…` : 'Starting…'}</p>
      {tools.length > 0 && (
        <ul className="plain progress">
          {tools.map((e) => e.type === 'tool' && (
            <li key={e.id} className="mono small">{e.id} {e.name} {argText(e.args)} →{' '}
              {e.error ? <span className="bad">{e.error}</span> : `${e.rows} rows`}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

function Turn({ turn, onFollowUp }: { turn: ChatTurn; onFollowUp: (q: string) => void }) {
  return (
    <article className="turn">
      <div className="q">{turn.question}</div>
      <div className="a">
        <figure className="untrusted">
          <figcaption>Assistant answer (model output that quotes SIEM data), shown as plain text · <Time value={turn.at} /></figcaption>
          <pre className="answer">{turn.answer}</pre>
        </figure>
        {turn.queries.length > 0 && (
          <details>
            <summary>Queries run ({turn.queries.length}){turn.evidence.length ? `, cited: ${turn.evidence.join(', ')}` : ''}</summary>
            {turn.queries.map((q) => (
              <figure key={q.id} className="untrusted">
                <figcaption>{q.id} {q.name} · {q.error ? `failed: ${q.error}` : `${q.rows} rows`}{turn.evidence.includes(q.id) ? ' · cited' : ''}</figcaption>
                <pre>{q.text}</pre>
              </figure>
            ))}
          </details>
        )}
        {turn.follow_up.length > 0 && (
          <div className="followups">
            {turn.follow_up.map((f) => <button key={f} type="button" className="chip" onClick={() => onFollowUp(f)}>{f}</button>)}
          </div>
        )}
      </div>
    </article>
  );
}
