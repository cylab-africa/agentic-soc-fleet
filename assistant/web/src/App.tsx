import { useEffect, useState } from 'react';
import { get, post, type Me } from './api';
import Login from './pages/Login';
import FleetPage from './pages/Fleet';
import CasesPage from './pages/Cases';
import SiemPage from './pages/Siem';
import ReportsPage from './pages/Reports';
import MemoryPage from './pages/Memory';
import RunPage from './pages/Run';
import ChatPage from './pages/Chat';
import SettingsPage from './pages/Settings';
import DirectivePage from './pages/Directive';
import RemediatePage from './pages/Remediate';
import { SignInStep } from './pages/TwoFactor';
import type { ChatFocus } from './api';

// Hash routes: #/siem/<investigations|triage>[/<id>] (default), #/cases[/<id>], #/reports[/<task>],
// #/fleet, #/memory[/<day>], #/run[/<id>], #/chat[/<case|investigations|correlations>/<id>]
function useRoute() {
  const read = () => (window.location.hash.replace(/^#\/?/, '') || 'siem').split('/').map(decodeURIComponent);
  const [route, setRoute] = useState<string[]>(read);
  useEffect(() => {
    const on = () => setRoute(read());
    window.addEventListener('hashchange', on);
    return () => window.removeEventListener('hashchange', on);
  }, []);
  return route;
}

const NAV: [string, string][] = [
  ['cases', 'AI Cases'], ['siem', 'Investigations'], ['chat', 'Chat'], ['reports', 'Node Reports'], ['fleet', 'AI Fleet'],
  ['memory', 'Memory'], ['run', 'Run Analysis'], ['settings', 'Settings'],
];

function chatFocus(rest: string[]): ChatFocus | null {
  const [kind, id] = rest;
  return (kind === 'case' || kind === 'investigations' || kind === 'correlations') && id ? { kind, id } : null;
}

export default function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [checked, setChecked] = useState(false);
  const route = useRoute();

  useEffect(() => {
    get<Me>('/api/me').then(setMe).catch(() => setMe(null)).finally(() => setChecked(true));
    const out = () => setMe(null);
    window.addEventListener('soc:signed-out', out);
    return () => window.removeEventListener('soc:signed-out', out);
  }, []);

  if (!checked) return <main className="center"><p className="muted">Loading…</p></main>;
  // A new sign-in always starts on the Investigations tab
  if (!me) return <Login onSignedIn={(m) => { window.location.hash = '#/siem/investigations'; setMe(m); }} />;
  // Password accepted; the two-factor step is still owed
  if (me.mfa !== 'ok') return <SignInStep me={me} onDone={setMe}
                                          onCancel={async () => { try { await post('/api/logout'); } finally { setMe(null); } }} />;

  const signOut = async () => { try { await post('/api/logout'); } finally { setMe(null); } };
  const [page, ...rest] = route;
  // The directive and remediation pages belong to AI Fleet, or to AI Cases when sent from a case
  const navPage = page === 'directive' || page === 'remediate' ? (rest[1] && !rest[1].startsWith('undo:') ? 'cases' : 'fleet') : page;

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand">SIEM AI Assistant
          {me.version && <div className="version" title="Installed version">{me.version}</div>}</div>
        <nav aria-label="Main">
          {NAV.map(([id, label]) => (
            <a key={id} href={`#/${id}`} className={navPage === id ? 'active' : ''}
               aria-current={navPage === id ? 'page' : undefined}>{label}</a>
          ))}
        </nav>
        <div className="user">
          <span title={`Session ends by ${me.expires}`}>{me.full_name || me.username}</span>
          <button type="button" className="link" onClick={signOut}>Sign out</button>
        </div>
      </header>
      <main className="content">
        {page === 'fleet' && <FleetPage />}
        {page === 'cases' && <CasesPage caseId={rest[0]} />}
        {page === 'siem' && <SiemPage kind={rest[0] === 'triage' || rest[0] === 'correlations' ? 'triage' : 'investigations'} docId={rest[1]} />}
        {page === 'reports' && <ReportsPage taskId={rest[0]} />}
        {page === 'memory' && <MemoryPage day={rest[0]} />}
        {page === 'run' && <RunPage runId={rest[0]} />}
        {page === 'chat' && <ChatPage focus={chatFocus(rest)} />}
        {page === 'settings' && <SettingsPage />}
        {page === 'directive' && rest[0] && <DirectivePage node={rest[0]} caseId={rest[1]} />}
        {page === 'remediate' && rest[0] && <RemediatePage node={rest[0]}
                                                            caseId={rest.slice(1).find((x) => x && !x.startsWith('undo:'))}
                                                            undo={rest.find((x) => x.startsWith('undo:'))?.slice(5)} />}
        {!NAV.some(([id]) => id === page) && page !== 'directive' && page !== 'remediate' && <p>Unknown page. <a href="#/siem/investigations">Go to Investigations.</a></p>}
      </main>
    </div>
  );
}
