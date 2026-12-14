import { useEffect, useState, type FormEvent } from 'react';
import { ApiError, post, type Me, type MfaAdmin } from '../api';
import { ErrorBox, Loading, Section, Time, useApi } from '../ui';

// Two-factor sign-in (TOTP, as authenticator apps make it). While it is on
// (the default), every sign-in asks for a code after the password; an analyst
// without an app sets one up at that point. Administrators turn it on or off
// and reset a lost app in the Settings tab.

const asError = (e: unknown) => (e instanceof ApiError ? e : new ApiError(0, String(e)));
const codeOk = (c: string) => /^\d{6}$/.test(c.replace(/\s/g, ''));

function CodeInput({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <input inputMode="numeric" autoComplete="one-time-code" pattern="[0-9 ]*" maxLength={7} className="mono code-input"
           value={value} onChange={(e) => onChange(e.target.value)} autoFocus placeholder="123456" />
  );
}

// Setting up an app: the setup key, then one code from the app
function Enroll({ onDone }: { onDone: (me: Me) => void }) {
  const [secret, setSecret] = useState<{ secret: string; uri: string; minutes: number; qr_svg?: string | null } | null>(null);
  const [manual, setManual] = useState(false);
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<ApiError | null>(null);
  useEffect(() => {
    post<{ secret: string; uri: string; minutes: number; qr_svg?: string | null }>('/api/mfa/enroll/start')
      .then((s) => { setSecret(s); if (!s.qr_svg) setManual(true); }).catch((x) => setErr(asError(x)));
  }, []);
  const finish = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setErr(null);
    try { onDone(await post<Me>('/api/mfa/enroll/finish', { code })); }
    catch (x) { setErr(asError(x)); setCode(''); } finally { setBusy(false); }
  };
  if (!secret) return err ? <ErrorBox error={err} /> : <Loading what="your setup key" />;
  return (
    <form onSubmit={finish}>
      {!manual && secret.qr_svg ? (
        <>
          <p className="small">This assistant needs a second sign-in step. Scan this code with an authenticator app (such as
            Microsoft or Google Authenticator, or your password manager). Finish within {secret.minutes} minutes.</p>
          <p className="qr"><img src={`data:image/svg+xml;base64,${btoa(secret.qr_svg)}`} width={200} height={200}
                                 alt="QR code for setting up an authenticator app" /></p>
          <p className="small"><button type="button" className="link" onClick={() => setManual(true)}>Can't scan it? Enter a setup key instead</button></p>
        </>
      ) : (
        <>
          <p className="small">This assistant needs a second sign-in step. In an authenticator app (such as Microsoft or Google
            Authenticator, or your password manager), add an account with this setup key: time-based, 6 digits, 30 seconds.
            Finish within {secret.minutes} minutes.</p>
          <p className="mono secret-key">{secret.secret.match(/.{1,4}/g)?.join(' ')}</p>
          <details className="small"><summary>Setup link (for apps that accept one)</summary><p className="mono wrap">{secret.uri}</p></details>
          {secret.qr_svg && <p className="small"><button type="button" className="link" onClick={() => setManual(false)}>Show the QR code instead</button></p>}
        </>
      )}
      <label>Code shown by the app
        <CodeInput value={code} onChange={setCode} />
      </label>
      <ErrorBox error={err} />
      <button type="submit" disabled={busy || !codeOk(code)}>{busy ? 'Checking…' : 'Finish setup and sign in'}</button>
    </form>
  );
}

// The second sign-in step: a code, or setting up an app
export function SignInStep({ me, onDone, onCancel }: { me: Me; onDone: (me: Me) => void; onCancel: () => void }) {
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<ApiError | null>(null);
  const verify = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setErr(null);
    try { onDone(await post<Me>('/api/mfa/verify', { code })); }
    catch (x) { setErr(asError(x)); setCode(''); } finally { setBusy(false); }
  };
  return (
    <main className="center">
      <div className="card login" aria-labelledby="mfa-title">
        <h1 id="mfa-title">{me.mfa === 'verify' ? 'Two-Factor Sign-In' : 'Set Up Two-Factor Sign-In'}</h1>
        <p className="muted">Signed in as {me.username}.</p>
        {me.mfa === 'verify' ? (
          <form onSubmit={verify}>
            <label>Code from your authenticator app
              <CodeInput value={code} onChange={setCode} />
            </label>
            <ErrorBox error={err} />
            <button type="submit" disabled={busy || !codeOk(code)}>{busy ? 'Checking…' : 'Sign in'}</button>
            <p className="small muted">Lost your app? An administrator can reset it; you then set up a new one at your next sign-in.</p>
          </form>
        ) : <Enroll onDone={onDone} />}
        <p className="small"><button type="button" className="link" onClick={onCancel}>Cancel and sign out</button></p>
      </div>
    </main>
  );
}

// Settings tab: on or off, and analysts' apps (administrators change them)
export function TwoFactorSettings() {
  const view = useApi<MfaAdmin>('/api/mfa/admin');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<ApiError | null>(null);
  if (view.error) return view.error.status === 403 ? (
    <Section title="Two-Factor Sign-In">
      <p className="small muted">Every sign-in asks for a code from your authenticator app unless an administrator turned
        two-factor sign-in off. Only administrators (Elastic superusers) can change it.</p>
    </Section>
  ) : <ErrorBox error={view.error} />;
  if (!view.data) return <Loading what="two-factor sign-in" />;
  const v = view.data;
  const act = async (path: string, body: unknown) => {
    setBusy(true); setErr(null);
    try { await post(path, body); view.reload(); }
    catch (x) { setErr(asError(x)); } finally { setBusy(false); }
  };
  const toggle = () => {
    const off = v.enabled;
    if (window.confirm(off
      ? 'Turn two-factor sign-in off? Sign-in then takes only the Elastic password, for every analyst.'
      : 'Turn two-factor sign-in on? Every analyst enters a code at sign-in; those without an app set one up at their next sign-in.'))
      act('/api/mfa/admin/settings', { enabled: !off });
  };
  const reset = (u: string) => {
    if (window.confirm(`Reset ${u}'s authenticator app? They set up a new one at their next sign-in.`)) act('/api/mfa/admin/reset', { username: u });
  };
  return (
    <Section title="Two-Factor Sign-In" actions={
      <button type="button" className={v.enabled ? 'secondary' : ''} disabled={busy} onClick={toggle}>{v.enabled ? 'Turn off' : 'Turn on'}</button>}>
      <p>{v.enabled
        ? <><strong>On.</strong> Every sign-in asks for a code from the analyst's authenticator app; analysts without one set it up at their next sign-in.</>
        : <><strong className="warn">Off.</strong> Sign-in takes only the Elastic password.</>}
        {v.changed_by && <span className="small muted"> Last changed by {v.changed_by}, <Time value={v.changed_at} />.</span>}</p>
      <ErrorBox error={err} />
      <table className="small">
        <thead><tr><th>Analyst</th><th>App set up</th><th>Last code used</th><th></th></tr></thead>
        <tbody>
          {v.users.length === 0 && <tr><td colSpan={4} className="muted">No analyst has set up an authenticator app yet.</td></tr>}
          {v.users.map((u) => (
            <tr key={u.username}><td>{u.username}</td><td><Time value={u.enrolled_at} /></td><td><Time value={u.last_used} /></td>
              <td><button type="button" className="link" disabled={busy} onClick={() => reset(u.username)}>reset</button></td></tr>
          ))}
        </tbody>
      </table>
    </Section>
  );
}
