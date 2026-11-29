import { useState, type FormEvent } from 'react';
import { ApiError, post, type Me } from '../api';

export default function Login({ onSignedIn }: { onSignedIn: (me: Me) => void }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true); setError('');
    try {
      const me = await post<Me>('/api/login', { username, password });
      setPassword('');
      onSignedIn(me);
    } catch (err) {
      setPassword('');
      setError(err instanceof ApiError ? err.message : 'Sign-in failed.');
    } finally { setBusy(false); }
  };

  return (
    <main className="center">
      <form className="card login" onSubmit={submit} aria-labelledby="login-title">
        <h1 id="login-title">SIEM AI Assistant</h1>
        <p className="muted">Sign in with your Elastic credentials. Access to SIEM data is governed by your assigned Elastic roles.</p>
        <label>Username
          <input autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required autoFocus />
        </label>
        <label>Password
          <input type="password" autoComplete="current-password" value={password}
                 onChange={(e) => setPassword(e.target.value)} required />
        </label>
        {error && <div className="error" role="alert">{error}</div>}
        <button type="submit" disabled={busy || !username || !password}>{busy ? 'Signing in…' : 'Sign in'}</button>
      </form>
    </main>
  );
}
