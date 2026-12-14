import { useMemo, useState } from 'react';
import { ApiError, post, type SettingItem, type SettingsView } from '../api';
import { ErrorBox, Loading, Section, Time, useApi } from '../ui';
import { TwoFactorSettings } from './TwoFactor';
import { RemediationSettingsSection } from './Remediate';

// The SIEM AI investigator's .env, grouped by category, with the defaults of
// unset settings. Elastic superusers can change settings; everyone else reads
// them. API keys are never shown, only whether they are set. Changes are
// applied by the settings service under the investigator's account, which
// validates them and keeps a backup of the file.

type Pending = Record<string, string | null>;   // null: remove from .env (back to the default)

function shown(s: SettingItem): { text: string; muted: boolean } {
  if (s.type === 'secret') return { text: s.is_set ? 'set (hidden)' : 'not set', muted: !s.is_set };
  if (s.source === 'env') return { text: s.value === '' ? '(empty)' : (s.value ?? ''), muted: false };
  const d = s.default_note || (s.default === null ? 'not set' : s.default === '' ? '(empty)' : s.default);
  return { text: `default: ${d}`, muted: true };
}

export default function SettingsPage() {
  const { data, error, loading, reload } = useApi<SettingsView>('/api/settings');
  const [pending, setPending] = useState<Pending>({});
  const [filter, setFilter] = useState('');
  const [onlySet, setOnlySet] = useState(false);
  const [review, setReview] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<ApiError | null>(null);
  const [saved, setSaved] = useState<{ changed: string[]; backup: string } | null>(null);

  const byCat = useMemo(() => {
    const f = filter.trim().toLowerCase();
    const m: Record<string, SettingItem[]> = {};
    for (const s of data?.settings ?? []) {
      if (onlySet && s.source !== 'env') continue;
      if (f && !s.key.toLowerCase().includes(f) && !s.description.toLowerCase().includes(f)) continue;
      (m[s.category] ||= []).push(s);
    }
    return m;
  }, [data, filter, onlySet]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading what="settings" />;

  const edit = data.can_edit;
  const count = Object.keys(pending).length;
  const setValue = (key: string, v: string | null) => {
    setSaved(null);
    setPending((p) => ({ ...p, [key]: v }));
  };
  const undo = (key: string) => setPending((p) => { const n = { ...p }; delete n[key]; return n; });

  const save = async () => {
    setSaving(true); setSaveError(null);
    try {
      const r = await post<{ changed: string[]; backup: string }>('/api/settings', { changes: pending });
      setSaved(r); setPending({}); setReview(false); reload();
    } catch (e) {
      setSaveError(e instanceof ApiError ? e : new ApiError(0, String(e)));
    } finally { setSaving(false); }
  };

  return (
    <>
      <TwoFactorSettings />
      <RemediationSettingsSection />
      <Section title="Investigator Settings" actions={<a className="button-link" href="#/run">Test the configuration</a>}>
        <p className="muted small">
          The SIEM AI investigator's settings{data.env_file ? <> in <span className="mono">{data.env_file}</span></> : null},
          grouped by category. Unset settings show their defaults. Changes take effect on the next run (a scheduled one, or
          Run Analysis). Chat follows the model settings from its next question.
          {data.snapshot_at && <> Read <Time value={data.snapshot_at} />{data.modified && <>, file last changed <Time value={data.modified} /></>}.</>}
        </p>
        {!data.enabled && <div className="error" role="alert">{data.reason}</div>}
        {data.error && <div className="error" role="alert">The settings service reported: {data.error}</div>}
        {data.enabled && data.stale && <p className="warn">The settings service did not answer in time; the values shown may be out of date.</p>}
        <p className={edit ? 'ok small' : 'muted small'}>
          {edit ? 'You can change settings (Elastic superuser). API keys are never shown; you can replace or remove them.'
            : `Read-only. Changing settings requires ${data.admin_requirement}.`}
        </p>
        {saved && (
          <div className="notice" role="status">
            Saved {saved.changed.join(', ')}. Backup: <span className="mono">{saved.backup}</span>.
            {' '}<a className="button-link" href="#/run">Test the configuration</a>
          </div>
        )}
        <div className="toolbar">
          <input type="search" placeholder="Filter by name or description" value={filter}
                 onChange={(e) => setFilter(e.target.value)} aria-label="Filter settings" />
          <label className="check"><input type="checkbox" checked={onlySet} onChange={(e) => setOnlySet(e.target.checked)} /> Only settings in .env</label>
        </div>
      </Section>

      {data.categories.map((c) => byCat[c.id]?.length ? (
        <Section key={c.id} title={c.title}>
          <table className="settings">
            <thead><tr><th>Setting</th><th>Value</th><th>Description</th></tr></thead>
            <tbody>
              {byCat[c.id].map((s) => (
                <Row key={s.key} s={s} edit={edit && !s.managed} pending={pending}
                     onChange={setValue} onUndo={undo} />
              ))}
            </tbody>
          </table>
        </Section>
      ) : null)}

      {data.other.length > 0 && !onlySet && !filter && (
        <Section title="Other Entries in .env">
          <p className="muted small">Lines that are not current settings, such as older or misspelled names. Shown read-only; remove them from .env.</p>
          <table className="settings"><tbody>
            {data.other.map((o) => (
              <tr key={o.key}><td className="mono">{o.key}</td>
                <td>{o.is_set === null ? o.value : (o.is_set ? 'set (hidden)' : 'not set')}</td></tr>
            ))}
          </tbody></table>
        </Section>
      )}

      {edit && count > 0 && (
        <div className="savebar card">
          {!review ? (
            <>
              <span>{count} unsaved change{count > 1 ? 's' : ''}: <span className="mono">{Object.keys(pending).join(', ')}</span></span>
              <span className="actions">
                <button type="button" className="secondary" onClick={() => setPending({})}>Discard</button>
                <button type="button" onClick={() => setReview(true)}>Review and save</button>
              </span>
            </>
          ) : (
            <div className="review">
              <strong>Save these changes to the investigator's .env?</strong>
              <ul>
                {Object.entries(pending).map(([k, v]) => {
                  const s = data.settings.find((x) => x.key === k);
                  const secret = s?.type === 'secret';
                  return <li key={k} className="mono small">{k}: {v === null ? 'remove (use the default)'
                    : secret ? 'new value (hidden)' : `${s?.source === 'env' ? s.value : 'default'} → ${v}`}</li>;
                })}
              </ul>
              <p className="muted small">The current file is backed up first. The next run uses the new values.</p>
              <ErrorBox error={saveError} />
              <span className="actions">
                <button type="button" className="secondary" onClick={() => setReview(false)}>Back</button>
                <button type="button" disabled={saving} onClick={save}>{saving ? 'Saving…' : 'Save'}</button>
              </span>
            </div>
          )}
        </div>
      )}
      {loading && <Loading what="settings" />}
    </>
  );
}

function Row({ s, edit, pending, onChange, onUndo }: {
  s: SettingItem; edit: boolean; pending: Pending;
  onChange: (k: string, v: string | null) => void; onUndo: (k: string) => void;
}) {
  const has = Object.prototype.hasOwnProperty.call(pending, s.key);
  const cur = shown(s);
  const draft = has ? pending[s.key] : undefined;
  return (
    <tr className={has ? 'changed' : ''}>
      <td>
        <div className="mono">{s.key}</div>
        {s.managed && <span className="badge">set by install.sh</span>}
        {s.set_as && <div className="muted small">set as <span className="mono">{s.set_as}</span></div>}
      </td>
      <td className="value">
        {!edit ? <span className={cur.muted ? 'muted' : 'mono wrap'}>{cur.text}</span> : (
          <>
            <Editor s={s} draft={draft} onChange={(v) => onChange(s.key, v)} />
            <div className="small">
              {has ? (
                <>{draft === null ? <span className="warn">will be removed (default used)</span>
                  : <span className="warn">changed</span>} · <button type="button" className="link" onClick={() => onUndo(s.key)}>undo</button></>
              ) : (
                <>
                  <span className={cur.muted ? 'muted' : ''}>{s.type === 'secret' ? cur.text : s.source === 'env' ? 'in .env' : cur.text}</span>
                  {(s.source === 'env' || s.is_set) && !s.required &&
                    <> · <button type="button" className="link" onClick={() => onChange(s.key, null)}>
                      {s.type === 'secret' ? 'remove' : 'use default'}</button></>}
                </>
              )}
            </div>
          </>
        )}
      </td>
      <td>{s.description}{s.min !== null && s.min !== undefined && s.type === 'int' ? ` Minimum ${s.min}.` : ''}</td>
    </tr>
  );
}

function Editor({ s, draft, onChange }: { s: SettingItem; draft: string | null | undefined; onChange: (v: string) => void }) {
  const base = s.source === 'env' ? (s.value ?? '') : '';
  const val = draft === undefined || draft === null ? base : draft;
  const placeholder = s.default_note || s.default || '';
  const label = `Value of ${s.key}`;
  if (s.type === 'bool') {
    return (
      <select aria-label={label} value={val} onChange={(e) => onChange(e.target.value)}>
        {!val && <option value="">default ({s.default_note || s.default || 'unset'})</option>}
        <option value="true">true</option><option value="false">false</option>
      </select>
    );
  }
  if (s.type === 'choice') {
    return (
      <select aria-label={label} value={val} onChange={(e) => onChange(e.target.value)}>
        {!val && <option value="">default ({s.default ?? 'unset'})</option>}
        {(s.choices ?? []).map((c) => <option key={c} value={c}>{c}</option>)}
      </select>
    );
  }
  if (s.type === 'secret') {
    return <input type="password" aria-label={label} autoComplete="new-password"
                  placeholder={s.is_set ? 'Type a new value to replace it' : 'Not set: type a value'}
                  value={draft ?? ''} onChange={(e) => onChange(e.target.value)} />;
  }
  return <input type={s.type === 'int' ? 'number' : 'text'} aria-label={label} min={s.min ?? undefined}
                className="mono" placeholder={placeholder} value={val} spellCheck={false}
                onChange={(e) => onChange(e.target.value)} />;
}
