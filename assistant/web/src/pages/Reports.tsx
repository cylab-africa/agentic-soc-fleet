import { useEffect, useState } from 'react';
import { ApiError, post, type OpenedCase, type Report, type ReportCaseDraft, type ReportSummary } from '../api';
import { Badge, ErrorBox, KibanaButton, Loading, Pager, Section, Time, Untrusted, useApi, usePageState } from '../ui';

export default function ReportsPage({ taskId }: { taskId?: string }) {
  return taskId ? <ReportView id={taskId} /> : <ReportList />;
}

function ReportList() {
  const [total, setTotal] = useState<number>();
  const { page, setPage, perPage, setPerPage } = usePageState(total);
  const { data, error, loading } = useApi<{ reports: ReportSummary[]; total: number }>(`/api/reports?size=${perPage}&from=${(page - 1) * perPage}`);
  useEffect(() => { if (data) setTotal(data.total); }, [data]);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading what="reports" />;
  return (
    <Section title="Node Reports">
      {data.reports.length === 0 ? <p className="muted">No reports in the spool.</p> : (
        <table>
          <thead><tr><th>Received</th><th>Node</th><th>Status</th><th>Task</th><th>Finding</th></tr></thead>
          <tbody>
            {data.reports.map((r) => (
              <tr key={r.task_id}>
                <td><Time value={r.received} /></td><td>{r.node_id}</td><td><Badge value={r.status} kind="status" /></td>
                <td className="mono small"><a href={`#/reports/${encodeURIComponent(r.task_id)}`}>{r.task_id}</a>
                  {r.case_id && <div><a href={`#/cases/${encodeURIComponent(r.case_id)}`}>case</a></div>}</td>
                <td className="small">{r.preview}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <Pager page={page} perPage={perPage} total={data.total} busy={loading} onPage={setPage} onPerPage={setPerPage} />
    </Section>
  );
}

function ReportView({ id }: { id: string }) {
  const { data, error, loading, reload } = useApi<Report>(`/api/reports/${encodeURIComponent(id)}`);
  if (error) return <><a href="#/reports">← Reports</a><ErrorBox error={error} /></>;
  if (!data) return <Loading what="report" />;
  return (
    <>
      <a href="#/reports">← Reports</a>
      <Section title={`Report ${data.task_id}`} actions={<div className="actions"><button type="button" className="link" onClick={reload} disabled={loading}>Refresh</button>{data.case && <KibanaButton href={data.case.case_url} label="Open case in Kibana" />}{data.opened_case && <KibanaButton href={data.opened_case.case_url} label="Open case in Kibana" />}</div>}>
        <dl className="facts">
          <dt>Node</dt><dd>{data.node_id}</dd>
          <dt>Status</dt><dd><Badge value={data.status} kind="status" /></dd>
          <dt>Received</dt><dd><Time value={data.received} /></dd>
          {data.case && <><dt>Case</dt><dd><a href={`#/cases/${encodeURIComponent(data.case.case_id)}`}>open case</a>
            {' '}(<Badge value={data.case.severity} kind="severity" /> {data.case.rules.join(', ')})</dd></>}
          {data.opened_case && <><dt>Case</dt><dd><a href={`#/cases/${encodeURIComponent(data.opened_case.case_id)}`}>open case</a>
            {' '}(<Badge value={data.opened_case.severity} kind="severity" />, opened by {data.opened_case.opened_by}{' '}
            <Time value={data.opened_case.opened_at} />)</dd></>}
        </dl>
        {!data.case && !data.opened_case && <OpenCase report={data} onDone={reload} />}
      </Section>
      <Section title="Finding"><Untrusted text={data.findings} label="Node finding (quotes host data), shown as plain text" /></Section>
    </>
  );
}

const SEVERITIES = ['low', 'medium', 'high', 'critical'];

// Escalate a node report to a Kibana case: preview the exact case, then open it
// with the analyst's own Elastic key, so Kibana records the analyst as its
// author. Tagged like the investigator's cases, plus source:node-report.
function OpenCase({ report, onDone }: { report: Report; onDone: () => void }) {
  const [draft, setDraft] = useState<ReportCaseDraft | null>(null);
  const [severity, setSeverity] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<ApiError | null>(null);
  const path = `/api/reports/${encodeURIComponent(report.task_id)}/case`;
  if (!report.can_open_case) {
    return <p className="muted small">Opening a case from a node report requires a role that can close alerts.</p>;
  }
  const preview = async (sev?: string) => {
    setBusy(true); setErr(null);
    try {
      const d = await post<ReportCaseDraft>(`${path}/preview`, sev ? { severity: sev } : {});
      setDraft(d); setSeverity(d.severity);
    } catch (e) { setErr(e instanceof ApiError ? e : new ApiError(0, String(e))); } finally { setBusy(false); }
  };
  const open = async () => {
    setBusy(true); setErr(null);
    try { await post<OpenedCase>(path, { severity }); setDraft(null); onDone(); }
    catch (e) { setErr(e instanceof ApiError ? e : new ApiError(0, String(e))); } finally { setBusy(false); }
  };
  return (
    <div className="report-action">
      <ErrorBox error={err} />
      {!draft ? (
        <button type="button" disabled={busy} onClick={() => preview()}>{busy ? 'Preparing…' : 'Open case…'}</button>
      ) : (
        <div className="confirm">
          <p className="small">This Kibana case will be opened under your name. The node report is its description, and
            it is tagged like the AI investigator's cases. When you close it with a comment, that comment becomes an analyst
            decision for {draft.node}.</p>
          <dl className="facts">
            <dt>Title</dt><dd>{draft.title}</dd>
            <dt>Severity</dt><dd><select value={severity} onChange={(e) => { setSeverity(e.target.value); preview(e.target.value); }}>
              {SEVERITIES.map((v) => <option key={v} value={v}>{v}{v === draft.default_severity ? ' (from the node verdict)' : ''}</option>)}
            </select></dd>
            <dt>Tags</dt><dd className="mono small">{draft.tags.join(', ')}</dd>
          </dl>
          <Untrusted text={draft.description} label="Case description (quotes host data), shown as plain text" />
          <button type="button" disabled={busy} onClick={open}>{busy ? 'Opening…' : 'Open case'}</button>
          <button type="button" className="secondary" onClick={() => setDraft(null)}>Cancel</button>
        </div>
      )}
    </div>
  );
}
