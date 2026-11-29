import type { Report, ReportSummary } from '../api';
import { Badge, ErrorBox, KibanaButton, Loading, Section, Time, Untrusted, useApi } from '../ui';

export default function ReportsPage({ taskId }: { taskId?: string }) {
  return taskId ? <ReportView id={taskId} /> : <ReportList />;
}

function ReportList() {
  const { data, error } = useApi<{ reports: ReportSummary[] }>('/api/reports');
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading what="reports" />;
  return (
    <Section title="Node reports">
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
      <Section title={`Report ${data.task_id}`} actions={<div className="actions"><button type="button" className="link" onClick={reload} disabled={loading}>Refresh</button>{data.case && <KibanaButton href={data.case.case_url} label="Open case in Kibana" />}</div>}>
        <dl className="facts">
          <dt>Node</dt><dd>{data.node_id}</dd>
          <dt>Status</dt><dd><Badge value={data.status} kind="status" /></dd>
          <dt>Received</dt><dd><Time value={data.received} /></dd>
          {data.case && <><dt>Case</dt><dd><a href={`#/cases/${encodeURIComponent(data.case.case_id)}`}>open case</a>
            {' '}(<Badge value={data.case.severity} kind="severity" /> {data.case.rules.join(', ')})</dd></>}
        </dl>
      </Section>
      <Section title="Finding"><Untrusted text={data.findings} label="Node finding (quotes host data), shown as plain text" /></Section>
    </>
  );
}
