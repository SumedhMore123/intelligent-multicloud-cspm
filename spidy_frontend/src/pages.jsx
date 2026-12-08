import React, { useEffect, useState } from 'react';
import { useParams } from 'react-router-dom';
import { Badge, Button, Card, EmptyState, ErrorState, Skeleton } from './components/ui';
import { del, get, post } from './services/api';
import { useAuth } from './services/auth';

function useLoad(loader, dependencies = []) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);

  const reload = async () => {
    setLoading(true);
    setError(null);
    try {
      const result = await loader();
      setData(result);
    } catch (err) {
      setError(err?.message || 'Request failed');
      setData(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    reload();
    // The caller supplies the values that should trigger a reload.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, dependencies);

  return { data, error, loading, reload };
}

function PageHeader({ description, onRefresh }) {
  return (
    <div className="page-header">
      <p className="description">{description}</p>
      {onRefresh && (
        <Button variant="secondary" onClick={onRefresh}>
          Refresh
        </Button>
      )}
    </div>
  );
}

function Table({ columns, rows, empty = 'No persisted records found.' }) {
  if (!rows?.length) return <EmptyState title={empty} />;

  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            {columns.map((column) => (
              <th key={column[0]}>{column[1]}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={row.id || index}>
              {columns.map((column) => (
                <td key={column[0]}>{column[2](row)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function getItems(data) {
  if (Array.isArray(data)) return data;
  if (Array.isArray(data?.items)) return data.items;
  return [];
}

function openRemediationPreview(finding) {
  const findingId = finding?.database_finding_id || finding?.id || finding?.finding_id;
  if (!findingId) {
    window.alert('No finding ID is available for this finding.');
    return;
  }
  window.location.href = `/remediation/${encodeURIComponent(findingId)}`;
}

export function Dashboard() {
  const overview = useLoad(() => get('/dashboard/overview'));
  const trend = useLoad(() => get('/dashboard/findings-trend'));
  const providers = useLoad(() => get('/dashboard/provider-summary'));
  const scans = useLoad(() => get('/dashboard/recent-scans'));
  const incidents = useLoad(() => get('/dashboard/recent-incidents'));
  const approvals = useLoad(() => get('/dashboard/pending-approvals'));

  const loading =
    overview.loading ||
    trend.loading ||
    providers.loading ||
    scans.loading ||
    incidents.loading ||
    approvals.loading;

  const refresh = () => {
    overview.reload();
    trend.reload();
    providers.reload();
    scans.reload();
    incidents.reload();
    approvals.reload();
  };

  const providerItems = getItems(providers.data);
  const scanItems = getItems(scans.data);
  const incidentItems = getItems(incidents.data);
  const approvalItems = getItems(approvals.data);

  return (
    <div className="page">
      <PageHeader
        description="A real-data workspace for cloud security monitoring and incident response."
        onRefresh={refresh}
      />

      {overview.error ? (
        <ErrorState message={overview.error} />
      ) : (
        <div className="stats">
          {[
            ['Findings', overview.data?.findings_total],
            ['Open incidents', overview.data?.open_incidents],
            ['Providers', providerItems.length],
            ['Pending approvals', approvalItems.length],
          ].map(([label, value]) => (
            <Card key={label}>
              {loading ? (
                <Skeleton />
              ) : (
                <>
                  <span>{label}</span>
                  <strong>{value ?? 0}</strong>
                </>
              )}
            </Card>
          ))}
        </div>
      )}

      <div className="grid">
        <Card>
          <h2>Findings by severity</h2>
          {loading ? (
            <Skeleton />
          ) : overview.data && Object.keys(overview.data.severity_distribution || {}).length ? (
            <div className="badges">
              {Object.entries(overview.data.severity_distribution).map(([key, value]) => (
                <span key={key}>
                  <Badge value={key} /> {value}
                </span>
              ))}
            </div>
          ) : (
            <EmptyState title="No findings" />
          )}
        </Card>

        <Card>
          <h2>Findings trend</h2>
          {trend.loading ? (
            <Skeleton />
          ) : trend.error ? (
            <ErrorState message={trend.error} />
          ) : getItems(trend.data).length ? (
            <div className="badges">
              {getItems(trend.data).map((item) => (
                <span key={item.date}>
                  <strong>{item.date}</strong> {item.count}
                </span>
              ))}
            </div>
          ) : (
            <EmptyState title="No trend data" />
          )}
        </Card>

        <Card>
          <h2>Provider summary</h2>
          {providers.loading ? (
            <Skeleton />
          ) : providers.error ? (
            <ErrorState message={providers.error} />
          ) : providerItems.length ? (
            <div className="badges">
              {providerItems.map((item) => (
                <span key={item.provider}>
                  <Badge value={item.provider} /> accounts: {item.accounts}, findings: {item.findings}
                </span>
              ))}
            </div>
          ) : (
            <EmptyState title="No cloud providers" />
          )}
        </Card>
      </div>

      <div className="grid three-row">
        <Card>
          <h2>Recent scans</h2>
          {scans.loading ? (
            <Skeleton />
          ) : scans.error ? (
            <ErrorState message={scans.error} />
          ) : scanItems.length ? (
            scanItems.map((item) => (
              <div className="list-row" key={item.id}>
                <Badge value={item.status} />
                <span>{item.scanner_type}</span>
              </div>
            ))
          ) : (
            <EmptyState title="No scans" />
          )}
        </Card>

        <Card>
          <h2>Recent incidents</h2>
          {incidents.loading ? (
            <Skeleton />
          ) : incidents.error ? (
            <ErrorState message={incidents.error} />
          ) : incidentItems.length ? (
            incidentItems.map((item) => (
              <div className="list-row" key={item.id}>
                <Badge value={item.status} />
                <span>{item.title}</span>
              </div>
            ))
          ) : (
            <EmptyState title="No incidents" />
          )}
        </Card>

        <Card>
          <h2>Pending approvals</h2>
          {approvals.loading ? (
            <Skeleton />
          ) : approvals.error ? (
            <ErrorState message={approvals.error} />
          ) : approvalItems.length ? (
            approvalItems.map((item) => (
              <div className="list-row" key={item.id}>
                <Badge value={item.status} />
                <span>{item.id}</span>
              </div>
            ))
          ) : (
            <EmptyState title="No pending approvals" />
          )}
        </Card>
      </div>
    </div>
  );
}

export function AccountsPage() {
  const [filters, setFilters] = useState({ provider: '', search: '' });
  const load = useLoad(() => get('/cloud-accounts'), [filters.provider]);
  const { user } = useAuth();
  const canManage = user?.roles?.some((role) => ['Admin', 'Security Analyst'].includes(role));
  const [form, setForm] = useState({
    provider: 'AWS',
    external_account_id: '',
    display_name: '',
    environment: '',
  });
  const [message, setMessage] = useState(null);

  const rows = getItems(load.data).filter((account) => {
    const providerMatches =
      !filters.provider || account.metadata_json?.provider === filters.provider || account.provider === filters.provider;
    const searchText = `${account.display_name || ''} ${account.external_account_id || ''}`.toLowerCase();
    const searchMatches = !filters.search || searchText.includes(filters.search.toLowerCase());
    return providerMatches && searchMatches;
  });

  async function addAccount(event) {
    event.preventDefault();
    setMessage(null);
    try {
      await post('/cloud-accounts', { ...form, metadata: {} });
      setMessage('Cloud account metadata created.');
      load.reload();
    } catch (err) {
      setMessage(err?.message || 'Unable to create cloud account metadata.');
    }
  }

  async function disconnect(account) {
    if (!window.confirm(`Disconnect ${account.display_name}? This removes the credential reference metadata.`)) return;
    try {
      await del(`/cloud-accounts/${account.id}`);
      setMessage('Cloud account disconnected.');
      load.reload();
    } catch (err) {
      setMessage(err?.message || 'Unable to disconnect account.');
    }
  }

  return (
    <div className="page">
      <PageHeader
        description="Cloud account metadata and validation status. Secrets are never displayed."
        onRefresh={load.reload}
      />
      {message && <div className="notice" role="status">{message}</div>}

      {load.loading ? (
        <Card><Skeleton /></Card>
      ) : load.error ? (
        <ErrorState message={load.error} />
      ) : (
        <Card>
          <div className="toolbar">
            <input
              aria-label="Search accounts"
              placeholder="Search accounts"
              value={filters.search}
              onChange={(event) => setFilters({ ...filters, search: event.target.value })}
            />
            <select
              aria-label="Provider filter"
              value={filters.provider}
              onChange={(event) => setFilters({ ...filters, provider: event.target.value })}
            >
              <option value="">All providers</option>
              <option value="AWS">AWS</option>
              <option value="AZURE">AZURE</option>
              <option value="GCP">GCP</option>
            </select>
          </div>
          <Table
            columns={[
              ['name', 'Account', (row) => row.display_name || row.external_account_id || 'Unnamed'],
              ['provider', 'Provider', (row) => row.metadata_json?.provider || row.provider || row.provider_id || 'Unknown'],
              ['status', 'Validation', (row) => <Badge value={row.metadata_json?.connection_status || 'UNVERIFIED'} />],
              ['actions', 'Actions', (row) => canManage && <Button variant="danger" onClick={() => disconnect(row)}>Disconnect</Button>],
            ]}
            rows={rows}
          />
        </Card>
      )}

      {canManage && (
        <Card className="form-card">
          <h2>Add account metadata</h2>
          <form onSubmit={addAccount}>
            <div className="form-grid">
              <label>
                Provider
                <select value={form.provider} onChange={(event) => setForm({ ...form, provider: event.target.value })}>
                  <option value="AWS">AWS</option>
                  <option value="AZURE">AZURE</option>
                  <option value="GCP">GCP</option>
                </select>
              </label>
              <label>
                External account ID
                <input required value={form.external_account_id} onChange={(event) => setForm({ ...form, external_account_id: event.target.value })} />
              </label>
              <label>
                Display name
                <input required value={form.display_name} onChange={(event) => setForm({ ...form, display_name: event.target.value })} />
              </label>
              <label>
                Environment
                <input value={form.environment} onChange={(event) => setForm({ ...form, environment: event.target.value })} />
              </label>
            </div>
            <Button type="submit">Create metadata</Button>
          </form>
        </Card>
      )}
    </div>
  );
}

export function FindingsPage() {
  const [filters, setFilters] = useState({ severity: '', status: '', offset: 0 });
  const load = useLoad(
    () => get('/findings', {
      severity: filters.severity,
      status: filters.status,
      offset: filters.offset,
      limit: 50,
    }),
    [filters.severity, filters.status, filters.offset]
  );

  const rows = getItems(load.data);
  const columns = [
    ['finding', 'Finding', (row) => row.rule_id || row.title || row.id || 'Unknown'],
    ['severity', 'Severity', (row) => <Badge value={row.severity || 'UNKNOWN'} />],
    ['category', 'Category', (row) => row.predicted_category || row.category || 'Uncategorized'],
    ['status', 'Status', (row) => <Badge value={row.status || 'UNKNOWN'} />],
    ['resource', 'Resource', (row) => row.resource_name || row.resource_id || 'Unknown'],
    [
      'ai-remediation',
      'AI Remediation',
      (row) => (
        <Button variant="secondary" onClick={() => openRemediationPreview(row)}>
          View
        </Button>
      ),
    ],
  ];

  return (
    <div className="page">
      <PageHeader
        description="Persisted security findings with intelligent categorization and AI-powered remediation."
        onRefresh={load.reload}
      />
      <Card>
        <div className="toolbar">
          <select
            aria-label="Severity filter"
            value={filters.severity}
            onChange={(event) => setFilters({ ...filters, severity: event.target.value, offset: 0 })}
          >
            <option value="">All severities</option>
            {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((value) => (
              <option key={value} value={value}>{value}</option>
            ))}
          </select>
          <select
            aria-label="Status filter"
            value={filters.status}
            onChange={(event) => setFilters({ ...filters, status: event.target.value, offset: 0 })}
          >
            <option value="">All statuses</option>
            {['OPEN', 'ACKNOWLEDGED', 'RESOLVED', 'SUPPRESSED'].map((value) => (
              <option key={value} value={value}>{value}</option>
            ))}
          </select>
        </div>

        {load.loading ? (
          <Skeleton />
        ) : load.error ? (
          <ErrorState message={load.error} />
        ) : (
          <Table columns={columns} rows={rows} empty="No security findings found." />
        )}

        <div className="pagination">
          <Button
            variant="secondary"
            disabled={filters.offset === 0}
            onClick={() => setFilters({ ...filters, offset: Math.max(0, filters.offset - 50) })}
          >
            Previous
          </Button>
          <span>Offset {filters.offset}</span>
          <Button
            variant="secondary"
            disabled={rows.length < 50}
            onClick={() => setFilters({ ...filters, offset: filters.offset + 50 })}
          >
            Next
          </Button>
        </div>
      </Card>
    </div>
  );
}

export function ResourcesPage() {
  const [filters, setFilters] = useState({ search: '', region: '', resource_type: '', cloud_account_id: '', offset: 0 });
  const load = useLoad(
    () => get('/resources', { ...filters, limit: 50 }),
    [filters.search, filters.region, filters.resource_type, filters.cloud_account_id, filters.offset]
  );
  const rows = getItems(load.data);

  return (
    <div className="page">
      <PageHeader description="Cloud resources returned by the persisted resource inventory." onRefresh={load.reload} />
      <Card>
        <div className="toolbar">
          <input aria-label="Search resources" placeholder="Search resources" value={filters.search} onChange={(event) => setFilters({ ...filters, search: event.target.value, offset: 0 })} />
          <input aria-label="Region filter" placeholder="Region" value={filters.region} onChange={(event) => setFilters({ ...filters, region: event.target.value, offset: 0 })} />
          <input aria-label="Resource type filter" placeholder="Resource type" value={filters.resource_type} onChange={(event) => setFilters({ ...filters, resource_type: event.target.value, offset: 0 })} />
        </div>
        {load.loading ? (
          <Skeleton />
        ) : load.error ? (
          <ErrorState message={load.error} />
        ) : (
          <Table
            columns={[
              ['name', 'Resource', (row) => row.resource_name || row.external_resource_id || 'Unknown'],
              ['type', 'Type', (row) => row.resource_type || 'Unknown'],
              ['region', 'Region', (row) => row.region || 'Unknown'],
              ['service', 'Service', (row) => row.service || 'Unknown'],
            ]}
            rows={rows}
          />
        )}
        <div className="pagination">
          <Button variant="secondary" disabled={filters.offset === 0} onClick={() => setFilters({ ...filters, offset: Math.max(0, filters.offset - 50) })}>Previous</Button>
          <span>Offset {filters.offset}</span>
          <Button variant="secondary" disabled={rows.length < 50} onClick={() => setFilters({ ...filters, offset: filters.offset + 50 })}>Next</Button>
        </div>
      </Card>
    </div>
  );
}

export function ScansPage() {
  const load = useLoad(() => get('/scans'));
  const accounts = useLoad(() => get('/cloud-accounts'));
  const [form, setForm] = useState({ cloud_account_id: '', scanner_type: 'iam' });
  const [message, setMessage] = useState(null);
  const scanRows = getItems(load.data);
  const accountRows = getItems(accounts.data);

  async function queue(event) {
    event.preventDefault();
    setMessage(null);
    try {
      await post('/scans', form);
      setMessage('Scan accepted as QUEUED.');
      load.reload();
    } catch (err) {
      setMessage(err?.message || 'Unable to queue scan.');
    }
  }

  async function cancel(id) {
    if (!window.confirm('Cancel this queued scan?')) return;
    try {
      await post(`/scans/${id}/cancel`);
      setMessage('Scan cancellation recorded.');
      load.reload();
    } catch (err) {
      setMessage(err?.message || 'Unable to cancel scan.');
    }
  }

  return (
    <div className="page">
      <PageHeader description="Scan history and lifecycle. Execution requires a configured worker and provider credentials." onRefresh={load.reload} />
      {message && <div className="notice" role="status">{message}</div>}
      <Card>
        <h2>Queue a scan</h2>
        <form onSubmit={queue}>
          <div className="form-grid">
            <label>
              Cloud account
              <select required value={form.cloud_account_id} onChange={(event) => setForm({ ...form, cloud_account_id: event.target.value })}>
                <option value="">Select account</option>
                {accountRows.map((account) => <option key={account.id} value={account.id}>{account.display_name}</option>)}
              </select>
            </label>
            <label>
              Scanner
              <select value={form.scanner_type} onChange={(event) => setForm({ ...form, scanner_type: event.target.value })}>
                <option value="iam">IAM</option>
                <option value="data">Data</option>
                <option value="network">Network</option>
              </select>
            </label>
          </div>
          <Button type="submit">Queue scan</Button>
        </form>
      </Card>
      <Card>
        <h2>Scan history</h2>
        {load.loading ? (
          <Skeleton />
        ) : load.error ? (
          <ErrorState message={load.error} />
        ) : (
          <Table
            columns={[
              ['type', 'Scanner', (row) => row.scanner_type],
              ['status', 'Status', (row) => <Badge value={row.status} />],
              ['started', 'Started', (row) => row.started_at || row.created_at || 'Unknown'],
              ['actions', 'Actions', (row) => row.status === 'QUEUED' && <Button variant="danger" onClick={() => cancel(row.id)}>Cancel</Button>],
            ]}
            rows={scanRows}
          />
        )}
      </Card>
    </div>
  );
}

export function IncidentsPage() {
  const load = useLoad(() => get('/incidents'));
  const findings = useLoad(() => get('/findings', { limit: 100 }));
  const [form, setForm] = useState({ title: '', priority: 'P2', severity: 'HIGH', finding_ids: '' });
  const [message, setMessage] = useState(null);
  const incidentRows = getItems(load.data);
  const findingRows = getItems(findings.data);

  async function create(event) {
    event.preventDefault();
    setMessage(null);
    try {
      await post('/incidents', {
        title: form.title,
        priority: form.priority,
        severity: form.severity,
        finding_ids: form.finding_ids.split(',').map((value) => value.trim()).filter(Boolean),
      });
      setMessage('Incident created.');
      load.reload();
    } catch (err) {
      setMessage(err?.message || 'Unable to create incident.');
    }
  }

  async function analyze(id) {
    setMessage(null);
    try {
      const result = await post(`/incidents/${id}/analyze`);
      setMessage(result.available ? 'Incident analysis completed; no cloud action was taken.' : 'AIML models are unavailable; no prediction was generated.');
      load.reload();
    } catch (err) {
      setMessage(err?.message || 'Unable to analyze incident.');
    }
  }

  return (
    <div className="page">
      <PageHeader description="Incident coordination, persisted findings, and advisory AIML analysis." onRefresh={load.reload} />
      {message && <div className="notice" role="status">{message}</div>}
      <Card>
        <h2>Create incident</h2>
        <form onSubmit={create}>
          <div className="form-grid">
            <label>Title<input required value={form.title} onChange={(event) => setForm({ ...form, title: event.target.value })} /></label>
            <label>Priority<select value={form.priority} onChange={(event) => setForm({ ...form, priority: event.target.value })}>{['P1', 'P2', 'P3', 'P4'].map((value) => <option key={value}>{value}</option>)}</select></label>
            <label>Severity<select value={form.severity} onChange={(event) => setForm({ ...form, severity: event.target.value })}>{['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((value) => <option key={value}>{value}</option>)}</select></label>
            <label>Linked finding IDs<input required placeholder="Comma-separated IDs" value={form.finding_ids} onChange={(event) => setForm({ ...form, finding_ids: event.target.value })} /></label>
          </div>
          <Button type="submit">Create incident</Button>
        </form>
        {findingRows.length > 0 && <p className="hint">Available finding IDs: {findingRows.slice(0, 5).map((finding) => finding.id).join(', ')}</p>}
      </Card>
      <Card>
        <h2>Incidents</h2>
        {load.loading ? (
          <Skeleton />
        ) : load.error ? (
          <ErrorState message={load.error} />
        ) : (
          <Table
            columns={[
              ['number', 'Number', (row) => row.incident_number || row.id],
              ['title', 'Title', (row) => row.title],
              ['status', 'Status', (row) => <Badge value={row.status} />],
              ['actions', 'Actions', (row) => <Button variant="secondary" onClick={() => analyze(row.id)}>Analyze</Button>],
            ]}
            rows={incidentRows}
          />
        )}
      </Card>
    </div>
  );
}

export function IntelligencePage() {
  const status = useLoad(() => get('/aiml/status'));
  const [finding, setFinding] = useState({
    provider: 'AWS',
    service: 'EC2',
    resource_type: 'Security Group',
    finding_title: '',
    finding_description: '',
    observed_pattern: '',
    evidence: {},
  });
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  async function analyze(event) {
    event.preventDefault();
    setError(null);
    setResult(null);
    try {
      setResult(await post('/aiml/analyze', finding));
    } catch (err) {
      setError(err?.message || 'Advisory analysis failed.');
    }
  }

  return (
    <div className="page">
      <PageHeader description="Verified AIML model availability and advisory predictions. No prediction is fabricated." onRefresh={status.reload} />
      {status.loading ? (
        <Card><Skeleton /></Card>
      ) : status.error ? (
        <ErrorState message={status.error} />
      ) : (
        <div className="stats">
          <Card><span>AIML runtime</span><strong>{status.data?.available ? 'Available' : 'Unavailable'}</strong></Card>
          <Card><span>RAG</span><strong>{status.data?.rag_available ? 'Available' : 'Unavailable'}</strong></Card>
          <Card><span>LLM / Gemini</span><strong>{status.data?.llm?.includes('degraded') ? 'Awaiting config' : 'Unavailable'}</strong></Card>
          <Card><span>Scikit runtime</span><strong>{status.data?.sklearn_runtime || 'Unknown'}</strong></Card>
        </div>
      )}
      {status.data?.error && <ErrorState message={status.data.error} />}
      <Card>
        <h2>Advisory analysis</h2>
        <form onSubmit={analyze}>
          <div className="form-grid">
            <label>Provider<select value={finding.provider} onChange={(event) => setFinding({ ...finding, provider: event.target.value })}><option>AWS</option><option>AZURE</option><option>GCP</option></select></label>
            <label>Service<input value={finding.service} onChange={(event) => setFinding({ ...finding, service: event.target.value })} /></label>
            <label>Resource type<input value={finding.resource_type} onChange={(event) => setFinding({ ...finding, resource_type: event.target.value })} /></label>
            <label>Finding title<input value={finding.finding_title} onChange={(event) => setFinding({ ...finding, finding_title: event.target.value })} /></label>
          </div>
          <label>Finding description<textarea value={finding.finding_description} onChange={(event) => setFinding({ ...finding, finding_description: event.target.value })} /></label>
          <label>Observed pattern<input value={finding.observed_pattern} onChange={(event) => setFinding({ ...finding, observed_pattern: event.target.value })} /></label>
          <Button type="submit">Run advisory analysis</Button>
        </form>
        {error && <ErrorState message={error} />}
        {result && <pre className="json-output">{JSON.stringify(result, null, 2)}</pre>}
      </Card>
    </div>
  );
}

export function RemediationPage() {
  const load = useLoad(() => get('/remediations'));
  const findings = useLoad(() => get('/findings', { limit: 100 }));
  const [form, setForm] = useState({ finding_id: '', recommendation_text: '', plan: '' });
  const [message, setMessage] = useState(null);
  const remediationRows = getItems(load.data);
  const findingRows = getItems(findings.data);

  async function create(event) {
    event.preventDefault();
    setMessage(null);
    let plan = {};
    try {
      if (form.plan.trim()) plan = JSON.parse(form.plan);
    } catch {
      setMessage('Plan must be valid JSON.');
      return;
    }
    try {
      await post('/remediations', {
        finding_id: form.finding_id,
        recommendation_text: form.recommendation_text,
        plan,
      });
      setMessage('Remediation proposal created.');
      load.reload();
    } catch (err) {
      setMessage(err?.message || 'Unable to create remediation proposal.');
    }
  }

  async function action(id, path, successMessage) {
    try {
      await post(`/remediations/${id}/${path}`);
      setMessage(successMessage);
      load.reload();
    } catch (err) {
      setMessage(err?.message || 'Remediation action failed.');
    }
  }

  return (
    <div className="page">
      <PageHeader description="Proposal, validation, and dry-run workflows. Cloud execution remains disabled." onRefresh={load.reload} />
      {message && <div className="notice" role="status">{message}</div>}
      <Card>
        <h2>Create remediation proposal</h2>
        <form onSubmit={create}>
          <div className="form-grid">
            <label>Finding<select required value={form.finding_id} onChange={(event) => setForm({ ...form, finding_id: event.target.value })}><option value="">Select finding</option>{findingRows.map((finding) => <option key={finding.id} value={finding.id}>{finding.rule_id || finding.id} ({finding.severity || 'Unknown'})</option>)}</select></label>
            <label>Recommendation<textarea value={form.recommendation_text} onChange={(event) => setForm({ ...form, recommendation_text: event.target.value })} /></label>
            <label>Plan JSON<textarea placeholder="{}" value={form.plan} onChange={(event) => setForm({ ...form, plan: event.target.value })} /></label>
          </div>
          <Button type="submit">Create proposal</Button>
        </form>
      </Card>
      <Card>
        <h2>Remediation recommendations</h2>
        {load.loading ? (
          <Skeleton />
        ) : load.error ? (
          <ErrorState message={load.error} />
        ) : (
          <Table
            columns={[
              ['finding', 'Finding', (row) => row.finding_id],
              ['status', 'Status', (row) => <Badge value={row.status} />],
              ['actions', 'Safety actions', (row) => (
                <div className="action-row">
                  <Button variant="secondary" onClick={() => action(row.id, 'validate', 'Remediation validation completed.')}>Validate</Button>
                  <Button variant="secondary" onClick={() => action(row.id, 'dry-run', 'Dry-run requested. No cloud operation was executed.')}>Dry run</Button>
                </div>
              )],
            ]}
            rows={remediationRows}
          />
        )}
      </Card>
    </div>
  );
}

export function ApprovalsPage() {
  const load = useLoad(() => get('/approval-requests'));
  const remediations = useLoad(() => get('/remediations'));
  const [remediationId, setRemediationId] = useState('');
  const [message, setMessage] = useState(null);
  const { user } = useAuth();
  const approvalRows = getItems(load.data);
  const remediationRows = getItems(remediations.data);

  async function create(event) {
    event.preventDefault();
    setMessage(null);
    try {
      await post('/approval-requests', { remediation_id: remediationId, expires_in_hours: 24 });
      setMessage('Approval request created.');
      load.reload();
    } catch (err) {
      setMessage(err?.message || 'Unable to create approval request.');
    }
  }

  async function decide(id, decision) {
    if (!window.confirm(`${decision === 'approve' ? 'Approve' : 'Reject'} this approval request?`)) return;
    try {
      await post(`/approval-requests/${id}/${decision}`, { reason: '' });
      setMessage(`Approval request ${decision === 'approve' ? 'approved' : 'rejected'}.`);
      load.reload();
    } catch (err) {
      setMessage(err?.message || 'Unable to update approval request.');
    }
  }

  return (
    <div className="page">
      <PageHeader description="Human approval only. Requesters cannot approve their own requests, and approval does not itself execute cloud changes." onRefresh={load.reload} />
      {message && <div className="notice" role="status">{message}</div>}
      <Card>
        <h2>Create approval request</h2>
        <form onSubmit={create}>
          <div className="toolbar">
            <select aria-label="Remediation" required value={remediationId} onChange={(event) => setRemediationId(event.target.value)}>
              <option value="">Select remediation</option>
              {remediationRows.map((remediation) => <option key={remediation.id} value={remediation.id}>{remediation.id}</option>)}
            </select>
            <Button type="submit">Request approval</Button>
          </div>
        </form>
      </Card>
      <Card>
        <h2>Approval requests</h2>
        {load.loading ? (
          <Skeleton />
        ) : load.error ? (
          <ErrorState message={load.error} />
        ) : (
          <Table
            columns={[
              ['request', 'Request', (row) => row.id],
              ['status', 'Status', (row) => <Badge value={row.status} />],
              ['expires', 'Expires', (row) => row.expires_at || 'Unknown'],
              ['actions', 'Decision', (row) => row.status === 'PENDING' && user?.roles?.includes('Admin') ? (
                <div className="action-row">
                  <Button onClick={() => decide(row.id, 'approve')}>Approve</Button>
                  <Button variant="danger" onClick={() => decide(row.id, 'reject')}>Reject</Button>
                </div>
              ) : <span>Admin decision required</span>],
            ]}
            rows={approvalRows}
          />
        )}
      </Card>
    </div>
  );
}

export function AuditPage() {
  const [filters, setFilters] = useState({ action: '', entity_type: '', offset: 0 });
  const load = useLoad(
    () => get('/audit-logs', { action: filters.action, entity_type: filters.entity_type, offset: filters.offset, limit: 100 }),
    [filters.action, filters.entity_type, filters.offset]
  );
  const rows = getItems(load.data);

  return (
    <div className="page">
      <PageHeader description="Recorded application events visible to authorized administrators." onRefresh={load.reload} />
      <Card>
        <div className="toolbar">
          <input aria-label="Action filter" placeholder="Action" value={filters.action} onChange={(event) => setFilters({ ...filters, action: event.target.value, offset: 0 })} />
          <input aria-label="Entity type filter" placeholder="Entity type" value={filters.entity_type} onChange={(event) => setFilters({ ...filters, entity_type: event.target.value, offset: 0 })} />
        </div>
        {load.loading ? (
          <Skeleton />
        ) : load.error ? (
          <ErrorState message={load.error} />
        ) : (
          <Table
            columns={[
              ['action', 'Action', (row) => row.action],
              ['entity', 'Entity', (row) => row.entity_type],
              ['time', 'Time', (row) => row.event_at || row.created_at || 'Unknown'],
            ]}
            rows={rows}
          />
        )}
        <div className="pagination">
          <Button variant="secondary" disabled={filters.offset === 0} onClick={() => setFilters({ ...filters, offset: Math.max(0, filters.offset - 100) })}>Previous</Button>
          <span>Offset {filters.offset}</span>
          <Button variant="secondary" disabled={rows.length < 100} onClick={() => setFilters({ ...filters, offset: filters.offset + 100 })}>Next</Button>
        </div>
      </Card>
    </div>
  );
}

export function SettingsPage() {
  const { user } = useAuth();
  const [theme, setTheme] = useState(() => window.localStorage.getItem('spidy_theme') || 'light');

  function saveTheme() {
    window.localStorage.setItem('spidy_theme', theme);
    document.documentElement.dataset.theme = theme;
  }

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  return (
    <div className="page">
      <PageHeader description="Profile and local preferences backed by supported session information." />
      <div className="grid two-column">
        <Card>
          <h2>User profile</h2>
          {user ? (
            <dl>
              <dt>Email</dt><dd>{user.email || 'Not supplied'}</dd>
              <dt>Display name</dt><dd>{user.display_name || 'Not supplied'}</dd>
              <dt>Roles</dt><dd>{user.roles?.join(', ') || 'None'}</dd>
            </dl>
          ) : <EmptyState title="No current user" />}
        </Card>
        <Card>
          <h2>Display preferences</h2>
          <label>
            Theme
            <select value={theme} onChange={(event) => setTheme(event.target.value)}>
              <option value="light">Light</option>
              <option value="dark">Dark</option>
            </select>
          </label>
          <Button onClick={saveTheme}>Save preference</Button>
        </Card>
      </div>
    </div>
  );
}

export function RemediationDetailPage() {
  const { findingId: routeFindingId } = useParams();
  const [preview, setPreview] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [message, setMessage] = useState(null);

  const findingId = routeFindingId || '';

  async function loadPreview(id = findingId) {
    if (!id) {
      setError('No finding ID was provided.');
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const result = await get(`/findings/${encodeURIComponent(id)}/remediation/preview`);
      setPreview(result);
    } catch (err) {
      setError(err?.message || 'Failed to load remediation preview.');
      setPreview(null);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadPreview(findingId);
    // loadPreview is intentionally called when the route finding ID changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [findingId]);

  async function requestApproval() {
    const currentFindingId = preview?.finding?.id || preview?.finding_id || findingId;
    if (!currentFindingId) {
      setMessage('A finding ID is required to request approval.');
      return;
    }
    setMessage(null);
    try {
      const result = await post(
        `/findings/${encodeURIComponent(currentFindingId)}/remediation/approval-request`,
        { expires_in_hours: 24 }
      );
      setPreview((current) => ({ ...current, approval_request: result }));
      setMessage('Approval request submitted successfully.');
    } catch (err) {
      setMessage(err?.message || 'Failed to submit approval request.');
    }
  }

  if (loading) {
    return (
      <div className="page">
        <PageHeader description="Loading AI remediation details." />
        <Card><Skeleton /></Card>
      </div>
    );
  }

  if (error) {
    return (
      <div className="page">
        <PageHeader description="AI Remediation Details" onRefresh={() => loadPreview(findingId)} />
        <ErrorState message={error} />
        <Button onClick={() => window.history.back()}>Back to Findings</Button>
      </div>
    );
  }

  if (!preview) {
    return (
      <div className="page">
        <PageHeader description="AI Remediation Details" onRefresh={() => loadPreview(findingId)} />
        <EmptyState title="No remediation preview is available." />
      </div>
    );
  }

  const finding = preview.finding || preview.finding_details || {};
  const classification = preview.classification || {};
  const recommendation = preview.recommendation || preview.remediation_recommendation || {};
  const recommendationText = typeof recommendation === 'string' ? recommendation : recommendation.text || recommendation.recommendation || '';
  const currentRisk = preview.current_risk || preview.risk_assessment || 'Not available';
  const impactAssessment = preview.impact_assessment;
  const safetyValidation = preview.safety_validation;
  const retrieval = preview.retrieval;
  const workflowStatus = preview.workflow_status || preview.status || 'UNKNOWN';
  const executionStatus = preview.execution_status || 'not_executed';
  const canRequestApproval = Boolean(preview.approval_request_allowed) || workflowStatus === 'PREVIEW_READY' || safetyValidation?.decision === 'ELIGIBLE_FOR_APPROVAL';

  return (
    <div className="page">
      <PageHeader description="AI-powered cloud security remediation details and approval preparation." onRefresh={() => loadPreview(findingId)} />
      {message && <div className="notice" role="status">{message}</div>}

      <Card className="detail-card">
        <div className="detail-section">
          <h2>Finding Details</h2>
          <div className="detail-grid">
            <div className="detail-field"><strong>Finding ID</strong><br />{finding.id || findingId || 'N/A'}</div>
            <div className="detail-field"><strong>Title</strong><br />{finding.title || finding.rule_id || 'Unnamed'}</div>
            <div className="detail-field"><strong>Severity</strong><br /><Badge value={finding.severity || 'UNKNOWN'} /></div>
            <div className="detail-field"><strong>Status</strong><br /><Badge value={finding.status || 'UNKNOWN'} /></div>
            <div className="detail-field"><strong>Cloud Provider</strong><br />{finding.provider || finding.cloud_provider || 'N/A'}</div>
            <div className="detail-field"><strong>Resource</strong><br />{finding.resource_name || finding.resource_id || 'N/A'}</div>
            <div className="detail-field"><strong>Domain / Category</strong><br />{finding.domain || finding.category || classification.category || 'N/A'}</div>
            <div className="detail-field"><strong>Detected At</strong><br />{finding.detected_at ? new Date(finding.detected_at).toLocaleString() : 'N/A'}</div>
          </div>
        </div>

        {(workflowStatus === 'RECOMMENDATION_UNAVAILABLE' || workflowStatus === 'NOT_REQUIRED') && (
          <div className="notice" role="status">
            {workflowStatus === 'NOT_REQUIRED'
              ? 'No remediation is required for this compliant finding.'
              : classification.notice || 'A remediation recommendation is currently unavailable.'}
          </div>
        )}

        {workflowStatus !== 'RECOMMENDATION_UNAVAILABLE' && workflowStatus !== 'NOT_REQUIRED' && (
          <div className="detail-section">
            <h2>AI Analysis</h2>
            <div className="detail-grid">
              <div className="detail-field"><strong>Risk Assessment</strong><br />{String(currentRisk)}</div>
              <div className="detail-field"><strong>Classification</strong><br />{classification.status || classification.predicted_category || 'Unknown'}</div>
              <div className="detail-field"><strong>Workflow Status</strong><br /><Badge value={workflowStatus} /></div>
            </div>
            {recommendationText && <p><strong>AI Recommendation:</strong> {recommendationText}</p>}
          </div>
        )}

        {impactAssessment && (
          <div className="detail-section">
            <h2>Impact Assessment</h2>
            <pre className="json-output">{JSON.stringify(impactAssessment, null, 2)}</pre>
          </div>
        )}

        {safetyValidation && (
          <div className="detail-section">
            <h2>Safety Validation</h2>
            <div className="detail-grid">
              <div className="detail-field"><strong>Decision</strong><br />{safetyValidation.decision || 'Unknown'}</div>
              <div className="detail-field"><strong>Errors</strong><br />{Array.isArray(safetyValidation.errors) ? safetyValidation.errors.join(', ') : safetyValidation.errors || 'None'}</div>
              <div className="detail-field"><strong>Warnings</strong><br />{Array.isArray(safetyValidation.warnings) ? safetyValidation.warnings.join(', ') : safetyValidation.warnings || 'None'}</div>
            </div>
          </div>
        )}

        {retrieval?.results?.length > 0 && (
          <div className="detail-section">
            <h2>Supporting Evidence (RAG Retrieval)</h2>
            <p>{retrieval.notice || 'Evidence retrieved from the knowledge base.'}</p>
            {retrieval.results.slice(0, 3).map((item, index) => (
              <div className="list-row" key={item.kb_id || index}>
                <span><strong>KB ID:</strong> {item.kb_id || 'N/A'}</span>
                <span><strong>Provider:</strong> {item.provider || 'N/A'}</span>
              </div>
            ))}
          </div>
        )}

        <div className="detail-section">
          <h2>Execution and Approval</h2>
          <p><strong>Execution status:</strong> {executionStatus}</p>
          {preview.approval_request && (
            <p><strong>Approval request:</strong> {preview.approval_request.id || preview.approval_request.status || 'Submitted'}</p>
          )}
          {canRequestApproval && !preview.approval_request && (
            <Button onClick={requestApproval}>Request Human Approval</Button>
          )}
          <p className="hint">No real cloud operation is performed by viewing this page or requesting approval. Execution remains subject to backend authorization and safety controls.</p>
        </div>
      </Card>
    </div>
  );
}
