import React, { useEffect, useState } from 'react';
import { Badge, Button, Card, EmptyState, ErrorState, Skeleton } from './components/ui';
import { del, get, patch, post } from './services/api';
import { useAuth } from './services/auth';

function useLoad(loader, dependencies = []) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);
  const reload = async () => {
    setLoading(true);
    setError(null);
    try { setData(await loader()); } catch (err) { setError(err.message); setData(null); } finally { setLoading(false); }
  };
  useEffect(() => { reload(); }, dependencies);
  return { data, error, loading, reload };
}

function PageHeader({ description, onRefresh }) {
  return <div className="page-header"><p className="description">{description}</p>{onRefresh && <Button variant="secondary" onClick={onRefresh}>Refresh</Button>}</div>;
}

function Table({ columns, rows, empty = 'No persisted records found.' }) {
  if (!rows?.length) return <EmptyState title={empty} />;
  return <div className="table-wrap"><table><thead><tr>{columns.map((column) => <th key={column[0]}>{column[1]}</th>)}</tr></thead><tbody>{rows.map((row, index) => <tr key={row.id || index}>{columns.map((column) => <td key={column[0]}>{column[2](row)}</td>)}</tr>)}</tbody></table></div>;
}

export function Dashboard() {
  const overview = useLoad(() => get('/dashboard/overview'));
  const trend = useLoad(() => get('/dashboard/findings-trend'));
  const providers = useLoad(() => get('/dashboard/provider-summary'));
  const scans = useLoad(() => get('/dashboard/recent-scans'));
  const incidents = useLoad(() => get('/dashboard/recent-incidents'));
  const approvals = useLoad(() => get('/dashboard/pending-approvals'));
  const loading = overview.loading || trend.loading || providers.loading || scans.loading || incidents.loading || approvals.loading;
  const refresh = () => { overview.reload(); trend.reload(); providers.reload(); scans.reload(); incidents.reload(); approvals.reload(); };

  return <div className="page"><PageHeader description="A real-data workspace for cloud security monitoring and incident response." onRefresh={refresh} />
    {overview.error ? <ErrorState message={overview.error} /> : <div className="stats">
      {[['Findings', overview.data?.findings_total], ['Open incidents', overview.data?.open_incidents], ['Providers', providers.data?.length], ['Pending approvals', approvals.data?.length]]
        .map(([label, value]) => <Card key={label}>{loading ? <Skeleton /> : <><span>{label}</span><strong>{value ?? 0}</strong></>}</Card>)}
    </div>}
    <div className="grid">
      <Card><h2>Findings by severity</h2>{loading ? <Skeleton /> : overview.data && Object.keys(overview.data.severity_distribution || {}).length ? <div className="badges">{Object.entries(overview.data.severity_distribution).map(([key, value]) => <span key={key}><Badge value={key} /> {value}</span>)}</div> : <EmptyState title="No findings" />}</Card>
      <Card><h2>Findings trend</h2>{trend.loading ? <Skeleton /> : trend.error ? <ErrorState message={trend.error} /> : trend.data?.length ? <div className="badges">{trend.data.map((item) => <span key={item.date}><strong>{item.date}</strong> {item.count}</span>)}</div> : <EmptyState title="No trend data" />}</Card>
      <Card><h2>Provider summary</h2>{providers.loading ? <Skeleton /> : providers.error ? <ErrorState message={providers.error} /> : providers.data?.length ? <div className="badges">{providers.data.map((item) => <span key={item.provider}><Badge value={item.provider} /> accounts: {item.accounts}, findings: {item.findings}</span>)}</div> : <EmptyState title="No cloud providers" />}</Card>
    </div>
    <div className="grid three-row">
      <Card><h2>Recent scans</h2>{scans.loading ? <Skeleton /> : scans.error ? <ErrorState message={scans.error} /> : scans.data?.length ? scans.data.map((item) => <div className="list-row" key={item.id}><Badge value={item.status} /><span>{item.scanner_type}</span></div>) : <EmptyState title="No scans" />}</Card>
      <Card><h2>Recent incidents</h2>{incidents.loading ? <Skeleton /> : incidents.error ? <ErrorState message={incidents.error} /> : incidents.data?.length ? incidents.data.map((item) => <div className="list-row" key={item.id}><Badge value={item.status} /><span>{item.title}</span></div>) : <EmptyState title="No incidents" />}</Card>
      <Card><h2>Pending approvals</h2>{approvals.loading ? <Skeleton /> : approvals.error ? <ErrorState message={approvals.error} /> : approvals.data?.length ? approvals.data.map((item) => <div className="list-row" key={item.id}><Badge value={item.status} /><span>{item.id}</span></div>) : <EmptyState title="No pending approvals" />}</Card>
    </div>
  </div>;
}

export function AccountsPage() {
  const [filters, setFilters] = useState({ provider: '', search: '' });
  const load = useLoad(() => get('/cloud-accounts'), [filters.provider]);
  const { user } = useAuth();
  const canManage = user?.roles?.some((role) => ['Admin', 'Security Analyst'].includes(role));
  const [form, setForm] = useState({ provider: 'AWS', external_account_id: '', display_name: '', environment: '' });
  const [message, setMessage] = useState(null);
  const rows = (load.data || []).filter((account) => (!filters.provider || account.metadata_json?.provider === filters.provider) && (!filters.search || `${account.display_name} ${account.external_account_id}`.toLowerCase().includes(filters.search.toLowerCase())));

  async function addAccount(event) {
    event.preventDefault();
    setMessage(null);
    try { await post('/cloud-accounts', { ...form, metadata: {} }); setMessage('Cloud account metadata created.'); load.reload(); } catch (err) { setMessage(err.message); }
  }
  async function disconnect(account) {
    if (!window.confirm(`Disconnect ${account.display_name}? This removes the credential reference metadata.`)) return;
    try { await del(`/cloud-accounts/${account.id}`); setMessage('Cloud account disconnected.'); load.reload(); } catch (err) { setMessage(err.message); }
  }

  return <div className="page"><PageHeader description="Cloud account metadata and validation status. Secrets are never displayed." onRefresh={load.reload} />
    {message && <div className="notice" role="status">{message}</div>}
    {load.loading ? <Card><Skeleton /></Card> : load.error ? <ErrorState message={load.error} /> : <Card>
      <div className="toolbar"><input aria-label="Search accounts" placeholder="Search accounts" value={filters.search} onChange={(event) => setFilters({ ...filters, search: event.target.value })} /><select aria-label="Provider filter" value={filters.provider} onChange={(event) => setFilters({ ...filters, provider: event.target.value })}><option value="">All providers</option><option>AWS</option><option>AZURE</option><option>GCP</option></select></div>
      <Table columns={[
        ['name', 'Account', (row) => row.display_name],
        ['provider', 'Provider', (row) => row.metadata_json?.provider || row.provider_id || 'Unknown'],
        ['status', 'Validation', (row) => <Badge value={row.metadata_json?.connection_status || 'UNVERIFIED'} />],
        ['actions', 'Actions', (row) => canManage && <Button variant="danger" onClick={() => disconnect(row)}>Disconnect</Button>],
      ]} rows={rows} />
    </Card>}
    {canManage && <Card className="form-card"><h2>Add account metadata</h2><form onSubmit={addAccount}>
      <div className="form-grid"><label>Provider<select value={form.provider} onChange={(e) => setForm({ ...form, provider: e.target.value })}><option>AWS</option><option>AZURE</option><option>GCP</option></select></label><label>External account ID<input required value={form.external_account_id} onChange={(e) => setForm({ ...form, external_account_id: e.target.value })} /></label><label>Display name<input required value={form.display_name} onChange={(e) => setForm({ ...form, display_name: e.target.value })} /></label><label>Environment<input value={form.environment} onChange={(e) => setForm({ ...form, environment: e.target.value })} /></label></div><Button type="submit">Create metadata</Button>
    </form></Card>}
  </div>;
}

export function FindingsPage() {
  const [filters, setFilters] = useState({ severity: '', status: '', offset: 0 });
  const load = useLoad(() => get('/findings', { severity: filters.severity, status: filters.status, offset: filters.offset, limit: 50 }), [filters.severity, filters.status, filters.offset]);
  return <div className="page"><PageHeader description="Persisted security findings with remediation status. Status updates require an authorized role." onRefresh={load.reload} />
    <Card><div className="toolbar"><select aria-label="Severity filter" value={filters.severity} onChange={(e) => setFilters({ ...filters, severity: e.target.value, offset: 0 })}><option value="">All severities</option>{['CRITICAL','HIGH','MEDIUM','LOW'].map((v)=><option key={v}>{v}</option>)}</select><select aria-label="Status filter" value={filters.status} onChange={(e) => setFilters({ ...filters, status: e.target.value, offset: 0 })}><option value="">All statuses</option>{['OPEN','ACKNOWLEDGED','RESOLVED','SUPPRESSED'].map((v)=><option key={v}>{v}</option>)}</select></div>
      {load.loading ? <Skeleton /> : load.error ? <ErrorState message={load.error} /> : <Table columns={[['title','Finding',(row)=>row.title||row.rule_id||'Unnamed'],['provider','Provider',(row)=>row.cloud_provider||'Unknown'],['account','Account',(row)=>row.cloud_account||row.account_id||'Unknown'],['resource','Resource',(row)=>row.resource_type||row.resource_id||'Unknown'],['status','Status',(row)=>row.status],['severity','Severity',(row)=>row.severity],['verified','Verification',(row)=>row.verification_status||'pending']]} rows={load.data?.items||[]} />}
      <div className="pagination"><Button variant="secondary" disabled={filters.offset===0} onClick={()=>setFilters({...filters,offset:Math.max(0,filters.offset-50)})}>Previous</Button><span>Offset {filters.offset}</span><Button variant="secondary" disabled={(load.data?.items||[]).length<50} onClick={()=>setFilters({...filters,offset:filters.offset+50})}>Next</Button></div>
    </Card>
  </div>;
}

export function ResourcesPage() {
  const [filters,setFilters]=useState({search:'',region:'',resource_type:'',cloud_account_id:'',offset:0});
  const load=useLoad(()=>get('/resources',{...filters,limit:50}),[filters.search,filters.region,filters.resource_type,filters.cloud_account_id,filters.offset]);
  return <div className="page"><PageHeader description="Cloud resources returned by the persisted resource inventory." onRefresh={load.reload} /><Card>
    <div className="toolbar"><input aria-label="Search resources" placeholder="Search resources" value={filters.search} onChange={e=>setFilters({...filters,search:e.target.value,offset:0})}/><input aria-label="Region filter" placeholder="Region" value={filters.region} onChange={e=>setFilters({...filters,region:e.target.value,offset:0})}/><input aria-label="Resource type filter" placeholder="Resource type" value={filters.resource_type} onChange={e=>setFilters({...filters,resource_type:e.target.value,offset:0})}/></div>
    {load.loading?<Skeleton/>:load.error?<ErrorState message={load.error}/>:<Table columns={[['name','Resource',row=>row.resource_name||row.external_resource_id],['type','Type',row=>row.resource_type],['region','Region',row=>row.region||'Unknown'],['service','Service',row=>row.service||'Unknown']]} rows={load.data?.items||[]} />}
    <div className="pagination"><Button variant="secondary" disabled={filters.offset===0} onClick={()=>setFilters({...filters,offset:Math.max(0,filters.offset-50)})}>Previous</Button><span>Offset {filters.offset}</span><Button variant="secondary" disabled={(load.data?.items||[]).length<50} onClick={()=>setFilters({...filters,offset:filters.offset+50})}>Next</Button></div>
  </Card></div>;
}

export function ScansPage() {
  const load=useLoad(()=>get('/scans'));
  const accounts=useLoad(()=>get('/cloud-accounts'));
  const [form,setForm]=useState({cloud_account_id:'',scanner_type:'iam'});
  const [message,setMessage]=useState(null);
  async function queue(event){event.preventDefault();setMessage(null);try{await post('/scans',form);setMessage('Scan accepted as QUEUED.');load.reload();}catch(err){setMessage(err.message)}}
  async function cancel(id){if(!window.confirm('Cancel this queued scan?'))return;try{await post(`/scans/${id}/cancel`);setMessage('Scan cancellation recorded.');load.reload();}catch(err){setMessage(err.message)}}
  return <div className="page"><PageHeader description="Scan history and lifecycle. Execution requires a future worker and provider credentials." onRefresh={load.reload}/>{message&&<div className="notice" role="status">{message}</div>}
    <Card><h2>Queue a scan</h2><form onSubmit={queue}><div className="form-grid"><label>Cloud account<select required value={form.cloud_account_id} onChange={e=>setForm({...form,cloud_account_id:e.target.value})}><option value="">Select account</option>{(accounts.data||[]).map(a=><option key={a.id} value={a.id}>{a.display_name}</option>)}</select></label><label>Scanner<select value={form.scanner_type} onChange={e=>setForm({...form,scanner_type:e.target.value})}><option value="iam">IAM</option><option value="data">Data</option><option value="network">Network</option></select></label></div><Button type="submit">Queue scan</Button></form></Card>
    <Card><h2>Scan history</h2>{load.loading?<Skeleton/>:load.error?<ErrorState message={load.error}/>:<Table columns={[['type','Scanner',row=>row.scanner_type],['status','Status',row=><Badge value={row.status}/>],['started','Started',row=>row.started_at||row.created_at||'Unknown'],['actions','Actions',row=>row.status==='QUEUED'&&<Button variant="danger" onClick={()=>cancel(row.id)}>Cancel</Button>]]} rows={load.data||[]}/>}</Card>
  </div>;
}

export function IncidentsPage() {
  const load=useLoad(()=>get('/incidents'));
  const findings=useLoad(()=>get('/findings',{limit:100}));
  const [form,setForm]=useState({title:'',priority:'P2',severity:'HIGH',finding_ids:''});
  const [message,setMessage]=useState(null);
  async function create(event){event.preventDefault();setMessage(null);try{await post('/incidents',{title:form.title,priority:form.priority,severity:form.severity,finding_ids:form.finding_ids.split(',').map(v=>v.trim()).filter(Boolean)});setMessage('Incident created.');load.reload();}catch(err){setMessage(err.message)}}
  async function analyze(id){setMessage(null);try{const result=await post(`/incidents/${id}/analyze`);setMessage(result.available?'Incident analysis completed; no cloud action was taken.':'AIML models are unavailable; no prediction was generated.');}catch(err){setMessage(err.message)}}
  return <div className="page"><PageHeader description="Incident coordination, persisted findings, and advisory AIML analysis." onRefresh={load.reload}/>{message&&<div className="notice" role="status">{message}</div>}
    <Card><h2>Create incident</h2><form onSubmit={create}><div className="form-grid"><label>Title<input required value={form.title} onChange={e=>setForm({...form,title:e.target.value})}/></label><label>Priority<select value={form.priority} onChange={e=>setForm({...form,priority:e.target.value})}>{['P1','P2','P3','P4'].map(v=><option key={v}>{v}</option>)}</select></label><label>Severity<select value={form.severity} onChange={e=>setForm({...form,severity:e.target.value})}>{['CRITICAL','HIGH','MEDIUM','LOW'].map(v=><option key={v}>{v}</option>)}</select></label><label>Linked finding IDs<input required placeholder="Comma-separated IDs" value={form.finding_ids} onChange={e=>setForm({...form,finding_ids:e.target.value})}/></label></div><Button type="submit">Create incident</Button></form>{findings.data?.items?.length>0&&<p className="hint">Available finding IDs: {findings.data.items.slice(0,5).map(f=>f.id).join(', ')}</p>}</Card>
    <Card><h2>Incidents</h2>{load.loading?<Skeleton/>:load.error?<ErrorState message={load.error}/>:<Table columns={[['number','Number',row=>row.incident_number||row.id],['title','Title',row=>row.title],['status','Status',row=><Badge value={row.status}/>],['actions','Actions',row=><Button variant="secondary" onClick={()=>analyze(row.id)}>Analyze</Button>]]} rows={load.data||[]}/>}</Card>
  </div>;
}

export function IntelligencePage() {
  const status = useLoad(() => get('/aiml/status'));
  const [finding,setFinding]=useState({provider:'AWS',service:'EC2',resource_type:'Security Group',finding_title:'',finding_description:'',observed_pattern:'',evidence:{}});
  const [result,setResult]=useState(null);
  const [error,setError]=useState(null);
  async function analyze(event){event.preventDefault();setError(null);setResult(null);try{setResult(await post('/aiml/analyze',finding));}catch(err){setError(err.message)}}
  return <div className="page"><PageHeader description="Verified AIML model availability and advisory predictions. No prediction is fabricated." onRefresh={status.reload}/>
    {status.loading?<Card><Skeleton/></Card>:status.error?<ErrorState message={status.error}/>:<div className="stats">
      <Card><span>AIML runtime</span><strong>{status.data.available?'Available':'Unavailable'}</strong></Card>
      <Card><span>RAG</span><strong>{status.data.rag_available?'Available':'Unavailable'}</strong></Card>
      <Card><span>LLM / Gemini</span><strong>{status.data.llm?.includes('degraded')?'Awaiting config':'Unavailable'}</strong></Card>
      <Card><span>Scikit runtime</span><strong>{status.data.sklearn_runtime||'Unknown'}</strong></Card>
    </div>}
    {status.data?.error&&<ErrorState message={status.data.error}/>}
    <Card><h2>Advisory analysis</h2><form onSubmit={analyze}><div className="form-grid"><label>Provider<select value={finding.provider} onChange={e=>setFinding({...finding,provider:e.target.value})}><option>AWS</option><option>AZURE</option><option>GCP</option></select></label><label>Service<input value={finding.service} onChange={e=>setFinding({...finding,service:e.target.value})}/></label><label>Resource type<input value={finding.resource_type} onChange={e=>setFinding({...finding,resource_type:e.target.value})}/></label><label>Finding title<input value={finding.finding_title} onChange={e=>setFinding({...finding,finding_title:e.target.value})}/></label></div><label>Finding description<textarea value={finding.finding_description} onChange={e=>setFinding({...finding,finding_description:e.target.value})}/></label><label>Observed pattern<input value={finding.observed_pattern} onChange={e=>setFinding({...finding,observed_pattern:e.target.value})}/></label><Button type="submit">Run advisory analysis</Button></form>{error&&<ErrorState message={error}/>} {result&&<pre className="json-output">{JSON.stringify(result,null,2)}</pre>}</Card>
  </div>;
}

export function RemediationPage() {
  const load=useLoad(()=>get('/remediations'));
  const findings=useLoad(()=>get('/findings',{limit:100}));
  const [form,setForm]=useState({finding_id:'',recommendation_text:'',plan:''});
  const [message,setMessage]=useState(null);
  async function create(event){event.preventDefault();setMessage(null);let plan={};try{if(form.plan)plan=JSON.parse(form.plan);}catch{setMessage('Plan must be valid JSON.');return;}try{await post('/remediations',{finding_id:form.finding_id,recommendation_text:form.recommendation_text,plan});setMessage('Remediation proposal created.');load.reload();}catch(err){setMessage(err.message)}}
  async function action(id,path,success){try{await post(`/remediations/${id}/${path}`);setMessage(success);load.reload();}catch(err){setMessage(err.message)}}
  return <div className="page"><PageHeader description="Proposal, validation, and dry-run workflows. Cloud execution is disabled." onRefresh={load.reload}/>{message&&<div className="notice" role="status">{message}</div>}
    <Card><h2>Create remediation proposal</h2><form onSubmit={create}><div className="form-grid"><label>Finding<select required value={form.finding_id} onChange={e=>setForm({...form,finding_id:e.target.value})}><option value="">Select finding</option>{(findings.data?.items||[]).map(f=><option key={f.id} value={f.id}>{f.rule_id} ({f.severity})</option>)}</select></label><label>Recommendation<textarea value={form.recommendation_text} onChange={e=>setForm({...form,recommendation_text:e.target.value})}/></label><label>Plan JSON<textarea placeholder='{}' value={form.plan} onChange={e=>setForm({...form,plan:e.target.value})}/></label></div><Button type="submit">Create proposal</Button></form></Card>
    <Card><h2>Remediation recommendations</h2>{load.loading?<Skeleton/>:load.error?<ErrorState message={load.error}/>:<Table columns={[['finding','Finding',row=>row.finding_id],['status','Status',row=><Badge value={row.status}/>],['actions','Safety actions',row=><div className="action-row"><Button variant="secondary" onClick={()=>action(row.id,'validate','Remediation validation completed.')}>Validate</Button><Button variant="secondary" onClick={()=>action(row.id,'dry-run','Dry-run requested. No cloud operation was executed.')}>Dry run</Button></div>]]} rows={load.data||[]}/>}</Card>
  </div>;
}

export function ApprovalsPage() {
  const load=useLoad(()=>get('/approval-requests'));
  const remediations=useLoad(()=>get('/remediations'));
  const [remediationId,setRemediationId]=useState('');
  const [message,setMessage]=useState(null);
  const {user}=useAuth();
  async function create(event){event.preventDefault();setMessage(null);try{await post('/approval-requests',{remediation_id:remediationId,expires_in_hours:24});setMessage('Approval request created.');load.reload();}catch(err){setMessage(err.message)}}
  async function decide(id,decision){if(!window.confirm(`${decision==='approve'?'Approve':'Reject'} this approval request?`))return;try{await post(`/approval-requests/${id}/${decision}`,{reason:''});setMessage(`Approval request ${decision==='approve'?'approved':'rejected'}.`);load.reload();}catch(err){setMessage(err.message)}}
  return <div className="page"><PageHeader description="Human approval only. Requesters cannot approve their own requests, and no cloud execution is triggered." onRefresh={load.reload}/>{message&&<div className="notice" role="status">{message}</div>}
    <Card><h2>Create approval request</h2><form onSubmit={create}><div className="toolbar"><select aria-label="Remediation" required value={remediationId} onChange={e=>setRemediationId(e.target.value)}><option value="">Select remediation</option>{(remediations.data||[]).map(r=><option key={r.id} value={r.id}>{r.id}</option>)}</select><Button type="submit">Request approval</Button></div></form></Card>
    <Card><h2>Approval requests</h2>{load.loading?<Skeleton/>:load.error?<ErrorState message={load.error}/>:<Table columns={[['request','Request',row=>row.id],['status','Status',row=><Badge value={row.status}/>],['expires','Expires',row=>row.expires_at||'Unknown'],['actions','Decision',row=>row.status==='PENDING'&&user?.roles?.includes('Admin')?<div className="action-row"><Button onClick={()=>decide(row.id,'approve')}>Approve</Button><Button variant="danger" onClick={()=>decide(row.id,'reject')}>Reject</Button></div>:<span>Admin decision required</span>]]} rows={load.data||[]}/>}</Card>
  </div>;
}

export function AuditPage() {
  const [filters,setFilters]=useState({action:'',entity_type:'',offset:0});
  const load=useLoad(()=>get('/audit-logs',{action:filters.action,entity_type:filters.entity_type,offset:filters.offset,limit:100}),[filters.action,filters.entity_type,filters.offset]);
  return <div className="page"><PageHeader description="Recorded application events visible to authorized administrators." onRefresh={load.reload}/><Card>
    <div className="toolbar"><input aria-label="Action filter" placeholder="Action" value={filters.action} onChange={e=>setFilters({...filters,action:e.target.value,offset:0})}/><input aria-label="Entity type filter" placeholder="Entity type" value={filters.entity_type} onChange={e=>setFilters({...filters,entity_type:e.target.value,offset:0})}/></div>
    {load.loading?<Skeleton/>:load.error?<ErrorState message={load.error}/>:<Table columns={[['action','Action',row=>row.action],['entity','Entity',row=>row.entity_type],['time','Time',row=>row.event_at||row.created_at||'Unknown']]} rows={load.data?.items||[]} />}
    <div className="pagination"><Button variant="secondary" disabled={filters.offset===0} onClick={()=>setFilters({...filters,offset:Math.max(0,filters.offset-100)})}>Previous</Button><span>Offset {filters.offset}</span><Button variant="secondary" disabled={(load.data?.items||[]).length<100} onClick={()=>setFilters({...filters,offset:filters.offset+100})}>Next</Button></div>
  </Card></div>;
}

export function SettingsPage() {
  const {user}=useAuth();
  const [theme,setTheme]=useState(localStorage.getItem('spidy_theme')||'light');
  function saveTheme(){localStorage.setItem('spidy_theme',theme);document.documentElement.dataset.theme=theme;}
  useEffect(()=>{document.documentElement.dataset.theme=theme},[]);
  return <div className="page"><PageHeader description="Profile and local preferences backed by supported session information."/><div className="grid two-column">
    <Card><h2>User profile</h2>{user?<dl><dt>Email</dt><dd>{user.email||'Not supplied'}</dd><dt>Display name</dt><dd>{user.display_name||'Not supplied'}</dd><dt>Roles</dt><dd>{user.roles?.join(', ')||'None'}</dd></dl>:<EmptyState title="No current user"/>}</Card>
    <Card><h2>Display preferences</h2><label>Theme<select value={theme} onChange={e=>setTheme(e.target.value)}><option value="light">Light</option><option value="dark">Dark</option></select></label><Button onClick={saveTheme}>Save preference</Button></Card>
  </div></div>;
}
