import { useEffect, useState } from 'react';
import { supabase } from './lib/supabase.js';
import {
  Activity, AlertTriangle, ArrowDownToLine, ArrowUpRight, Bell, ChevronDown,
  CircleHelp, Clock3, FileSearch, FileUp, Fingerprint, Gauge, LayoutDashboard,
  Network, Search, Shield, ShieldAlert, ShieldCheck, SlidersHorizontal, BarChart3, Download,
  UploadCloud, Wifi, X, Trash2
} from 'lucide-react';

const nav = [
  { label:'Overview', icon:LayoutDashboard },
  { label:'PCAP Analysis', icon:FileSearch },
  { label:'Alerts', icon:ShieldAlert },
  { label:'Incidents', icon:Fingerprint },
  { label:'Network Map', icon:Network },
  { label:'Reports', icon:BarChart3 },
];

function App({ user, onSignOut }) {
  const [active, setActive] = useState('Overview');
  const [query, setQuery] = useState('');
  const [alertSeverityFilter, setAlertSeverityFilter] = useState('all');
  const [alertStatusFilter, setAlertStatusFilter] = useState('all');
  const [showUpload, setShowUpload] = useState(false);
  const [selectedFile, setSelectedFile] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [loadingAlerts, setLoadingAlerts] = useState(true);
  const [incidents, setIncidents] = useState([]);
  const [loadingIncidents, setLoadingIncidents] = useState(true);
  const [incidentBusy, setIncidentBusy] = useState(null);
  const [incidentMessage, setIncidentMessage] = useState('');
  const [incidentMessageError, setIncidentMessageError] = useState(false);
  const [toast, setToast] = useState(null);
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [incidentSearch, setIncidentSearch] = useState('');
  const [incidentSeverityFilter, setIncidentSeverityFilter] = useState('all');
  const [incidentStatusFilter, setIncidentStatusFilter] = useState('all');
  const [incidentNotes, setIncidentNotes] = useState([]);
  const [investigationAlerts, setInvestigationAlerts] = useState([]);
  const [noteDraft, setNoteDraft] = useState('');
  const [loadingInvestigation, setLoadingInvestigation] = useState(false);
  const [captures, setCaptures] = useState([]);
  const [analyses, setAnalyses] = useState([]);
  const [uploading, setUploading] = useState(false);
  const [uploadMessage, setUploadMessage] = useState('');
  const [uploadError, setUploadError] = useState(false);
  const [loadingCaptures, setLoadingCaptures] = useState(true);
  const [analyzingId, setAnalyzingId] = useState(null);
  const [deletingCaptureId, setDeletingCaptureId] = useState(null);
  const [analysisResult, setAnalysisResult] = useState(null);
  const [analysisMessage, setAnalysisMessage] = useState('');
  const [analysisError, setAnalysisError] = useState(false);

  async function loadAnalyses() {
    if (!user?.id) return;
    const { data, error } = await supabase.from('analyses').select('id,packet_count,status,created_at,protocol_summary,findings_summary').eq('user_id', user.id).order('created_at', { ascending: false }).limit(500);
    if (!error) setAnalyses(data || []);
  }

  async function loadCaptures() {
    if (!user?.id) return;
    setLoadingCaptures(true);
    const { data, error } = await supabase.from('captures').select('id,original_filename,storage_path,file_size_bytes,capture_format,status,uploaded_at').eq('user_id', user.id).order('uploaded_at', { ascending: false }).limit(500);
    if (error) { setUploadError(true); setUploadMessage('Could not load capture history: ' + error.message); }
    else setCaptures(data || []);
    setLoadingCaptures(false);
  }

  async function loadAlerts() {
    if (!user?.id) return;
    setLoadingAlerts(true);
    const { data, error } = await supabase.from('alerts')
      .select('id,title,description,severity,source_ip,destination_ip,status,created_at,rule_id,capture_id,incident_id,analysis_id,evidence,triaged_at,mitre_tactic,mitre_technique')
      .eq('user_id', user.id)
      .order('created_at', { ascending: false })
      .limit(100);
    if (error) {
      setAnalysisError(true);
      setAnalysisMessage('Could not load saved detections: ' + error.message);
    } else {
      setAlerts((data || []).map(a => ({
        ...a,
        detail: a.description || a.rule_id,
        source: a.source_ip || '—',
        time: new Date(a.created_at).toLocaleString()
      })));
    }
    setLoadingAlerts(false);
  }

  useEffect(() => { loadCaptures(); loadAnalyses(); }, [user?.id]);
  useEffect(() => { loadAlerts(); }, [user?.id]);
  useEffect(() => { loadIncidents(); }, [user?.id]);
  useEffect(() => { if (!toast) return; const timer = window.setTimeout(() => setToast(null), 4000); return () => window.clearTimeout(timer); }, [toast]);

  async function loadIncidents() {
    if (!user?.id) return;
    setLoadingIncidents(true);
    const { data, error } = await supabase.from('incidents')
      .select('id,title,description,severity,status,created_at,updated_at,resolved_at')
      .eq('user_id', user.id).order('created_at', { ascending: false }).limit(100);
    if (error) { setIncidentMessage('Could not load incidents: ' + error.message); setIncidentMessageError(true); }
    else { setIncidents(data || []); setIncidentMessage(''); setIncidentMessageError(false); }
    setLoadingIncidents(false);
  }

  async function updateAlertStatus(alertId, status) {
    setIncidentBusy(alertId);
    try {
      const updates = { status, triaged_at: status === 'new' ? null : new Date().toISOString() };
      const { data, error } = await supabase.from('alerts').update(updates).eq('id', alertId).eq('user_id', user.id).select('id,status,triaged_at').maybeSingle();
      if (error) throw error;
      if (!data) throw new Error('No alert was updated. Refresh the queue and try again.');
      setAlerts(current => current.map(item => item.id === alertId ? { ...item, status: data.status, triaged_at: data.triaged_at } : item));
      setToast({ type: 'success', message: 'Alert status updated to ' + status + '.' });
    } catch (error) {
      setToast({ type: 'error', message: 'Alert status update failed: ' + error.message });
    } finally { setIncidentBusy(null); }
  }

  async function createIncident(alert) {
    setIncidentBusy(alert.id);
    setIncidentMessage('');
    setIncidentMessageError(false);
    try {
      const normalizedSeverity = ['critical','high','medium','low'].includes(String(alert.severity || '').toLowerCase()) ? String(alert.severity).toLowerCase() : 'medium';
      const { data: incident, error } = await supabase.from('incidents').insert({
        user_id: user.id,
        title: alert.title || 'Investigation from detection',
        description: (alert.description || alert.detail || '') + '\n\nCreated from detection ' + alert.id + ' (' + (alert.rule_id || 'unknown-rule') + ').',
        severity: normalizedSeverity,
        status: 'open'
      }).select('id,title,description,severity,status,created_at,updated_at,resolved_at').single();
      if (error) throw error;
      const { data: linkedAlert, error: linkError } = await supabase.from('alerts').update({ incident_id: incident.id, status: 'triaged', triaged_at: new Date().toISOString() }).eq('id', alert.id).eq('user_id', user.id).select('id').maybeSingle();
      if (linkError) {
        await supabase.from('incidents').delete().eq('id', incident.id).eq('user_id', user.id);
        throw new Error('Incident was created but detection linking failed: ' + linkError.message);
      }
      if (!linkedAlert) {
        await supabase.from('incidents').delete().eq('id', incident.id).eq('user_id', user.id);
        throw new Error('No detection row was updated. Refresh Alerts and try again.');
      }
      setIncidentMessage('Incident created and linked to detection.');
      setIncidentMessageError(false);
      setToast({ type: 'success', message: 'Incident created successfully.' });
      setSelectedIncident(incident);
      setIncidentNotes([]);
      await Promise.all([loadAlerts(), loadIncidents()]);
      setActive('Incidents');
    } catch (error) {
      setIncidentMessageError(true);
      setIncidentMessage('Incident creation failed: ' + (error.message || 'Unknown database error'));
    } finally { setIncidentBusy(null); }
  }

  async function openInvestigation(incident) {
    setSelectedIncident(incident);
    setLoadingInvestigation(true);
    setIncidentNotes([]);
    setInvestigationAlerts([]);
    const [notesResult, alertsResult] = await Promise.all([
      supabase.from('analyst_notes').select('id,body,created_at').eq('incident_id', incident.id).eq('user_id', user.id).order('created_at', { ascending: true }),
      supabase.from('alerts').select('id,title,description,severity,status,rule_id,source_ip,destination_ip,created_at,mitre_tactic,mitre_technique').eq('incident_id', incident.id).eq('user_id', user.id).order('created_at', { ascending: true })
    ]);
    if (notesResult.error || alertsResult.error) { setIncidentMessage('Could not load investigation evidence: ' + (notesResult.error || alertsResult.error).message); setIncidentMessageError(true); }
    else { setIncidentNotes(notesResult.data || []); setInvestigationAlerts(alertsResult.data || []); setIncidentMessage(''); setIncidentMessageError(false); }
    setLoadingInvestigation(false);
  }

  async function saveAnalystNote() {
    if (!selectedIncident || !noteDraft.trim()) return;
    setIncidentBusy(selectedIncident.id);
    try {
      const { data, error } = await supabase.from('analyst_notes').insert({
        user_id: user.id, incident_id: selectedIncident.id, body: noteDraft.trim()
      }).select('id,body,created_at').single();
      if (error) throw error;
      setIncidentNotes(current => [...current, data]);
      setNoteDraft('');
      setIncidentMessage('Analyst note saved.');
      setIncidentMessageError(false);
      setToast({ type: 'success', message: 'Analyst note saved.' });
    } catch (error) {
      setIncidentMessageError(true);
      setIncidentMessage('Could not save note: ' + error.message);
    } finally { setIncidentBusy(null); }
  }

  async function exportIncidentReport(incident) {
    setIncidentBusy(incident.id);
    setIncidentMessage('');
    try {
      const [alertResult, noteResult] = await Promise.all([
        supabase.from('alerts').select('id,rule_id,title,description,severity,status,source_ip,destination_ip,created_at,evidence,capture_id,analysis_id').eq('incident_id', incident.id).eq('user_id', user.id),
        supabase.from('analyst_notes').select('id,body,created_at').eq('incident_id', incident.id).eq('user_id', user.id).order('created_at', { ascending: true })
      ]);
      if (alertResult.error) throw alertResult.error;
      if (noteResult.error) throw noteResult.error;
      const captureIds = [...new Set((alertResult.data || []).map(a => a.capture_id).filter(Boolean))];
      const analysisIds = [...new Set((alertResult.data || []).map(a => a.analysis_id).filter(Boolean))];
      const [captureResult, analysisResultDb] = await Promise.all([
        captureIds.length ? supabase.from('captures').select('id,original_filename,capture_format,file_size_bytes,file_sha256,uploaded_at,status').in('id', captureIds).eq('user_id', user.id) : Promise.resolve({data:[],error:null}),
        analysisIds.length ? supabase.from('analyses').select('id,capture_id,engine_version,packet_count,protocol_summary,findings_summary,started_at,completed_at').in('id', analysisIds).eq('user_id', user.id) : Promise.resolve({data:[],error:null})
      ]);
      if (captureResult.error) throw captureResult.error;
      if (analysisResultDb.error) throw analysisResultDb.error;
      const report = {
        report_type: 'NetForensix Incident Evidence Report',
        generated_at: new Date().toISOString(),
        incident,
        related_alerts: alertResult.data || [],
        analyst_notes: noteResult.data || [],
        evidence_captures: captureResult.data || [],
        analysis_records: analysisResultDb.data || [],
        limitations: 'This report contains records available in the workspace at generation time. Detection findings are rule-based and require analyst validation.'
      };
      const blob = new Blob([JSON.stringify(report, null, 2)], {type:'application/json'});
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = 'netforensix-incident-' + incident.id + '.json';
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      setIncidentMessage('Evidence-linked JSON report exported.');
    } catch (error) {
      setIncidentMessage('Report export failed: ' + error.message);
    } finally { setIncidentBusy(null); }
  }

  async function updateIncidentStatus(incidentId, status) {
    setIncidentBusy(incidentId);
    try {
      const normalizedStatus = status === 'in_progress' ? 'investigating' : status;
      const updates = { status: normalizedStatus, updated_at: new Date().toISOString(), resolved_at: ['resolved','closed'].includes(normalizedStatus) ? new Date().toISOString() : null };
      const { data, error } = await supabase.from('incidents').update(updates).eq('id', incidentId).eq('user_id', user.id).select('id,title,description,severity,status,created_at,updated_at,resolved_at').maybeSingle();
      if (error) throw error;
      if (!data) throw new Error('No incident was updated. Check ownership and row-level security policies.');
      setIncidents(current => current.map(item => item.id === incidentId ? data : item));
      setSelectedIncident(current => current?.id === incidentId ? data : current);
      setToast({ type: 'success', message: 'Incident status updated to ' + normalizedStatus + '.' });
    } catch (error) {
      setIncidentMessageError(true);
      setIncidentMessage('Status update failed: ' + error.message);
    } finally { setIncidentBusy(null); }
  }



  async function uploadCapture() {
    setUploadMessage(''); setUploadError(false);
    if (!selectedFile) { setUploadError(true); setUploadMessage('Choose a PCAP or PCAPNG file first.'); return; }
    if (selectedFile.size <= 0 || selectedFile.size > 50 * 1024 * 1024) { setUploadError(true); setUploadMessage('File must be larger than 0 bytes and no more than 50 MB.'); return; }
    const filename = selectedFile.name;
    const ext = filename.split('.').pop()?.toLowerCase();
    if (!['pcap','pcapng'].includes(ext)) { setUploadError(true); setUploadMessage('Only .pcap and .pcapng files are accepted.'); return; }
    setUploading(true);
    try {
      const safeName = filename.replace(/[^a-zA-Z0-9._-]/g, '_').slice(-120);
      const path = user.id + '/' + crypto.randomUUID() + '-' + safeName;
      const contentType = selectedFile.type || (ext === 'pcapng' ? 'application/x-pcapng' : 'application/vnd.tcpdump.pcap');
      const { data: stored, error: storageError } = await supabase.storage.from('pcap-evidence').upload(path, selectedFile, { contentType, cacheControl: '3600', upsert: false });
      if (storageError) throw storageError;
      const digest = await crypto.subtle.digest('SHA-256', await selectedFile.arrayBuffer());
      const fileSha256 = Array.from(new Uint8Array(digest)).map(byte => byte.toString(16).padStart(2, '0')).join('');
      const { data: record, error: dbError } = await supabase.from('captures').insert({ user_id: user.id, original_filename: filename, storage_path: stored.path, file_size_bytes: selectedFile.size, file_sha256: fileSha256, capture_format: ext, status: 'uploaded' }).select('id,original_filename,storage_path,file_size_bytes,capture_format,status,uploaded_at').single();
      if (dbError) {
        await supabase.storage.from('pcap-evidence').remove([stored.path]);
        throw dbError;
      }
      setCaptures(current => [record, ...current]);
      setSelectedFile(null);
      setUploadMessage('Upload complete. Evidence is stored in your private workspace.');
      setUploadError(false);
      setShowUpload(false);
      setToast({ type: 'success', message: 'PCAP uploaded successfully. Evidence saved to your workspace.' });
    } catch (error) {
      setUploadError(true);
      setUploadMessage(error.message || 'Upload failed. Please try again.');
    } finally { setUploading(false); }
  }
  async function removeSampleCaptures() {
    const samples = captures.filter(item => item.original_filename.toLowerCase() === 'ipv4frags.pcap');
    if (!samples.length) return;
    if (!window.confirm('Delete ' + samples.length + ' test PCAP capture(s), their analysis records, and stored evidence files? This cannot be undone.')) return;
    setIncidentMessage('');
    setUploading(true);
    try {
      const ids = samples.map(item => item.id);
      const paths = samples.map(item => item.storage_path);
      const { error: storageError } = await supabase.storage.from('pcap-evidence').remove(paths);
      if (storageError) throw storageError;
      const { error: alertsError } = await supabase.from('alerts').delete().in('capture_id', ids).eq('user_id', user.id);
      if (alertsError) throw alertsError;
      const { error: analysesError } = await supabase.from('analyses').delete().in('capture_id', ids).eq('user_id', user.id);
      if (analysesError) throw analysesError;
      const { error: capturesError } = await supabase.from('captures').delete().in('id', ids).eq('user_id', user.id);
      if (capturesError) throw capturesError;
      setAnalysisMessage('Removed ' + samples.length + ' test capture(s) and their linked analysis data.');
      setAnalysisError(false);
      await Promise.all([loadCaptures(), loadAnalyses(), loadAlerts(), loadIncidents()]);
    } catch (error) {
      setAnalysisError(true);
      setAnalysisMessage('Test-data cleanup did not finish: ' + error.message + '. Check storage and database records before retrying.');
    } finally { setUploading(false); }
  }

  async function deleteCapture(capture) {
    if (!window.confirm('Delete "' + capture.original_filename + '" and its linked alerts, analysis records, and stored PCAP file? This cannot be undone.')) return;
    setDeletingCaptureId(capture.id);
    try {
      const { error: storageError } = await supabase.storage.from('pcap-evidence').remove([capture.storage_path]);
      if (storageError) throw storageError;
      const { error: alertsError } = await supabase.from('alerts').delete().eq('capture_id', capture.id).eq('user_id', user.id);
      if (alertsError) throw alertsError;
      const { error: analysesError } = await supabase.from('analyses').delete().eq('capture_id', capture.id).eq('user_id', user.id);
      if (analysesError) throw analysesError;
      const { error: captureError } = await supabase.from('captures').delete().eq('id', capture.id).eq('user_id', user.id);
      if (captureError) throw captureError;
      setToast({ type: 'success', message: 'PCAP "' + capture.original_filename + '" and linked evidence deleted.' });
      if (analysisResult?.filename === capture.original_filename) setAnalysisResult(null);
      await Promise.all([loadCaptures(), loadAnalyses(), loadAlerts(), loadIncidents()]);
    } catch (error) {
      setToast({ type: 'error', message: 'Could not delete PCAP: ' + (error.message || 'Unknown error') });
    } finally {
      setDeletingCaptureId(null);
    }
  }

  async function analyzeCapture(capture) {
    setAnalysisMessage('');
    setAnalysisError(false);
    setAnalysisResult(null);
    const analysisLimit = import.meta.env.VITE_ANALYSIS_API_URL ? 50 * 1024 * 1024 : 4 * 1024 * 1024;
    if (capture.file_size_bytes > analysisLimit) {
      setAnalysisError(true);
      setAnalysisMessage('Analysis is limited to ' + (analysisLimit / 1024 / 1024) + ' MB on the currently configured API. Deploy the hosted analysis service and set VITE_ANALYSIS_API_URL to analyze larger captures.');
      return;
    }
    setAnalyzingId(capture.id);
    try {
      const { data: blob, error: downloadError } = await supabase.storage.from('pcap-evidence').download(capture.storage_path);
      if (downloadError) throw downloadError;
      const form = new FormData();
      form.append('file', blob, capture.original_filename);
      const { data: sessionData } = await supabase.auth.getSession();
      const accessToken = sessionData.session?.access_token;
      if (!accessToken) throw new Error('Your session expired. Please sign in again.');
      const apiBase = (import.meta.env.VITE_ANALYSIS_API_URL || '').replace(/\/$/, '');
      const response = await fetch(apiBase ? apiBase + '/analyze' : '/api/analyze', { method: 'POST', headers: { Authorization: 'Bearer ' + accessToken }, body: form });
      const result = await response.json();
      if (!response.ok) throw new Error(result.detail || 'Analysis API request failed.');
      const now = new Date().toISOString();
      const { data: analysis, error: analysisErrorDb } = await supabase.from('analyses').insert({
        user_id: user.id,
        capture_id: capture.id,
        status: 'completed',
        engine_version: '0.3.0',
        started_at: now,
        completed_at: now,
        packet_count: result.packet_count,
        protocol_summary: result.protocol_summary || {},
        findings_summary: { findings: result.findings || [], dns_queries: result.dns_queries || [], top_source_ips: result.top_source_ips || [], top_destination_ips: result.top_destination_ips || [], top_conversations: result.top_conversations || [], http_requests: result.http_requests || [] }
      }).select('id').single();
      if (analysisErrorDb) throw analysisErrorDb;
      const alertRows = (result.findings || []).map(f => ({
        user_id: user.id,
        capture_id: capture.id,
        analysis_id: analysis.id,
        rule_id: f.rule_id,
        title: f.title,
        description: f.description,
        severity: f.severity,
        confidence: Math.round((f.confidence || 0) * 100),
        mitre_tactic: f.mitre_tactic || null,
        mitre_technique: f.mitre_technique || null,
        source_ip: f.source_ip || null,
        destination_ip: f.destination_ip || null,
        evidence: f.evidence || {}
      }));
      if (alertRows.length) {
        const { error: alertsError } = await supabase.from('alerts').insert(alertRows);
        if (alertsError) throw alertsError;
      }
      await supabase.from('captures').update({ status: 'completed' }).eq('id', capture.id).eq('user_id', user.id);
      setAnalysisResult({ ...result, analysis_id: analysis.id, alerts_saved: alertRows.length });
      setAnalysisMessage('Analysis completed. Results and detections were saved to your workspace.');
      await Promise.all([loadCaptures(), loadAnalyses(), loadAlerts(), loadIncidents()]);
    } catch (error) {
      setAnalysisError(true);
      setAnalysisMessage(error.message || 'PCAP analysis failed.');
    } finally {
      setAnalyzingId(null);
    }
  }
  const openAlertCount = alerts.filter(a => !['dismissed','resolved'].includes(a.status)).length;
  const activeIncidentCount = incidents.filter(i => !['resolved','closed'].includes(i.status)).length;
  const totalPackets = analyses.reduce((sum, item) => sum + Number(item.packet_count || 0), 0);
  const visibleAlerts = alerts.filter(a => [a.title,a.detail,a.source,a.id,a.rule_id].join(' ').toLowerCase().includes(query.toLowerCase()) && (alertSeverityFilter === 'all' || String(a.severity).toLowerCase() === alertSeverityFilter) && (alertStatusFilter === 'all' || (a.status || 'new') === alertStatusFilter));
  const visibleIncidents = incidents.filter(item => {
    const matchesText = [item.title,item.description,item.id].join(' ').toLowerCase().includes(incidentSearch.toLowerCase());
    const matchesSeverity = incidentSeverityFilter === 'all' || item.severity === incidentSeverityFilter;
    const matchesStatus = incidentStatusFilter === 'all' || item.status === incidentStatusFilter;
    return matchesText && matchesSeverity && matchesStatus;
  });
  const severityBreakdown = ['critical','high','medium','low'].map(severity => ({
    severity,
    count: alerts.filter(alert => String(alert.severity || '').toLowerCase() === severity).length
  }));
  const maxSeverityCount = Math.max(1, ...severityBreakdown.map(item => item.count));
  const ruleBreakdown = Object.entries(alerts.reduce((counts, alert) => {
    const rule = alert.rule_id || 'Unclassified';
    counts[rule] = (counts[rule] || 0) + 1;
    return counts;
  }, {})).sort((a,b) => b[1]-a[1]).slice(0,4);
  const recentOverviewAlerts = alerts.slice(0,5);
  const unresolvedHigh = alerts.filter(alert => ['critical','high'].includes(String(alert.severity || '').toLowerCase()) && !['dismissed','resolved'].includes(alert.status)).length;
  const latestEvidence = captures[0] || null;
  const latestAnalysis = analyses[0] || null;


  return <div className="app-shell">
    <aside className="sidebar">
      <div className="brand"><div className="brand-mark"><Shield size={21}/></div><div><strong>NetForensix</strong><span>SECURITY OPERATIONS</span></div></div>
      <div className="workspace-label">WORKSPACE</div>
      <nav>{nav.map(item => <button key={item.label} className={active===item.label?'nav-item active':'nav-item'} onClick={()=>setActive(item.label)}><item.icon size={17}/><span>{item.label}</span>{item.count && <small>{item.count}</small>}</button>)}</nav>
      <div className="sidebar-bottom"><div className="status-card"><span className="pulse"></span><div><b>Workspace status</b><small>Authenticated analyst session</small></div><ShieldCheck size={16}/></div><button className="nav-item" onClick={()=>window.open("https://supabase.com/dashboard/project/wgjmuzfjoorbmsbtketv","_blank","noopener,noreferrer")}><SlidersHorizontal size={17}/>Database settings</button><button className="nav-item" onClick={()=>window.open("https://github.com/uday0103/NetForensix#readme","_blank","noopener,noreferrer")}><CircleHelp size={17}/>Documentation</button><div className="profile"><div className="avatar">{(user?.email || "A").slice(0,1).toUpperCase()}</div><div><b>{user?.email || "Signed-in analyst"}</b><small>Authenticated workspace</small></div><button className="signout-button" onClick={onSignOut}>Sign out</button></div></div>
    </aside>

    <main className="main">
      <header className="topbar"><div className="crumb">Workspace <span>/</span> <b>{active}</b></div><div className="top-actions"><div className="env"><i/> AUTHENTICATED</div><button className="icon-button" aria-label="View detection queue" onClick={()=>setActive('Alerts')}><Bell size={18}/></button><div className="top-avatar">{(user?.email || "A").slice(0,1).toUpperCase()}</div></div></header>
      <section className="content" id="overview">
        <div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-dot"/> NETWORK DEFENSE CENTER</div><h1>{active === 'Overview' ? 'Security overview' : active}</h1><p>{({ 'Overview':'Monitor your network evidence and security operations at a glance.','PCAP Analysis':'Upload, inspect, and analyze packet-capture evidence.','Alerts':'Review and triage detections generated from your PCAP analyses.','Incidents':'Manage investigations, analyst notes, and evidence reports.','Network Map':'Explore endpoints, DNS observations, and conversations from analyzed traffic.','Reports':'Review detection trends and export workspace summaries.'})[active]}</p></div>{['Overview','PCAP Analysis'].includes(active) && <button className="primary-button" onClick={()=>setShowUpload(true)}><FileUp size={17}/> Upload PCAP</button>}</div>

        {active === 'Overview' && <>
          <div className="soc-intro">
            <div><div className="eyebrow"><span className="eyebrow-dot"/> ANALYST WORKSPACE / NETWORK TELEMETRY</div><h1>Operations overview</h1><p>Evidence-led visibility across packet captures, detections and active investigations.</p></div>
            <div className="soc-intro-actions"><span className="scope-chip"><span/> PCAP ANALYSIS SCOPE</span><button className="primary-button" onClick={()=>setShowUpload(true)}><FileUp size={16}/> Ingest evidence</button></div>
          </div>
          <div className="ops-strip">
            <div><span className="ops-indicator good"/> <b>Workspace authenticated</b><small>Private analyst session</small></div>
            <div><span className="ops-indicator cyan"/> <b>Analysis engine</b><small>Scapy · on-demand processing</small></div>
            <div><span className="ops-indicator neutral"/> <b>Telemetry source</b><small>{captures.length} stored capture(s)</small></div>
            <div className="ops-strip-note">No live packet monitoring</div>
          </div>
          <div className="ops-kpis">
            <div className="ops-kpi"><span>CAPTURE FILES</span><strong>{captures.length}</strong><small>Private evidence store</small><FileSearch size={18}/></div>
            <div className="ops-kpi"><span>UNRESOLVED ALERTS</span><strong>{openAlertCount}</strong><small>{unresolvedHigh} critical / high priority</small><ShieldAlert size={18}/></div>
            <div className="ops-kpi"><span>ACTIVE INCIDENTS</span><strong>{activeIncidentCount}</strong><small>Open investigations</small><Fingerprint size={18}/></div>
            <div className="ops-kpi"><span>PACKETS PROCESSED</span><strong>{totalPackets.toLocaleString()}</strong><small>{analyses.length} completed analysis run(s)</small><Activity size={18}/></div>
          </div>
          <div className="ops-main-grid">
            <section className="panel ops-detections">
              <div className="ops-panel-head"><div><span className="ops-overline">DETECTION QUEUE</span><h2>Recent findings</h2><p>Latest rule-based findings from analyzed PCAP evidence.</p></div><button className="text-action" onClick={()=>setActive('Alerts')}>Open alert queue <ArrowUpRight size={13}/></button></div>
              {loadingAlerts ? <div className="empty">Loading detections…</div> : recentOverviewAlerts.length ? <div className="ops-alert-list">
                {recentOverviewAlerts.map(alert=><button className="ops-alert-row" key={alert.id} onClick={()=>setActive('Alerts')}><span className={'ops-severity-mark '+String(alert.severity||'low').toLowerCase()} /><span className="ops-alert-copy"><b>{alert.title || alert.rule_id || 'Detection'}</b><small>{alert.rule_id || 'Rule not specified'} · {alert.source_ip || 'Source unavailable'}{alert.destination_ip ? ' → '+alert.destination_ip : ''}</small></span><span className={'severity '+String(alert.severity||'low').toLowerCase()}>{String(alert.severity||'low').toUpperCase()}</span><span className="ops-alert-time">{new Date(alert.created_at).toLocaleDateString()}</span></button>)}
              </div> : <div className="ops-empty"><ShieldCheck size={22}/><b>No detections recorded</b><span>Upload and analyze an authorized PCAP to populate the detection queue.</span></div>}
              <div className="ops-panel-foot"><span>{alerts.length} total saved detections</span><span>Analyst validation required</span></div>
            </section>
            <div className="ops-side-stack">
              <section className="panel ops-severity"><div className="ops-panel-head"><div><span className="ops-overline">SEVERITY PROFILE</span><h2>Detection distribution</h2></div><span className="ops-total">{alerts.length} total</span></div>
                {severityBreakdown.map(item=><div className="severity-meter" key={item.severity}><span>{item.severity}</span><div><i className={item.severity} style={{width:(item.count/maxSeverityCount*100)+'%'}}/></div><b>{item.count}</b></div>)}
                <p className="ops-hint">Counts reflect saved alerts in this workspace, not live network activity.</p>
              </section>
              <section className="panel ops-source"><div className="ops-panel-head"><div><span className="ops-overline">EVIDENCE STATUS</span><h2>Latest analysis</h2></div><Activity size={17}/></div>
                {latestAnalysis ? <div className="ops-evidence-detail"><b>{latestEvidence?.original_filename || 'Latest capture'}</b><span>{Number(latestAnalysis.packet_count||0).toLocaleString()} packets processed</span><small>{latestAnalysis.created_at ? new Date(latestAnalysis.created_at).toLocaleString() : 'Analysis timestamp unavailable'}</small></div> : <div className="ops-no-evidence">No analysis runs yet. <button onClick={()=>setActive('PCAP Analysis')}>View PCAP evidence</button></div>}
                <div className="ops-source-footer"><span>Stored captures</span><b>{captures.length}</b><span>Analysis runs</span><b>{analyses.length}</b></div>
              </section>
            </div>
          </div>
          <div className="ops-bottom-grid">
            <section className="panel ops-rules"><div className="ops-panel-head"><div><span className="ops-overline">RULE ACTIVITY</span><h2>Most frequent detections</h2></div><span className="ops-total">TOP RULES</span></div>
              {ruleBreakdown.length ? ruleBreakdown.map(([rule,count])=><div className="rule-row" key={rule}><code>{rule}</code><span>{count} event(s)</span></div>) : <div className="ops-no-evidence">No rule activity recorded yet.</div>}
            </section>
            <section className="panel ops-next"><div><span className="ops-overline">ANALYST ACTION</span><h2>Continue investigation</h2><p>Review high-priority findings, validate supporting packet evidence and promote confirmed activity into an incident.</p></div><div className="ops-next-actions"><button className="outline-button" onClick={()=>setActive('Alerts')}>Review detections</button><button className="outline-button" onClick={()=>setActive('Incidents')}>Open incidents</button></div></section>
          </div>
        </>}
        {active === 'PCAP Analysis' && <>
        <section className="panel captures-panel" id="captures"><div className="panel-heading"><div><h2>Recent PCAP evidence</h2><p>Files stored in your private account.</p></div><div className="table-actions"><button className="outline-button" onClick={loadCaptures}>Refresh</button>{captures.some(file=>file.original_filename.toLowerCase()==='ipv4frags.pcap') && <button className="outline-button" onClick={removeSampleCaptures} disabled={uploading}>Remove test captures</button>}</div></div><div className="table-wrap"><table><thead><tr><th>FILE</th><th>FORMAT</th><th>SIZE</th><th>STATUS</th><th>UPLOADED</th><th>ACTION</th></tr></thead><tbody>{loadingCaptures ? <tr><td colSpan="6" className="empty">Loading captures…</td></tr> : captures.length ? captures.map(file=><tr key={file.id}><td><div className="alert-title">{file.original_filename}</div><div className="alert-detail">{file.id.slice(0,8)}</div></td><td className="mono">{file.capture_format.toUpperCase()}</td><td className="mono">{(file.file_size_bytes/1024/1024).toFixed(2)} MB</td><td><span className="severity low">{file.status}</span></td><td className="mono muted">{new Date(file.uploaded_at).toLocaleString()}</td><td><div className="table-actions"><button className="outline-button" onClick={()=>analyzeCapture(file)} disabled={!!analyzingId || !!deletingCaptureId}>{analyzingId===file.id ? "Analyzing…" : "Analyze"}</button><button className="outline-button" onClick={()=>deleteCapture(file)} disabled={!!deletingCaptureId || !!analyzingId} title="Delete this PCAP and its linked records">{deletingCaptureId===file.id ? "Removing…" : <><Trash2 size={14}/> Remove</>}</button></div></td></tr>) : <tr><td colSpan="6" className="empty">No PCAP evidence uploaded yet.</td></tr>}</tbody></table></div><div className="table-footer"><span>{captures.length} stored capture(s)</span><span>Private bucket · Owner-only access</span></div></section>
        {(analysisMessage || analysisResult) && <section className="panel analysis-results"><div className="panel-heading"><div><h2>PCAP analysis result</h2><p>{analysisMessage}</p></div></div>
          {analysisError && <div className="upload-feedback error">{analysisMessage}</div>}
          {analysisResult && <>
            <div className="metric-grid"><Metric icon={Activity} label="Packets parsed" value={String(analysisResult.packet_count)} sub={analysisResult.filename} tone="blue"/><Metric icon={Network} label="Protocols" value={String(Object.keys(analysisResult.protocol_summary || {}).length)} sub="Observed protocol types" tone="green"/><Metric icon={ShieldAlert} label="Detections" value={String((analysisResult.findings || []).length)} sub={analysisResult.alerts_saved + " saved alert(s)"} tone="orange"/><Metric icon={Wifi} label="Capture size" value={(analysisResult.capture_bytes/1024).toFixed(1)+" KB"} sub="Parsed by Scapy" tone="purple"/></div>
            <h3>Protocol summary</h3><pre className="analysis-json">{JSON.stringify(analysisResult.protocol_summary, null, 2)}</pre>
            <h3>Detection findings</h3>{analysisResult.findings?.length ? analysisResult.findings.map((f,i)=><div className="finding-row" key={f.rule_id+i}><b>{f.title}</b><span className={"severity "+f.severity}>{f.severity}</span><p>{f.description}</p><small>{f.rule_id} · Confidence {Math.round((f.confidence || 0)*100)}%</small></div>) : <p className="empty">No configured rules matched this capture. This does not prove the traffic is benign.</p>}
            <h3>Top source IPs</h3><pre className="analysis-json">{JSON.stringify(analysisResult.top_source_ips, null, 2)}</pre>
          </>}
        </section>}
        </>}
        {active === 'Network Map' && <>
        <section className="panel network-panel" id="network-map">
          <div className="panel-heading"><div><h2>Network traffic map</h2><p>Observed endpoints and conversations from the latest completed analysis.</p></div><span className="live-pill"><i/> EVIDENCE-BASED</span></div>
          {analyses[0]?.findings_summary ? <>
            <div className="network-summary">
              <div><b>{(analyses[0].findings_summary.top_source_ips || []).length}</b><span>Source endpoints</span></div>
              <div><b>{(analyses[0].findings_summary.top_destination_ips || []).length}</b><span>Destination endpoints</span></div>
              <div><b>{(analyses[0].findings_summary.top_conversations || []).length}</b><span>Top conversations</span></div>
              <div><b>{(analyses[0].findings_summary.dns_queries || []).length}</b><span>DNS names</span></div>
            </div>
            <h3>Top network conversations</h3>
            {(analyses[0].findings_summary.top_conversations || []).length ? <div className="table-wrap"><table><thead><tr><th>FLOW</th><th>PACKETS</th></tr></thead><tbody>{analyses[0].findings_summary.top_conversations.map((flow,index)=><tr key={index}><td className="mono">{flow.conversation}</td><td>{flow.packets}</td></tr>)}</tbody></table></div> : <p className="empty">No TCP conversations were present in the latest capture.</p>}
            <h3>DNS query observations</h3>
            {(analyses[0].findings_summary.dns_queries || []).length ? <div className="table-wrap"><table><thead><tr><th>DOMAIN</th><th>QUERIES</th></tr></thead><tbody>{analyses[0].findings_summary.dns_queries.map((item,index)=><tr key={index}><td className="mono">{item.domain}</td><td>{item.queries}</td></tr>)}</tbody></table></div> : <p className="empty">No DNS query names recorded in the latest analysis.</p>}
          </> : <p className="empty">Analyze a PCAP to populate evidence-backed endpoint and traffic observations. This view does not invent or simulate network nodes.</p>}
          <div className="table-footer"><span>Latest analysis only</span><span>Derived from parsed PCAP evidence</span></div>
        </section>
        </>}
        {active === 'Alerts' && <>
        <section className="panel alerts-panel" id="alerts"><div className="panel-heading alerts-heading"><div><h2>Detection queue</h2><p>Rule-based findings saved from your PCAP analyses.</p></div><div className="table-actions"><div className="search-box"><Search size={15}/><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="Search detections"/></div><select className="filter-select" value={alertSeverityFilter} onChange={e=>setAlertSeverityFilter(e.target.value)} aria-label="Filter alerts by severity"><option value="all">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select><select className="filter-select" value={alertStatusFilter} onChange={e=>setAlertStatusFilter(e.target.value)} aria-label="Filter alerts by status"><option value="all">All statuses</option><option value="new">New</option><option value="triaged">Triaged</option><option value="resolved">Resolved</option><option value="dismissed">Dismissed</option></select><button className="outline-button" onClick={loadAlerts}><ArrowDownToLine size={15}/> Refresh alerts</button></div></div><div className="table-wrap"><table><thead><tr><th>DETECTION</th><th>SOURCE IP</th><th>SEVERITY</th><th>TIME</th><th></th></tr></thead><tbody>{loadingAlerts ? <tr><td colSpan="5" className="empty">Loading saved detections…</td></tr> : visibleAlerts.map(a=><tr key={a.id}><td><div className="alert-title">{a.title}</div><div className="alert-detail">{a.id} · {a.detail}</div><div className="alert-detail">{a.destination_ip ? "Destination: "+a.destination_ip+" · " : ""}{a.mitre_tactic ? "MITRE: "+a.mitre_tactic+" / "+a.mitre_technique : "MITRE mapping unavailable"}</div></td><td className="mono">{a.source}</td><td><span className={'severity '+a.severity.toLowerCase()}>{a.severity}</span></td><td className="mono muted">{a.time}</td><td><div className="alert-actions">{a.incident_id ? <span className="severity low">Linked</span> : <button className="outline-button" onClick={()=>createIncident(a)} disabled={!!incidentBusy}>{incidentBusy===a.id ? 'Working…' : 'Create incident'}</button>}<select className="filter-select alert-status-select" aria-label="Update alert status" value={a.status || 'new'} disabled={!!incidentBusy} onChange={e=>updateAlertStatus(a.id,e.target.value)}><option value="new">New</option><option value="triaged">Triaged</option><option value="resolved">Resolved</option><option value="dismissed">Dismissed</option></select></div></td></tr>)}{!loadingAlerts && visibleAlerts.length===0 && <tr><td colSpan="5" className="empty">No saved detections yet. Analyze a PCAP to populate this queue.</td></tr>}</tbody></table></div><div className="table-footer"><span>Showing {visibleAlerts.length} saved detection(s)</span><span>Detection engine: <b>Scapy · Rule-based</b></span></div></section>
        </>}
        {active === 'Incidents' && <>
        <section className="panel incidents-panel" id="incidents">
          <div className="panel-heading"><div><h2>Incident management</h2><p>Track investigations created from saved detections.</p></div><button className="outline-button" onClick={loadIncidents}>Refresh incidents</button></div>
          {incidentMessage && <div className={incidentMessageError ? 'upload-feedback error' : 'upload-feedback'}>{incidentMessage}</div>}
          <div className="incident-filters"><label className="search-box"><Search size={14}/><input value={incidentSearch} onChange={e=>setIncidentSearch(e.target.value)} placeholder="Search incidents…"/></label><select className="incident-status" value={incidentSeverityFilter} onChange={e=>setIncidentSeverityFilter(e.target.value)}><option value="all">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select><select className="incident-status" value={incidentStatusFilter} onChange={e=>setIncidentStatusFilter(e.target.value)}><option value="all">All statuses</option><option value="open">Open</option><option value="investigating">Investigating</option><option value="contained">Contained</option><option value="resolved">Resolved</option><option value="closed">Closed</option></select></div>
          <div className="table-wrap"><table><thead><tr><th>INCIDENT</th><th>SEVERITY</th><th>STATUS</th><th>CREATED</th><th>UPDATE STATUS</th></tr></thead><tbody>
            {loadingIncidents ? <tr><td colSpan="5" className="empty">Loading incidents…</td></tr> : visibleIncidents.length ? visibleIncidents.map(item=><tr key={item.id}>
              <td><div className="alert-title">{item.title}</div><div className="alert-detail">{item.id.slice(0,8)} · {item.description || 'No description'}</div><button className="text-action" onClick={()=>openInvestigation(item)}>Open investigation</button></td>
              <td><span className={'severity '+item.severity}>{item.severity}</span></td><td><span className="severity low">{item.status}</span></td>
              <td className="mono muted">{new Date(item.created_at).toLocaleString()}</td>
              <td><select className="incident-status" value={item.status} disabled={!!incidentBusy} onChange={e=>updateIncidentStatus(item.id,e.target.value)}><option value="open">Open</option><option value="investigating">Investigating</option><option value="contained">Contained</option><option value="resolved">Resolved</option><option value="closed">Closed</option></select><button className="text-action" disabled={!!incidentBusy} onClick={()=>exportIncidentReport(item)}>Export report</button></td>
            </tr>) : <tr><td colSpan="5" className="empty">No matching incidents. Clear the search or create an incident from a saved detection.</td></tr>}
          </tbody></table></div><div className="table-footer"><span>Showing {visibleIncidents.length} of {incidents.length} incident(s)</span><span>Owner-scoped workspace records</span></div>
          {selectedIncident && <div className="investigation-detail">
            <div className="panel-heading"><div><h3>Investigation workspace</h3><p>{selectedIncident.title} · {selectedIncident.id}</p></div><button className="outline-button" onClick={()=>setSelectedIncident(null)}>Close</button></div>
             <div className="investigation-evidence"><div className="evidence-heading"><b>Linked detections</b><span>{investigationAlerts.length} alert(s)</span></div>{investigationAlerts.length ? investigationAlerts.map(alert=><div className="linked-alert" key={alert.id}><div><b>{alert.title}</b><span>{alert.rule_id || 'Detection'} · {alert.source_ip || 'Unknown source'}{alert.destination_ip ? ' → '+alert.destination_ip : ''}</span><small>{alert.mitre_tactic ? alert.mitre_tactic+' / '+alert.mitre_technique : 'MITRE mapping not recorded'}</small></div><span className={'severity '+String(alert.severity || 'low').toLowerCase()}>{alert.severity}</span></div>) : <p className="empty">No linked detections.</p>}</div>
             <div className="timeline"><div className="timeline-item"><b>Incident created</b><span>{new Date(selectedIncident.created_at).toLocaleString()}</span></div>{selectedIncident.updated_at && selectedIncident.updated_at!==selectedIncident.created_at && <div className="timeline-item"><b>Incident last updated</b><span>{new Date(selectedIncident.updated_at).toLocaleString()} · {selectedIncident.status}</span></div>}{investigationAlerts.map(alert=><div className="timeline-item" key={'alert-'+alert.id}><b>Detection linked · {alert.title}</b><span>{new Date(alert.created_at).toLocaleString()} · {alert.severity} · {alert.status}</span></div>)}{incidentNotes.map(note=><div className="timeline-item" key={note.id}><b>Analyst note</b><span>{new Date(note.created_at).toLocaleString()}</span><p>{note.body}</p></div>)}{selectedIncident.resolved_at && <div className="timeline-item"><b>Incident resolved</b><span>{new Date(selectedIncident.resolved_at).toLocaleString()}</span></div>}</div>
            <div className="notes-composer"><textarea value={noteDraft} onChange={e=>setNoteDraft(e.target.value.slice(0,5000))} maxLength={5000} placeholder="Add an evidence-based analyst note…" rows="3"/><button className="primary-button" disabled={!noteDraft.trim() || !!incidentBusy} onClick={saveAnalystNote}>{incidentBusy===selectedIncident.id ? 'Saving…' : 'Save note'}</button></div>
            {loadingInvestigation && <p className="empty">Loading investigation notes…</p>}{!loadingInvestigation && incidentNotes.length===0 && <p className="empty">No analyst notes yet. Add the first evidence-based note above.</p>}
          </div>}
        </section>
        </>}
        {active === 'Reports' && <>
        <section className="panel reports-panel">
          <div className="panel-heading"><div><h2>SOC operations report</h2><p>Live aggregates from saved workspace records.</p></div><button className="outline-button" onClick={()=>{const rows=[['ID','Title','Rule','Severity','Status','Source IP','Destination IP','MITRE tactic','MITRE technique','Created'],...alerts.map(a=>[a.id,a.title,a.rule_id,a.severity,a.status,a.source_ip,a.destination_ip,a.mitre_tactic,a.mitre_technique,a.created_at])];const csv=rows.map(row=>row.map(v=>{const value=String(v??'');const safe=/^[=+\\-@]/.test(value.trimStart())?"'"+value:value;return '"'+safe.replace(/"/g,'""')+'"';}).join(',')).join(String.fromCharCode(13,10));const url=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));const link=document.createElement('a');link.href=url;link.download='netforensix-alerts.csv';link.click();URL.revokeObjectURL(url);}}><Download size={14}/> Export alerts CSV</button></div>
          <div className="network-summary"><div><b>{captures.length}</b><span>Evidence captures</span></div><div><b>{analyses.length}</b><span>Analyses</span></div><div><b>{alerts.length}</b><span>Detections</span></div><div><b>{incidents.length}</b><span>Incidents</span></div></div>
          <h3>Detection severity distribution</h3>
          <div className="report-bars">{['critical','high','medium','low'].map(level=>{const count=alerts.filter(a=>String(a.severity).toLowerCase()===level).length;return <div className="report-bar-row" key={level}><span>{level}</span><div className="report-bar-track"><i style={{width:(alerts.length?count/alerts.length*100:0)+'%'}}/></div><b>{count}</b></div>})}</div>
          <h3>Incident lifecycle</h3><div className="report-counts">{['open','investigating','contained','resolved','closed'].map(status=><div key={status}><b>{incidents.filter(i=>i.status===status).length}</b><span>{status}</span></div>)}</div>
          <div className="table-footer"><span>{totalPackets.toLocaleString()} packets across saved analyses</span><span>Authenticated account data only</span></div>
        </section>
        </>}
        <footer>NETFORENSIX <span>•</span> Turning Network Traffic into Security Intelligence <span className="footer-right">Build v0.3.0 · Scapy analysis</span></footer>
      </section>
    </main>
    {toast && <div className={'app-toast ' + toast.type} role="status"><span>{toast.message}</span><button onClick={() => setToast(null)} aria-label="Dismiss notification"><X size={15}/></button></div>}
    {showUpload && <div className="modal-backdrop" onClick={()=>setShowUpload(false)}><div className="modal" onClick={e=>e.stopPropagation()}><div className="modal-head"><div><h2>Prepare PCAP upload</h2><p>Authorized network captures only.</p></div><button className="icon-button" onClick={()=>setShowUpload(false)}><X size={18}/></button></div><label className="file-picker"><UploadCloud size={23}/><b>{selectedFile ? selectedFile.name : 'Choose a PCAP / PCAPNG file'}</b><span>{selectedFile ? (selectedFile.size/1024/1024).toFixed(2)+' MB' : 'Maximum file size: 50 MB'}</span><input type="file" accept=".pcap,.pcapng,application/vnd.tcpdump.pcap,application/octet-stream" onChange={e=>setSelectedFile(e.target.files?.[0] || null)}/></label>{selectedFile && selectedFile.size > 50*1024*1024 && <p className="validation">File exceeds the 50 MB limit.</p>}<div className={uploadError ? "upload-feedback error" : "upload-feedback"}>{uploadMessage || "Only authorized PCAP evidence is accepted. Files are stored privately under your user ID."}</div><div className="modal-actions"><button className="outline-button" onClick={()=>setShowUpload(false)} disabled={uploading}>Close</button><button className="primary-button" onClick={uploadCapture} disabled={uploading || !selectedFile}>{uploading ? "Uploading…" : "Upload evidence"}</button></div></div></div>}
  </div>;
}

function Metric({icon:Icon,label,value,sub,tone}) { return <div className="metric-card"><div className={'metric-icon '+tone}><Icon size={18}/></div><div className="metric-label">{label}</div><div className="metric-value">{value}</div><div className="metric-sub">{sub}</div></div> }

export default App;
