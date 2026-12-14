import { useState } from 'react';
import {
  Activity, AlertTriangle, ArrowDownToLine, ArrowUpRight, Bell, ChevronDown,
  CircleHelp, Clock3, FileSearch, FileUp, Fingerprint, Gauge, LayoutDashboard,
  Network, Search, Shield, ShieldAlert, ShieldCheck, SlidersHorizontal,
  UploadCloud, Wifi, X
} from 'lucide-react';

const initialAlerts = [
  { id:'AL-2048', title:'Unusual DNS query volume', detail:'Repeated queries to a newly observed domain', severity:'High', source:'10.0.4.23', time:'12:42:18' },
  { id:'AL-2047', title:'Possible port scan pattern', detail:'Sequential connection attempts across multiple ports', severity:'Medium', source:'192.168.1.84', time:'12:36:02' },
  { id:'AL-2046', title:'Cleartext credential indicator', detail:'Potential sensitive string observed in application payload', severity:'High', source:'10.0.2.19', time:'12:21:44' },
  { id:'AL-2045', title:'Unusual outbound data volume', detail:'Outbound transfer exceeded the configured baseline', severity:'Low', source:'10.0.1.12', time:'11:58:09' },
];

const nav = [
  { label:'Overview', icon:LayoutDashboard },
  { label:'PCAP Analysis', icon:FileSearch },
  { label:'Alerts', icon:ShieldAlert, count:'4' },
  { label:'Incidents', icon:Fingerprint },
  { label:'Network Map', icon:Network },
];

function App({ user, onSignOut }) {
  const [active, setActive] = useState('Overview');
  const [query, setQuery] = useState('');
  const [showUpload, setShowUpload] = useState(false);
  const [selectedFile, setSelectedFile] = useState(null);
  const [alerts, setAlerts] = useState(initialAlerts);
  const visibleAlerts = alerts.filter(a => [a.title,a.detail,a.source,a.id].join(' ').toLowerCase().includes(query.toLowerCase()));

  return <div className="app-shell">
    <aside className="sidebar">
      <div className="brand"><div className="brand-mark"><Shield size={21}/></div><div><strong>NetForensix</strong><span>SECURITY OPERATIONS</span></div></div>
      <div className="workspace-label">WORKSPACE</div>
      <nav>{nav.map(item => <button key={item.label} className={active===item.label?'nav-item active':'nav-item'} onClick={()=>setActive(item.label)}><item.icon size={17}/><span>{item.label}</span>{item.count && <small>{item.count}</small>}</button>)}</nav>
      <div className="sidebar-bottom"><div className="status-card"><span className="pulse"></span><div><b>Platform status</b><small>Core services online</small></div><ShieldCheck size={16}/></div><button className="nav-item"><SlidersHorizontal size={17}/>Settings</button><button className="nav-item"><CircleHelp size={17}/>Documentation</button><div className="profile"><div className="avatar">{(user?.email || "A").slice(0,1).toUpperCase()}</div><div><b>{user?.email || "Signed-in analyst"}</b><small>Authenticated workspace</small></div><button className="signout-button" onClick={onSignOut}>Sign out</button></div></div>
    </aside>

    <main className="main">
      <header className="topbar"><div className="crumb">Workspace <span>/</span> <b>{active}</b></div><div className="top-actions"><div className="env"><i/> DEVELOPMENT</div><button className="icon-button" aria-label="Notifications"><Bell size={18}/><em/></button><div className="top-avatar">{(user?.email || "A").slice(0,1).toUpperCase()}</div></div></header>
      <section className="content">
        <div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-dot"/> NETWORK DEFENSE CENTER</div><h1>{active === 'Overview' ? 'Security overview' : active}</h1><p>Monitor network evidence, investigate detections, and manage incidents.</p></div><button className="primary-button" onClick={()=>setShowUpload(true)}><FileUp size={17}/> Upload PCAP</button></div>

        <div className="notice"><div className="notice-icon"><Activity size={18}/></div><div><b>Development workspace</b><span>Dashboard interface is scaffolded. Live packet ingestion and detection processing are the next build steps.</span></div><span className="notice-tag">PHASE 1</span></div>

        <div className="metric-grid">
          <Metric icon={FileSearch} label="PCAP captures" value="0" sub="No captures uploaded" tone="blue"/>
          <Metric icon={ShieldAlert} label="Open alerts" value="0" sub="Awaiting first analysis" tone="orange"/>
          <Metric icon={Fingerprint} label="Active incidents" value="0" sub="No incidents created" tone="purple"/>
          <Metric icon={Wifi} label="Packets analyzed" value="0" sub="Analysis engine pending" tone="green"/>
        </div>

        <div className="section-grid">
          <section className="panel upload-panel"><div className="panel-heading"><div><h2>Start an investigation</h2><p>Upload an authorized packet capture to begin analysis.</p></div><span className="panel-icon"><UploadCloud size={19}/></span></div><button className="dropzone" onClick={()=>setShowUpload(true)}><div className="upload-symbol"><UploadCloud size={23}/></div><b>Upload a PCAP / PCAPNG file</b><span>Choose a capture file to prepare an investigation</span><small>PCAP · PCAPNG · Max 50 MB</small></button><div className="panel-foot"><ShieldCheck size={14}/> Evidence storage is private and access-controlled.</div></section>
          <section className="panel activity-panel"><div className="panel-heading"><div><h2>Investigation workflow</h2><p>Core analysis pipeline</p></div><span className="live-pill"><i/> READY FOR BUILD</span></div><div className="workflow">{[['01','Capture upload','Store evidence securely'],['02','Packet parsing','Extract protocol and flow metadata'],['03','Detection engine','Evaluate evidence against rules'],['04','Analyst review','Triage alerts and create incidents']].map(([n,t,d],i)=><div className="workflow-step" key={n}><div className="step-num">{n}</div><div><b>{t}</b><span>{d}</span></div>{i<3 && <div className="step-line"/>}</div>)}</div></section>
        </div>

        <section className="panel alerts-panel"><div className="panel-heading alerts-heading"><div><h2>Detection queue</h2><p>Illustrative interface rows — not live detections.</p></div><div className="table-actions"><div className="search-box"><Search size={15}/><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="Search detections"/></div><button className="outline-button" onClick={()=>setAlerts(initialAlerts)}><ArrowDownToLine size={15}/> Reset demo</button></div></div><div className="table-wrap"><table><thead><tr><th>DETECTION</th><th>SOURCE IP</th><th>SEVERITY</th><th>TIME</th><th></th></tr></thead><tbody>{visibleAlerts.map(a=><tr key={a.id}><td><div className="alert-title">{a.title}</div><div className="alert-detail">{a.id} · {a.detail}</div></td><td className="mono">{a.source}</td><td><span className={'severity '+a.severity.toLowerCase()}>{a.severity}</span></td><td className="mono muted">{a.time}</td><td><button className="row-action" aria-label="Open alert"><ArrowUpRight size={16}/></button></td></tr>)}{visibleAlerts.length===0 && <tr><td colSpan="5" className="empty">No matching demo rows.</td></tr>}</tbody></table></div><div className="table-footer"><span>Showing {visibleAlerts.length} illustrative rows</span><span>Detection engine: <b>Not connected</b></span></div></section>
        <footer>NETFORENSIX <span>•</span> Turning Network Traffic into Security Intelligence <span className="footer-right">Build v0.1.0 · Development</span></footer>
      </section>
    </main>
    {showUpload && <div className="modal-backdrop" onClick={()=>setShowUpload(false)}><div className="modal" onClick={e=>e.stopPropagation()}><div className="modal-head"><div><h2>Prepare PCAP upload</h2><p>Authorized network captures only.</p></div><button className="icon-button" onClick={()=>setShowUpload(false)}><X size={18}/></button></div><label className="file-picker"><UploadCloud size={23}/><b>{selectedFile ? selectedFile.name : 'Choose a PCAP / PCAPNG file'}</b><span>{selectedFile ? (selectedFile.size/1024/1024).toFixed(2)+' MB' : 'Maximum file size: 50 MB'}</span><input type="file" accept=".pcap,.pcapng,application/vnd.tcpdump.pcap,application/octet-stream" onChange={e=>setSelectedFile(e.target.files?.[0] || null)}/></label>{selectedFile && selectedFile.size > 50*1024*1024 && <p className="validation">File exceeds the 50 MB limit.</p>}<div className="modal-warning"><AlertTriangle size={16}/> Upload service is not connected yet. Selecting a file does not transmit it.</div><button className="primary-button full" onClick={()=>setShowUpload(false)}>Close</button></div></div>}
  </div>;
}

function Metric({icon:Icon,label,value,sub,tone}) { return <div className="metric-card"><div className={'metric-icon '+tone}><Icon size={18}/></div><div className="metric-label">{label}</div><div className="metric-value">{value}</div><div className="metric-sub">{sub}</div></div> }

export default App;
