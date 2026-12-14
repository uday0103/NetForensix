import { useEffect, useState } from 'react';
import { Activity, Shield, Mail, LockKeyhole, Eye, EyeOff, LoaderCircle, AlertCircle, CheckCircle2 } from 'lucide-react';
import Dashboard from './Dashboard.jsx';
import { isSupabaseConfigured, supabase } from './lib/supabase.js';

export default function App() {
  const [session, setSession] = useState(null);
  const [loading, setLoading] = useState(true);
  const [mode, setMode] = useState('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState(null);

  useEffect(() => {
    if (!supabase) { setLoading(false); return; }
    supabase.auth.getSession().then(({ data }) => {
      setSession(data.session);
      setLoading(false);
    });
    const { data: listener } = supabase.auth.onAuthStateChange((_event, nextSession) => {
      setSession(nextSession);
      setLoading(false);
    });
    return () => listener.subscription.unsubscribe();
  }, []);

  async function submitAuth(event) {
    event.preventDefault();
    setMessage(null);
    if (!email.trim() || !password) {
      setMessage({ type: 'error', text: 'Enter your email and password.' });
      return;
    }
    if (mode === 'signup' && password.length < 12) {
      setMessage({ type: 'error', text: 'Use a password with at least 12 characters.' });
      return;
    }
    if (email.trim().length > 254 || password.length > 128) {
      setMessage({ type: 'error', text: 'Email or password exceeds the allowed length.' });
      return;
    }
    setBusy(true);
    try {
      if (mode === 'signup') {
        const { data, error } = await supabase.auth.signUp({
          email: email.trim(),
          password,
          options: { emailRedirectTo: window.location.origin },
        });
        if (error) throw error;
        if (data.session) setMessage({ type: 'success', text: 'Account created. Signing you in…' });
        else setMessage({ type: 'success', text: 'Account created. Check your email to confirm the address, then sign in.' });
      } else {
        const { error } = await supabase.auth.signInWithPassword({ email: email.trim(), password });
        if (error) throw error;
      }
    } catch (error) {
      setMessage({ type: 'error', text: error.message || 'Authentication failed. Please try again.' });
    } finally {
      setBusy(false);
    }
  }

  if (loading) return <div className="auth-loading"><LoaderCircle className="spin" size={26}/><span>Loading secure workspace…</span></div>;
  if (!isSupabaseConfigured) return <div className="auth-page"><div className="auth-card"><Brand/><div className="auth-message error"><AlertCircle size={18}/><span>Supabase configuration missing in this deployed build. Diagnostic (values are never displayed):<br/>VITE_SUPABASE_URL: {import.meta.env.VITE_SUPABASE_URL ? 'DETECTED' : 'MISSING'}<br/>VITE_SUPABASE_PUBLISHABLE_KEY: {import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY ? 'DETECTED' : 'MISSING'}<br/><br/>Check that these variables are assigned to the exact Production deployment's project and redeploy.</span></div></div></div>;
  if (session) return <Dashboard user={session.user} onSignOut={() => supabase.auth.signOut()}/>;

  return <div className="auth-page">
    <div className="auth-card">
      <Brand/>
      <div className="auth-intro"><div className="auth-eyebrow"><Activity size={13}/> SECURITY OPERATIONS PLATFORM</div><h1>{mode === 'login' ? 'Welcome back' : 'Create your analyst account'}</h1><p>{mode === 'login' ? 'Sign in to access your secure investigation workspace.' : 'Register to start managing network evidence and investigations.'}</p></div>
      {message && <div className={'auth-message '+message.type}>{message.type === 'error' ? <AlertCircle size={17}/> : <CheckCircle2 size={17}/>}<span>{message.text}</span></div>}
      <form onSubmit={submitAuth} className="auth-form">
        <label>Email address</label><div className="auth-input"><Mail size={17}/><input type="email" autoComplete="email" placeholder="analyst@example.com" maxLength={254} value={email} onChange={e=>setEmail(e.target.value)} required/></div>
        <label>Password</label><div className="auth-input"><LockKeyhole size={17}/><input type={showPassword?'text':'password'} autoComplete={mode==='login'?'current-password':'new-password'} placeholder={mode === 'signup' ? "At least 12 characters" : "Your password"} maxLength={128} value={password} onChange={e=>setPassword(e.target.value)} minLength={mode === 'signup' ? 12 : 1} required/><button type="button" onClick={()=>setShowPassword(v=>!v)} aria-label={showPassword?'Hide password':'Show password'}>{showPassword?<EyeOff size={16}/>:<Eye size={16}/>}</button></div>
        <button className="auth-submit" type="submit" disabled={busy}>{busy?<LoaderCircle className="spin" size={17}/>:null}{busy?'Please wait…':mode==='login'?'Sign in securely':'Create account'}</button>
      </form>
      <div className="auth-switch">{mode==='login'?'New to NetForensix?':'Already have an account?'} <button onClick={()=>{setMode(mode==='login'?'signup':'login');setMessage(null);}}> {mode==='login'?'Create account':'Sign in'}</button></div>
      <div className="auth-security"><Shield size={14}/> Protected by Supabase Authentication · Encrypted session</div>
    </div>
    <div className="auth-footer">NETFORENSIX <span>•</span> Turning Network Traffic into Security Intelligence</div>
  </div>;
}

function Brand() {
  return <div className="auth-brand"><div className="auth-brand-mark"><Shield size={22}/></div><div><b>NetForensix</b><span>NETWORK FORENSICS & SOC</span></div></div>;
}
