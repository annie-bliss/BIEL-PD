import {NavLink} from 'react-router-dom'
import {ShieldCheck,House,Link2,ChartNoAxesCombined,FlaskConical,X} from 'lucide-react'
const links=[{to:'/',label:'Home',icon:House},{to:'/scan',label:'Check a Link',icon:Link2},{to:'/analytics',label:'System Performance',icon:ChartNoAxesCombined},{to:'/adversarial',label:'Security Testing',icon:FlaskConical}]
export default function Sidebar({health,open,onClose}){
 return <><div className={'sidebar-backdrop '+(open?'visible':'')} onClick={onClose}/><aside className={'sidebar '+(open?'sidebar-open':'')}>
  <div className="brand"><div className="brand-mark"><ShieldCheck size={22}/></div><div><b>BIEL<span>-PD</span></b><small>LINK SAFETY, MADE CLEAR</small></div><button className="sidebar-close" onClick={onClose}><X size={18}/></button></div>
  <div className="nav-label">YOUR WORKSPACE</div><nav>{links.map(({to,label,icon:Icon})=><NavLink end={to==='/'} to={to} key={to} className={({isActive})=>isActive?'nav-link active':'nav-link'}><Icon size={18}/><span>{label}</span></NavLink>)}</nav>
  <div className="sidebar-bottom"><div className="system-card"><div className="system-head"><i className={health?.trained?'online':''}/> SYSTEM CONNECTION</div><b>{health?.trained?'Connected':'Not connected'}</b><small>{health?.trained?'Research models are available':'Start the backend to connect'}</small></div><div className="side-foot">Research prototype <span>v2.0</span></div></div>
 </aside></>
}
