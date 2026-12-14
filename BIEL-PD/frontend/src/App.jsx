import {useEffect,useState} from 'react'
import {Routes,Route,useLocation} from 'react-router-dom'
import {ChevronRight,Menu,X,Activity} from 'lucide-react'
import Sidebar from './components/Sidebar'
import Dashboard from './pages/Dashboard'
import ScanCenter from './pages/ScanCenter'
import ModelAnalytics from './pages/ModelAnalytics'
import AdversarialLab from './pages/AdversarialLab'
import {getHealth} from './services/api'
const titles={'/':'Home','/scan':'Check a Link','/analytics':'System Performance','/adversarial':'Security Testing'}
export default function App(){
 const [health,setHealth]=useState(null),[menuOpen,setMenuOpen]=useState(false)
 const location=useLocation()
 useEffect(()=>{getHealth().then(setHealth).catch(()=>setHealth({status:'offline',trained:false}))},[])
 useEffect(()=>setMenuOpen(false),[location.pathname])
 return <div className="app-shell">
  <Sidebar health={health} open={menuOpen} onClose={()=>setMenuOpen(false)}/>
  <main className="main-area">
   <header className="topbar"><button className="mobile-menu" onClick={()=>setMenuOpen(!menuOpen)} aria-label="Toggle navigation">{menuOpen?<X/>:<Menu/>}</button><div className="crumb">BIEL-PD <ChevronRight size={15}/><b>{titles[location.pathname]||'Home'}</b></div><div className="top-actions"><span className="top-status"><i className={health?.trained?'online':''}/>{health?.trained?'System connected':'Connection unavailable'}</span><div className="avatar"><Activity size={16}/></div></div></header>
   <Routes><Route path="/" element={<Dashboard health={health}/>}/><Route path="/scan" element={<ScanCenter/>}/><Route path="/analytics" element={<ModelAnalytics/>}/><Route path="/adversarial" element={<AdversarialLab/>}/></Routes>
  </main>
 </div>
}
