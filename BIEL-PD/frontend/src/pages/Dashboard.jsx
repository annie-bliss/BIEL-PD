import {useEffect,useState} from 'react'
import {Link} from 'react-router-dom'
import {ShieldCheck,Target,Database,Activity,ArrowRight,Link2,Info} from 'lucide-react'
import MetricCard from '../components/MetricCard'
import DetectionChart from '../components/DetectionChart'
import ConfusionDonut from '../components/ConfusionDonut'
import {getMetrics,getModelInfo} from '../services/api'
export default function Dashboard({health}){
 const [metrics,setMetrics]=useState(null),[info,setInfo]=useState(null),[error,setError]=useState('')
 useEffect(()=>{Promise.all([getMetrics(),getModelInfo()]).then(([m,i])=>{setMetrics(m);setInfo(i)}).catch(e=>setError(typeof e.response?.data?.detail==='string'?e.response.data.detail:'Performance data is unavailable. Check that the backend is running and model files are loaded.'))},[])
 const best=metrics?.models?.find(x=>x.key==='ais_hho')
 return <div className="page">
  <section className="welcome-card"><div className="welcome-copy"><div className="eyebrow">A CLEARER WAY TO CHECK LINKS</div><h1>Stay Safe Online.</h1><p>BIEL-PD helps you spot link patterns that may be used in phishing. Check a link before you click.</p><Link className="primary-link" to="/scan"> <Link2 size={17}/> Check a Link <ArrowRight size={16}/></Link></div><div className="welcome-art"><div className="orbit orbit-one"/><div className="orbit orbit-two"/><div className="shield-hero"><ShieldCheck size={72}/></div><span className="art-tag">LINK PROTECTION</span></div></section>
  <div className="section-head"><div><h2>Research model at a glance</h2><p>These figures describe dataset testing, not the links checked by visitors.</p></div><span className="section-tag">HELD-OUT TEST DATA</span></div>
  {error&&!metrics&&<div className="notice"><Info size={18}/><div><b>Performance data not available</b><p>{error}</p></div></div>}
  <div className="metric-grid"><MetricCard label="TEST ACCURACY" value={best?(best.accuracy*100).toFixed(2)+'%':'—'} sub="How often test predictions were correct" icon={ShieldCheck}/><MetricCard label="F1 SCORE" value={best?(best.f1*100).toFixed(2)+'%':'—'} sub="Balance between catching and avoiding misses" icon={Target} accent="violet"/><MetricCard label="MODEL FEATURES" value={info?.feature_count??'—'} sub="Inputs used by the research models" icon={Database} accent="blue"/><MetricCard label="PHISHING DETECTORS" value={info?.ais_detectors??'—'} sub="Patterns stored by the AIS model" icon={Activity} accent="green"/></div>
  <div className="dashboard-visuals"><section className="panel"><div className="panel-head"><div><h3>How the research models compare</h3><p>Accuracy and F1 score across the available test set</p></div><Link to="/analytics" className="text-link">Explore results <ArrowRight size={14}/></Link></div>{metrics?<DetectionChart models={metrics.models}/>:<div className="empty-chart">Performance chart will appear when data is available.</div>}</section>
  <section className="panel donut-panel"><div className="panel-head"><div><h3>Test-set outcome breakdown</h3><p>Where the selected model got its predictions right or wrong</p></div><span className="chart-badge">TEST DATA</span></div>{metrics?<ConfusionDonut models={metrics.models}/>:<div className="empty-chart">Outcome breakdown will appear when data is available.</div>}</section></div>
  <section className="panel quick-actions-panel"><div className="panel-head"><div><h3>Explore BIEL-PD</h3><p>Choose what you would like to do next</p></div></div><div className="quick-actions-grid"><Link to="/scan" className="action-row"><span className="action-icon"><Link2/></span><span><b>Check a Link</b><small>Look for suspicious patterns in a URL</small></span><ArrowRight/></Link><Link to="/analytics" className="action-row"><span className="action-icon purple"><Activity/></span><span><b>System Performance</b><small>Explore research evaluation results</small></span><ArrowRight/></Link><Link to="/adversarial" className="action-row"><span className="action-icon green"><ShieldCheck/></span><span><b>Security Testing</b><small>See how simulated changes affect results</small></span><ArrowRight/></Link></div></section>
  <p className="footnote">BIEL-PD is a research prototype. A link check is not a guarantee that a website is safe. {health?.trained?'The API is connected.':'The API is currently unavailable.'}</p>
 </div>
}
