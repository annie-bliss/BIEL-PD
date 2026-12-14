export default function MetricCard({label,value,sub,icon:Icon,accent='cyan'}){
 return <article className="metric-card"><div className="metric-top"><span>{label}</span><div className={'metric-icon '+accent}>{Icon&&<Icon size={18}/>}</div></div><div className="metric-value">{value??'—'}</div><div className="metric-sub">{sub}</div></article>
}
