import {Bar} from 'react-chartjs-2'
import {Chart as ChartJS,CategoryScale,LinearScale,BarElement,Tooltip,Legend} from 'chart.js'
ChartJS.register(CategoryScale,LinearScale,BarElement,Tooltip,Legend)
export default function DetectionChart({models=[]}){
 const data={labels:models.map(m=>m.name),datasets:[{label:'Accuracy',data:models.map(m=>+(m.accuracy*100).toFixed(2)),backgroundColor:'#43b8d5',borderRadius:7},{label:'F1 score',data:models.map(m=>+(m.f1*100).toFixed(2)),backgroundColor:'#9b87ed',borderRadius:7}]}
 return <div className="chart-wrap"><Bar data={data} options={{responsive:true,maintainAspectRatio:false,plugins:{legend:{position:'bottom',labels:{color:'#a7b5c8',usePointStyle:true,boxWidth:8,padding:18,font:{size:11}}},tooltip:{callbacks:{label:c=>`${c.dataset.label}: ${c.parsed.y.toFixed(2)}%`}}},scales:{x:{ticks:{color:'#a7b5c8',font:{size:10}},grid:{display:false}},y:{min:0,max:100,ticks:{color:'#8493a8',callback:v=>v+'%'},grid:{color:'rgba(148,163,184,.10)'}}}}}/></div>
}
