import { useMemo, useState } from 'react'
import { Doughnut } from 'react-chartjs-2'
import { Chart as ChartJS, ArcElement, Tooltip } from 'chart.js'
ChartJS.register(ArcElement, Tooltip)

const slices = [
  { key: 'tp', label: 'Phishing caught', color: '#55d6b0', hint: 'Dangerous examples correctly flagged' },
  { key: 'tn', label: 'Safe links recognised', color: '#5aa9f4', hint: 'Legitimate examples correctly recognised' },
  { key: 'fp', label: 'Safe links flagged', color: '#f2b76d', hint: 'Legitimate examples incorrectly flagged' },
  { key: 'fn', label: 'Phishing missed', color: '#f0788b', hint: 'Dangerous examples not detected' },
]
export default function ConfusionDonut({ models = [], initialModel = 'ais_hho' }) {
  const [selected, setSelected] = useState(initialModel)
  const model = models.find(item => item.key === selected) || models.find(item => item.key === 'ais_hho') || models[0]
  const values = useMemo(() => model ? slices.map(s => Math.max(0, Number(model[s.key]) || 0)) : [], [model])
  const total = values.reduce((sum, value) => sum + value, 0)
  const centerLabel = { id: 'centerLabel', afterDraw(chart) {
    const { ctx, chartArea } = chart
    if (!chartArea) return
    const x = (chartArea.left + chartArea.right) / 2
    const y = (chartArea.top + chartArea.bottom) / 2
    ctx.save()
    ctx.textAlign = 'center'
    ctx.textBaseline = 'middle'
    ctx.fillStyle = '#edf5ff'
    ctx.font = '700 25px "Space Grotesk", sans-serif'
    ctx.fillText(total.toLocaleString(), x, y - 7)
    ctx.fillStyle = '#91a4ba'
    ctx.font = '500 10px "DM Sans", sans-serif'
    ctx.fillText('TEST EXAMPLES', x, y + 15)
    ctx.restore()
  } }
  const data = {
    labels: slices.map(s => s.label),
    datasets: [{ data: values, backgroundColor: slices.map(s => s.color), borderColor: '#111c2a', borderWidth: 5, hoverOffset: 9, borderRadius: 5 }]
  }
  const options = {
    responsive: true, maintainAspectRatio: false, cutout: '76%',
    animation: { animateRotate: true, animateScale: true, duration: 1100 },
    plugins: { legend: { display: false }, tooltip: { backgroundColor: '#08111d', titleColor: '#edf5ff', bodyColor: '#b8c8da', padding: 12, displayColors: true, callbacks: { label: item => ` ${item.label}: ${Number(item.raw).toLocaleString()} (${total ? ((item.raw / total) * 100).toFixed(1) : '0.0'}%)` } } }
  }
  if (!model || !total) return <div className="empty-chart">Outcome breakdown will appear when test results are available.</div>
  return <div className="donut-infographic">
    <div className="donut-chart-area"><Doughnut data={data} options={options} plugins={[centerLabel]} ref={chart => { if (chart) chart.$total = total }}/></div>
    <div className="donut-details">
      <label className="donut-select-label" htmlFor="outcome-model">VIEW MODEL</label>
      <select id="outcome-model" className="donut-select" value={model.key} onChange={e => setSelected(e.target.value)}>
        {models.map(item => <option key={item.key} value={item.key}>{item.name}</option>)}
      </select>
      <div className="donut-legend">{slices.map((slice, index) => <div className="donut-legend-row" key={slice.key}>
        <i style={{ background: slice.color }}/><div><b>{slice.label}</b><small>{slice.hint}</small></div>
        <strong>{values[index].toLocaleString()}<small>{total ? ((values[index] / total) * 100).toFixed(1) : '0.0'}%</small></strong>
      </div>)}</div>
      <div className="donut-foot">Each segment is part of the same held-out test set. Hover over the chart for percentages.</div>
    </div>
  </div>
}
