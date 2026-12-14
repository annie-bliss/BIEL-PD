import { useEffect, useRef, useState } from 'react'
import {
  Link2, ShieldAlert, ShieldCheck, ShieldQuestion, ShieldX, LoaderCircle, Info, AlertTriangle, ExternalLink,
  ChevronDown, Braces, ScanSearch, Globe, Copy, Check, History, Trash2, ArrowRight, Lock, FileSearch,
} from 'lucide-react'
import { getSample, getModelInfo, predict, scanUrl } from '../services/api'

const LEVELS = {
  trusted: { color: '#4bd5a1', icon: ShieldCheck, name: 'RECOGNISED SITE' },
  low: { color: '#7fd0c3', icon: ShieldQuestion, name: 'NO STRONG WARNING SIGNS' },
  caution: { color: '#e8b04a', icon: AlertTriangle, name: 'USE CAUTION' },
  suspicious: { color: '#f08a4b', icon: ShieldAlert, name: 'SUSPICIOUS' },
  phishing: { color: '#ef5d6c', icon: ShieldX, name: 'LIKELY PHISHING' },
}
const SEVERITY_TEXT = { high: 'Strong signal', medium: 'Moderate signal', low: 'Weak signal' }

// Safe-to-click examples: invented domains that illustrate each pattern.
const EXAMPLES = [
  { label: 'Look-alike spelling', url: 'https://paypa1-secure-login.xyz/verify' },
  { label: 'Brand in subdomain', url: 'https://login.microsoftonline.com.secure-auth.top/oauth2' },
  { label: 'Hidden @ trick', url: 'https://www.paypal.com@evil-host.ru/signin' },
  { label: 'Official site', url: 'https://www.paypal.com/signin' },
  { label: 'Ordinary site', url: 'https://en.wikipedia.org/wiki/Phishing' },
]

const HISTORY_KEY = 'biel-pd-link-history'
function loadHistory() {
  try { return JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]') } catch { return [] }
}
function saveHistory(items) {
  try { localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, 8))) } catch { /* storage unavailable */ }
}

function apiMessage(e, fallback) {
  const d = e?.response?.data?.detail
  if (typeof d === 'string') return d
  if (e?.code === 'ERR_NETWORK' || !e?.response) return 'Could not reach the BIEL-PD backend. Start it (see "how to run.txt") and try again.'
  return fallback
}

function Gauge({ score, color }) {
  const r = 52
  const c = 2 * Math.PI * r
  return (
    <svg className="gauge" viewBox="0 0 130 130" role="img" aria-label={`Risk score ${score} out of 100`}>
      <circle cx="65" cy="65" r={r} className="gauge-track" />
      <circle cx="65" cy="65" r={r} className="gauge-fill" stroke={color}
        strokeDasharray={`${(score / 100) * c} ${c}`} transform="rotate(-90 65 65)" />
      <text x="65" y="63" textAnchor="middle" className="gauge-score" fill={color}>{score}</text>
      <text x="65" y="82" textAnchor="middle" className="gauge-caption">RISK / 100</text>
    </svg>
  )
}

function Indicator({ item }) {
  return (
    <div className={`ev-row sev-${item.severity}`}>
      <AlertTriangle size={16} />
      <div>
        <b>{item.label}</b>
        <p>{item.detail}</p>
        {item.matches && <small>Words found: {item.matches.join(', ')}</small>}
        {item.brand && <small>Brand being imitated: {item.brand}</small>}
      </div>
      <span>{SEVERITY_TEXT[item.severity]}</span>
    </div>
  )
}

function Result({ r }) {
  const [copied, setCopied] = useState(false)
  const v = r.verdict
  const level = LEVELS[v.level] || LEVELS.low
  const Icon = level.icon
  const urlItems = r.indicators.filter(i => i.category !== 'page')
  const pageItems = r.indicators.filter(i => i.category === 'page')
  const page = r.page
  const o = r.observations

  function copyReport() {
    const lines = [
      `BIEL-PD link report`,
      `URL: ${r.normalized_url}`,
      `Verdict: ${v.label} (risk ${v.score}/100)`,
      v.summary,
      '',
      ...r.indicators.map(i => `- [${i.severity}] ${i.label}: ${i.detail}`),
      '',
      r.disclaimer,
    ]
    navigator.clipboard?.writeText(lines.join('\n')).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1800) }).catch(() => {})
  }

  return (
    <div className="url-result">
      <div className={`verdict-card lvl-${v.level}`} style={{ '--lvl': level.color }}>
        <Gauge score={v.score} color={level.color} />
        <div className="verdict-body">
          <small><Icon size={14} /> {level.name}</small>
          <h3>{v.label}</h3>
          <p>{v.summary}</p>
          <div className="advice"><b>What to do:</b> {v.advice}</div>
        </div>
      </div>

      <div className="checked-address"><ExternalLink size={15} /><span>{r.normalized_url}</span>
        <button type="button" className="ghost-btn" onClick={copyReport}>{copied ? <><Check size={14} /> Copied</> : <><Copy size={14} /> Copy report</>}</button>
      </div>
      {o.assumed_scheme && <p className="muted small-note">No http:// or https:// was given, so https:// was assumed.</p>}

      {urlItems.length > 0 && <>
        <h4 className="subheading"><Globe size={14} /> What the web address reveals</h4>
        <div className="ev-list">{urlItems.map(i => <Indicator key={i.code + (i.brand || '')} item={i} />)}</div>
      </>}

      {page && <>
        <h4 className="subheading"><FileSearch size={14} /> What the page itself does</h4>
        {page.reachable ? <>
          <div className="page-facts">
            <div><span>Page title</span><b>{page.title || '(none)'}</b></div>
            <div><span>Landed on</span><b>{(() => { try { return new URL(page.final_url).hostname } catch { return page.final_url } })()}</b></div>
            <div><span>Redirects</span><b>{Math.max(0, (page.redirect_chain?.length || 1) - 1)}</b></div>
            <div><span>Password field</span><b>{page.has_password_field ? 'Yes' : 'No'}</b></div>
            <div><span>Certificate</span><b>{page.tls_valid === null ? 'n/a (HTTP)' : page.tls_valid ? 'Valid' : 'Invalid'}</b></div>
          </div>
          {pageItems.length > 0
            ? <div className="ev-list">{pageItems.map(i => <Indicator key={i.code + (i.brand || '')} item={i} />)}</div>
            : <div className="no-indicators"><ShieldCheck size={17} /> Nothing suspicious was found in the page content.</div>}
        </> : <div className="notice compact"><Info size={17} /><div><b>The page could not be inspected</b><p>{page.error} The verdict above is based on the web address alone. A site that no longer loads may already have been taken down, but it can also be hidden from automated visitors.</p></div></div>}
      </>}

      {urlItems.length === 0 && !(page && pageItems.length) && (
        <div className="no-indicators"><ShieldCheck size={17} /> No warning signs were found in the address. That does not prove the website is safe.</div>
      )}

      <details className="tech-details">
        <summary>Technical details <ChevronDown size={15} /></summary>
        <div className="url-observations">
          <div><span>Registered domain</span><b>{o.registrable_domain || '—'}</b></div>
          <div><span>Subdomain levels</span><b>{o.subdomain_label_count}</b></div>
          <div><span>Encryption (HTTPS)</span><b>{o.uses_https ? 'Yes' : 'No'}</b></div>
          <div><span>Address length</span><b>{o.url_length}</b></div>
          <div><span>International domain</span><b>{o.hostname_is_idn ? 'Yes' : 'No'}</b></div>
          <div><span>Known site list</span><b>{o.recognised_domain ? 'Listed' : 'Not listed'}</b></div>
        </div>
        {o.hostname_is_idn && <div className="idn-info"><Info size={17} /><p><b>Internationalized domain name.</b> Non-English characters in a domain are normal and not suspicious by themselves. We only flag them when they mimic another alphabet's look-alike letters.</p></div>}
        <p className="muted small-note">{r.engine}. {r.disclaimer}</p>
      </details>
    </div>
  )
}

export default function ScanCenter() {
  const [url, setUrl] = useState('')
  const [inspect, setInspect] = useState(true)
  const [result, setResult] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [history, setHistory] = useState(loadHistory)
  const resultRef = useRef(null)

  const [sample, setSample] = useState(null)
  const [info, setInfo] = useState(null)
  const [model, setModel] = useState('ais_hho')
  const [modelResult, setModelResult] = useState(null)
  const [modelBusy, setModelBusy] = useState(false)
  const [modelError, setModelError] = useState('')

  useEffect(() => {
    Promise.all([getSample(), getModelInfo()]).then(([s, i]) => { setSample(s); setInfo(i) })
      .catch(() => setModelError('The research model is unavailable. Start the backend and check that its model files are loaded.'))
  }, [])

  async function run(target = url, withPage = inspect) {
    const value = target.trim()
    if (!value) return
    setBusy(true); setError(''); setResult(null)
    try {
      const data = await scanUrl(value, withPage)
      setResult(data)
      const entry = { url: data.normalized_url, level: data.verdict.level, score: data.verdict.score, at: Date.now() }
      const next = [entry, ...history.filter(h => h.url !== entry.url)]
      setHistory(next); saveHistory(next)
      setTimeout(() => resultRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' }), 60)
    } catch (e) {
      setError(apiMessage(e, 'We could not check this link. Please review it and try again.'))
    } finally { setBusy(false) }
  }

  function submit(e) { e.preventDefault(); run() }
  function pick(example) { setUrl(example); run(example, inspect) }

  async function runSample() {
    if (!sample) return
    setModelBusy(true); setModelError(''); setModelResult(null)
    try { setModelResult(await predict(sample, model)) }
    catch (e) { setModelError(apiMessage(e, e.message)) }
    finally { setModelBusy(false) }
  }

  return (
    <div className="page">
      <div className="page-heading">
        <div>
          <div className="eyebrow">YOUR FIRST STEP TO SAFER BROWSING</div>
          <h1>Check a Link</h1>
          <p>Paste any web address. BIEL-PD examines the address and, optionally, the page behind it, and explains every warning sign it finds.</p>
        </div>
        <span className="live-pill"><i /> PHISHING ENGINE v2</span>
      </div>

      <section className="panel link-check-panel">
        <div className="check-icon"><Link2 size={23} /></div>
        <h2>Does this link look suspicious?</h2>
        <p className="muted">Works with or without https://. Nothing you paste is stored on a server.</p>
        <form onSubmit={submit}>
          <label className="field-label" htmlFor="url-input">PASTE THE WEB ADDRESS</label>
          <div className="url-entry">
            <input id="url-input" className="url-input" type="text" inputMode="url" autoComplete="off" spellCheck={false}
              maxLength={2048} placeholder="https://example.com/login" value={url}
              onChange={e => { setUrl(e.target.value); setError('') }} />
            <button className="primary-btn url-submit" type="submit" disabled={busy || !url.trim()}>
              {busy ? <><LoaderCircle className="spin" size={17} /> Checking…</> : <><ScanSearch size={17} /> Check Link</>}
            </button>
          </div>
          <label className="switch-row">
            <input type="checkbox" checked={inspect} onChange={e => setInspect(e.target.checked)} />
            <span className="switch" aria-hidden="true" />
            <span><b>Also open the page and inspect it</b><small>Follows redirects and looks for fake login forms, brand impersonation and hidden tricks. The page is loaded safely: its scripts never run, and private or internal addresses are refused.</small></span>
          </label>
        </form>

        <div className="example-row"><span>Try an example:</span>
          {EXAMPLES.map(e => <button key={e.url} type="button" className="chip" onClick={() => pick(e.url)} disabled={busy}>{e.label}</button>)}
        </div>

        {error && <div className="error-text friendly-error"><AlertTriangle size={16} />{error}</div>}
        {busy && inspect && <div className="progress-note"><LoaderCircle className="spin" size={15} /> Opening the page safely. This can take up to 15 seconds for slow sites.</div>}
        <div ref={resultRef}>{result && <Result r={result} />}</div>
        <div className="privacy-note"><Lock size={14} /> A link is only opened if "inspect" is on. Even then no cookies are sent, no scripts run, and nothing is downloaded to your computer.</div>
      </section>

      {history.length > 0 && (
        <section className="panel history-panel">
          <div className="panel-head"><div><h3><History size={15} /> Recent checks</h3><p>Stored only in this browser</p></div>
            <button className="ghost-btn" type="button" onClick={() => { setHistory([]); saveHistory([]) }}><Trash2 size={14} /> Clear</button></div>
          <div className="history-list">
            {history.map(h => (
              <button key={h.url} type="button" className="history-row" onClick={() => { setUrl(h.url); run(h.url, inspect) }}>
                <i style={{ background: (LEVELS[h.level] || LEVELS.low).color }} />
                <span className="history-url">{h.url}</span>
                <b style={{ color: (LEVELS[h.level] || LEVELS.low).color }}>{h.score}</b>
                <ArrowRight size={14} />
              </button>
            ))}
          </div>
        </section>
      )}

      <section className="learn-card"><div className="learn-icon"><ShieldCheck /></div><div><b>How to read the score</b>
        <p>0-24 no strong warning signs · 25-49 use caution · 50-74 suspicious · 75-100 likely phishing. "Recognised" means a well-known genuine domain. No tool can prove a site is safe, so never enter passwords or payment details on a page you reached from an unexpected message.</p></div></section>

      <details className="research-details"><summary><span><Braces size={17} /> Research model demonstration</span><ChevronDown size={17} /></summary>
        <div className="research-body">
          <div className="notice"><Info size={17} /><div><b>This is a separate research test</b>
            <p>The trained research models were built on all {info?.feature_count || 53} features of the PhiUSIIL dataset, several of which (such as its URL-similarity index) cannot be computed from a pasted link. So this demonstration predicts on a stored dataset example, not on your link. The link checker above uses its own engine.</p></div></div>
          <label className="field-label" htmlFor="model-select">CHOOSE A RESEARCH MODEL</label>
          <select id="model-select" value={model} onChange={e => { setModel(e.target.value); setModelResult(null) }}>
            <option value="ais_hho">AIS + threshold optimization</option><option value="ais">AIS</option><option value="random_forest">Baseline Random Forest</option>
          </select>
          <p className="muted">{info ? `${info.feature_count} numerical features are loaded from the training schema.` : 'Research sample not available.'}</p>
          <button className="secondary-btn" disabled={!sample || modelBusy} onClick={runSample}>{modelBusy ? <><LoaderCircle className="spin" size={16} /> Running test…</> : 'Run test on stored example'}</button>
          {modelError && <div className="error-text">{modelError}</div>}
          {modelResult && <div className="sample-result"><b className={modelResult.label === 1 ? 'danger-text' : 'safe-text'}>{modelResult.prediction}</b><p>{modelResult.explanation}</p>
            <small>Model: {modelResult.model} · Score: {Number(modelResult.score).toFixed(5)}{modelResult.threshold !== null ? ` · Threshold: ${Number(modelResult.threshold).toFixed(3)}` : ''}</small></div>}
        </div>
      </details>
    </div>
  )
}
