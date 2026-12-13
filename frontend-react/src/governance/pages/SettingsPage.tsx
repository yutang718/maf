import { useState, type FormEvent } from 'react'
import { govApi } from '../../api/governance'
import { errorMessage } from '../../api/client'
import { useTranslation } from '../../i18n/context'
import type { NotifySettings, ReportKey, Severity, TriageOverride, TriagePerson } from '../../types/governance'
import { formatTime, useL10n, useLoad } from '../hooks'
import { ErrorPanel, Field, Loading, PageHeader, SeverityBadge } from '../ui'

const WEEKDAYS = [1, 2, 3, 4, 5, 6, 7]
const SLA_KEYS = ['exploited', 'critical', 'high', 'medium', 'low'] as const
const PRIORITIES: Severity[] = ['critical', 'high', 'medium', 'low']
const REPORTS: ReportKey[] = ['gitlab', 'm365', 'purview']

export default function SettingsPage() {
  const { t } = useTranslation()
  return (
    <div className="space-y-6">
      <PageHeader title={t('gov.settings.title')} subtitle={t('gov.settings.subtitle')} />
      <NotifyForm />
      <TriageForm />
      <SlaForm />
    </div>
  )
}

function NotifyForm() {
  const { t, lang } = useTranslation()
  const { data, error, loading, reload, setData } = useLoad(() => govApi.notifySettings(), [])
  const [webhook, setWebhook] = useState('')
  const [hooks, setHooks] = useState<Partial<Record<ReportKey, string>>>({})
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [busy, setBusy] = useState(false)

  if (loading && !data) return <Loading />
  if (error) return <ErrorPanel message={error} onRetry={reload} />
  if (!data) return null
  const set = (patch: Partial<NotifySettings>) => setData(d => d && { ...d, ...patch })

  const save = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true); setMsg(null)
    try {
      const { enabled, weekday, hour, timezone, base_url, realtime_critical, reports } = data
      const saved = await govApi.saveNotify({ enabled, weekday, hour, timezone, base_url, realtime_critical, reports,
        ...(webhook ? { teams_webhook: webhook } : {}), webhooks: hooks })
      setData(() => saved)
      setWebhook('')
      setHooks({})
      setMsg({ ok: true, text: t('gov.settings.saved') })
    } catch (err) {
      setMsg({ ok: false, text: errorMessage(err, t) })
      reload()
    } finally { setBusy(false) }
  }
  const test = async (report: ReportKey) => {
    setBusy(true); setMsg(null)
    try {
      const r = await govApi.testNotify(report)
      setMsg({ ok: r.ok, text: r.ok ? t('gov.settings.testSent') : r.message })
    } catch (err) { setMsg({ ok: false, text: errorMessage(err, t) }) } finally { setBusy(false) }
  }

  return (
    <form onSubmit={save} className="panel space-y-5" aria-labelledby="notify-title">
      <div>
        <h2 id="notify-title" className="text-[15px] font-semibold text-cyber-text">{t('gov.settings.teams')}</h2>
        <p className="text-sm text-cyber-muted mt-1 leading-relaxed max-w-3xl">{t('gov.settings.teamsHelp')}</p>
      </div>
      <Field label={t('gov.settings.webhook')} hint={t('gov.settings.webhookHint')} htmlFor="ns-webhook">
        <input id="ns-webhook" type="password" autoComplete="off" value={webhook} onChange={e => setWebhook(e.target.value)}
          placeholder={data.webhook_set ? t('gov.conn.secretSet') : 'https://…'} className="input-field py-2.5" />
      </Field>
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Field label={t('gov.settings.weekday')} htmlFor="ns-day">
          <select id="ns-day" value={data.weekday} onChange={e => set({ weekday: Number(e.target.value) })} className="gov-select w-full py-3">
            {WEEKDAYS.map(d => <option key={d} value={d}>{t(`gov.settings.day.${d}`)}</option>)}
          </select>
        </Field>
        <Field label={t('gov.settings.hour')} htmlFor="ns-hour">
          <input id="ns-hour" type="number" min={0} max={23} value={data.hour} onChange={e => set({ hour: Number(e.target.value) })}
            className="input-field py-2.5" />
        </Field>
        <Field label={t('gov.settings.timezone')} htmlFor="ns-tz">
          <input id="ns-tz" value={data.timezone} onChange={e => set({ timezone: e.target.value })} className="input-field py-2.5" />
        </Field>
        <Field label={t('gov.settings.baseUrl')} hint={t('gov.settings.baseUrlHint')} htmlFor="ns-base">
          <input id="ns-base" value={data.base_url} onChange={e => set({ base_url: e.target.value })}
            placeholder="https://maf.example.com" className="input-field py-2.5" />
        </Field>
      </div>
      <div className="space-y-2">
        <label className="flex items-center gap-2 text-sm text-cyber-text">
          <input type="checkbox" checked={data.enabled} onChange={e => set({ enabled: e.target.checked })} />
          {t('gov.settings.weeklyOn')}
        </label>
        <label className="flex items-center gap-2 text-sm text-cyber-text">
          <input type="checkbox" checked={data.realtime_critical} onChange={e => set({ realtime_critical: e.target.checked })} />
          {t('gov.settings.realtimeOn')}
        </label>
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {REPORTS.map(r => {
          const opt = data.reports[r]
          const st = data.state.reports?.[r]
          const setOpt = (patch: Partial<typeof opt>) => set({ reports: { ...data.reports, [r]: { ...opt, ...patch } } })
          return (
            <fieldset key={r} className="panel-sm space-y-3">
              <legend className="text-sm font-semibold text-cyber-text px-1">{t(`gov.settings.report.${r}`)}</legend>
              <label className="flex items-center gap-2 text-sm text-cyber-text">
                <input type="checkbox" checked={opt.enabled} onChange={e => setOpt({ enabled: e.target.checked })} />
                {t('gov.settings.reportOn')}
              </label>
              <Field label={t('gov.settings.reportLang')} htmlFor={`rl-${r}`}>
                <select id={`rl-${r}`} value={opt.lang} onChange={e => setOpt({ lang: e.target.value as 'zh' | 'en' })} className="gov-select w-full py-2">
                  <option value="zh">中文</option>
                  <option value="en">English</option>
                </select>
              </Field>
              <Field label={t('gov.settings.reportWebhook')} hint={t('gov.settings.reportWebhookHint')} htmlFor={`rw-${r}`}>
                <input id={`rw-${r}`} type="password" autoComplete="off" value={hooks[r] ?? ''}
                  onChange={e => setHooks(h => ({ ...h, [r]: e.target.value }))}
                  placeholder={data.webhooks_set[r] ? t('gov.conn.secretSet') : t('gov.settings.useDefault')} className="input-field py-2" />
              </Field>
              <p className="text-xs text-cyber-muted">
                {st?.last_sent_at ? t('gov.settings.lastSent', { time: formatTime(st.last_sent_at, lang) }) : t('gov.settings.neverSent')}
                {st?.last_error && <span className="text-cyber-warning"> · {st.last_error}</span>}
              </p>
              <button type="button" disabled={busy || !(data.webhooks_set[r] || data.webhook_set)} onClick={() => test(r)}
                className="btn-ghost text-sm px-3 py-1.5">{t('gov.settings.sendTest')}</button>
            </fieldset>
          )
        })}
      </div>
      {msg && <p className={`text-sm ${msg.ok ? 'text-cyber-safe' : 'text-cyber-danger'}`} role="status">{msg.text}</p>}
      <button type="submit" disabled={busy} className="btn-primary">{t('gov.save')}</button>
    </form>
  )
}

function SlaForm() {
  const { t } = useTranslation()
  const { data, error, reload, setData } = useLoad(() => govApi.slaSettings(), [])
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  if (error) return <ErrorPanel message={error} onRetry={reload} />
  if (!data) return null
  const save = async (e: FormEvent) => {
    e.preventDefault()
    setMsg(null)
    try {
      const saved = await govApi.saveSla(data)
      setData(() => saved)
      setMsg({ ok: true, text: t('gov.settings.saved') })
    } catch (err) { setMsg({ ok: false, text: errorMessage(err, t) }) }
  }
  return (
    <form onSubmit={save} className="panel space-y-5" aria-labelledby="sla-title">
      <div>
        <h2 id="sla-title" className="text-[15px] font-semibold text-cyber-text">{t('gov.settings.sla')}</h2>
        <p className="text-sm text-cyber-muted mt-1 leading-relaxed max-w-3xl">{t('gov.settings.slaHelp')}</p>
      </div>
      <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
        {SLA_KEYS.map(k => (
          <Field key={k} label={t(`gov.posture.sla.${k}`)} htmlFor={`sla-${k}`}>
            <input id={`sla-${k}`} type="number" min={1} max={365} value={data[k]}
              onChange={e => setData(d => d && { ...d, [k]: Number(e.target.value) })} className="input-field py-2.5" />
          </Field>
        ))}
      </div>
      {msg && <p className={`text-sm ${msg.ok ? 'text-cyber-safe' : 'text-cyber-danger'}`} role="status">{msg.text}</p>}
      <button type="submit" className="btn-primary">{t('gov.save')}</button>
    </form>
  )
}

function TriageForm() {
  const { t } = useTranslation()
  const l = useL10n()
  const { data, error, reload, setData } = useLoad(() => govApi.triageSettings(), [])
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [busy, setBusy] = useState(false)
  if (error) return <ErrorPanel message={error} onRetry={reload} />
  if (!data) return null

  const setPerson = (i: number, patch: Partial<TriagePerson>) =>
    setData(d => d && { ...d, people: d.people.map((p, n) => n === i ? { ...p, ...patch } : p) })
  const addPerson = () =>
    setData(d => d && { ...d, people: [...d.people, { id: `p${Date.now().toString(36)}`, name: '', title: '', email: '' }] })
  const removePerson = (id: string) => setData(d => d && {
    ...d, people: d.people.filter(p => p.id !== id),
    items: Object.fromEntries(Object.entries(d.items).map(([code, o]) => [code, o.owner === id ? { ...o, owner: undefined } : o])),
  })
  const setItem = (code: string, patch: TriageOverride) =>
    setData(d => d && { ...d, items: { ...d.items, [code]: { ...d.items[code], ...patch } } })

  const save = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true); setMsg(null)
    try {
      const saved = await govApi.saveTriage({ people: data.people, items: data.items })
      setData(() => saved)
      setMsg({ ok: true, text: t('gov.settings.saved') })
    } catch (err) { setMsg({ ok: false, text: errorMessage(err, t) }) } finally { setBusy(false) }
  }

  const titleOf = (id: string) => data.people.find(p => p.id === id)
  return (
    <form onSubmit={save} className="panel space-y-5" aria-labelledby="triage-title">
      <div>
        <h2 id="triage-title" className="text-[15px] font-semibold text-cyber-text">{t('gov.settings.triage')}</h2>
        <p className="text-sm text-cyber-muted mt-1 leading-relaxed max-w-3xl">{t('gov.settings.triageHelp')}</p>
      </div>

      <div className="space-y-2">
        <h3 className="text-sm font-medium text-cyber-text">{t('gov.settings.people')}</h3>
        <p className="text-xs text-cyber-muted">{t('gov.settings.peopleHelp')}</p>
        {data.people.map((p, i) => (
          <div key={p.id} className="flex items-center gap-2 flex-wrap">
            <label htmlFor={`tp-title-${p.id}`} className="sr-only">{t('gov.settings.personTitle')}</label>
            <input id={`tp-title-${p.id}`} value={p.title} onChange={e => setPerson(i, { title: e.target.value })}
              placeholder={t('gov.settings.personTitle')} className="input-field py-2 w-40" />
            <label htmlFor={`tp-name-${p.id}`} className="sr-only">{t('gov.settings.personName')}</label>
            <input id={`tp-name-${p.id}`} value={p.name} onChange={e => setPerson(i, { name: e.target.value })}
              placeholder={t('gov.settings.personName')} className="input-field py-2 w-56" />
            <label htmlFor={`tp-email-${p.id}`} className="sr-only">{t('gov.settings.personEmail')}</label>
            <input id={`tp-email-${p.id}`} type="email" value={p.email ?? ''} onChange={e => setPerson(i, { email: e.target.value })}
              placeholder={t('gov.settings.personEmail')} className="input-field py-2 w-72" />
            {data.people.length > 1 && (
              <button type="button" onClick={() => removePerson(p.id)} className="btn-ghost text-sm px-3 py-1.5">{t('gov.settings.remove')}</button>
            )}
          </div>
        ))}
        <button type="button" onClick={addPerson} className="btn-ghost text-sm px-3 py-1.5">{t('gov.settings.addPerson')}</button>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full">
          <thead><tr>
            <th className="table-header py-2">{t('gov.settings.col.item')}</th>
            <th className="table-header py-2">{t('gov.settings.col.default')}</th>
            <th className="table-header py-2">{t('gov.settings.col.priority')}</th>
            <th className="table-header py-2">{t('gov.settings.col.owner')}</th>
            <th className="table-header py-2">{t('gov.settings.col.note')}</th>
          </tr></thead>
          <tbody>
            {data.catalog.flatMap((c, n) => {
              const o = data.items[c.code] ?? {}
              const def = titleOf(c.owner)
              const rows = []
              if (n === 0 || l(data.catalog[n - 1].domain) !== l(c.domain)) {
                rows.push(<tr key={`d-${c.code}`}><td colSpan={5} className="pt-4 pb-1 text-xs font-semibold text-cyber-muted">{l(c.domain)}</td></tr>)
              }
              rows.push(
                <tr key={c.code} className="table-row-hover align-middle">
                  <td className="table-cell py-1.5 text-sm">
                    <span className="font-mono text-xs text-cyber-muted mr-2">{c.code}</span>{l(c.title)}
                  </td>
                  <td className="table-cell py-1.5">{c.severity ? <SeverityBadge severity={c.severity} /> : <span className="text-xs text-cyber-muted">{t('gov.settings.perAlert')}</span>}</td>
                  <td className="table-cell py-1.5">
                    <label htmlFor={`tr-p-${c.code}`} className="sr-only">{t('gov.settings.col.priority')}</label>
                    <select id={`tr-p-${c.code}`} value={o.priority ?? ''} onChange={e => setItem(c.code, { priority: (e.target.value || undefined) as Severity | undefined })}
                      className="gov-select py-1.5">
                      <option value="">{t('gov.settings.asDefault')}</option>
                      {PRIORITIES.map(p => <option key={p} value={p}>{t(`gov.severity.${p}`)}</option>)}
                    </select>
                  </td>
                  <td className="table-cell py-1.5">
                    <label htmlFor={`tr-o-${c.code}`} className="sr-only">{t('gov.settings.col.owner')}</label>
                    <select id={`tr-o-${c.code}`} value={o.owner ?? ''} onChange={e => setItem(c.code, { owner: e.target.value || undefined })}
                      className="gov-select py-1.5">
                      <option value="">{t('gov.settings.asDefault')}{def ? ` · ${def.name || def.title}` : ''}</option>
                      {data.people.map(p => <option key={p.id} value={p.id}>{p.name || p.title || p.id}{p.name && p.title ? ` · ${p.title}` : ''}</option>)}
                    </select>
                  </td>
                  <td className="table-cell py-1.5">
                    <label htmlFor={`tr-n-${c.code}`} className="sr-only">{t('gov.settings.col.note')}</label>
                    <input id={`tr-n-${c.code}`} value={o.note ?? ''} maxLength={300} onChange={e => setItem(c.code, { note: e.target.value })}
                      placeholder={t('gov.settings.notePlaceholder')} className="input-field py-1.5 min-w-[220px]" />
                  </td>
                </tr>,
              )
              return rows
            })}
          </tbody>
        </table>
      </div>
      {msg && <p className={`text-sm ${msg.ok ? 'text-cyber-safe' : 'text-cyber-danger'}`} role="status">{msg.text}</p>}
      <button type="submit" disabled={busy} className="btn-primary">{t('gov.save')}</button>
    </form>
  )
}
