import { useState } from 'react'
import { govApi } from '../../api/governance'
import { useTranslation } from '../../i18n/context'
import { ErrorPanel, Loading, PageHeader } from '../ui'
import { formatTime, useLoad } from '../hooks'

export default function AdminPage() {
  const { t } = useTranslation()
  return (
    <div className="space-y-5">
      <PageHeader title={t('gov.admin.title')} subtitle={t('gov.admin.subtitle')} />
      <AuditLog />
    </div>
  )
}

function AuditLog() {
  const { t, lang } = useTranslation()
  const [offset, setOffset] = useState(0)
  const [action, setAction] = useState('')
  const { data, error, loading, reload } = useLoad(() => govApi.auditLog({ offset, limit: 100, action: action || undefined }), [offset, action])
  return (
    <div className="space-y-3">
      <div className="flex items-center gap-3">
        <label htmlFor="audit-filter" className="sr-only">{t('gov.admin.filterAction')}</label>
        <select id="audit-filter" value={action} onChange={e => { setAction(e.target.value); setOffset(0) }} className="gov-select">
          <option value="">{t('gov.admin.allActions')}</option>
          {['connector', 'evidence', 'exception', 'alert', 'control', 'report'].map(a => <option key={a} value={a}>{a}.*</option>)}
        </select>
        <p className="text-xs text-cyber-muted">{t('gov.admin.auditHelp')}</p>
      </div>
      {loading && !data && <Loading />}
      {error && <ErrorPanel message={error} onRetry={reload} />}
      {data && (
        <div className="panel-sm p-0 overflow-x-auto">
          <table className="w-full">
            <thead><tr>
              <th className="table-header">{t('gov.admin.when')}</th><th className="table-header">{t('gov.admin.who')}</th>
              <th className="table-header">{t('gov.admin.action')}</th><th className="table-header">{t('gov.admin.target')}</th>
              <th className="table-header">IP</th>
            </tr></thead>
            <tbody>
              {data.items.map(e => (
                <tr key={e.id} className="table-row-hover align-top">
                  <td className="table-cell text-sm whitespace-nowrap">{formatTime(e.at, lang)}</td>
                  <td className="table-cell text-sm">{e.user || '—'}</td>
                  <td className="table-cell text-sm font-mono">{e.action}</td>
                  <td className="table-cell text-xs font-mono break-all">
                    {e.target_type}{e.target_id && ` #${e.target_id}`}
                    {Object.keys(e.detail).length > 0 && <div className="text-cyber-muted mt-0.5">{JSON.stringify(e.detail)}</div>}
                  </td>
                  <td className="table-cell text-xs font-mono">{e.ip}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="flex items-center justify-between px-4 py-3 text-sm text-cyber-muted border-t border-cyber-border/40">
            <span>{t('gov.alerts.range', { from: data.total ? offset + 1 : 0, to: Math.min(offset + 100, data.total), total: data.total })}</span>
            <span className="flex gap-2">
              <button className="btn-ghost text-sm px-3 py-1.5" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 100))}>{t('gov.prev')}</button>
              <button className="btn-ghost text-sm px-3 py-1.5" disabled={offset + 100 >= data.total} onClick={() => setOffset(offset + 100)}>{t('gov.next')}</button>
            </span>
          </div>
        </div>
      )}
    </div>
  )
}
