import { NavLink, Outlet } from 'react-router-dom'
import { useTranslation } from '../i18n/context'
import { useGovAuth } from './authState'

export default function GovernanceLayout() {
  const { t } = useTranslation()
  const { user, checking, unreachable, can } = useGovAuth()

  if (checking) return <div className="panel text-sm text-cyber-muted" role="status">{t('gov.loading')}</div>
  if (unreachable || !user) return <Unreachable code={unreachable ?? 'network'} />

  const links = [
    { to: '/governance', label: t('gov.nav.posture'), end: true },
    { to: '/governance/alerts', label: t('gov.nav.alerts') },
    { to: '/governance/exceptions', label: t('gov.nav.exceptions') },
    { to: '/governance/connectors', label: t('gov.nav.connectors') },
    { to: '/governance/frameworks', label: t('gov.nav.frameworks') },
    { to: '/governance/checks', label: t('gov.nav.checks') },
    ...(can('admin') ? [{ to: '/governance/settings', label: t('gov.nav.settings') }] : []),
    ...(can('auditor') ? [{ to: '/governance/admin', label: t('gov.nav.admin') }] : []),
  ]

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-4 flex-wrap border-b border-cyber-border/50 pb-3">
        <nav aria-label={t('gov.nav.label')} className="flex items-center gap-1 overflow-x-auto">
          {links.map(l => (
            <NavLink key={l.to} to={l.to} end={l.end}
              className={({ isActive }) => `gov-subnav-link ${isActive ? 'gov-subnav-link-active' : ''}`}>
              {l.label}
            </NavLink>
          ))}
        </nav>
      </div>
      <Outlet />
    </div>
  )
}

function Unreachable({ code }: { code: string }) {
  const { t } = useTranslation()
  const { refresh } = useGovAuth()
  return (
    <div className="panel border-cyber-warning/40 max-w-2xl space-y-3" role="alert">
      <h1 className="text-lg font-semibold text-cyber-text">{t('gov.unreachable.title')}</h1>
      <p className="text-sm text-cyber-muted leading-relaxed">{t('gov.unreachable.body', { code })}</p>
      <pre className="text-xs font-mono bg-cyber-bg/80 border border-cyber-border/60 rounded-lg p-3 overflow-x-auto">
        docker compose --profile governance up -d
      </pre>
      <button className="btn-ghost text-sm px-3 py-1.5" onClick={refresh}>{t('status.retry')}</button>
    </div>
  )
}
