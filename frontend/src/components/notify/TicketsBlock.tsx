// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useState } from 'react'
import { HugeiconsIcon } from '@hugeicons/react'
import { AlertCircleIcon, CheckmarkCircle02Icon, Loading03Icon, PlugSocketIcon } from '@hugeicons/core-free-icons'
import { toast } from 'sonner'

import { GatedButton } from '@/components/gated-button'
import { api, type ApiError, type NotifyConfig, type TicketProvider } from '@/lib/api'
import { SettingField } from '@/components/shared/setting-field'
import { Alert, AlertDescription } from '@/components/reui/alert'
import { FieldGroup } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group'
import { useT } from '@/lib/i18n'
import { commonCopy } from '@/locales/common'
import { notifyCopy } from '@/locales/notify'
import { apiErrorMessage } from '@/locales/errors'
import { BetaBadge } from '@/components/beta-badge'

/*
 * 工单系统 —— 和发件服务器同一个模子：全局一份、token 只回传「设没设」、
 * 留空 = 不改。两家的差别只在三个字段（Jira 要项目键 + issue 类型，ServiceNow
 * 要表名），切换时把对方的字段藏起来，不做两份表单。
 */
const PROVIDERS: TicketProvider[] = ['servicenow', 'jira']

export function TicketsBlock({ config, onSaved }: { config: NotifyConfig; onSaved: (c: NotifyConfig) => void }) {
  const t = useT(notifyCopy)
  const c = useT(commonCopy)
  const cur = config.tickets ?? {}
  const [provider, setProvider] = useState<TicketProvider>(cur.provider ?? 'servicenow')
  const [baseUrl, setBaseUrl] = useState(cur.base_url ?? '')
  const [username, setUsername] = useState(cur.username ?? '')
  const [token, setToken] = useState('')
  const [projectKey, setProjectKey] = useState(cur.project_key ?? '')
  const [issueType, setIssueType] = useState(cur.issue_type ?? 'Task')
  const [table, setTable] = useState(cur.table ?? 'incident')
  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  const configured = !!cur.provider && !!cur.base_url

  async function save() {
    setErr(null); setSaving(true)
    try {
      const next = await api.ticketsSave({
        provider,
        base_url: baseUrl.trim(),
        username: username.trim(),
        ...(provider === 'jira' ? { project_key: projectKey.trim(), issue_type: issueType.trim() || 'Task' } : { table: table.trim() || 'incident' }),
        ...(token ? { token } : {}),
      })
      onSaved(next)
      setToken('')
      toast.success(t('ticketsSaved'))
    } catch (e) {
      const ex = e as ApiError
      setErr(apiErrorMessage(ex.body, ex.message) || t('errSave'))
    } finally {
      setSaving(false)
    }
  }

  async function test() {
    setErr(null); setTesting(true)
    try {
      const r = await api.ticketsTest()
      toast.success(t('ticketsTestOk', { detail: r.detail || 'ok' }))
    } catch (e) {
      const ex = e as ApiError
      setErr(apiErrorMessage(ex.body, ex.message))
    } finally {
      setTesting(false)
    }
  }

  return (
    <div className="flex flex-col gap-2.5" data-testid="tickets-block">
      {!configured && (
        <Alert variant="warning">
          <HugeiconsIcon icon={AlertCircleIcon} strokeWidth={2} className="size-4" />
          <AlertDescription>{t('ticketsUnset')}</AlertDescription>
        </Alert>
      )}
      {err && (
        <Alert variant="destructive">
          <HugeiconsIcon icon={AlertCircleIcon} strokeWidth={2} className="size-4" />
          <AlertDescription>{err}</AlertDescription>
        </Alert>
      )}

      <FieldGroup className="gap-0">
        <SettingField title={t('ticketsProvider')} hint={t('ticketsDesc')}>
          <div className="flex flex-wrap items-center gap-2">
            <ToggleGroup
              multiple={false}
              value={[provider]}
              onValueChange={(v) => { if (v[0]) setProvider(v[0] as TicketProvider) }}
              variant="outline"
              size="sm"
              aria-label={t('ticketsProvider')}
            >
              {PROVIDERS.map((p) => (
                <ToggleGroupItem key={p} value={p}>{p === 'jira' ? t('ticketsJiraLabel') : 'ServiceNow'}</ToggleGroupItem>
              ))}
            </ToggleGroup>
            {/* Beta 说的就是这两家没对过真系统，所以挂在厂商切换旁边。 */}
            <BetaBadge target="ticketing" />
          </div>
        </SettingField>

        <SettingField title={t('ticketsBaseUrl')} hint={provider === 'jira' ? t('ticketsBaseUrlHintJira') : t('ticketsBaseUrlHint')} labelFor="tk-url">
          <Input
            id="tk-url"
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            placeholder={provider === 'jira' ? t('ticketsJiraPlaceholder') : 'https://acme.service-now.com'}
            className="font-mono text-xs"
          />
        </SettingField>

        <SettingField
          title={t('ticketsUsername')}
          hint={provider === 'jira' ? t('ticketsUsernameJira') : t('ticketsUsernameSnow')}
          labelFor="tk-user"
        >
          <Input id="tk-user" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="off" />
        </SettingField>

        <SettingField
          title={provider === 'jira' ? t('ticketsTokenJira') : t('ticketsToken')}
          description={cur.token_set ? t('ticketsTokenSet') : t('ticketsTokenUnset')}
          labelFor="tk-token"
        >
          <Input id="tk-token" type="password" value={token} onChange={(e) => setToken(e.target.value)} autoComplete="new-password" />
        </SettingField>

        {provider === 'jira' ? (
          <>
            <SettingField title={t('ticketsProject')} labelFor="tk-project">
              <Input id="tk-project" value={projectKey} onChange={(e) => setProjectKey(e.target.value.toUpperCase())} placeholder="SEC" className="font-mono text-xs" />
            </SettingField>
            <SettingField title={t('ticketsIssueType')} labelFor="tk-issuetype" last>
              <Input id="tk-issuetype" value={issueType} onChange={(e) => setIssueType(e.target.value)} placeholder="Task" />
            </SettingField>
          </>
        ) : (
          <SettingField title={t('ticketsTable')} labelFor="tk-table" last>
            <Input id="tk-table" value={table} onChange={(e) => setTable(e.target.value)} placeholder="incident" className="font-mono text-xs" />
          </SettingField>
        )}
      </FieldGroup>

      <div className="flex flex-row justify-end gap-3">
        <GatedButton gate="admin" variant="outline" className="rounded-full" size="sm" onClick={() => void test()} disabled={testing || !configured}>
          <HugeiconsIcon icon={testing ? Loading03Icon : PlugSocketIcon} strokeWidth={2} className={testing ? 'size-3.5 animate-spin' : 'size-3.5'} />
          {t('ticketsTest')}
        </GatedButton>
        <GatedButton gate="admin" className="rounded-full" size="sm" onClick={() => void save()} disabled={saving}>
          <HugeiconsIcon icon={saving ? Loading03Icon : CheckmarkCircle02Icon} strokeWidth={2} className={saving ? 'size-3.5 animate-spin' : 'size-3.5'} />
          {saving ? c('saving') : c('save')}
        </GatedButton>
      </div>

      <p className="text-xs text-pretty text-muted-foreground">{t('ticketsFooter')}</p>
    </div>
  )
}
