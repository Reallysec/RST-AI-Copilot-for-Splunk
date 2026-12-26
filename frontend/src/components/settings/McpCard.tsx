// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useCallback, useEffect, useState } from 'react'
import { toast } from 'sonner'
import { HugeiconsIcon } from '@hugeicons/react'
import { ChevronDownIcon } from '@hugeicons/core-free-icons'

import { api } from '@/lib/api'
import type { McpStatus, McpToken } from '@/lib/api/settings'
import { allowOrUpgrade } from '@/lib/entitlements'
import { useT, uiLocale } from '@/lib/i18n'
import { settingsCopy } from '@/locales/settings'
import { commonCopy } from '@/locales/common'
import { SettingsCard } from '@/components/settings/settings-card'
import { SettingField } from '@/components/shared/setting-field'
import { Badge } from '@/components/reui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import {
  CodeBlock, CodeBlockContent, CodeBlockCopyButton, CodeBlockHeader, CodeBlockTitle,
} from '@/components/reui/code-block/code-block'
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription,
  AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from '@/components/ui/alert-dialog'

/*
 * 「MCP 接入」卡：开关 + 端口、令牌签发 / 吊销、接入示例。数据全在
 * copilot_mcp handler（admin）。令牌明文只在签发响应里出现一次 —— 这里把它
 * 摆在卡里直到用户关掉，不进任何状态存储。
 */

const ROLES = ['viewer', 'analyst', 'admin'] as const

/** 只在本机回环上监听才不用提醒；其余地址意味着令牌和结果以明文 HTTP 过网。
    和 copilot_mcp_server.py 启动时那条告警日志用同一份名单。 */
const LOOPBACK = new Set(['127.0.0.1', 'localhost', '::1'])

export function McpCard() {
  const t = useT(settingsCopy)
  const c = useT(commonCopy)
  const [st, setSt] = useState<McpStatus | null>(null)
  const [port, setPort] = useState('')
  const [busy, setBusy] = useState(false)
  const [name, setName] = useState('')
  const [role, setRole] = useState<McpToken['role']>('viewer')
  const [fresh, setFresh] = useState<string | null>(null)
  const [acct, setAcct] = useState('')
  const [acctToken, setAcctToken] = useState('')
  // Token awaiting revoke confirmation.
  const [pendingRevoke, setPendingRevoke] = useState<McpToken | null>(null)

  // `drafts=false` refreshes the status only: the delayed re-read after a save
  // used to reset the port and account fields while the admin was typing.
  const load = useCallback(async (drafts = true) => {
    try {
      const s = await api.mcpStatus()
      setSt(s)
      if (!drafts) return
      setPort(String(s.port))
      setAcct(s.search_account)
    } catch (e) {
      toast.error((e as Error).message)
    }
  }, [])

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- initial load on mount
    void load()
  }, [load])

  const save = async (enabled: boolean) => {
    if (enabled && !allowOrUpgrade('mcp_server')) return
    // An invalid port was dropped silently and the toast still said "Saved".
    const p = Number(port.trim())
    if (port.trim() && !(Number.isInteger(p) && p >= 1 && p <= 65535)) {
      toast.error(t('mcpPortInvalid'))
      return
    }
    setBusy(true)
    try {
      setSt(await api.mcpSave({ enabled, port: port.trim() ? p : undefined }))
      toast.success(t('mcpSaved'))
      // 进程起来要一两秒；再读一次拿到 alive。
      window.setTimeout(() => void load(false), 2500)
    } catch (e) {
      toast.error((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const saveSearch = async () => {
    setBusy(true)
    try {
      // Send the token only when the operator typed one; an empty box means
      // "leave the stored token as is", not "clear it".
      setSt(await api.mcpSave({
        enabled: !!st?.enabled,
        searchAccount: acct.trim(),
        ...(acctToken ? { searchToken: acctToken } : {}),
      }))
      setAcctToken('')
      toast.success(t('mcpSaved'))
    } catch (e) {
      toast.error((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const issue = async () => {
    setBusy(true)
    try {
      const r = await api.mcpIssueToken(name.trim() || 'agent', role)
      setSt(r)
      setFresh(r.token)
      setName('')
    } catch (e) {
      toast.error((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const revoke = async (id: string) => {
    setBusy(true)
    try {
      setSt(await api.mcpRevokeToken(id))
    } catch (e) {
      toast.error((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const url = st?.url || 'http://127.0.0.1:18100/mcp'
  // 0.0.0.0 is a listen address, not one a client can dial: show a placeholder in the examples.
  const clientUrl = st?.bind === '0.0.0.0' ? url.replace('//0.0.0.0:', '//<host>:') : url
  const status = !st ? '…' : !st.enabled ? t('mcpOff') : st.alive ? t('mcpAlive') : t('mcpDown')
  const statusVariant = !st || !st.enabled ? 'secondary' : st.alive ? 'success' : 'destructive'

  return (
    <SettingsCard title={t('mcpCardTitle')} hint={t('mcpCardDesc')}>
      <SettingField title={t('mcpEnabled')} hint={t('mcpEnabledDesc')} labelFor="mcp-enabled">
        <div className="flex flex-col gap-1.5 @md/field-group:items-end">
          <div className="flex items-center gap-3">
            <Badge variant={statusVariant}>{status}</Badge>
            <Switch id="mcp-enabled" checked={!!st?.enabled} disabled={busy || !st}
                    onCheckedChange={(v) => void save(!!v)} />
          </div>
          {/* 搜索账号收在「高级」里，但它没配时的后果得在默认视图里看得见。 */}
          {st?.enabled && !st.search_configured && (
            <span className="text-xs text-destructive" data-testid="mcp-search-warn">{t('mcpSearchWarn')}</span>
          )}
        </div>
      </SettingField>

      <SettingField title={t('mcpPort')} description={url} labelFor="mcp-port">
        <div className="flex flex-col gap-1.5 @md/field-group:items-end">
          <div className="flex items-center gap-2">
            <Input id="mcp-port" className="w-28 font-mono" inputMode="numeric" value={port}
                   onChange={(e) => setPort(e.target.value)} disabled={busy} />
            <Button size="sm" variant="outline" disabled={busy || !st || port === String(st.port)}
                    onClick={() => void save(!!st?.enabled)}>
              {t('mcpApplyPort')}
            </Button>
          </div>
          {/* 看已保存的 bind，不看是否启用：关着的时候也提醒，免得一开就裸奔。 */}
          {st && !LOOPBACK.has(st.bind) && (
            <span className="text-xs text-destructive" data-testid="mcp-bind-warn">{t('mcpBindWarn', { bind: st.bind })}</span>
          )}
        </div>
      </SettingField>

      <SettingField title={t('mcpTokens')} hint={t('mcpTokensDesc')} contentClassName="@md/field-group:w-full" last>
        <div className="flex w-full flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <Input placeholder={t('mcpTokenName')} aria-label={t('mcpTokenName')} value={name} onChange={(e) => setName(e.target.value)}
                   className="w-44" disabled={busy} />
            <Select value={role} onValueChange={(v) => setRole((v as McpToken['role']) ?? 'viewer')}>
              <SelectTrigger className="w-56" aria-label={t('mcpTokenRole')}><SelectValue /></SelectTrigger>
              <SelectContent>
                {ROLES.map((r) => (
                  <SelectItem key={r} value={r}>
                    {t(r === 'viewer' ? 'roleViewer' : r === 'analyst' ? 'roleAnalyst' : 'roleAdmin')}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Button size="sm" disabled={busy} onClick={() => void issue()}>{t('mcpIssue')}</Button>
          </div>

          {fresh && (
            <div className="flex flex-col gap-1 rounded-md border border-warning/40 bg-warning/10 p-3" data-testid="mcp-fresh-token">
              <div className="text-sm font-medium">{t('mcpNewToken')}</div>
              <code className="break-all font-mono text-xs select-all">{fresh}</code>
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs text-muted-foreground">{t('mcpNewTokenDesc')}</span>
                <Button size="sm" variant="ghost" onClick={() => setFresh(null)}>OK</Button>
              </div>
            </div>
          )}

          {st && st.tokens.length === 0 ? (
            <div className="text-sm text-muted-foreground">{t('mcpNoTokens')}</div>
          ) : (
            <ul className="divide-y divide-border rounded-md border border-border">
              {st?.tokens.map((tk) => (
                <li key={tk.id} className="flex flex-wrap items-center gap-2 px-3 py-2 text-sm" data-testid="mcp-token-row">
                  <span className="font-medium">{tk.name}</span>
                  <Badge variant="secondary">{tk.role}</Badge>
                  {tk.revoked && <Badge variant="destructive">{t('mcpRevoked')}</Badge>}
                  <span className="text-xs text-muted-foreground">
                    {tk.calls} {t('mcpCalls')} · {t('mcpLastUsed')}{' '}
                    {tk.last_used_at ? new Date(tk.last_used_at * 1000).toLocaleString(uiLocale()) : t('mcpNever')}
                  </span>
                  <span className="ms-auto">
                    {!tk.revoked && (
                      <Button size="sm" variant="ghost" disabled={busy} onClick={() => setPendingRevoke(tk)}>
                        {t('mcpRevoke')}
                      </Button>
                    )}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </SettingField>

      {/* 默认视图只留开关、端口、令牌：搜索账号和接入示例是一次性的配置，收进「高级」。 */}
      <Collapsible className="border-t border-border">
        <CollapsibleTrigger className="group/adv flex w-full items-center justify-between gap-4 px-4 py-3 text-sm font-medium outline-none focus-visible:ring-2 focus-visible:ring-ring/50">
          {t('mcpAdvanced')}
          <HugeiconsIcon
            icon={ChevronDownIcon}
            strokeWidth={2}
            aria-hidden="true"
            className="size-4 text-muted-foreground transition-transform group-aria-expanded/adv:rotate-180"
          />
        </CollapsibleTrigger>
        <CollapsibleContent className="border-t border-border">
          <SettingField
            title={t('mcpSearchAccount')}
            hint={t('mcpSearchAccountDesc')}
            badge={{
              label: st?.search_configured ? t('mcpSearchOn') : t('mcpSearchOff'),
              variant: st?.search_configured ? 'success' : 'secondary',
            }}
            contentClassName="@md/field-group:w-full"
          >
            <div className="flex w-full flex-col gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <Input placeholder={t('mcpSearchAccountName')} aria-label={t('mcpSearchAccountName')} value={acct}
                       onChange={(e) => setAcct(e.target.value)} className="w-44" disabled={busy} />
                <Input type="password" autoComplete="off" placeholder={t('mcpSearchToken')} aria-label={t('mcpSearchToken')}
                       value={acctToken}
                       onChange={(e) => setAcctToken(e.target.value)} className="w-64 font-mono" disabled={busy} />
                <Button size="sm" variant="outline" disabled={busy || !st} onClick={() => void saveSearch()}>
                  {t('mcpSearchSave')}
                </Button>
              </div>
            </div>
          </SettingField>

          <SettingField title={t('mcpExamples')} description={t('mcpExamplesDesc')} contentClassName="@md/field-group:w-full" last>
            <div className="flex w-full flex-col gap-3">
              <Example title="Claude Desktop / Cursor (mcpServers)" language="json" code={JSON.stringify({
                mcpServers: {
                  'splunk-ai-copilot': { url: clientUrl, headers: { Authorization: 'Bearer <TOKEN>' } },
                },
              }, null, 2)} />
              <Example title="Claude Code" language="bash"
                       code={`claude mcp add --transport http splunk-ai-copilot ${clientUrl} --header "Authorization: Bearer <TOKEN>"`} />
            </div>
          </SettingField>
        </CollapsibleContent>
      </Collapsible>

      <AlertDialog open={!!pendingRevoke} onOpenChange={(v) => !v && setPendingRevoke(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('mcpRevokeTitle', { name: pendingRevoke?.name ?? '' })}</AlertDialogTitle>
            <AlertDialogDescription>{t('mcpRevokeBody')}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{c('cancel')}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                const id = pendingRevoke?.id
                setPendingRevoke(null)
                if (id) void revoke(id)
              }}
            >
              {t('mcpRevoke')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </SettingsCard>
  )
}

function Example({ title, language, code }: { title: string; language: string; code: string }) {
  return (
    <CodeBlock code={code} language={language} className="w-full min-w-0">
      <CodeBlockHeader>
        <CodeBlockTitle>{title}</CodeBlockTitle>
        <div className="ms-auto flex items-center gap-1"><CodeBlockCopyButton /></div>
      </CodeBlockHeader>
      <CodeBlockContent />
    </CodeBlock>
  )
}
