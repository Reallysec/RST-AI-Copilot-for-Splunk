// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useEffect, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { HugeiconsIcon } from '@hugeicons/react'
import {
  AlertCircleIcon, ArrowRight01Icon, CheckmarkCircle02Icon, CircleIcon, HelpCircleIcon, Loading03Icon,
} from '@hugeicons/core-free-icons'
import { toast } from 'sonner'

import { api } from '@/lib/api'
import type { OnboardingStatus } from '@/lib/api/license'
import { useT } from '@/lib/i18n'
import { licenseCopy } from '@/locales/license'
import { useEntitlements } from '@/lib/entitlements'
import { componentsCopy } from '@/locales/components'
import { useIsAdmin } from '@/lib/gate'
import { Badge } from '@/components/reui/badge'
import { Frame, FrameHeader, FramePanel, FrameTitle } from '@/components/reui/frame'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'

/*
 * 首页空态最上面的「开始使用」。装完 App 的第一屏原来是四张空的态势卡加示例问题，
 * 新用户不知道 AI 为什么不回答（没 key / 没证 / 没数据）。这五行把它说清楚，每行
 * 带跳转；全勾后折成一行，「收起」记在 copilot_state（kind=onboarding），跨设备。
 *
 * 事实全从 copilot_onboarding 读，前端不猜；读不到的一步画问号，不画绿。
 *
 * 模型和许可原来在另一张「初始配置」卡里（另一套「稍后」，只记在 sessionStorage），
 * 两张清单叠在首页上各自收起。现在合成这一张：同一份 copilot_onboarding 状态，
 * 同一个收起开关。可选的两步（许可、演示数据）不算进进度。只给管理员看。
 */

type Row = { id: string; label: string; hint: string; done: boolean | null; href?: string; extra?: React.ReactNode }

const STATE_KIND = 'onboarding'
const STATE_KEY = 'collapsed'
const OPTIONAL = new Set(['license', 'demo'])

export function OnboardingChecklist() {
  const t = useT(licenseCopy)
  const isAdmin = useIsAdmin()
  // 开源构建装不了许可，这一步不画。
  const canActivate = useEntitlements().status?.can_activate !== false
  const [st, setSt] = useState<OnboardingStatus | null>(null)
  const [failed, setFailed] = useState(false)
  const [collapsed, setCollapsed] = useState<boolean | null>(null)
  const [busy, setBusy] = useState(false)
  // A finished checklist folds itself; Expand opens it for this visit. The fold
  // condition used to ignore Expand, so the button the done hint points at did
  // nothing.
  const [showDone, setShowDone] = useState(false)

  async function load() {
    try {
      setSt(await api.onboardingStatus())
    } catch {
      setFailed(true)
    }
  }

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- initial load on mount
    void load()
    api.stateGet<boolean>(STATE_KIND, STATE_KEY).then((r) => setCollapsed(r.value === true)).catch(() => setCollapsed(false))
  }, [])

  async function toggleCollapsed(v: boolean) {
    setShowDone(!v)
    setCollapsed(v)
    try {
      await api.statePut(STATE_KIND, STATE_KEY, v)
    } catch {
      /* localStorage 兜底已写 */
    }
  }

  async function demo(action: 'seed' | 'remove') {
    setBusy(true)
    try {
      if (action === 'seed') await api.seedDemoData()
      else await api.removeDemoData()
      toast.success(t(action === 'seed' ? 'obDemoOkSeeded' : 'obDemoOkRemoved'))
      await load()
    } catch (e) {
      toast.error((e as { message?: string })?.message || String(e))
    } finally {
      setBusy(false)
    }
  }

  // handler 不通（老包、离线）就整块不画：这不是错误态，是没有这个功能。
  if (failed || collapsed === null || !isAdmin) return null

  const rows: Row[] = [
    { id: 'llm', label: t('obLlm'), hint: t('obLlmHint'), done: st ? st.llm_configured : null, href: '/ai-settings' },
    ...(canActivate ? [{
      id: 'license', label: t('obLicense'), hint: t('obLicenseHint'),
      done: st ? (st.license === null ? null : st.license === 'valid') : null, href: '/license',
    }] : []),
    { id: 'whitelist', label: t('obWhitelist'), hint: t('obWhitelistHint'), done: st ? st.whitelist_set : null, href: '/settings' },
    {
      id: 'demo', label: t('obDemo'),
      hint: st?.demo.exists ? t(st.demo.events === 1 ? 'obDemoSeededOne' : 'obDemoSeeded', { n: st.demo.events, index: st.demo.index }) : t('obDemoHint'),
      done: st ? st.demo_seeded : null,
      extra: st ? (
        <Button
          size="sm" variant="ghost" className="rounded-full"
          disabled={busy} onClick={() => demo(st.demo.exists ? 'remove' : 'seed')}
        >
          {busy ? (
            <>
              <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-3.5 animate-spin" />
              {t('obDemoSeeding')}
            </>
          ) : st.demo.exists ? t('obDemoRemove') : t('obDemoSeed')}
        </Button>
      ) : undefined,
    },
    { id: 'ask', label: t('obAsk'), hint: t('obAskHint'), done: st ? st.asked : null },
  ]

  // 许可和演示数据是可选项：不算进「做完」。
  const steps = rows.filter((r) => !OPTIONAL.has(r.id))
  const doneCount = steps.filter((r) => r.done === true).length
  const allDone = doneCount === steps.length
  /* 页面主按钮是问答框的「发送」：下一个没做完的必做步骤用描边按钮，其余步骤的
     跳转是文字链接，可选的演示数据是 ghost 按钮，不和下一步抢眼。 */
  const nextId = st ? steps.find((r) => r.done === false && r.href)?.id : undefined

  if (collapsed || (allDone && st && !showDone)) {
    return (
      <div className="mb-5 flex items-center justify-between gap-3 rounded-lg border border-border/70 bg-card px-4 py-2 text-xs text-muted-foreground">
        <span className="inline-flex items-center gap-2">
          <HugeiconsIcon icon={CheckmarkCircle02Icon} strokeWidth={2} className={cn('size-4', allDone ? 'text-success' : 'text-muted-foreground')} />
          {allDone ? t('obDone') : t('obBadge', { done: doneCount, total: steps.length })}
        </span>
        <button type="button" aria-expanded={false} className="underline-offset-4 hover:underline" onClick={() => toggleCollapsed(false)}>
          {t('obShow')}
        </button>
      </div>
    )
  }

  return (
    <Frame dense className="mb-5 w-full">
      <FrameHeader className="flex-row items-center justify-between gap-4">
        <FrameTitle>{t('obTitle')}</FrameTitle>
        <div className="flex items-center gap-2">
          <Badge size="sm" variant="secondary">{t('obBadge', { done: doneCount, total: steps.length })}</Badge>
          <button type="button" aria-expanded className="text-xs text-muted-foreground underline-offset-4 hover:underline" onClick={() => toggleCollapsed(true)}>
            {t('obDismiss')}
          </button>
        </div>
      </FrameHeader>
      <FramePanel className="divide-y divide-border/70 p-0">
        {rows.map((r) => (
          <div key={r.id} className="flex items-start gap-3 px-4 py-3">
            <StepIcon done={r.done} loading={!st} />
            <div className="min-w-0 flex-1">
              <div className={cn('text-sm', r.done ? 'text-muted-foreground line-through' : 'font-medium')}>{r.label}</div>
              <div className="text-xs text-muted-foreground">{r.done === null && st ? t('obUnknown') : r.hint}</div>
            </div>
            {r.extra}
            {r.href && !r.done && (
              r.id === nextId ? (
                <Button size="sm" variant="outline" className="shrink-0 rounded-full" render={<Link to={r.href} />}>
                  {t('obGo')}
                  <HugeiconsIcon icon={ArrowRight01Icon} strokeWidth={2} data-icon="inline-end" aria-hidden="true" />
                </Button>
              ) : (
                <Link to={r.href} className="inline-flex shrink-0 items-center gap-1 text-xs text-primary underline-offset-4 hover:underline">
                  {t('obGo')}
                  <HugeiconsIcon icon={ArrowRight01Icon} strokeWidth={2} className="size-3.5" aria-hidden="true" />
                </Link>
              )
            )}
          </div>
        ))}
      </FramePanel>
    </Frame>
  )
}

// Done/to-do is otherwise only shape, colour and strike-through: give it a name.
function StepIcon({ done, loading }: { done: boolean | null; loading: boolean }) {
  const t = useT(componentsCopy)
  if (loading) return <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} aria-hidden="true" className="mt-0.5 size-4 shrink-0 animate-spin text-muted-foreground" />
  if (done === true) return <HugeiconsIcon icon={CheckmarkCircle02Icon} strokeWidth={2} role="img" aria-label={t('setupDone')} className="mt-0.5 size-4 shrink-0 text-success" />
  if (done === null) return <HugeiconsIcon icon={HelpCircleIcon} strokeWidth={2} aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
  if (done === false) return <HugeiconsIcon icon={CircleIcon} strokeWidth={2} role="img" aria-label={t('setupTodo')} className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
  return <HugeiconsIcon icon={AlertCircleIcon} strokeWidth={2} className="mt-0.5 size-4 shrink-0" />
}
