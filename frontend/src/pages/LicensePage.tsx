// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useEffect, useEffectEvent, useId, useRef, useState } from 'react'
import { HugeiconsIcon } from '@hugeicons/react'
import {
  AlertCircleIcon, ArrowRight01Icon, ChevronDownIcon, CopyIcon, SquareLock02Icon,
  Cancel01Icon, File01Icon, Key01Icon, LicenseIcon, LinkSquare02Icon, Loading03Icon, Upload01Icon, UserGroupIcon,
} from '@hugeicons/core-free-icons'
import { toast } from 'sonner'
import { api, EXPIRING_DAYS, type LicenseStatus, type OfflineSlot } from '@/lib/api'
import { EditionCompare } from '@/components/license/edition-compare'
import { TermsDialog } from '@/components/license/terms-dialog'
import { refreshEntitlements } from '@/lib/entitlements'
import { Alert, AlertDescription } from '@/components/reui/alert'
import { Badge } from '@/components/reui/badge'
import { Frame, FrameFooter, FrameHeader, FramePanel, FrameTitle } from '@/components/reui/frame'
import { IconTile } from '@/components/reui/icon-tile'
import { PageHeader } from '@/components/shell/page-header'
import { GatedButton } from '@/components/gated-button'
import { useGate } from '@/lib/gate'
import { Button, buttonVariants } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { HintTip } from '@/components/hint-tip'
import { Textarea } from '@/components/ui/textarea'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { useLang, useT, translate } from '@/lib/i18n'
import { TERMS_VERSION } from '@/lib/licenseTerms'
import { extractToken, readLicBundle, type LicBundleInfo } from '@/lib/licenseToken'
import { commonCopy } from '@/locales/common'
import { licenseCopy, type LicenseKey } from '@/locales/license'
import { featuresView, statusNotice, type StatusNotice } from './licenseView'
import { cn } from '@/lib/utils'

/** 官网（zh 不带前缀，英文加 /en）。纯外链，不碰许可服务器。 */
const SITE = 'https://reallysec.com'

type Status = 'unactivated' | 'valid' | 'expiring' | 'grace' | 'expired' | 'revoked' | 'invalid' | 'heartbeat_lost' | 'unknown'

/* 状态码是给日志看的，页面上要说人话。存的是文案键 —— 这张表在四个地方渲染。 */
const STATUS_KEY: Record<string, LicenseKey> = {
  unactivated: 'stUnactivated',
  valid: 'stValid',
  expiring: 'stExpiring',
  grace: 'stGrace',
  expired: 'stExpired',
  revoked: 'stRevoked',
  invalid: 'stInvalid',
  heartbeat_lost: 'stHeartbeatLost',
  unknown: 'stUnknown',
}

function statusLabel(status: string): string {
  const key = STATUS_KEY[status]
  return key ? translate(licenseCopy, key) : status
}

interface LicenseState extends Omit<LicenseStatus, 'status'> {
  status: Status
  loaded_at?: string | null
}

export function LicensePage() {
  const t = useT(licenseCopy)
  const prefix = useLang() === 'en' ? '/en' : ''
  const [state, setState] = useState<LicenseState | null>(null)
  const [keyText, setKeyText] = useState('')
  // An uploaded file is kept out of the textarea so the token never sits on screen.
  const [loaded, setLoaded] = useState<LoadedLicense | null>(null)
  const [submitting, setSubmitting] = useState(false)
  const [confirmDeact, setConfirmDeact] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [hostFingerprint, setHostFingerprint] = useState<string | null>(null)
  const [hostFpErr, setHostFpErr] = useState<string | null>(null)
  const [mode, setMode] = useState<'online' | 'offline'>('online')
  // 指纹只给管理员看（激活是管理员的事）；非管理员直接把原因写进指纹卡。
  const fpGate = useGate('admin')

  async function refresh() {
    try {
      const d = await api.licenseStatus()
      setState(d)
      // 侧栏锁标、锁定页读的是同一份状态 —— 激活 / 停用后一起换。
      void refreshEntitlements()
      // 已按离线证激活的，页签直接落在离线 —— 换证时不用再切一次。
      if (d.activation_mode === 'offline') setMode('offline')
    } catch (e) {
      setError(t('errStatus', { detail: errMessage(e) }))
    }
  }

  // 升级弹窗 / 锁定页的「查看版本对比」带 #editions 进来：状态拉到之后再滚，
  // 否则对比表还没渲染，滚到的是页顶。
  useEffect(() => {
    if (state && window.location.hash === '#editions') {
      document.getElementById('editions')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }, [state])

  // Mount-only: an effect event so the load is not re-run whenever `t` changes.
  const loadStatus = useEffectEvent(() => { void refresh() })
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- initial load on mount
    loadStatus()
  }, [])

  // useGate allows while the role is still loading, so this re-checks once it
  // lands; a non-admin's in-flight read is dropped and the card shows the reason.
  const canActivate = state?.can_activate !== false
  useEffect(() => {
    if (!fpGate.allowed || !canActivate) return
    let live = true
    api.licenseHostFingerprint().then(
      (d) => {
        if (!live) return
        // 容器 / 无 machine-id 的主机读不出指纹（SEC-FP-1 拒绝可猜的指纹），空串
        // 不能当成「加载中」挂着不动。
        if (d.host_fingerprint) setHostFingerprint(d.host_fingerprint)
        else setHostFpErr(translate(licenseCopy, 'errFingerprintUnavailable'))
      },
      (e) => { if (live) setHostFpErr(errMessage(e)) },
    )
    return () => { live = false }
  }, [fpGate.allowed, canActivate])

  async function onActivate() {
    const payload = loaded?.payload ?? keyText.trim()
    if (!payload) {
      setError(t('errPasteKey'))
      return
    }
    setSubmitting(true)
    setError(null)
    try {
      const r = await api.licenseActivate(payload, TERMS_VERSION)
      if (r.activate_warning) toast.warning(r.activate_warning)
      await refresh()
      setKeyText('')
      setLoaded(null)
    } catch (e) {
      setError(errMessage(e))
    } finally {
      setSubmitting(false)
    }
  }

  async function onDeactivate() {
    setSubmitting(true)
    setError(null)
    try {
      await api.licenseDeactivate()
      await refresh()
      setConfirmDeact(false)
    } catch (e) {
      setError(errMessage(e))
    } finally {
      setSubmitting(false)
    }
  }

  const status = state?.status ?? 'unknown'
  const isActivated = status === 'valid' || status === 'expiring' || status === 'grace'
  const notice = statusNotice(t, status, state?.error, state?.node_limit)

  function onUpload(file: File) {
    setError(null)
    // A license token is ~1-2 KB of text; anything large is the wrong file.
    // Guard before reading it all into memory.
    if (file.size > 256 * 1024) {
      setError(t('errFileTooLarge'))
      return
    }
    const reader = new FileReader()
    reader.onload = () => {
      const raw = String(reader.result ?? '')
      // A .lic bundle goes to the backend verbatim so its format / version /
      // product checks apply; anything else is reduced to the bare token.
      const info = readLicBundle(raw)
      const payload = info ? raw : extractToken(raw)
      if (!payload) {
        setError(t('errNoToken'))
        return
      }
      setLoaded({ name: file.name, payload, info })
    }
    reader.onerror = () => setError(t('errReadFile'))
    reader.readAsText(file)
  }

  const activateCard = (
    <ActivateCard
      keyText={keyText}
      setKeyText={setKeyText}
      loaded={loaded}
      onRemove={() => setLoaded(null)}
      onActivate={onActivate}
      onUpload={onUpload}
      submitting={submitting}
      error={error}
      mode={mode}
    />
  )

  // Offline issue bakes the host fingerprint into the token; online
  // activation binds it automatically, so the card shows only offline.
  const bindingCard = (
    <HostFingerprintCard
      fingerprint={fpGate.allowed ? hostFingerprint : null}
      error={fpGate.allowed ? hostFpErr : fpGate.reason}
    />
  )

  return (
    <div className="@container flex w-full flex-col gap-5">
      {/* 未激活时这页原来只有一个粘贴框，「现在到底激活没有」得去侧栏底部那条
          进度条上看。状态是这页的第一句话。 */}
      <PageHeader title={t('title')} />

      {canActivate && (
        <section aria-label={t('secMode')}>
          <ModeToggle mode={mode} setMode={setMode} />
        </section>
      )}

      {!canActivate ? (
        <p className="text-sm" data-testid="license-current">{t('currentNoEe')}</p>
      ) : isActivated ? (
        <>
          {/* 服务器已拒绝本机（节点满），首次联网宽限期里还能用 —— 别等第 4 天锁了才知道。 */}
          {notice && (
            <section aria-label={t('secStatus')}>
              <StatusNoticeCard notice={notice} state={null} />
            </section>
          )}
          <ActivatedCard
            state={state!}
            deactivate={{
              confirming: confirmDeact,
              busy: submitting,
              onConfirm: onDeactivate,
              onToggle: setConfirmDeact,
            }}
          />
          {/* Already-activated hosts can still paste a NEW key to swap or renew
              (renewal = the license server signs a longer-dated token; the
              client just re-activates it). Expiry is never extended locally. */}
          <section aria-label={t('secSwap')}>{activateCard}</section>
        </>
      ) : notice ? (
        <>
          <section aria-label={t('secStatus')}>
            <StatusNoticeCard notice={notice} state={state} />
          </section>
          {/* heartbeat_lost is still in-period — re-pasting a key won't help,
              so only offer re-activation for expired/revoked/invalid. */}
          {notice.allowReactivate && <section aria-label={t('secReactivate')}>{activateCard}</section>}
        </>
      ) : (
        <section aria-label={t('secActivate')} className="flex flex-col gap-2">
          {/* 「当前状态 / 激活后解除额度限制」是激活这件事的说明，挂在激活卡上，
              不挂在大标题下面。 */}
          <p className="text-xs text-muted-foreground">
            {t('descUnactivated', { status: statusLabel(status) })}
          </p>
          {/* 未装证的用户先给一条了解产品的出口——纯外链跳官网详情页，不触许可服务器。 */}
          <a
            href={`${SITE}${prefix}/products/splunk-ai-copilot`}
            target="_blank"
            rel="noreferrer"
            className={cn(buttonVariants({ variant: 'outline', size: 'sm' }), 'w-fit')}
          >
            {t('productDetail')}
            <HugeiconsIcon icon={ArrowRight01Icon} className="size-4" />
          </a>
          {/* 没证的机器先给「申请试用」——跳官网申请（要验证码 + 邮件确认，app 里做不了）。
              离线页签下没有这一步：离线证必须由人拿着指纹去签。 */}
          {mode === 'online' && <TrialCard />}
          {activateCard}
        </section>
      )}

      {canActivate && mode === 'offline' && <section aria-label={t('secBinding')}>{bindingCard}</section>}

      {mode === 'offline' && !!state?.offline_slots?.length && (
        <section aria-label={t('slotsTitle')}>
          <OfflineSlotsCard slots={state.offline_slots} />
        </section>
      )}

      {state && (
        <section id="editions" aria-label={t('secEditions')} className="scroll-mt-20">
          <EditionCompare edition={state.edition ?? null} />
        </section>
      )}
    </div>
  )
}

/** ApiError 的 message 已经是当前语言的文案（core.ts 走 locales/errors）；403 说
    「要管理员」。 */
function errMessage(e: unknown): string {
  const err = e as { status?: number; message?: string } | null
  if (err && (err.status === 401 || err.status === 403)) return translate(licenseCopy, 'errNeedAdmin')
  return err?.message || String(e)
}

function ModeToggle({
  mode,
  setMode,
}: {
  mode: 'online' | 'offline'
  setMode: (m: 'online' | 'offline') => void
}) {
  const t = useT(licenseCopy)
  const opts: Array<{ id: 'online' | 'offline'; label: string }> = [
    { id: 'online', label: t('modeOnline') },
    { id: 'offline', label: t('modeOffline') },
  ]
  // Tabs 用原语自己的样子。原来这里用一串字面色把它重画成一个分段控件，
  // 和知识库那三个 tab 又长得不一样 —— 同一个产品里两套 tab 是两套语言。
  // 面板在 tablist 之外，所以只用到 Root + List + Trigger。
  return (
    <Tabs value={mode} onValueChange={(v) => setMode(v as 'online' | 'offline')}>
      <TabsList>
        {opts.map((o) => (
          <TabsTrigger key={o.id} value={o.id}>
            {o.label}
          </TabsTrigger>
        ))}
      </TabsList>
    </Tabs>
  )
}

function StatusNoticeCard({ notice, state }: { notice: StatusNotice; state: LicenseState | null }) {
  const t = useT(licenseCopy)
  return (
    <Frame dense spacing="sm" className="flex w-full min-w-0 flex-col [--frame-panel-header-py-adjust:2px]">
      <FrameHeader className="flex-row items-center justify-between gap-4">
        <div className="flex items-center gap-2.5">
            <HugeiconsIcon icon={AlertCircleIcon} strokeWidth={2} className="size-5 text-destructive" />
          <FrameTitle>{notice.title}</FrameTitle>
        </div>
        {state?.status && (
          <Badge size="sm" variant="destructive-light">{statusLabel(state.status)}</Badge>
        )}
      </FrameHeader>
      <FramePanel className="space-y-4 bg-card py-5 shadow-none!">
        <p className="text-sm leading-relaxed text-muted-foreground">{notice.desc}</p>
        {/* 「许可无效」只说了结论；原因（SDK 文案按码翻成界面语言）给排查用。 */}
        {state?.status === 'invalid' && state.error_text && (
          <Field label={t('fieldReason')} value={state.error_text} />
        )}
        {state?.license_id && (
          <div className="space-y-3 border-t border-border pt-4">
            <Field label={t('fieldLicenseId')} value={state.license_id ?? '—'} mono />
            <Field label={t('fieldType')} value={state.license_type ?? '—'} mono />
            <Field label={t('fieldExpiry')} value={state.expiry_date ?? '—'} mono />
            {state.last_heartbeat_ok_at && (
              <Field label={t('fieldLastHeartbeat')} value={state.last_heartbeat_ok_at} mono />
            )}
          </div>
        )}
      </FramePanel>
    </Frame>
  )
}



/* 到期还剩几天。已经过期就是负数，调用方按「已过期 N 天」渲染。 */
function daysLeft(expiry: string | null | undefined): number | null {
  if (!expiry) return null
  const t = Date.parse(expiry)
  if (Number.isNaN(t)) return null
  return Math.ceil((t - Date.now()) / 86_400_000)
}

/*
 * 已激活的那一屏（计划摘要 + 用量 + 明细行），容器全用 Frame：
 *
 * 1. 摘要：图标格 + 版本 + 状态徽标 + 邮箱 + 许可证 ID，右侧事实（类型 / 到期 /
 *    剩余天数 / 上次心跳）；脚注放撤销激活。
 * 2. 两栏用量：用户席位（持有本应用角色的 Splunk 用户 / 许可允许）、已解锁功能数。
 * 3. 明细（默认收起；本机有解不开的功能时展开）：功能徽标（中文名，不再是 feature id）。
 *
 * 每条事实只出现一次：ID / 邮箱 / 到期 / 状态 / 心跳都只在摘要里。
 *
 * 「还剩几天」原来要自己拿到期日去减今天——而这页存在的意义就是回答「我还能用
 * 多久」。进入最后 EXPIRING_DAYS 天（与状态徽标同一阈值）标黄，那是该联系续期的时候。
 *
 * 用量卡不带脚注和「升级」按钮——版本对比就在这页下面。
 */
interface DeactivateControl {
  confirming: boolean
  busy: boolean
  onConfirm: () => void
  onToggle: (v: boolean) => void
}

function ActivatedCard({ state, deactivate }: { state: LicenseState; deactivate: DeactivateControl }) {
  const t = useT(licenseCopy)
  const c = useT(commonCopy)
  const left = daysLeft(state.expiry_date)
  // 许可授予、但本机解不开的密封功能（SHC 成员被拒节点时闸门照放行，引擎却打不开）：不算「已解锁」。
  const { chips, wildcard, lockedN, unlockedN, descKey, wildcardTitleKey, hintKey } = featuresView(state)
  const renewSoon = state.days_remaining != null && state.days_remaining < EXPIRING_DAYS
  // 席位只计数、不拦（EDITIONS.md）：超出时标黄，由发票结算。
  const seatCap = state.max_users == null || state.max_users < 0 ? t('seatsUnlimited') : String(state.max_users)
  const seatsValue = state.seats_used == null ? seatCap : `${state.seats_used} / ${seatCap}`

  const leftText =
    left == null ? '—' : left < 0 ? t(left === -1 ? 'expiredDaysOne' : 'expiredDays', { n: -left }) : t(left === 1 ? 'daysLeftOne' : 'daysLeft', { n: left })
  const heartbeat = state.last_heartbeat_ok_at ? formatTs(state.last_heartbeat_ok_at) : '—'

  const facts: Array<{ id: string; label: string; value: string; warn?: boolean }> = [
    // 没有 edition 时标题就是 license_type，不再重复。
    ...(state.edition && state.license_type ? [{ id: 'type', label: t('fieldType'), value: state.license_type }] : []),
    { id: 'expiry', label: t('kpiExpiry'), value: state.expiry_date || t('kpiNoExpiry') },
    { id: 'left', label: t('factDaysLeft'), value: leftText, warn: renewSoon },
    { id: 'hb', label: t('fieldLastHeartbeat'), value: heartbeat },
  ]

  const metrics = [
    {
      id: 'seats',
      icon: UserGroupIcon,
      title: t('metricSeats'),
      desc: state.seats_over ? t('metricSeatsOver') : t('metricSeatsDesc'),
      value: seatsValue,
      warn: state.seats_over,
    },
    {
      id: 'features',
      icon: Key01Icon,
      title: t('kpiFeatures'),
      desc: t(descKey, { n: lockedN }),
      value: wildcard
        ? lockedN ? t('featuresAllButLocked', { n: lockedN }) : t('featuresAll')
        : String(unlockedN),
      warn: lockedN > 0,
    },
  ]

  return (
    <>
      <section aria-label={t('secOverview')}>
        <Frame dense spacing="sm" className="flex w-full min-w-0 flex-col">
          <FramePanel className="px-5 py-5">
            <div className="grid items-start gap-6 md:grid-cols-[minmax(0,1fr)_minmax(12rem,16rem)]">
              <div className="flex min-w-0 gap-4">
                <IconTile variant="elevated" size="default">
                  <HugeiconsIcon icon={LicenseIcon} strokeWidth={2} aria-hidden="true" />
                </IconTile>
                <div className="min-w-0 space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <FrameTitle>{state.edition ? t(`edition_${state.edition}` as LicenseKey) : state.license_type || t('kpiNoType')}</FrameTitle>
                    <Badge size="sm" variant={state.status === 'valid' ? 'success-light' : 'warning-light'}>
                      {statusLabel(state.status)}
                    </Badge>
                  </div>
                  {state.email && <p className="text-sm text-muted-foreground">{state.email}</p>}
                  <p className="font-mono text-xs text-muted-foreground break-all">{state.license_id ?? '—'}</p>
                </div>
              </div>
              <dl className="grid gap-3 md:pl-4">
                {facts.map((f) => (
                  <div key={f.id} className="space-y-0.5">
                    <dt className="text-xs font-medium tracking-wide text-muted-foreground uppercase">{f.label}</dt>
                    <dd className={cn('text-sm font-medium tabular-nums', f.warn && 'text-warning')}>
                      {f.value}
                      {f.warn && <span className="ml-2 font-normal text-muted-foreground">{t('renewSoon')}</span>}
                    </dd>
                  </div>
                ))}
              </dl>
            </div>
          </FramePanel>
          {/* 撤销的后果只在确认这一步说：平时挂在卡脚上，每次打开都要读一遍。 */}
          <FrameFooter className="flex flex-col items-start justify-end gap-2 border-t px-5 py-3 sm:flex-row sm:items-center">
            {deactivate.confirming && (
              <p role="status" className="max-w-xl text-sm text-muted-foreground sm:mr-auto">{t('deactivateHint')}</p>
            )}
            {deactivate.confirming ? (
              <div className="flex items-center gap-2">
                <Button variant="destructive" size="sm" onClick={deactivate.onConfirm} disabled={deactivate.busy}>
                  {t('confirmDeactivate')}
                </Button>
                <Button variant="ghost" size="sm" onClick={() => deactivate.onToggle(false)} disabled={deactivate.busy}>
                  {c('cancel')}
                </Button>
              </div>
            ) : (
              <GatedButton gate="admin" variant="outline" size="sm" className="shrink-0" onClick={() => deactivate.onToggle(true)}>
                {t('deactivate')}
              </GatedButton>
            )}
          </FrameFooter>
        </Frame>
      </section>

      <section aria-label={t('secUsage')}>
        <Frame dense spacing="sm" className="flex w-full min-w-0 flex-col">
          <FramePanel className="grid gap-0 p-0! sm:grid-cols-2 sm:divide-x">
            {metrics.map((m) => (
              <div key={m.id} className="flex min-h-28 flex-col justify-between gap-4 px-5 py-5">
                <div className="flex items-center gap-3">
                  <IconTile variant="elevated" size="sm">
                    <HugeiconsIcon icon={m.icon} strokeWidth={2} aria-hidden="true" />
                  </IconTile>
                  <div className="min-w-0">
                    <p className="text-sm font-medium">{m.title}</p>
                    <p className="text-sm text-muted-foreground">{m.desc}</p>
                  </div>
                </div>
                <p className={cn('text-lg font-semibold tracking-tight tabular-nums', m.warn && 'text-warning')}>{m.value}</p>
              </div>
            ))}
          </FramePanel>
        </Frame>
      </section>

      {(chips.length > 0 || hintKey) && (
      <section aria-label={t('secDetail')}>
      <Frame dense spacing="sm" className="flex w-full min-w-0 flex-col">
        {/* 本机有解不开的功能时默认展开：要处理的东西不该再多点一次才看得见。 */}
        <Collapsible defaultOpen={lockedN > 0}>
        <FramePanel className="bg-card py-3 shadow-none!">
          <CollapsibleTrigger className="group/details flex w-full items-center justify-between gap-4 text-sm font-medium">
            {t('secDetail')}
            <HugeiconsIcon
              icon={ChevronDownIcon}
              strokeWidth={2}
              aria-hidden="true"
              className="size-4 text-muted-foreground transition-transform group-aria-expanded/details:rotate-180"
            />
          </CollapsibleTrigger>
          <CollapsibleContent className="space-y-3 pt-4">
          {chips.length > 0 && (
            <div className="flex items-baseline justify-between gap-4">
              <span className="text-sm text-muted-foreground">{t('fieldFeatures')}</span>
              <div className="flex flex-wrap justify-end gap-1.5">
                {chips.map(({ label, ids, locked: off }) => (
                  <Badge
                    key={label}
                    size="sm"
                    variant={off ? 'warning-light' : label === '*' ? 'primary-light' : 'secondary'}
                    title={off ? `${t('featureLockedTitle')} (${ids.join(', ')})` : label === '*' ? t(wildcardTitleKey) : ids.join(', ')}
                  >
                    {off && <HugeiconsIcon icon={SquareLock02Icon} strokeWidth={2} aria-hidden="true" />}
                    {label === '*' ? t('featureAllBadge') : label}
                  </Badge>
                ))}
              </div>
            </div>
          )}
          {hintKey && <p className="text-xs leading-relaxed text-muted-foreground">{t(hintKey)}</p>}
          </CollapsibleContent>
        </FramePanel>
        </Collapsible>
      </Frame>
      </section>
      )}
    </>
  )
}

/** ISO → 本地「月-日 时:分」；心跳时间只要看得出是不是今天。 */
function formatTs(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const p = (n: number) => String(n).padStart(2, '0')
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`
}

type LoadedLicense = { name: string; payload: string; info: LicBundleInfo | null }

function ActivateCard({
  keyText,
  setKeyText,
  loaded,
  onRemove,
  onActivate,
  onUpload,
  submitting,
  error,
  mode,
}: {
  keyText: string
  setKeyText: (v: string) => void
  loaded: LoadedLicense | null
  onRemove: () => void
  onActivate: () => void
  onUpload: (file: File) => void
  submitting: boolean
  error: string | null
  mode: 'online' | 'offline'
}) {
  const t = useT(licenseCopy)
  const fileRef = useRef<HTMLInputElement>(null)
  const termsId = useId()
  const [agreed, setAgreed] = useState(false)
  const [termsOpen, setTermsOpen] = useState(false)
  const offline = mode === 'offline'
  const info = loaded?.info
  const meta = info && [
    info.licenseId && t('loadedId', { id: info.licenseId }),
    info.expiresAt && t('loadedExpires', { date: info.expiresAt }),
    t(info.offline ? 'modeOffline' : 'modeOnline'),
  ].filter(Boolean).join(' · ')
  return (
    <Frame dense spacing="sm" className="flex w-full min-w-0 flex-col [--frame-panel-header-py-adjust:2px]">
      <FrameHeader className="flex-row items-center justify-between gap-4">
        <FrameTitle>{offline ? t('cardUploadTitle') : t('cardPasteTitle')}</FrameTitle>
      </FrameHeader>
      <FramePanel className="space-y-4 py-5 bg-card shadow-none!">
        {/* Offline / air-gapped delivery often arrives as a file — let ops upload
            it directly instead of pasting. Online keys can still be pasted. */}
        <div className="flex items-center gap-3">
          <input
            ref={fileRef}
            type="file"
            accept=".lic,.txt,.json,.key,text/plain,application/json"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0]
              if (f) onUpload(f)
              e.target.value = ''  // allow re-selecting the same file
            }}
          />
          {/* 一屏一个主按钮：上传只是把证书读进来，提交的是下面的「激活」。 */}
          <Button variant="outline" className="rounded-full" size="sm" onClick={() => fileRef.current?.click()}>
            <HugeiconsIcon icon={Upload01Icon} strokeWidth={2} className="size-3.5" />
            {t('uploadFile')}
          </Button>
        </div>
        {loaded ? (
          <div className="flex items-center gap-3 rounded-md border border-border bg-muted/50 px-3 py-2.5">
            <HugeiconsIcon icon={File01Icon} strokeWidth={2} className="size-4 shrink-0 text-muted-foreground" />
            <div className="min-w-0 flex-1">
              <div className="truncate text-sm font-medium">{t('loadedFile', { name: loaded.name })}</div>
              {meta && <div className="truncate font-mono text-xs text-muted-foreground">{meta}</div>}
            </div>
            <Button variant="ghost" size="sm" onClick={onRemove}>
              <HugeiconsIcon icon={Cancel01Icon} strokeWidth={2} className="size-3.5" />
              {t('removeFile')}
            </Button>
          </div>
        ) : (
          <Textarea
            value={keyText}
            onChange={(e) => setKeyText(e.target.value)}
            placeholder={t('keyPlaceholder')}
            aria-label={t('keyLabel')}
            className="min-h-[140px] font-mono text-12"
            spellCheck={false}
          />
        )}
        {error && (
          <Alert variant="destructive">
            <HugeiconsIcon icon={AlertCircleIcon} strokeWidth={2} className="size-4" />
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
        <div className="flex flex-wrap items-center gap-x-1.5 gap-y-1 text-sm">
          <Checkbox id={termsId} checked={agreed} onCheckedChange={(v) => setAgreed(v === true)} data-testid="license-terms" />
          <label htmlFor={termsId}>{t('termsAgree')}</label>
          <button type="button" className="underline underline-offset-4 hover:text-foreground" onClick={() => setTermsOpen(true)}>
            {t('termsLink', { version: TERMS_VERSION })}
          </button>
        </div>
        <TermsDialog open={termsOpen} onOpenChange={setTermsOpen} />
        <div className="flex items-center gap-3">
          <GatedButton
            gate="admin"
            variant="default" className="rounded-full"
            onClick={onActivate}
            disabled={submitting || !(loaded || keyText.trim()) || !agreed}
          >
            {submitting ? (
              <>
                <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-4 animate-spin" />
                {t('activating')}
              </>
            ) : (
              <>
                {t('activate')}
                <HugeiconsIcon icon={ArrowRight01Icon} strokeWidth={2} className="size-3.5" />
              </>
            )}
          </GatedButton>
        </div>
      </FramePanel>
    </Frame>
  )
}

function TrialCard() {
  const t = useT(licenseCopy)
  const prefix = useLang() === 'en' ? '/en' : ''
  return (
    <Frame dense spacing="sm" className="flex w-full min-w-0 flex-col [--frame-panel-header-py-adjust:2px]">
      <FrameHeader className="flex-row items-center justify-between gap-4">
        <FrameTitle>{t('trialTitle')}</FrameTitle>
        <Badge size="sm" variant="secondary">{t('trialBadge')}</Badge>
      </FrameHeader>
      <FramePanel className="space-y-4 py-5 bg-card shadow-none!">
        <p className="text-xs text-muted-foreground">{t('trialDesc')}</p>
        {/* 外链，不是本页的主操作：主按钮留给下面的「激活」。 */}
        <Button
          variant="outline" className="rounded-full"
          render={<a href={`${SITE}${prefix}/products/splunk-ai-copilot/trial`} target="_blank" rel="noopener noreferrer" />}
        >
          {t('trialApply')}
          <HugeiconsIcon icon={LinkSquare02Icon} strokeWidth={2} className="size-3.5" />
        </Button>
      </FramePanel>
    </Frame>
  )
}

function HostFingerprintCard({
  fingerprint,
  error,
}: {
  fingerprint: string | null
  error: string | null
}) {
  const t = useT(licenseCopy)
  const c = useT(commonCopy)
  return (
    <Frame dense spacing="sm" className="flex w-full min-w-0 flex-col [--frame-panel-header-py-adjust:2px]">
      <FrameHeader className="flex-row items-center justify-between gap-4">
        <FrameTitle>{t('fingerprintTitle')}</FrameTitle>
      </FrameHeader>
      <FramePanel className="space-y-2 bg-card py-5 shadow-none!">
        <div className="flex items-start gap-2">
          <code
            className={cn(
              'block flex-1 break-all rounded-md border border-border bg-muted/50 px-3 py-2 font-mono text-xs',
              error ? 'text-destructive' : 'text-foreground',
            )}
          >
            {fingerprint ?? error ?? `${c('loading')}…`}
          </code>
          <Button
            variant="outline"
            size="icon-sm"
            className="shrink-0"
            title={t('copyFingerprint')}
            aria-label={t('copyFingerprint')}
            disabled={!fingerprint}
            onClick={() => {
              if (!fingerprint) return
              void navigator.clipboard
                .writeText(fingerprint)
                .then(() => toast.success(t('okCopiedFingerprint')))
                .catch(() => toast.error(t('errCopyFingerprint')))
            }}
          >
            <HugeiconsIcon icon={CopyIcon} strokeWidth={2} className="size-3.5" />
          </Button>
        </div>
      </FramePanel>
    </Frame>
  )
}

/** 搜索头集群：每个成员各自的离线证。载荷未校验，只用来核对谁装了什么。 */
function OfflineSlotsCard({ slots }: { slots: OfflineSlot[] }) {
  const t = useT(licenseCopy)
  return (
    <Frame dense spacing="sm" className="flex w-full min-w-0 flex-col [--frame-panel-header-py-adjust:2px]">
      <FrameHeader className="flex-row items-center justify-between gap-4">
        <FrameTitle className="flex items-center gap-1.5">
          {t('slotsTitle')}
          <HintTip text={t('slotsDesc')} />
        </FrameTitle>
        <Badge size="sm" variant="secondary">{slots.length}</Badge>
      </FrameHeader>
      <FramePanel className="space-y-3 bg-card py-5 shadow-none!">
        {slots.map((s) => (
          <div key={s.server_guid} className="space-y-1 border-t border-border pt-3 first:border-t-0 first:pt-0">
            <div className="flex items-center gap-2">
              <span className="font-mono text-xs break-all">{s.server_guid}</span>
              {s.this_host && <Badge size="sm" variant="success-light">{t('slotsThisHost')}</Badge>}
            </div>
            <Field label={t('fieldLicenseId')} value={s.license_id || '—'} mono />
            <Field label={t('fieldExpiry')} value={s.expiry_date || '—'} mono />
          </div>
        ))}
      </FramePanel>
    </Frame>
  )
}

function Field({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="flex items-baseline justify-between gap-4">
      <span className="text-sm text-muted-foreground">{label}</span>
      <span className={cn('text-right text-sm break-all', mono && 'font-mono text-xs')}>
        {value}
      </span>
    </div>
  )
}

