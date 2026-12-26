// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useCallback, useEffect, useRef, useState } from 'react'
import { HugeiconsIcon } from '@hugeicons/react'
import {
  AlertCircleIcon, CheckmarkCircle02Icon, Download01Icon, InformationCircleIcon, Loading03Icon,
  PowerIcon,
} from '@hugeicons/core-free-icons'

import { api } from '@/lib/api'
import type { UpdateStatus } from '@/lib/api/settings'
import { useT } from '@/lib/i18n'
import { commonCopy } from '@/locales/common'
import { settingsCopy } from '@/locales/settings'
import { apiErrorMessage } from '@/locales/errors'
import { SettingsCard } from '@/components/settings/settings-card'
import { Precautions, ReleaseNotes } from '@/components/settings/release-notes'
import { SettingField } from '@/components/shared/setting-field'
import { Alert, AlertDescription, AlertTitle } from '@/components/reui/alert'
import { Badge } from '@/components/reui/badge'
import { Button } from '@/components/ui/button'
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription,
  AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from '@/components/ui/alert-dialog'

/*
 * 版本与在线更新。一个按钮走完：
 *
 *   更新到 X → 确认（从哪版到哪版、升级前请注意）→ 后台下载 + 备份（轮询进度，Splunk Web 代理 30 s 超时等不了 25 MB）
 *   → phase=ready 时这里自动调 install（同步，几秒）→ 「立即重启 Splunk」（先确认）
 *   → 轮询到 splunkd 回来就刷新页面。
 *
 * 签名清单、sha256、大小都在后端（bin/copilot_update.py）校验，这里只管状态。
 * Splunk Cloud / 搜索头集群成员不能从文件装 App：后端给 blocked，这里只说去哪更新。
 * Splunkbase 包（[update] enabled = 0）blocked=splunkbase：不查 GitHub，整行「更新」隐藏。
 */
export function UpdateCard() {
  const t = useT(settingsCopy)
  const c = useT(commonCopy)
  const [s, setS] = useState<UpdateStatus | null>(null)
  const [build, setBuild] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState<'install' | null>(null)
  const [confirm, setConfirm] = useState(false)
  const [confirmUpdate, setConfirmUpdate] = useState(false)
  const [restarting, setRestarting] = useState(false)
  const installing = useRef(false)

  // 只有 GET check=1 查 GitHub；其余响应（轮询、下载、安装）offer 为空，沿用上次
  // 查到的结果，别让徽标跳回「已是最新」。
  const keepOffer = useCallback((next: UpdateStatus) => {
    setS((prev) => ({ ...next, offer: prev?.offer ?? null, check_error: prev?.check_error ?? null }))
  }, [])

  const load = useCallback(async (check = true) => {
    try {
      const next = await api.updateStatus(check)
      if (check) setS(next)
      else keepOffer(next)
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    }
  }, [keepOffer])

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- initial load on mount
    void load()
    void api.appVersion().then((v) => setBuild(v.build)).catch(() => {})
  }, [load])

  const phase = s?.job?.phase
  const running = phase === 'downloading' || phase === 'backing_up'

  // 下载 / 备份在后台跑：轮询进度，不打 GitHub。
  useEffect(() => {
    if (!running) return
    const id = window.setInterval(() => void load(false), 1500)
    return () => window.clearInterval(id)
  }, [running, load])

  // A refused install (403, no install_apps) leaves the job at `ready`: offer
  // a retry instead of a disabled "Up to date".
  const [installFailed, setInstallFailed] = useState(false)
  const install = useCallback(() => {
    if (installing.current) return
    installing.current = true
    setBusy('install')
    setErr(null)
    setInstallFailed(false)
    api.updateInstall()
      .then(keepOffer)
      .catch((e) => { setErr(e instanceof Error ? e.message : String(e)); setInstallFailed(true); void load(false) })
      .finally(() => { installing.current = false; setBusy(null) })
  }, [load, keepOffer])

  // 下载校验完就接着装 —— 对用户是同一次点击。
  useEffect(() => {
    if (phase !== 'ready') return
    install()
  }, [phase, install])

  // 重启：splunkd 先下线再回来。两条路判断「回来了」：
  //   - 状态接口答话且 job 不再是 installed（后端按 splunkd startup_time 清掉）；
  //   - 重启会作废 Splunk Web 的旧会话，状态接口可能一直失败 —— 那就探页面本身，
  //     见过它下线、又能打开了，就刷新（刷新会拿到新会话）。
  useEffect(() => {
    if (!restarting) return
    let wentDown = false
    const id = window.setInterval(() => {
      api.updateStatus(false)
        .then((st) => { if (st.job?.phase !== 'installed') window.location.reload() })
        .catch(() => fetch(window.location.href, { cache: 'no-store' })
          .then((r) => { if (!r.ok) wentDown = true; else if (wentDown) window.location.reload() })
          .catch(() => { wentDown = true }))
    }, 5000)
    return () => window.clearInterval(id)
  }, [restarting])

  async function download() {
    setConfirmUpdate(false)
    setErr(null)
    try {
      keepOffer(await api.updateDownload())
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    }
  }

  async function restart() {
    setConfirm(false)
    setErr(null)
    try {
      await api.updateRestart()
    } catch (e) {
      // splunkd 下线时可能直接断开连接；是否真的在重启由下面的轮询判断。
      // But a coded answer (forbidden: no restart_splunkd) means splunkd heard
      // us and said no: show it, or "Restarting…" spins forever.
      const code = (e as { code?: string } | null)?.code
      if (code) {
        setErr(e instanceof Error ? e.message : String(e))
        return
      }
    }
    setRestarting(true)
  }

  const offer = s?.offer && !s.offer.none ? s.offer : null
  const canUpdate = !!offer?.newer && !s?.blocked && !running && phase !== 'ready' && phase !== 'installed'
  const installed = phase === 'installed'
  const job = s?.job
  const pct = job?.total ? Math.floor(((job.bytes ?? 0) / job.total) * 100) : 0

  const viaSplunkbase = s?.blocked === 'splunkbase'
  const statusBadge = !s || viaSplunkbase ? null : installed ? (
    <Badge variant="warning">{t('updatePendingRestart')}</Badge>
  ) : s.check_error ? (
    <Badge variant="destructive">{t('updateCheckFailed')}</Badge>
  ) : offer?.newer ? (
    <Badge variant="info">{t('updateFound', { version: offer.version })}</Badge>
  ) : (
    <Badge variant="success">{t('updateLatest')}</Badge>
  )

  let action: React.ReactNode = null
  if (restarting) {
    action = <Spin label={t('updateRestarting')} />
  } else if (busy === 'install') {
    action = <Spin label={t('updateInstalling')} />
  } else if (phase === 'downloading') {
    action = <Spin label={t('updateDownloading', { pct: String(pct) })} />
  } else if (phase === 'backing_up') {
    action = <Spin label={t('updateBackingUp')} />
  } else if (installed) {
    action = (
      <Button size="sm" className="rounded-full" onClick={() => setConfirm(true)}>
        <HugeiconsIcon icon={PowerIcon} strokeWidth={2} className="size-3.5" />
        {t('updateRestart')}
      </Button>
    )
  } else if (phase === 'ready' && installFailed) {
    action = (
      <Button size="sm" className="rounded-full" onClick={install}>
        <HugeiconsIcon icon={Download01Icon} strokeWidth={2} className="size-3.5" />
        {t('updateRetry')}
      </Button>
    )
  } else if (!s?.blocked) {
    action = (
      // 没有新版本时这个按钮只是个禁用的占位：不该是卡里的实心主按钮。
      <Button size="sm" variant={canUpdate ? 'default' : 'outline'} className="rounded-full" disabled={!canUpdate} onClick={() => setConfirmUpdate(true)}>
        <HugeiconsIcon icon={Download01Icon} strokeWidth={2} className="size-3.5" />
        {canUpdate && offer
          ? (phase === 'failed' ? t('updateRetry') : t('updateAction', { version: offer.version }))
          : t('updateLatest')}
      </Button>
    )
  }

  // job / check errors travel as data with a code; translate like an API error.
  const jobErr = phase === 'failed' && job?.error
    ? apiErrorMessage({ detail: job.error, code: job.error_code, params: job.error_params })
    : null
  const checkErr = s?.check_error
    ? apiErrorMessage({ detail: s.check_error, code: s.check_error_code, params: s.check_error_params })
    : null
  const failure = err || jobErr || checkErr || null

  return (
    <SettingsCard
      title={t('versionCardTitle')}
      hint={viaSplunkbase ? undefined : t('versionHow')}
      footer={
        failure || s?.blocked || installed ? (
          <>
            {failure && (
              <Alert variant="destructive">
                <HugeiconsIcon icon={AlertCircleIcon} strokeWidth={2} className="size-4" />
                <AlertDescription><p>{failure}</p></AlertDescription>
              </Alert>
            )}
            {s?.blocked && (
              <Alert variant="info">
                <HugeiconsIcon icon={InformationCircleIcon} strokeWidth={2} className="size-4" />
                <AlertDescription>
                  <p>{t(viaSplunkbase ? 'updateBlockedSplunkbase'
                    : s.blocked === 'cloud' ? 'updateBlockedCloud' : 'updateBlockedShc')}</p>
                </AlertDescription>
              </Alert>
            )}
            {installed && job?.version && (
              <Alert variant="success">
                <HugeiconsIcon icon={CheckmarkCircle02Icon} strokeWidth={2} className="size-4" />
                <AlertTitle>{t('updateInstalled', { version: job.version })}</AlertTitle>
                {job.backup && (
                  <AlertDescription><p className="wrap-anywhere">{t('updateBackupNote', { path: job.backup })}</p></AlertDescription>
                )}
              </Alert>
            )}
          </>
        ) : null
      }
    >
      <SettingField title={t('versionCurrent')} contentClassName="@md/field-group:w-auto" last={viaSplunkbase}>
        <div className="flex flex-wrap items-center gap-2 @md/field-group:justify-end">
          <Badge variant="secondary" className="tabular-nums">{s ? s.current || '—' : '…'}</Badge>
          {/* 待重启时 app.conf 已是新包的构建号、版本仍是旧的——不显示，免得对不上。 */}
          {build && !installed ? <span className="text-xs text-muted-foreground">{t('versionBuild')} {build}</span> : null}
          {statusBadge}
        </div>
      </SettingField>
      {!viaSplunkbase && (
        <SettingField title={t('updateField')} contentClassName="@md/field-group:w-auto" last={!canUpdate}>
          <div className="flex @md/field-group:justify-end">{action}</div>
        </SettingField>
      )}

      {canUpdate && offer && (
        <div className="p-4" data-testid="update-notes">
          <p className="mb-3 text-sm font-medium">{t('notesTitle')}</p>
          <div tabIndex={0} role="region" aria-label={t('notesTitle')} className="max-h-96 overflow-y-auto">
            <ReleaseNotes notes={offer.notes ?? []} />
          </div>
        </div>
      )}

      <AlertDialog open={confirmUpdate && !!offer} onOpenChange={setConfirmUpdate}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('updateConfirmTitle', { from: s?.current ?? '', to: offer?.version ?? '' })}</AlertDialogTitle>
            <AlertDialogDescription>{t('updateConfirmBody')}</AlertDialogDescription>
          </AlertDialogHeader>
          <div className="max-h-72 overflow-y-auto empty:hidden"><Precautions notes={offer?.notes ?? []} /></div>
          <AlertDialogFooter>
            <AlertDialogCancel>{c('cancel')}</AlertDialogCancel>
            <AlertDialogAction onClick={() => void download()}>{t('updateAction', { version: offer?.version ?? '' })}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={confirm} onOpenChange={setConfirm}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('updateRestartTitle')}</AlertDialogTitle>
            <AlertDialogDescription>{t('updateRestartBody')}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{c('cancel')}</AlertDialogCancel>
            <AlertDialogAction onClick={() => void restart()}>{t('updateRestart')}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </SettingsCard>
  )
}

function Spin({ label }: { label: string }) {
  return (
    <span className="flex items-center gap-2 text-sm text-muted-foreground">
      <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-3.5 animate-spin" />
      {label}
    </span>
  )
}
