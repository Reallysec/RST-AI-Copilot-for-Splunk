// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useCallback, useState } from 'react'
import { HugeiconsIcon } from '@hugeicons/react'
import { AlertCircleIcon } from '@hugeicons/core-free-icons'

import { api, SYSTEM_SETTING_KEYS, type SystemSettingKey } from '@/lib/api'
import { useSettingsDraft } from '@/hooks/useSettingsDraft'
import { SaveBar } from '@/components/settings/save-bar'
import { SettingsCard } from '@/components/settings/settings-card'
import { McpCard } from '@/components/settings/McpCard'
import { UpdateCard } from '@/components/settings/UpdateCard'
import { UpdateHistory } from '@/components/settings/UpdateHistory'
import { SettingField } from '@/components/shared/setting-field'
import { Alert, AlertDescription } from '@/components/reui/alert'
import { useT } from '@/lib/i18n'
import { settingsCopy, type SettingsKey } from '@/locales/settings'
import { PageHeader } from '@/components/shell/page-header'
import { AdminOnlyView } from '@/components/gated-button'
import { useIsAdmin } from '@/lib/gate'
import { useMeSettled } from '@/lib/auth'
import { FieldDescription } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group'

/*
 * 系统设置 —— 这套 App 本身怎么配。照 Elastic 版 SettingsPage，少了「Elasticsearch 连接」：
 * Splunk 连接是 App 内隐式的，没有可填的地址。「版本」卡带在线更新（UpdateCard）。
 *
 * 留下的：索引白名单（[limits] agentic_index_whitelist，AI 自主探查的边界，
 * toolguard 同一份）、脱敏三档（[masking] mode）。审计转发在「对外通道」页，
 * 和飞书 / 邮件一起——那是「有什么东西会离开这套系统」的问题。
 *
 * 版式：每张卡是一列 `SettingField` 行，左边「这项是什么 +
 * 一句人话」，右边是这项自己的控件。
 */

const DATA_KEYS = ['index_whitelist', 'masking_mode', 'reports.language'] as const satisfies readonly SystemSettingKey[]

type SettingsBlob = Record<(typeof DATA_KEYS)[number], string>

const MASKING_MODES = ['cloud', 'private', 'airgapped'] as const

const MASKING_KEY: Record<(typeof MASKING_MODES)[number], SettingsKey> = {
  cloud: 'maskCloud',
  private: 'maskPrivate',
  airgapped: 'maskAirgapped',
}

// 这页只读写 DATA_KEYS；SYSTEM_SETTING_KEYS 的其余键归对外通道页的审计卡。
void SYSTEM_SETTING_KEYS

/*
 * 读设置也要管理员（白名单和审计 webhook 地址不该给分析员看）。非管理员不挂载
 * 下面那个组件：挂载了只会拿一个 403 换一整页错误，而"出错了"和"你看不到"该给
 * 人两种不同的下一步。
 */
export function SettingsPage() {
  const t = useT(settingsCopy)
  const isAdmin = useIsAdmin()
  const settled = useMeSettled()
  if (!settled) return null // a moment; mounting now would fire admin-only requests
  if (!isAdmin) return <AdminOnlyView title={t('title')} />
  return <SettingsView />
}

function SettingsView() {
  const t = useT(settingsCopy)
  const [maskingInfo, setMaskingInfo] = useState<{ current_mode: string; available_modes: string[] } | null>(null)

  const onLoaded = useCallback(() => {
    void api.maskingInfo().then(setMaskingInfo).catch(() => {})
  }, [])

  const {
    draft, patch, dirty, loading, saving, error, save, revert,
  } = useSettingsDraft({ keys: DATA_KEYS, onLoaded })

  return (
    <div className="@container flex w-full flex-col gap-5">
      <PageHeader title={t('title')} />

      {error && (
        <Alert variant="destructive">
          <HugeiconsIcon icon={AlertCircleIcon} strokeWidth={2} className="size-4" />
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}

      <section aria-label={t('secDataAccess')}>
        <DataAccessCard draft={draft} patch={patch} maskingInfo={maskingInfo} loading={loading} />
      </section>

      <section aria-label={t('secReports')}>
        <ReportsCard draft={draft} patch={patch} loading={loading} />
      </section>

      <section aria-label={t('secMcp')}>
        <McpCard />
      </section>

      <section aria-label={t('secVersion')}>
        <UpdateCard />
      </section>

      <section aria-label={t('historyTitle')}>
        <UpdateHistory />
      </section>

      <SaveBar dirty={dirty} saving={saving} onSave={() => void save()} onRevert={revert} />
    </div>
  )
}

/* ---------------- 数据访问 ---------------- */

function DataAccessCard({
  draft,
  patch,
  maskingInfo,
  loading,
}: {
  draft: SettingsBlob
  patch: (k: keyof SettingsBlob, v: string) => void
  maskingInfo: { current_mode: string; available_modes: string[] } | null
  loading: boolean
}) {
  const t = useT(settingsCopy)
  const licenseBlocked =
    maskingInfo != null &&
    draft.masking_mode !== '' &&
    !maskingInfo.available_modes.includes(draft.masking_mode)

  return (
    <SettingsCard title={t('cardDataTitle')}>
      <SettingField title={t('fieldWhitelist')} hint={t('fieldWhitelistDesc')} labelFor="index-whitelist">
        <Input
          id="index-whitelist"
          value={draft.index_whitelist}
          onChange={(e) => patch('index_whitelist', e.target.value)}
          placeholder="main,security,rst_demo"
          disabled={loading}
          className="font-mono text-xs"
        />
      </SettingField>

      <SettingField title={t('fieldMasking')} last>
        <ToggleGroup
          multiple={false}
          value={draft.masking_mode ? [draft.masking_mode] : []}
          // Clicking the active mode used to deselect it and send '' (rejected).
          onValueChange={(v) => { if (v[0]) patch('masking_mode', v[0]) }}
          variant="outline"
          size="sm"
          aria-label={t('fieldMasking')}
        >
          {MASKING_MODES.map((mode) => (
            <ToggleGroupItem
              key={mode}
              value={mode}
              disabled={loading || (maskingInfo ? !maskingInfo.available_modes.includes(mode) : false)}
            >
              {t(MASKING_KEY[mode])}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
        {licenseBlocked && (
          <FieldDescription className="text-destructive">
            {t('maskingBlocked', {
              mode: draft.masking_mode,
              available: maskingInfo.available_modes.join(', '),
            })}
          </FieldDescription>
        )}
      </SettingField>
    </SettingsCard>
  )
}

/* ---------------- 报告 ---------------- */

/* 语言名用自称（中文 / English），不随界面语言翻译，和偏好设置页的语言开关一致。 */
const REPORT_LANGS = [
  { value: 'zh', label: '中文' },
  { value: 'en', label: 'English' },
] as const

function ReportsCard({
  draft,
  patch,
  loading,
}: {
  draft: SettingsBlob
  patch: (k: keyof SettingsBlob, v: string) => void
  loading: boolean
}) {
  const t = useT(settingsCopy)
  return (
    <SettingsCard title={t('reportsCardTitle')}>
      <SettingField title={t('reportLang')} description={t('reportLangDesc')} last>
        <ToggleGroup
          multiple={false}
          // [reports] language 未设置时后端按 zh 处理
          value={[draft['reports.language'] || 'zh']}
          onValueChange={(v) => v[0] && patch('reports.language', v[0])}
          variant="outline"
          size="sm"
          aria-label={t('reportLang')}
        >
          {REPORT_LANGS.map((l) => (
            <ToggleGroupItem key={l.value} value={l.value} disabled={loading}>
              {l.label}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      </SettingField>
    </SettingsCard>
  )
}

export default SettingsPage
