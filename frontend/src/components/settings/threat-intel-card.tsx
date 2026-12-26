// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { HugeiconsIcon } from '@hugeicons/react'
import { AlertCircleIcon } from '@hugeicons/core-free-icons'

import { useSettingsDraft } from '@/hooks/useSettingsDraft'
import { SettingsCard } from '@/components/settings/settings-card'
import { SaveBar } from '@/components/settings/save-bar'
import { SettingField } from '@/components/shared/setting-field'
import { Alert, AlertDescription } from '@/components/reui/alert'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { useT } from '@/lib/i18n'
import { settingsCopy } from '@/locales/settings'

/*
 * 威胁情报查询（copilot.conf [threat_intel] + storage/passwords 里的 API Key）。
 *
 * 原来只能手改 conf。一键安装之后所有外部连接都得能在页面上存，所以挂到「对外通道」：
 * 它和审计转发一样，是「有什么东西会离开这套系统」。读全量、写差量；API Key 回来的
 * 是 `<set · N chars>` 占位，输入框留空就是沿用。打开页面不自动测试。
 */

const TI_KEYS = [
  'threat_intel.enabled',
  'threat_intel.endpoint',
  'threat_intel.allowed_hosts',
  'threat_intel.auth_header',
  'threat_intel.api_key',
  'threat_intel.allow_cloud_egress',
] as const

const isSentinel = (v: string) => v.startsWith('<set ·')

export function ThreatIntelCard() {
  const t = useT(settingsCopy)
  const { draft, original, patch, dirty, loading, saving, error, save, revert } =
    useSettingsDraft({ keys: TI_KEYS })

  const keyOriginal = original['threat_intel.api_key']
  const keyDraft = draft['threat_intel.api_key']

  return (
    <div className="flex w-full min-w-0 flex-col gap-4">
      {error && (
        <Alert variant="destructive">
          <HugeiconsIcon icon={AlertCircleIcon} strokeWidth={2} className="size-4" />
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}

      <SettingsCard title={t('tiCardTitle')} description={t('tiCardDesc')}>
        <>
          <SettingField title={t('tiEnabled')} labelFor="ti-enabled">
            <Switch
              id="ti-enabled"
              checked={draft['threat_intel.enabled'] === '1'}
              onCheckedChange={(v) => patch('threat_intel.enabled', v ? '1' : '0')}
              disabled={loading}
            />
          </SettingField>

          <SettingField title={t('tiEndpoint')} hint={t('tiEndpointDesc')} labelFor="ti-endpoint">
            <Input
              id="ti-endpoint"
              value={draft['threat_intel.endpoint']}
              onChange={(e) => patch('threat_intel.endpoint', e.target.value)}
              placeholder="https://api.abuseipdb.com/api/v2/check?ipAddress={indicator}"
              disabled={loading}
              className="font-mono text-xs"
            />
          </SettingField>

          <SettingField title={t('tiAllowedHosts')} hint={t('tiAllowedHostsDesc')} labelFor="ti-hosts">
            <Input
              id="ti-hosts"
              value={draft['threat_intel.allowed_hosts']}
              onChange={(e) => patch('threat_intel.allowed_hosts', e.target.value)}
              placeholder="api.abuseipdb.com"
              disabled={loading}
              className="font-mono text-xs"
            />
          </SettingField>

          <SettingField title={t('tiAuthHeader')} hint={t('tiAuthHeaderDesc')} labelFor="ti-header">
            <Input
              id="ti-header"
              value={draft['threat_intel.auth_header']}
              onChange={(e) => patch('threat_intel.auth_header', e.target.value)}
              placeholder="Key"
              disabled={loading}
              className="font-mono text-xs"
            />
          </SettingField>

          <SettingField title={t('tiApiKey')} hint={t('tiApiKeyDesc')} labelFor="ti-key">
            <Input
              id="ti-key"
              type="password"
              autoComplete="new-password"
              value={isSentinel(keyDraft) ? '' : keyDraft}
              // 清空 = 回到已存的那份（沿用），不是删除。
              onChange={(e) => patch('threat_intel.api_key', e.target.value || keyOriginal)}
              placeholder={keyOriginal ? t('keepCurrent') : ''}
              disabled={loading}
              className="font-mono text-xs"
            />
          </SettingField>

          <SettingField title={t('tiCloudEgress')} hint={t('tiCloudEgressDesc')} labelFor="ti-cloud" last>
            <Switch
              id="ti-cloud"
              checked={draft['threat_intel.allow_cloud_egress'] === '1'}
              onCheckedChange={(v) => patch('threat_intel.allow_cloud_egress', v ? '1' : '0')}
              disabled={loading}
            />
          </SettingField>
        </>
      </SettingsCard>

      <SaveBar dirty={dirty} saving={saving} onSave={() => void save()} onRevert={revert} />
    </div>
  )
}
