// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useEffect, useState, useSyncExternalStore } from 'react'
import { HugeiconsIcon } from '@hugeicons/react'
import { ComputerIcon, Moon02Icon, Sun01Icon } from '@hugeicons/core-free-icons'
import { toast } from 'sonner'

import { useMe } from '@/lib/auth'
import { setLang, useLang, useT, type Lang } from '@/lib/i18n'
import { getPrefs, PREFS_EVENT, resetColumns, savePref } from '@/lib/prefs'
import { getThemeMode, setThemeMode, type ThemeMode } from '@/lib/theme'
import { accountCopy } from '@/locales/account'
import { ROLE_HINT_KEY, ROLE_KEY, shellCopy } from '@/locales/shell'
import { SettingField } from '@/components/shared/setting-field'
import { IndexCombobox } from '@/components/IndexCombobox'
import { Badge } from '@/components/reui/badge'
import { SettingsCard } from '@/components/settings/settings-card'
import { PageHeader } from '@/components/shell/page-header'
import { Button } from '@/components/ui/button'
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select'
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group'

/*
 * 偏好设置 —— Elastic 版 `AccountPage` 的「偏好设置」页签，单独成页。
 *
 * Elastic 版那页还有「个人资料」页签（头像 / 改密码 / 登录方式）；Splunk 版账号由 Splunk
 * 管（改密码去 Splunk 的账号设置），所以那一页签整个不要，也就不用左侧竖排页签。
 * 账号名和角色只读地放在第一张卡顶上 —— 「我是谁、能改什么」在偏好页看得到。
 *
 * 每张卡是 SettingField 行；偏好（语言 / 主题 / 默认索引 / 每页行数 /
 * 记住的列集）是 `lib/prefs.ts` 那份 per-user prefs，改动即时保存，经
 * `copilot_state` KV 跨设备同步。
 */

const PAGE_SIZES = [25, 50, 100] as const

/* `getPrefs()` 每次都从 localStorage 解析出一个新对象，直接当 useSyncExternalStore
   的快照会无限重渲染（React #185）。订阅的是一个版本号，prefs 在渲染里再读。 */
let prefsVersion = 0
function subscribePrefs(cb: () => void) {
  const h = () => { prefsVersion += 1; cb() }
  window.addEventListener(PREFS_EVENT, h)
  return () => window.removeEventListener(PREFS_EVENT, h)
}
function usePrefs() {
  useSyncExternalStore(subscribePrefs, () => prefsVersion, () => prefsVersion)
  return getPrefs()
}

export function PreferencesPage() {
  const t = useT(accountCopy)
  const sh = useT(shellCopy)
  const me = useMe()
  const lang = useLang()
  const prefs = usePrefs()
  const [theme, setTheme] = useState<ThemeMode>(() => getThemeMode())
  useEffect(() => {
    const sync = () => setTheme(getThemeMode())
    window.addEventListener('rst-theme-changed', sync)
    return () => window.removeEventListener('rst-theme-changed', sync)
  }, [])

  const name = me?.user?.username ?? sh('notSignedIn')
  const role = typeof me?.role === 'string' ? me.role : null
  const columnIndices = Object.keys(prefs.columns ?? {}).filter((k) => k !== '__reset__').length

  return (
    <div className="@container flex w-full flex-col gap-5">
      <PageHeader title={t('tabPreferences')} />

      <div className="space-y-4">
        <SettingsCard title={t('cardUi')}>
          <SettingField title={t('fieldAccount')}>
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-sm">{name}</span>
              {role && (
                <Badge size="sm" variant="secondary" title={ROLE_HINT_KEY[role] ? sh(ROLE_HINT_KEY[role]) : undefined}>
                  {ROLE_KEY[role] ? sh(ROLE_KEY[role]) : role}
                </Badge>
              )}
            </div>
          </SettingField>
          <SettingField title={t('fieldLanguage')} hint={t('fieldLanguageDesc')}>
            <ToggleGroup
              multiple={false}
              value={[lang]}
              onValueChange={(v) => { if (v[0]) setLang(v[0] as Lang) }}
              variant="outline"
              size="sm"
              aria-label={t('fieldLanguage')}
            >
              <ToggleGroupItem value="zh">中文</ToggleGroupItem>
              <ToggleGroupItem value="en">English</ToggleGroupItem>
            </ToggleGroup>
          </SettingField>
          <SettingField title={t('fieldTheme')} last>
            <ToggleGroup
              multiple={false}
              value={[theme]}
              onValueChange={(v) => { if (v[0]) { setThemeMode(v[0] as ThemeMode); setTheme(v[0] as ThemeMode) } }}
              variant="outline"
              size="sm"
              aria-label={t('fieldTheme')}
            >
              <ToggleGroupItem value="light"><HugeiconsIcon icon={Sun01Icon} strokeWidth={2} className="size-3.5" aria-hidden="true" />{sh('themeLight')}</ToggleGroupItem>
              <ToggleGroupItem value="dark"><HugeiconsIcon icon={Moon02Icon} strokeWidth={2} className="size-3.5" aria-hidden="true" />{sh('themeDark')}</ToggleGroupItem>
              <ToggleGroupItem value="system"><HugeiconsIcon icon={ComputerIcon} strokeWidth={2} className="size-3.5" aria-hidden="true" />{t('themeSystem')}</ToggleGroupItem>
            </ToggleGroup>
          </SettingField>
        </SettingsCard>

        <SettingsCard
          title={t('cardQuery')}
          footer={<span className="text-xs text-muted-foreground">{t('savedHint')}</span>}
        >
          <SettingField title={t('fieldDefaultIndex')} hint={t('fieldDefaultIndexDesc')}>
            <IndexCombobox
              value={prefs.defaultIndex ?? ''}
              onChange={(v) => savePref({ defaultIndex: v || undefined })}
              allowAuto
              allowAll
              className="w-full"
            />
          </SettingField>
          <SettingField title={t('fieldPageSize')}>
            <Select
              value={String(prefs.pageSize ?? PAGE_SIZES[0])}
              onValueChange={(v) => { if (v) savePref({ pageSize: Number(v) }) }}
            >
              <SelectTrigger className="w-28" aria-label={t('fieldPageSize')}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {PAGE_SIZES.map((n) => <SelectItem key={n} value={String(n)}>{n}</SelectItem>)}
              </SelectContent>
            </Select>
          </SettingField>
          <SettingField title={t('fieldColumns')} hint={t('fieldColumnsDesc')} last>
            <div className="flex items-center gap-2">
              <span className="text-sm text-muted-foreground">
                {columnIndices > 0 ? t(columnIndices === 1 ? 'columnsCountOne' : 'columnsCount', { n: columnIndices }) : t('columnsNone')}
              </span>
              {columnIndices > 0 && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => { resetColumns(); toast.success(t('columnsResetOk')) }}
                >
                  {t('columnsReset')}
                </Button>
              )}
            </div>
          </SettingField>
        </SettingsCard>
      </div>
    </div>
  )
}
