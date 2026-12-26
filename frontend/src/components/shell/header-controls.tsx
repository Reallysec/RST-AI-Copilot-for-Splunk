// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 顶栏右上角的三样：语言、明暗、头像（两个图标按钮 + 一个圆头像）。
 *
 * 语言和明暗都是一键切换，不弹菜单——两档的东西用分段控件是浪费一次点击。
 * 明暗只在亮 / 暗之间切；「跟随系统」留在偏好设置页，切一次等于明确选了一档。
 * 头像点开只剩身份 / 偏好设置：个人资料（改密码）和退出登录归 Splunk 管。侧栏左下角原来的账号块（nav-user.tsx）随之删掉，位置让给帮助链接。
 */
import { useEffect, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { HugeiconsIcon } from '@hugeicons/react'
import {
  LanguagesIcon, MoonStarIcon, SourceCodeIcon, Settings01Icon, Sun03Icon,
} from '@hugeicons/core-free-icons'

import { useMe } from '@/lib/auth'
import { setLang, useLang, useT } from '@/lib/i18n'
import { getThemeMode, resolvedTheme, setThemeMode } from '@/lib/theme'
import { useAvatar } from '@/lib/useAvatar'
import { accountCopy } from '@/locales/account'
import { ROLE_KEY, shellCopy } from '@/locales/shell'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuGroup, DropdownMenuItem,
  DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'

const SOURCE_URL = 'https://github.com/Reallysec/RST-AI-Copilot-for-Splunk'

function useResolvedTheme(): 'light' | 'dark' {
  const [mode, setMode] = useState(() => resolvedTheme(getThemeMode()))
  useEffect(() => {
    const sync = () => setMode(resolvedTheme(getThemeMode()))
    window.addEventListener('rst-theme-changed', sync)
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    mq.addEventListener('change', sync)
    return () => {
      window.removeEventListener('rst-theme-changed', sync)
      mq.removeEventListener('change', sync)
    }
  }, [])
  return mode
}

export function LanguageToggle() {
  const sh = useT(shellCopy)
  const lang = useLang()
  const next = lang === 'zh' ? 'en' : 'zh'
  const nextLabel = next === 'zh' ? '中文' : 'English'
  return (
    <Button
      variant="ghost"
      size="icon-sm"
      aria-label={sh('langSwitchTo', { lang: nextLabel })}
      title={sh('langSwitchTo', { lang: nextLabel })}
      onClick={() => setLang(next)}
    >
      <HugeiconsIcon icon={LanguagesIcon} strokeWidth={2} className="size-4" aria-hidden="true" />
    </Button>
  )
}

export function ThemeToggle() {
  const sh = useT(shellCopy)
  const current = useResolvedTheme()
  const next = current === 'dark' ? 'light' : 'dark'
  const label = sh('themeSwitchTo', { theme: next === 'dark' ? sh('themeDark') : sh('themeLight') })
  return (
    <Button variant="ghost" size="icon-sm" aria-label={label} title={label} onClick={() => setThemeMode(next)}>
      <HugeiconsIcon
        icon={current === 'dark' ? Sun03Icon : MoonStarIcon}
        strokeWidth={2}
        className="size-4"
        aria-hidden="true"
      />
    </Button>
  )
}

export function HeaderUser() {
  const t = useT(accountCopy)
  const sh = useT(shellCopy)
  const me = useMe()
  const avatar = useAvatar()
  const name = me?.user?.username ?? sh('notSignedIn')
  const role = typeof me?.role === 'string' ? (ROLE_KEY[me.role] ? sh(ROLE_KEY[me.role]) : me.role) : '—'
  const face = (square: boolean) => (
    <Avatar className={square ? 'size-8 rounded-md' : 'size-7'}>
      {avatar ? <AvatarImage alt="" src={avatar} className={square ? 'rounded-md!' : undefined} /> : null}
      <AvatarFallback className={square ? undefined : 'text-10 font-semibold'}>
        {name.slice(0, 2).toUpperCase()}
      </AvatarFallback>
    </Avatar>
  )
  const trigger = <Button variant="ghost" size="icon-sm" className="ml-1 rounded-full" aria-label={t('menuOpen')} />

  return (
    <DropdownMenu>
      <DropdownMenuTrigger render={trigger}>{face(false)}</DropdownMenuTrigger>
      <DropdownMenuContent align="end" side="bottom" sideOffset={8} className="w-56">
        {/* Base UI 1.7 里 GroupLabel 必须待在 Group 内，不然抛 #31。 */}
        <DropdownMenuGroup>
          <DropdownMenuLabel className="flex items-center gap-2.5 py-2">
            {face(true)}
            <div className="grid min-w-0 text-xs font-normal text-muted-foreground">
              <span className="truncate text-sm font-semibold text-foreground">{name}</span>
              <span className="truncate">{role}</span>
            </div>
          </DropdownMenuLabel>
          <DropdownMenuSeparator />
          <DropdownMenuItem render={<Link to="/preferences" />}>
            <HugeiconsIcon aria-hidden="true" icon={Settings01Icon} strokeWidth={2} />
            {t('tabPreferences')}
          </DropdownMenuItem>
          {/* AGPL 第 13 条：每个使用者都要能拿到源代码。改过代码再对外提供的，换成自己的地址。 */}
          <DropdownMenuItem render={<a href={SOURCE_URL} target="_blank" rel="noopener noreferrer" />}>
            <HugeiconsIcon aria-hidden="true" icon={SourceCodeIcon} strokeWidth={2} />
            {sh('sourceCode')}
          </DropdownMenuItem>
        </DropdownMenuGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
