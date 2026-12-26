// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { HugeiconsIcon } from '@hugeicons/react'
import { Search01Icon } from '@hugeicons/core-free-icons'

import { HistoryButton } from '@/components/shell/history-button'
import { Button } from '@/components/ui/button'
import { Kbd } from '@/components/ui/kbd'
import { useT } from '@/lib/i18n'
import { modKeyCombo } from '@/lib/platformKey'
import { shellCopy } from '@/locales/shell'

/*
 * 侧栏顶部一行：左边是命令面板的入口（按名字找），右边是查询历史（按时间找）。
 * 收起成图标列时两个按钮改成上下排，32px 宽放不下并排。
 *
 * 入口不自己开对话框，而是模拟一次 ⌘K，让外壳里已经挂着的命令面板打开，只留一条打开路径。
 */
function openPalette() {
  window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', metaKey: true }))
}

/*
 * 收起时的几处写法是必须的：
 * - overflow-hidden：收起时只有宽度在过渡，不裁的话文字会在那 0.2 秒里溢出图标列。
 * - text-transparent 带 !：in-* 变体的祖先判断包在 :where() 里没有优先级，
 *   会被 outline 按钮自己的 hover 文字色盖过，悬停时文字又冒出来。
 */
const TRIGGER = [
  'h-8 w-full justify-start overflow-hidden pl-7 font-normal hover:bg-background',
  'transition-[width] duration-200 ease-linear',
  'in-data-[state=collapsed]:w-8! in-data-[state=collapsed]:pl-4! in-data-[state=collapsed]:text-transparent!',
].join(' ')

export function NavSearch() {
  const t = useT(shellCopy)
  return (
    <div className="flex w-full min-w-0 items-center gap-1 px-2 text-sm in-data-[state=collapsed]:flex-col">
      {/* 放大镜和快捷键相对搜索按钮这一格定位，不相对整行：收起后整行变成两格高，
          top-1/2 会落到两个按钮中间。 */}
      <div className="relative min-w-0 flex-1 in-data-[state=collapsed]:flex-none">
        <Button
          type="button"
          variant="outline"
          className={TRIGGER}
          onClick={openPalette}
          aria-haspopup="dialog"
          aria-keyshortcuts="Meta+K Control+K"
        >
          {t('searchPlaceholder')}
        </Button>
        {/* left-2 加 size-4：图标中心在 16px，和收起时导航图标同一列。 */}
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-y-0 left-2 flex items-center opacity-50 select-none"
        >
          <HugeiconsIcon icon={Search01Icon} strokeWidth={2} className="size-4" />
        </span>
        <span className="pointer-events-none absolute inset-y-0 right-2 flex items-center in-data-[state=collapsed]:hidden">
          <Kbd>{modKeyCombo('K')}</Kbd>
        </span>
      </div>
      <HistoryButton />
    </div>
  )
}
