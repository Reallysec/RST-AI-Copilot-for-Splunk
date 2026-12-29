// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { useNavigate } from '@tanstack/react-router'
import { HugeiconsIcon } from '@hugeicons/react'
import { Clock01Icon, Key01Icon, LinkSquare02Icon, SquareLock02Icon } from '@hugeicons/core-free-icons'

import { ProductMark } from '@/components/Logo'
import { IconTile } from '@/components/shared/icon-tile'
import { Button } from '@/components/ui/button'
import {
  Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog'
import { Separator } from '@/components/ui/separator'
import { isPaidFeature, UPGRADE_NEEDED_EVENT, type PaidFeature, type UpgradeNeededDetail } from '@/lib/api'
import { currentLicense, isBlocked, revalidateEntitlements } from '@/lib/entitlements'
import { useLang, useT } from '@/lib/i18n'
import { cn } from '@/lib/utils'
import { licenseCopy } from '@/locales/license'
import { upgradeCopy, type UpgradeKey } from '@/locales/upgrade'
import { statusNotice, type StatusNotice } from '@/pages/licenseView'

/*
 * 升级弹窗：顶上「产品 ··· 锁」一排图标，标题和一句说明，两行说明（怎么导入、去官网申请试用），
 * 底部「取消 / 导入许可」，下面再是对比版本和联系销售两个链接。
 *
 * 装了许可但它不起作用时（吊销、过期、联系不上许可服务器）换成原因说明，文案与许可页的状态卡同源
 * （pages/licenseView 的 statusNotice）：这些客户已经付过费，不劝他们申请试用。
 *
 * 全站只挂一个（AppShell 里的 <UpgradeHost/>），谁要弹就 openUpgrade(...)（lib/entitlements）；后端
 * feature_sealed 的兜底走同一个事件（lib/api/core.ts emitUpgradeNeeded），两条路弹出来是同一个框。
 */

/** 弹框讲的是哪个功能；老 handler 只给中文显示名、不给 id 时为 null（弹通用文案）。 */
function targetOf(d: UpgradeNeededDetail): PaidFeature | null {
  return d.feature && isPaidFeature(d.feature) ? d.feature : null
}

/** 「产品 ··· 锁」：这个产品里有一块锁着。纯装饰。 */
function LockedRail() {
  const slot = 'flex size-9 items-center justify-center'
  return (
    <div aria-hidden="true" className="flex items-center gap-2">
      <span className={slot}><ProductMark size={20} /></span>
      <span className="flex gap-1">
        {[0, 1, 2].map((i) => <span key={i} className="size-1 rounded-full bg-muted-foreground/30" />)}
      </span>
      <span className={slot}><HugeiconsIcon icon={SquareLock02Icon} strokeWidth={2} className="size-4" /></span>
    </div>
  )
}

/** 一行说明：图标砖、标题和一句话；给了 href 整行是新窗口打开的外链。 */
function Note({ icon, title, text, href }: { icon: typeof Key01Icon; title: string; text: string; href?: string }) {
  const inner: ReactNode = (
    <>
      <IconTile icon={<HugeiconsIcon icon={icon} strokeWidth={2} />} />
      <span className="flex min-w-0 flex-1 flex-col gap-0.5">
        <span className="line-clamp-1 text-sm leading-snug font-medium">{title}</span>
        <span className="line-clamp-2 text-sm leading-normal text-muted-foreground">{text}</span>
      </span>
      {href ? <HugeiconsIcon icon={LinkSquare02Icon} strokeWidth={2} aria-hidden="true" className="size-3.5 shrink-0 text-muted-foreground" /> : null}
    </>
  )
  const row = 'flex w-full items-center gap-2.5 rounded-lg border border-transparent px-3 py-2.5 text-sm'
  return (
    <li>
      {href ? (
        <a
          href={href}
          target="_blank"
          rel="noopener noreferrer"
          className={cn(row, 'outline-none transition-colors duration-100 hover:bg-muted focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50')}
        >
          {inner}
        </a>
      ) : (
        <div className={row}>{inner}</div>
      )}
    </li>
  )
}

export function UpgradeHost() {
  const t = useT(upgradeCopy)
  const tl = useT(licenseCopy)
  const navigate = useNavigate()
  const prefix = useLang() === 'en' ? '/en' : ''
  const [detail, setDetail] = useState<UpgradeNeededDetail | null>(null)
  // 打开那一刻的许可状态：打开后会重读一次，框里的话不能中途变。
  const [blocked, setBlocked] = useState<StatusNotice | null>(null)
  // 打开时焦点落在主操作上。默认会落到第一个可聚焦元素，也就是试用外链，看上去像被选中了。
  const primary = useRef<HTMLButtonElement>(null)

  useEffect(() => {
    const h = (e: Event) => {
      const s = currentLicense()
      setBlocked(isBlocked(s) ? statusNotice(tl, s!.status, s!.error, s!.node_limit) : null)
      setDetail((e as CustomEvent<UpgradeNeededDetail>).detail)
      // 许可可能刚恢复：下一次点击就按最新状态判断，不用刷新页面。
      revalidateEntitlements()
    }
    window.addEventListener(UPGRADE_NEEDED_EVENT, h)
    return () => window.removeEventListener(UPGRADE_NEEDED_EVENT, h)
  }, [tl])

  const target = detail ? targetOf(detail) : null
  const name = target ? t(`fName_${target}` as UpgradeKey) : null
  const sales = `https://reallysec.com${prefix}/contact`
  const title = blocked ? blocked.title : target
    ? t('needEnt', { feature: name! })
    : t('needGeneric')
  const description = blocked ? blocked.desc : target ? t(`fDesc_${target}` as UpgradeKey) : (detail?.message ?? '')

  function go(hash?: string) {
    setDetail(null)
    void navigate({ to: '/license', hash })
  }

  return (
    <Dialog open={detail !== null} onOpenChange={(o) => !o && setDetail(null)}>
      <DialogContent initialFocus={primary} className="flex max-h-[min(88vh,36rem)] min-h-0 max-w-[calc(100vw-1.5rem)] flex-col overflow-hidden shadow-none **:data-[slot=dialog-close]:top-3 **:data-[slot=dialog-close]:right-3 sm:max-w-sm">
        <div className="flex shrink-0 flex-col items-center gap-4 pt-4">
          <LockedRail />
          <DialogHeader className="items-center gap-1! text-center">
            <DialogTitle>{title}</DialogTitle>
            <DialogDescription>{description}</DialogDescription>
          </DialogHeader>
        </div>

        <div className="flex flex-col gap-2">
          <Separator className="my-2" />
          <ul className="flex flex-col gap-2">
            {blocked ? (
              <Note
                icon={SquareLock02Icon}
                title={name ? t('blockedFeature', { feature: name }) : t('blockedGeneric')}
                text={t('blockedNote')}
              />
            ) : <>
            <Note icon={Key01Icon} title={t('noteImport')} text={t('noteImportDesc')} />
            {/* 和许可页的试用卡片、兄弟产品的升级弹窗放在同一处：试用这一行就是去官网申请的外链。 */}
            <Note
              icon={Clock01Icon}
              title={t('noteTrial')}
              text={t('noteTrialDesc')}
              href={`https://reallysec.com${prefix}/products/splunk-ai-copilot/trial`}
            />
            </>}
          </ul>
        </div>

        <DialogFooter className="shrink-0 flex-col! items-stretch gap-2">
          <div className="grid grid-cols-2 gap-2">
            <DialogClose render={<Button variant="outline" type="button" />}>{t('cancel')}</DialogClose>
            {blocked?.allowReactivate ? (
              <Button ref={primary} render={<a href={sales} target="_blank" rel="noreferrer" />}>
                {t('contactSales')}
              </Button>
            ) : (
              <Button type="button" ref={primary} onClick={() => go()}>
                {t(blocked ? 'viewLicense' : 'importLicense')}
              </Button>
            )}
          </div>
          <div className="flex items-center justify-center gap-1">
            {blocked?.allowReactivate ? (
              <Button type="button" variant="link" size="sm" onClick={() => go()}>
                {t('importNew')}
              </Button>
            ) : (
              <>
                {!blocked && (
                  <Button type="button" variant="link" size="sm" onClick={() => go('editions')}>
                    {t('compare')}
                  </Button>
                )}
                <Button variant="link" size="sm" render={<a href={sales} target="_blank" rel="noreferrer" />}>
                  {t('contactSales')}
                </Button>
              </>
            )}
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
