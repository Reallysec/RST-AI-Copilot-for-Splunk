// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { Pill } from '@/components/ui/Pill'
import { HintTip } from '@/components/hint-tip'
import { useT } from '@/lib/i18n'
import { commonCopy } from '@/locales/common'

/*
 * 「Beta」小标：企业集成里只拿模拟端点（stub）验过、还没对过真系统的那几块。
 * 问号说清是哪种真系统没验过；产品名（ServiceNow / Slack）原样不翻。
 */
export type BetaTarget = 'ticketing' | 'chat'

const PRODUCT: Record<BetaTarget, string> = {
  ticketing: 'ServiceNow / Jira', chat: 'Slack / Teams',
}

export function BetaBadge({ target }: { target: BetaTarget }) {
  const c = useT(commonCopy)
  const x = PRODUCT[target]
  // 中文句子里拉丁产品名前后补空格（「真实的 Slack / Teams 环境」）；英文里不会命中。
  const tip = c('betaTip', { x })
    .replace(/(\p{Script=Han})([A-Za-z])/gu, '$1 $2')
    .replace(/([A-Za-z])(\p{Script=Han})/gu, '$1 $2')
  return (
    <span className="inline-flex items-center gap-1">
      <Pill tone="gray">Beta</Pill>
      <HintTip text={tip} />
    </span>
  )
}
