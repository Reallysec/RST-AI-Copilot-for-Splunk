// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { ReactNode } from 'react'

import { HintTip } from '@/components/hint-tip'
import { Badge, type BadgeProps } from '@/components/reui/badge'
import { Field, FieldContent, FieldDescription, FieldLabel, FieldSeparator, FieldTitle } from '@/components/ui/field'
import { cn } from '@/lib/utils'

/*
 * 设置页的一行：左边名称和说明，右边控件；`FieldGroup` 窄的时候上下排。
 * 行与行之间的分隔线由这里画，最后一行传 last。
 */
type SettingFieldProps = {
  title: string
  children: ReactNode
  /** 只放本身就是状态或格式要求的话（「测试连接后回填」「至少 8 位」），标题说得清的不再解释。 */
  description?: string
  /** 有隐含行为要交代时放进标题旁的问号，不占一行。 */
  hint?: string
  badge?: { variant: BadgeProps['variant']; label: string }
  /** 最后一行不画下面的分隔线。 */
  last?: boolean
  labelFor?: string
  contentClassName?: string
}

export function SettingField(props: SettingFieldProps) {
  const { title, children, description, hint, badge, labelFor, contentClassName, last = false } = props
  const name = labelFor ? <FieldLabel htmlFor={labelFor}>{title}</FieldLabel> : <FieldTitle>{title}</FieldTitle>
  // 和页面上其他徽标同高，不用区块默认的小号。
  const tag = badge ? <Badge size="default" variant={badge.variant}>{badge.label}</Badge> : null
  const note = description ? <FieldDescription className="text-xs">{description}</FieldDescription> : null
  return (
    <>
      {/* 有说明时左边是两行，跟控件顶端对齐；只有标题时要居中。Field 的 responsive 写法
          只要有控件列就顶对齐，两条都是 items-*，所以这里要用 ! 才压得住。 */}
      <Field orientation="responsive" className={cn('gap-4 p-4', description ? undefined : '@md/field-group:items-center!')}>
        <div className="flex min-w-0 flex-1 flex-col gap-0.5 @md/field-group:max-w-sm">
          <div className="flex flex-wrap items-center gap-2">
            {name}
            {hint && <HintTip text={hint} />}
            {tag}
          </div>
          {note}
        </div>
        <FieldContent className={cn('@md/field-group:w-78 min-w-0', contentClassName)}>{children}</FieldContent>
      </Field>
      {last ? null : <FieldSeparator />}
    </>
  )
}
