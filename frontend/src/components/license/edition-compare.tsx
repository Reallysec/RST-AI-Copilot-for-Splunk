// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { HugeiconsIcon } from '@hugeicons/react'
import {
  Activity02Icon, AiBrain01Icon, Analytics01Icon, BookOpen02Icon, Calendar03Icon, FileEditIcon,
  KeyframesDoubleIcon, LinkSquare01Icon, MinusSignCircleIcon, PlugSocketIcon, ScrollTextIcon,
  SearchVisualIcon, ShieldAlertIcon, TaskDone02Icon, Ticket02Icon, Tick02Icon, Upload04Icon,
  VolumeOffIcon, WorkHistoryIcon,
} from '@hugeicons/core-free-icons'
import type { ReactNode } from 'react'

import { Badge } from '@/components/reui/badge'
import { Frame, FrameDescription, FrameHeader, FramePanel, FrameTitle } from '@/components/reui/frame'
import { IconTile } from '@/components/reui/icon-tile'
import { BetaBadge, type BetaTarget } from '@/components/beta-badge'
import type { Edition } from '@/lib/api'
import { useT } from '@/lib/i18n'
import { cn } from '@/lib/utils'
import { licenseCopy, type LicenseKey } from '@/locales/license'
import { upgradeCopy, type UpgradeKey } from '@/locales/upgrade'

/*
 * 版本对比 —— 行结构：左是图标格 + 功能名；右是每档一格，打勾 /
 * 减号 / 一个短值；外壳按全站惯例用 Frame。两档（开源版、企业版），一根面板落在**当前版本**那一列（试用落在企业版列），用
 * 主题色的浅底，不另起一套品牌色。
 *
 * 不标价：价格随地区和渠道变，写进界面迟早和官网对不上。
 */

const TIERS = ['community', 'enterprise'] as const
type Tier = (typeof TIERS)[number]

/** 每格：true 打勾、false 减号、字符串直接显示。 */
type Cell = boolean | string

interface Row {
  id: string
  icon: typeof Tick02Icon
  label: string
  cells: Record<Tier, Cell>
  beta?: BetaTarget
}

const GRID = 'grid grid-cols-[minmax(0,1fr)_repeat(2,minmax(4.5rem,22%))]'

function Mark({ cell, yes, no }: { cell: Cell; yes: string; no: string }) {
  if (typeof cell === 'string') return <span className="text-sm font-medium tabular-nums">{cell}</span>
  return cell ? (
    <span className="flex h-7 items-center text-primary [&_svg]:size-4.5">
      <span className="sr-only">{yes}</span>
      <HugeiconsIcon icon={Tick02Icon} strokeWidth={2.5} aria-hidden="true" />
    </span>
  ) : (
    <span className="flex h-7 items-center text-foreground/20 [&_svg]:size-3.5">
      <span className="sr-only">{no}</span>
      <HugeiconsIcon icon={MinusSignCircleIcon} strokeWidth={2} aria-hidden="true" />
    </span>
  )
}

export function EditionCompare({ edition }: { edition: Edition | null }) {
  const t = useT(licenseCopy)
  const u = useT(upgradeCopy)
  const current: Tier | null = edition === 'trial' ? 'enterprise' : edition
  const f = (id: string) => u(`fName_${id}` as UpgradeKey)

  const both = { community: true, enterprise: true }
  const ent = { community: false, enterprise: true }
  const rows: Row[] = [
    { id: 'base', icon: BookOpen02Icon, label: t('cmpBase'), cells: both },
    { id: 'triage', icon: TaskDone02Icon, label: f('alert_triage'), cells: both },
    { id: 'investigation', icon: WorkHistoryIcon, label: f('alert_investigation'), cells: both },
    { id: 'rules', icon: ShieldAlertIcon, label: f('detection_rule_copilot'), cells: both },
    { id: 'platform', icon: Activity02Icon, label: f('platform_ops_copilot'), cells: both },
    { id: 'noise', icon: VolumeOffIcon, label: f('alert_noise_reduction'), cells: both },
    { id: 'reports', icon: Analytics01Icon, label: f('reports'), cells: both },
    { id: 'agentic', icon: SearchVisualIcon, label: f('agentic_investigation'), cells: ent },
    { id: 'incident', icon: FileEditIcon, label: f('incident_report'), cells: ent },
    { id: 'scheduled', icon: Calendar03Icon, label: f('scheduled_reports'), cells: ent },
    { id: 'writeback', icon: Upload04Icon, label: f('es_incident_writeback'), cells: ent },
    { id: 'ticketing', icon: Ticket02Icon, label: f('ticketing'), cells: ent, beta: 'ticketing' },
    { id: 'mcp', icon: PlugSocketIcon, label: f('mcp_server'), cells: ent },
    { id: 'audit', icon: ScrollTextIcon, label: f('audit_forwarding'), cells: ent },
    { id: 'failover', icon: KeyframesDoubleIcon, label: f('llm_failover'), cells: ent },
    { id: 'offline', icon: LinkSquare01Icon, label: f('offline_issuance'), cells: ent },
    { id: 'calls', icon: AiBrain01Icon, label: t('cmpModelCalls'), cells: { community: t('cmpUnlimited'), enterprise: t('cmpUnlimited') } },
  ]
  const col = (tier: Tier) => TIERS.indexOf(tier) + 2

  return (
    <Frame dense spacing="sm" className="flex w-full min-w-0 flex-col [--frame-panel-header-py-adjust:2px]">
      <FrameHeader className="gap-1">
        <FrameTitle>{t('cmpTitle')}</FrameTitle>
        <FrameDescription>{t('cmpDesc')}</FrameDescription>
      </FrameHeader>
      <FramePanel className="bg-card px-5 py-4 shadow-none!">
        <div className={cn(GRID, 'pb-2')}>
          <p className="text-sm font-medium text-muted-foreground">{t('cmpFeature')}</p>
          {TIERS.map((tier) => (
            <div key={tier} className="flex flex-col items-center gap-1 text-center">
              <p className={cn('text-sm font-medium', tier === current ? 'text-foreground' : 'text-muted-foreground')}>
                {t(`edition_${tier}` as LicenseKey)}
              </p>
              {tier === current && (
                <Badge size="sm" variant="primary-light">{edition === 'trial' ? t('cmpTrialing') : t('cmpCurrent')}</Badge>
              )}
            </div>
          ))}
        </div>

        <div className={cn('relative isolate', GRID)}>
          {/* 当前版本那一列的底色：出流，行照常排进格子里。 */}
          {current && (
            <div
              aria-hidden="true"
              className="absolute inset-0 -z-10 rounded-lg bg-primary/5 ring-1 ring-primary/15"
              style={{ gridColumn: `${col(current)} / ${col(current) + 1}`, gridRow: `1 / ${rows.length + 1}` }}
            />
          )}
          {rows.map((row, i) => (
            <RowCells key={row.id} row={row} first={i === 0} yes={t('cmpIncluded')} no={t('cmpNotIncluded')} />
          ))}
        </div>
      </FramePanel>
    </Frame>
  )
}

function RowCells({ row, first, yes, no }: { row: Row; first: boolean; yes: string; no: string }): ReactNode {
  const edge = cn('py-3', !first && '-mt-px border-t')
  return (
    <>
      <div className={cn('flex min-w-0 items-center gap-2.5 pr-2', edge)}>
        <IconTile variant="frame" className="border-0 bg-primary/5 [--icon-tile-icon-size:--spacing(3.5)] [--icon-tile-size:--spacing(7)]">
          <HugeiconsIcon icon={row.icon} strokeWidth={2} aria-hidden="true" />
        </IconTile>
        <p className="min-w-0 text-sm font-medium [overflow-wrap:anywhere]">{row.label}</p>
        {row.beta && <BetaBadge target={row.beta} />}
      </div>
      {TIERS.map((tier) => (
        <div key={tier} className={cn('flex items-center justify-center', edge)}>
          <Mark cell={row.cells[tier]} yes={yes} no={no} />
        </div>
      ))}
    </>
  )
}

