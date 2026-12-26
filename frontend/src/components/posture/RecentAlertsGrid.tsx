// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useMemo, useState, type ReactNode } from 'react'
import { useNavigate } from '@tanstack/react-router'
import { HugeiconsIcon } from '@hugeicons/react'
import { Cancel01Icon, Search01Icon } from '@hugeicons/core-free-icons'
import { useTable, type ColumnDef } from '@tanstack/react-table'

import type { RealtimeAlert } from '@/lib/api'
import { SeverityBadge } from '@/components/severity-badge'
import { useT, uiLocale } from '@/lib/i18n'
import { postureCopy } from '@/locales/posture'
import { DataGrid, dataGridFeatures, type DataGridFeatures } from '@/components/reui/data-grid/data-grid'
import { DataGridColumnHeader } from '@/components/reui/data-grid/data-grid-column-header'
import { DataGridScrollArea } from '@/components/reui/data-grid/data-grid-scroll-area'
import { DataGridTable } from '@/components/reui/data-grid/data-grid-table'
import { Frame, FrameDescription, FrameHeader, FramePanel, FrameTitle } from '@/components/reui/frame'
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from '@/components/ui/input-group'

/*
 * 态势页的「最新告警」：卡头是标题和搜索框，面板里一张紧凑表格，整行可点直达这一条告警。
 * 数据就是态势页已经拉的那 10 条，在本地搜索，不分页。
 */

type Col = ColumnDef<DataGridFeatures, RealtimeAlert>

/** 这张表的列都不排序，表头只是一个标题。 */
function column(
  id: string,
  key: string,
  title: string,
  render: (a: RealtimeAlert) => ReactNode,
  width: { size?: number; minSize?: number; autoSize?: boolean },
): Col {
  return {
    id,
    accessorKey: key,
    enableSorting: false,
    size: width.size,
    minSize: width.minSize,
    meta: { headerTitle: title, autoSize: width.autoSize },
    header: (ctx) => <DataGridColumnHeader column={ctx.column} title={title} />,
    cell: (ctx) => render(ctx.row.original),
  }
}

const ruleOf = (a: RealtimeAlert) => a.rule_name || a.rule_id

function SearchBox({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const t = useT(postureCopy)
  const label = t('recentSearch')
  return (
    <InputGroup className="w-full @md:w-56">
      <InputGroupAddon>
        <HugeiconsIcon aria-hidden="true" icon={Search01Icon} strokeWidth={2} />
      </InputGroupAddon>
      <InputGroupInput aria-label={label} placeholder={label} value={value} onChange={(e) => onChange(e.target.value)} />
      {value ? (
        <InputGroupAddon align="inline-end">
          <InputGroupButton aria-label={t('clearSearch')} size="icon-xs" onClick={() => onChange('')}>
            <HugeiconsIcon aria-hidden="true" icon={Cancel01Icon} strokeWidth={2} />
          </InputGroupButton>
        </InputGroupAddon>
      ) : null}
    </InputGroup>
  )
}

export function RecentAlertsGrid({
  title, alerts, emptyText, actionLabel,
}: {
  title: string
  alerts: RealtimeAlert[]
  emptyText: string
  actionLabel: string
}) {
  const t = useT(postureCopy)
  const navigate = useNavigate()
  const [query, setQuery] = useState('')
  const needle = query.trim().toLowerCase()

  const rows = useMemo(
    () => needle
      ? alerts.filter((a) => [ruleOf(a), a.subject_value ?? ''].some((v) => v.toLowerCase().includes(needle)))
      : alerts,
    [alerts, needle],
  )

  const columns = useMemo<Col[]>(() => {
    const muted = 'text-xs text-muted-foreground'
    return [
      column('severity', 'severity', t('colSeverity'), (a) => <SeverityBadge severity={a.severity} />, { size: 88 }),
      column('rule', 'rule_name', t('colRule'), (a) => (
        <span title={ruleOf(a)} className="block truncate font-medium">{ruleOf(a)}</span>
      ), { minSize: 160, autoSize: true }),
      column('subject', 'subject_value', t('colSubject'), (a) => (
        <span className={`block truncate font-mono ${muted}`}>{a.subject_value ?? '—'}</span>
      ), { size: 120 }),
      column('time', '@timestamp', t('colTime'), (a) => (
        <span className={`font-mono whitespace-nowrap tabular-nums ${muted}`}>
          {new Date(a['@timestamp']).toLocaleString(uiLocale(), {
            hour12: false, month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit',
          })}
        </span>
      ), { size: 112 }),
    ]
  }, [t])

  const table = useTable({ features: dataGridFeatures, data: rows, columns, getRowId: (a) => a.alert_id })

  return (
    <DataGrid
      table={table}
      recordCount={rows.length}
      // 搜不到和这段时间没有告警是两回事。
      emptyMessage={needle && alerts.length > 0 ? t('noMatchingAlerts') : emptyText}
      // 整行可点：半宽卡里放不下第五列「去处置」。
      onRowClick={(a) => void navigate({ to: '/alerts', search: { alert: a.alert_id } })}
      tableClassNames={{
        bodyRow: '[&>td]:h-11',
        edgeCell: 'first:ps-(--frame-panel-header-px) last:pe-(--frame-panel-header-px)',
      }}
      tableLayout={{
        dense: true,
        rowBorder: true,
        headerSticky: false,
        columnsMovable: false,
        columnsResizable: false,
        columnsVisibility: false,
      }}
    >
      <Frame dense className="flex h-full min-w-0 flex-col">
        <FrameHeader className="flex-col gap-2 @md:flex-row @md:items-center @md:justify-between">
          <hgroup className="flex flex-col gap-px">
            <FrameTitle>{title}</FrameTitle>
            <FrameDescription className="text-xs">
              {rows.length} / {alerts.length} · {actionLabel}
            </FrameDescription>
          </hgroup>
          <SearchBox value={query} onChange={setQuery} />
        </FrameHeader>
        <FramePanel className="min-h-0 flex-1 p-0!">
          <DataGridScrollArea>
            <DataGridTable />
          </DataGridScrollArea>
        </FramePanel>
      </Frame>
    </DataGrid>
  )
}
