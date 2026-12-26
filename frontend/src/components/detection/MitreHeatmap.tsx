// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useEffect, useMemo, useState } from 'react'
import { HugeiconsIcon } from '@hugeicons/react'
import { AlertCircleIcon } from '@hugeicons/core-free-icons'
import { api, type MitreCoverage, type MitreRuleRef } from '@/lib/api'
import { useT } from '@/lib/i18n'
import { detectionRuleCopy } from '@/locales/detectionRule'
import { StatCards, type StatCard } from '@/components/shared/stat-cards'
import { Alert, AlertDescription } from '@/components/reui/alert'
import { Frame, FrameHeader, FramePanel, FrameTitle } from '@/components/reui/frame'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { ScrollArea, ScrollBar } from '@/components/ui/scroll-area'
import { Skeleton } from '@/components/ui/skeleton'
import { cn } from '@/lib/utils'

/*
 * ATT&CK 矩阵：一列一个 tactic（kill-chain 序），格子只画父技术，sub-technique
 * 折进父格计数、hover 时列在 title 里。
 *
 * 颜色是一套刻度不是调色板：全部走 info 一个色相，按规则数加深；0 条留白
 * ——矩阵里九成格子都是空的，给空格上色只会把整张图涂成一种颜色。空格可点：
 * 把技术带回「生成」页签当意图。
 */
const CELL_TONE = [
  'bg-muted/40 text-muted-foreground hover:bg-muted/70 border-dashed',
  'bg-info/10 text-foreground border-info/15',
  'bg-info/20 text-foreground border-info/25',
  'bg-info/35 text-foreground border-info/35 font-medium',
] as const

function tone(count: number): string {
  return CELL_TONE[Math.min(count, 3)]
}

export function MitreHeatmap({ onPickGap }: { onPickGap: (id: string, name: string) => void }) {
  const t = useT(detectionRuleCopy)
  const [data, setData] = useState<MitreCoverage | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [onlyOwn, setOnlyOwn] = useState(false)
  const [onlyEnabled, setOnlyEnabled] = useState(false)

  useEffect(() => {
    let alive = true
    api.mitreCoverage()
      .then((d) => { if (alive) setData(d) })
      .catch((e: Error) => { if (alive) setError(e.message || t('mitreLoadFailed')) })
    return () => { alive = false }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- one-shot on mount
  }, [])

  // 筛选在前端做：后端每格已经带 own / enabled，改个勾不用再拉。
  const rulesOf = useMemo(() => {
    const pred = (r: MitreRuleRef) => (!onlyOwn || r.own) && (!onlyEnabled || r.enabled)
    return (id: string): MitreRuleRef[] => (data?.techniques[id]?.rules ?? []).filter(pred)
  }, [data, onlyOwn, onlyEnabled])

  const columns = useMemo(() => {
    if (!data) return []
    const parents = data.attack.techniques.filter((x) => !x.is_sub)
    return data.attack.tactics.map((tac) => {
      const techs = parents.filter((x) => x.tactics.includes(tac.short))
      const covered = techs.filter((x) => rulesOf(x.id).length > 0).length
      return { ...tac, techs, covered, total: techs.length }
    })
  }, [data, rulesOf])

  const stats = useMemo<StatCard[]>(() => {
    if (!data) return []
    const parents = data.attack.techniques.filter((x) => !x.is_sub)
    const covered = parents.filter((x) => rulesOf(x.id).length > 0).length
    const weakest = [...columns].sort((a, b) => a.covered / a.total - b.covered / b.total).slice(0, 3)
    return [
      {
        label: t('mitreScanned', { version: data.attack.attack_version }),
        title: t('mitreCoverage'),
        value: `${covered} / ${parents.length}`,
        hint: t('mitreCoverageHint', { covered, total: parents.length, n: data.rules_scanned }),
      },
      ...weakest.map((c, i) => ({
        label: `${t('mitreWeakest')} ${i + 1}`,
        title: c.name,
        value: `${c.covered} / ${c.total}`,
        hint: c.id,
        tone: c.covered === 0 ? ('destructive' as const) : undefined,
      })),
    ]
  }, [data, columns, rulesOf, t])

  if (error) {
    return (
      <Alert variant="destructive">
        <HugeiconsIcon icon={AlertCircleIcon} strokeWidth={2} className="size-4" />
        <AlertDescription><span>{error}</span></AlertDescription>
      </Alert>
    )
  }
  if (!data) {
    return <Skeleton className="h-64 w-full" />
  }

  return (
    <div className="flex flex-col gap-5">
      <StatCards cards={stats} />
      <Frame dense spacing="sm" className="flex w-full min-w-0 flex-col [--frame-panel-header-py-adjust:2px]">
        <FrameHeader className="flex-row flex-wrap items-center justify-between gap-3">
          <FrameTitle>{t('tabMitre')}</FrameTitle>
          <div className="flex flex-wrap items-center gap-4 text-sm">
            <Label className="flex items-center gap-2">
              <Checkbox checked={onlyOwn} onCheckedChange={(v) => setOnlyOwn(v === true)} />
              {t('mitreOnlyOwn')}
            </Label>
            <Label className="flex items-center gap-2">
              <Checkbox checked={onlyEnabled} onCheckedChange={(v) => setOnlyEnabled(v === true)} />
              {t('mitreOnlyEnabled')}
            </Label>
            <span className="text-muted-foreground">{t('mitreLegend')}</span>
            <span className="flex gap-1" aria-hidden="true">
              {CELL_TONE.map((c, i) => <span key={i} className={cn('size-3 rounded-sm border', c)} />)}
            </span>
          </div>
        </FrameHeader>
        <FramePanel className="p-0">
          <ScrollArea className="w-full">
            <div className="flex gap-2 p-3" style={{ minWidth: `${columns.length * 168}px` }}>
              {columns.map((col) => (
                <div key={col.short} className="flex w-40 shrink-0 flex-col gap-1">
                  <div className="mb-1 flex flex-col px-1">
                    <span className="truncate text-xs font-medium" title={col.name}>{col.name}</span>
                    <span className="font-mono text-[11px] text-muted-foreground">{col.covered} / {col.total}</span>
                  </div>
                  {col.techs.map((tech) => {
                    const rules = rulesOf(tech.id)
                    const subs = data.attack.techniques
                      .filter((x) => x.is_sub && x.id.startsWith(tech.id + '.') && rulesOf(x.id).length > 0)
                    const title = rules.length
                      ? `${tech.id} ${tech.name}\n${t('mitreRulesTitle')}:\n` +
                        rules.map((r) => `• ${r.name} (${r.app}, ${r.enabled ? t('mitreEnabled') : t('mitrePaused')})`).join('\n') +
                        (subs.length ? `\n${subs.map((s) => `  ↳ ${s.id} ${s.name}`).join('\n')}` : '')
                      : `${tech.id} ${tech.name}\n${t('mitreNoRules')} — ${t('mitreClickToGenerate')}`
                    return (
                      <button
                        key={tech.id}
                        type="button"
                        title={title}
                        onClick={() => { if (!rules.length) onPickGap(tech.id, tech.name) }}
                        className={cn(
                          'flex w-full items-start justify-between gap-1 rounded-md border px-2 py-1 text-left text-[11px] leading-tight transition-colors',
                          tone(rules.length),
                          rules.length ? 'cursor-default' : 'cursor-pointer',
                        )}
                      >
                        <span className="min-w-0 flex-1">
                          <span className="block font-mono text-[10px] text-muted-foreground">{tech.id}</span>
                          <span className="line-clamp-2">{tech.name}</span>
                        </span>
                        {rules.length > 0 && (
                          <span className="shrink-0 font-mono text-[10px]">{rules.length}</span>
                        )}
                      </button>
                    )
                  })}
                </div>
              ))}
            </div>
            <ScrollBar orientation="horizontal" />
          </ScrollArea>
        </FramePanel>
      </Frame>
    </div>
  )
}
