// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useEffect, useId, useState } from 'react'
import { HugeiconsIcon } from '@hugeicons/react'
import { toast } from 'sonner'
import { AlertCircleIcon, Delete02Icon, PencilIcon, PlusIcon } from '@hugeicons/core-free-icons'
import { GatedButton } from '@/components/gated-button'
import { api, type ApiError, type BaselineRuleDoc } from '@/lib/api'
import { Button } from '@/components/ui/button'
import { Frame, FramePanel } from '@/components/reui/frame'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import {
  Select as UiSelect,
  SelectContent as UiSelectContent,
  SelectItem as UiSelectItem,
  SelectTrigger as UiSelectTrigger,
  SelectValue as UiSelectValue,
} from '@/components/ui/select'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { Label } from '@/components/ui/label'
import { Checkbox } from '@/components/ui/checkbox'
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group'
import { cn } from '@/lib/utils'
import { useT } from '@/lib/i18n'
import { baselineCopy } from '@/locales/baseline'
import { commonCopy } from '@/locales/common'
import { severityLabel } from '@/lib/severity'
import { baselineRuleTitle } from '@/lib/baselineLabels'
import { BlockError, BlockLoading } from '@/components/shared/block-states'
import {
  draftFromRule,
  type Draft,
  ON_MISSING,
  OPERATORS,
  type Operator,
  operatorNeedsExpected,
  operatorNeedsField,
  operatorNeedsQuery,
  ruleFromDraft,
  SEVERITIES,
} from './ruleDraft'

/* 与后端 copilot_baseline_core._RULE_ID_RE 一致。 */
const RULE_ID_RE = /^[A-Za-z0-9._-]{3,64}$/
/* ToggleGroup 的空串不算选中，「通用」走哨兵，存的时候还原成空串。 */
const PLATFORM_ANY = '__any__'

export function BaselineRulesTab() {
  const t = useT(baselineCopy)
  const c = useT(commonCopy)
  const [rules, setRules] = useState<BaselineRuleDoc[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [editing, setEditing] = useState<{ rule: BaselineRuleDoc | null; creating: boolean } | null>(null)
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null)
  /* 内置规则库 127 条，一路滚到底才能找到某一条。过滤在前端做 —— 整份规则本来
     就已经全量取回来了，加一次请求没有意义。 */
  const [q, setQ] = useState('')

  async function load() {
    setLoading(true)
    setError(null)
    try {
      const r = await api.baselineRules()
      setRules(r.rules)
    } catch (e) {
      setError((e as ApiError).message || t('errLoadRules'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- load on mount; the loading flag is set first
    void load()
  }, [])

  /* 本仓独有：内置 CIS 规则包（bin/baseline_rules_cis.json）一键导入。Elastic 版靠命令行
     脚本装规则；Splunk App 没有 shell 入口，所以放在界面上。 */
  const [importing, setImporting] = useState(false)
  async function handleImportDefaults() {
    setImporting(true)
    setError(null)
    try {
      const r = await api.baselineImportDefaults()
      // load() clears the error first: report after it, or the partial-failure
      // message is wiped before it ever shows. Success gets a word too.
      await load()
      if (r.errors.length) setError(t('importDefaultsPartial', { ok: r.imported_count, bad: r.errors.length }))
      else toast.success(t('importDefaultsDone', { n: r.imported_count }))
    } catch (e) {
      setError((e as ApiError).message || t('errLoadRules'))
    } finally {
      setImporting(false)
    }
  }

  async function handleDelete(ruleId: string) {
    setError(null)
    try {
      const r = await api.baselineDeleteRule(ruleId)
      if (!r.ok) throw new Error(t('errDelete'))
      setConfirmDelete(null)
      await load()
    } catch (e) {
      setError((e as ApiError).message || t('errDelete'))
    }
  }

  const needle = q.trim().toLowerCase()
  const shown = needle
    ? rules.filter((r) =>
        `${r.rule_id} ${r.title} ${baselineRuleTitle(r.rule_id, r.title)} ${r.category} ${r.platform ?? ''}`.toLowerCase().includes(needle),
      )
    : rules

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-3">
          <span className="shrink-0 text-xs text-muted-foreground">
            {q.trim()
              ? t('rulesCountFiltered', { shown: shown.length, total: rules.length })
              : t(rules.length === 1 ? 'rulesCountAllOne' : 'rulesCountAll', { n: rules.length })}
          </span>
          <Input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder={t('rulesFilterPlaceholder')}
            aria-label={t('rulesFilterAria')}
            className="h-8 w-64"
          />
        </div>
        <div className="flex items-center gap-2">
          <GatedButton
            gate="admin"
            variant="outline" className="rounded-full"
            size="sm"
            disabled={importing}
            onClick={() => void handleImportDefaults()}
          >
            {t('importDefaults')}
          </GatedButton>
          <GatedButton
            gate="admin"
            variant="default" className="rounded-full"
            size="sm"
            onClick={() => setEditing({ rule: null, creating: true })}
          >
            <HugeiconsIcon icon={PlusIcon} strokeWidth={2} className="size-4" /> {t('newRule')}
          </GatedButton>
        </div>
      </div>

      {error && <BlockError message={error} className="mb-4" />}

      {loading ? (
        <BlockLoading />
      ) : (
        <Frame dense spacing="sm" className="overflow-hidden">
          {/* 表格自己画内边距，panel 再来一层就是双层内边距 —— p-0 + shadow-none。 */}
          <FramePanel className="p-0 shadow-none">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-border text-xs text-muted-foreground">
                  <tr>
                    <th scope="col" className="px-3 py-2 font-medium">{t('colRuleId')}</th>
                    <th scope="col" className="px-3 py-2 font-medium">{t('colTitle')}</th>
                    <th scope="col" className="px-3 py-2 font-medium">{t('colCategory')}</th>
                    <th scope="col" className="px-3 py-2 font-medium">{t('colPlatform')}</th>
                    <th scope="col" className="px-3 py-2 font-medium">{t('colSeverity')}</th>
                    <th scope="col" className="px-3 py-2 font-medium">{t('colJudgeOp')}</th>
                    <th scope="col" className="px-3 py-2 font-medium">{t('colEnabled')}</th>
                    <th scope="col" className="px-3 py-2 font-medium">{t('colSource')}</th>
                    <th scope="col" className="px-3 py-2 font-medium text-right">{t('colActions')}</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((rule) => (
                    <tr key={rule.rule_id} className="border-b border-border hover:bg-muted/50">
                      <td className="px-3 py-2 font-mono text-xs">{rule.rule_id}</td>
                      <td className="px-3 py-2">{baselineRuleTitle(rule.rule_id, rule.title)}</td>
                      <td className="px-3 py-2 text-xs text-muted-foreground">{rule.category}</td>
                      <td className="px-3 py-2 text-xs text-muted-foreground">{rule.platform || '—'}</td>
                      <td className="px-3 py-2 text-xs">{severityLabel(rule.severity)}</td>
                      <td className="px-3 py-2 font-mono text-xs">{rule.judge.operator}</td>
                      <td className="px-3 py-2">
                        <span
                          className={cn(
                            'rounded-full px-2 py-0.5 text-xs font-medium',
                            rule.enabled === false
                              ? 'bg-secondary text-muted-foreground'
                              : 'bg-success/12 text-success',
                          )}
                        >
                          {rule.enabled === false ? t('ruleDisabled') : t('ruleEnabled')}
                        </span>
                      </td>
                      <td className="px-3 py-2 text-xs text-muted-foreground">
                        {rule.source === 'custom' ? t('srcCustom') : t('srcBuiltin')}
                      </td>
                      <td className="px-3 py-2">
                        <div className="flex items-center justify-end gap-1">
                          <GatedButton
                            gate="admin"
                            variant="ghost"
                            size="sm"
                            onClick={() => setEditing({ rule, creating: false })}
                          >
                            <HugeiconsIcon icon={PencilIcon} strokeWidth={2} className="size-3.5" /> {c('edit')}
                          </GatedButton>
                          {confirmDelete === rule.rule_id ? (
                            <Button
                              type="button"
                              variant="destructive"
                              size="sm"
                              // the trigger unmounts on click; keep keyboard focus on the confirm
                              autoFocus
                              onClick={() => handleDelete(rule.rule_id)}
                            >
                              {t('confirmDelete')}
                            </Button>
                          ) : (
                            <GatedButton
                              gate="admin"
                              variant="ghost"
                              size="sm"
                              onClick={() => setConfirmDelete(rule.rule_id)}
                            >
                              <HugeiconsIcon icon={Delete02Icon} strokeWidth={2} className="size-3.5" /> {c('delete')}
                            </GatedButton>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                  {rules.length === 0 && (
                    <tr>
                      <td colSpan={9} className="px-3 py-10 text-center text-sm text-muted-foreground">
                        {t('rulesEmpty')}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </FramePanel>
        </Frame>
      )}

      {editing && (
        <RuleEditorDialog
          creating={editing.creating}
          initial={editing.rule}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null)
            void load()
          }}
        />
      )}
    </div>
  )
}

function RuleEditorDialog({
  creating,
  initial,
  onClose,
  onSaved,
}: {
  creating: boolean
  initial: BaselineRuleDoc | null
  onClose: () => void
  onSaved: () => void
}) {
  const t = useT(baselineCopy)
  const c = useT(commonCopy)
  const [draft, setDraft] = useState<Draft>(() => draftFromRule(initial))
  const platformLabelId = useId()
  const [err, setErr] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)

  function patch(partial: Partial<Draft>) {
    setDraft((d) => ({ ...d, ...partial }))
  }

  const op = draft.operator
  const showField = operatorNeedsField(op)
  const showExpected = operatorNeedsExpected(op)
  const showQuery = operatorNeedsQuery(op)

  /** Lightweight client hint; the backend 400 remains authoritative. */
  function clientHint(): string | null {
    if (!draft.rule_id.trim()) return t('errRuleIdRequired')
    // 与后端 _RULE_ID_RE 一致；规则写在报错里，不再挂在字段标签上。
    if (creating && !RULE_ID_RE.test(draft.rule_id.trim())) return t('errRuleIdFormat')
    if (!draft.title.trim()) return t('errTitleRequired')
    if (showField && !draft.field.trim()) return t('errNeedsField', { op })
    if (showExpected && !draft.expected.trim()) return t('errNeedsExpected', { op })
    if (showQuery && !draft.query.trim()) return t('errNeedsQuery', { op })
    return null
  }

  async function handleSave() {
    setErr(null)
    const hint = clientHint()
    if (hint) {
      setErr(hint)
      return
    }
    const rule = ruleFromDraft(draft, initial)
    setSaving(true)
    try {
      await api.baselineUpsertRule(rule)
      onSaved()
    } catch (e) {
      setErr((e as ApiError).message || t('errSave'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open onOpenChange={(v) => !v && onClose()}>
      <DialogContent className="flex flex-col gap-0 overflow-hidden p-0 sm:max-w-[720px] max-h-[86vh]">
        {/* 原来是 `<DialogHeader title=... />` —— 这个 DialogHeader 不认 title 这个
            prop，于是弹窗根本没有标题（也没有可访问名），第一行直接是「规则 ID」
            那个字段标签。 */}
        <DialogHeader className="border-b px-6 pt-5 pb-4">
          <DialogTitle>{creating ? t('dlgCreateRule') : t('dlgEditRule')}</DialogTitle>
        </DialogHeader>
        <div className="flex-1 min-h-0 space-y-4 overflow-auto px-6 py-5">
          <Field label={t('fieldRuleId')}>
            <Input
              value={draft.rule_id}
              onChange={(e) => patch({ rule_id: e.target.value })}
              placeholder="linux.ssh.root_login"
              className="font-mono text-12"
              disabled={!creating}
            />
          </Field>

          <Field label={t('fieldTitle')}>
            <Input value={draft.title} onChange={(e) => patch({ title: e.target.value })} placeholder={t('titlePlaceholder')} />
          </Field>

          <div className="grid grid-cols-2 gap-3">
            <Field label={t('colCategory')}>
              <Input value={draft.category} onChange={(e) => patch({ category: e.target.value })} placeholder="access-control" />
            </Field>
            {/* 三选一用分段控件，不再让人在输入框里猜「留空=通用」。外层不能是
                <label>（点标签会触发第一个按钮），用 role=group + aria-labelledby。 */}
            <div role="group" aria-labelledby={platformLabelId} className="space-y-1.5">
              <Label id={platformLabelId} className="font-mono text-xs text-muted-foreground">{t('fieldPlatform')}</Label>
              <ToggleGroup
                multiple={false}
                value={[draft.platform.trim() || PLATFORM_ANY]}
                onValueChange={(v) => { if (v[0]) patch({ platform: v[0] === PLATFORM_ANY ? '' : String(v[0]) }) }}
                variant="outline"
                aria-labelledby={platformLabelId}
              >
                <ToggleGroupItem value={PLATFORM_ANY}>{t('platformAny')}</ToggleGroupItem>
                <ToggleGroupItem value="linux">Linux</ToggleGroupItem>
                <ToggleGroupItem value="windows">Windows</ToggleGroupItem>
              </ToggleGroup>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <Field label={t('colSeverity')}>
              <Select value={draft.severity} onChange={(v) => patch({ severity: v as Draft['severity'] })} options={SEVERITIES} />
            </Field>
            <Field label={t('fieldJudgeOp')}>
              <Select value={draft.operator} onChange={(v) => patch({ operator: v as Operator })} options={OPERATORS} />
            </Field>
          </div>

          {(showField || showExpected) && (
            <div className="grid grid-cols-2 gap-3">
              {showField && (
                <Field label={t('fieldJudgeField')}>
                  <Input value={draft.field} onChange={(e) => patch({ field: e.target.value })} placeholder="value" className="font-mono text-12" />
                </Field>
              )}
              {showExpected && (
                <Field label={t('fieldExpectedInput')}>
                  <Input value={draft.expected} onChange={(e) => patch({ expected: e.target.value })} placeholder="no" className="font-mono text-12" />
                </Field>
              )}
            </div>
          )}

          <Field label={t('fieldOnMissing')}>
            <Select value={draft.on_missing} onChange={(v) => patch({ on_missing: v as Draft['on_missing'] })} options={ON_MISSING} />
          </Field>

          {showQuery && (
            <Field label={t('fieldCollectQuery')}>
              <Textarea
                value={draft.query}
                onChange={(e) => patch({ query: e.target.value })}
                spellCheck={false}
                className="min-h-[110px] font-mono text-12"
                placeholder="| tstats count from datamodel=Endpoint.Services where ... by dest"
              />
            </Field>
          )}

          <Field label={t('fieldRemediationTpl')}>
            <Textarea
              value={draft.remediation_template}
              onChange={(e) => patch({ remediation_template: e.target.value })}
              className="min-h-[70px]"
              placeholder={t('remediationPlaceholder')}
            />
          </Field>

          <Field label={t('fieldStandardRefsInput')}>
            <Input
              value={draft.standard_refs}
              onChange={(e) => patch({ standard_refs: e.target.value })}
              placeholder={t('standardRefsPlaceholder')}
              className="font-mono text-12"
            />
          </Field>

          <div className="flex items-center gap-2 text-sm text-foreground">
            <Checkbox id="rule-enabled" checked={draft.enabled} onCheckedChange={(v) => patch({ enabled: v })} />
            <Label htmlFor="rule-enabled">{t('enableThisRule')}</Label>
          </div>

          {err && (
            <div className="flex items-start gap-2 rounded-md bg-destructive/10 px-3 py-2">
              <HugeiconsIcon icon={AlertCircleIcon} strokeWidth={2} className="mt-0.5 size-3.5 shrink-0 text-destructive" />
              <span className="text-xs text-destructive">{err}</span>
            </div>
          )}
        </div>
        <DialogFooter className="mx-0 mb-0 px-6 py-4">
          <Button variant="outline" onClick={onClose} disabled={saving}>
            {c('cancel')}
          </Button>
          <Button variant="default" className="rounded-full" onClick={handleSave} disabled={saving}>
            {saving ? `${c('saving')}…` : c('save')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="block space-y-1.5">
      <Label className="font-mono text-xs text-muted-foreground">{label}</Label>
      {children}
    </label>
  )
}

function Select({
  value,
  onChange,
  options,
}: {
  value: string
  onChange: (v: string) => void
  options: readonly string[]
}) {
  /* 这三个下拉原来是原生 <select>：字号、圆角、箭头都和全站其它下拉不是一套，
     深色模式下还会露出系统配色。换成和检测规则页同一个 Select 原语。 */
  return (
    <UiSelect value={value} onValueChange={(v) => onChange(String(v ?? value))}>
      <UiSelectTrigger className="w-full">
        <UiSelectValue>{(v) => String(v)}</UiSelectValue>
      </UiSelectTrigger>
      <UiSelectContent>
        {options.map((o) => (
          <UiSelectItem key={o} value={o}>{o}</UiSelectItem>
        ))}
      </UiSelectContent>
    </UiSelect>
  )
}
