// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * AI 配置页的数据层：Elastic 版的 `/api/llm/providers*` 与 `/api/embedding/*` 落到本仓
 * `copilot_settings`（主 provider = `[llm]`，故障转移 = `[llm_provider:<id>]`）。
 *
 * Elastic 版是「一份 providers 列表整体保存」；Splunk 版每个 provider 一条 op。这里把
 * 差异收在 `llmProvidersSave` 里：主 provider 走 op=save，其余按顺序 provider_save
 * （顺序 = priority），上次拉到、这次不在的 provider_delete。页面照 Elastic 版不改。
 */
import { asBool, asNum, getJson, parseJson, postForm, readEntry } from './core'
import { apiErrorMessage } from '@/locales/errors'

export const PRIMARY_ID = 'primary'

export interface LlmProvider {
  id: string
  model: string
  base_url: string
  enabled: boolean
  tags: string[]
  api_key_last4?: string
  timeout_s?: number
  /** auto | off | low | high — 推理强度覆盖（bin/copilot_llm_reasoning.py）。 */
  reasoning?: string
  consec_failures?: number
  total_calls?: number
  total_failures?: number
  /** epoch 秒（后端 time.time()），不是 ISO 串；用 toMs() 归一。 */
  last_ok_at?: number | string | null
  last_fail_at?: number | string | null
  last_error?: string | null
}

interface ProviderMeta {
  id: string
  base_url: string
  model: string
  timeout_seconds?: number | null
  priority?: number
  enabled?: boolean
  reasoning?: string
  key_configured?: boolean
  health?: {
    down?: boolean
    consec_failures?: number
    last_ok_at?: number
    last_fail_at?: number
    last_error?: string
    total_calls?: number
    total_failures?: number
  }
}

/* 主 provider 的健康在 copilot_llm_health 里（key = primary）。 */
interface HealthRow {
  id: string
  health?: ProviderMeta['health']
}

// 上次 llmProviders() 看到的故障转移 id —— save 时据此算出要删的。
let _knownExtraIds: string[] = []

/** 没有尾 4 位可给（Splunk 只存「有没有」），用占位让页面走「留空保留」那条文案。 */
const KEY_SET_MARK = '••••'

export async function llmProviders(): Promise<{ strategy?: string; providers: LlmProvider[] }> {
  const [c, healthResp] = await Promise.all([
    getJson('copilot_settings').then(readEntry),
    getJson('copilot_llm_health', { op: 'summary' }).then(readEntry).catch(() => ({}) as Record<string, unknown>),
  ])
  const healthRows = parseJson<HealthRow[]>(healthResp.summary) ?? []
  const primaryHealth = healthRows.find((h) => h.id === PRIMARY_ID)?.health ?? {}
  const primary: LlmProvider = {
    id: PRIMARY_ID,
    model: String(c.model ?? ''),
    base_url: String(c.base_url ?? ''),
    enabled: true,
    tags: ['primary'],
    api_key_last4: asBool(c.api_key_configured) ? KEY_SET_MARK : undefined,
    timeout_s: asNum(c.timeout_seconds, 60),
    reasoning: String(c.reasoning || 'auto'),
    consec_failures: primaryHealth.consec_failures,
    total_calls: primaryHealth.total_calls,
    total_failures: primaryHealth.total_failures,
    last_ok_at: primaryHealth.last_ok_at || null,
    last_fail_at: primaryHealth.last_fail_at || null,
    last_error: primaryHealth.last_error || null,
  }
  const extras = (parseJson<ProviderMeta[]>(c.providers) ?? [])
    .slice()
    .sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100))
    .map<LlmProvider>((m) => ({
      id: m.id,
      model: m.model,
      base_url: m.base_url,
      enabled: m.enabled !== false,
      tags: ['failover'],
      api_key_last4: m.key_configured ? KEY_SET_MARK : undefined,
      timeout_s: m.timeout_seconds ?? 60,
      reasoning: m.reasoning || 'auto',
      consec_failures: m.health?.consec_failures,
      total_calls: m.health?.total_calls,
      total_failures: m.health?.total_failures,
      last_ok_at: m.health?.last_ok_at || null,
      last_fail_at: m.health?.last_fail_at || null,
      last_error: m.health?.last_error || null,
    }))
  _knownExtraIds = extras.map((p) => p.id)
  return { strategy: 'ordered', providers: [primary, ...extras] }
}

/** Splunk 版 provider 每次调用都从 conf 读，没有「重载」；这里就是再拉一次。 */
export async function llmReload(): Promise<{ providers: LlmProvider[] }> {
  return llmProviders()
}

export interface LlmProviderDraft {
  id: string
  base_url: string
  api_key: string // 空 = 保留已存的
  model: string
  enabled: boolean
  tags: string[]
  timeout_s: number
  reasoning?: string
}

export async function llmProvidersSave(req: { providers: LlmProviderDraft[] }): Promise<{ providers: LlmProvider[] }> {
  const primary = req.providers.find((p) => p.id === PRIMARY_ID)
  if (primary) {
    const f: Record<string, string> = {
      op: 'save',
      base_url: primary.base_url,
      model: primary.model,
      timeout_seconds: String(primary.timeout_s || 60),
      reasoning: primary.reasoning || 'auto',
    }
    if (primary.api_key) f.api_key = primary.api_key
    await postForm('copilot_settings', f)
  }
  const extras = req.providers.filter((p) => p.id !== PRIMARY_ID)
  let i = 0
  for (const p of extras) {
    i += 1
    const f: Record<string, string> = {
      op: 'provider_save',
      id: p.id,
      base_url: p.base_url,
      model: p.model,
      timeout_seconds: String(p.timeout_s || 60),
      priority: String(i * 10),
      enabled: p.enabled ? '1' : '0',
      reasoning: p.reasoning || 'auto',
    }
    if (p.api_key) f.api_key = p.api_key
    await postForm('copilot_settings', f)
  }
  const keep = new Set(extras.map((p) => p.id))
  for (const id of _knownExtraIds) {
    if (!keep.has(id)) await postForm('copilot_settings', { op: 'provider_delete', id })
  }
  return llmProviders()
}

// ---- Embedding ----

export interface EmbeddingConfig {
  model: string
  base_url: string
  api_key_set: boolean
  api_key_last4: string
  dims: number
  max_input_chars: string
  enabled: boolean
  status: 'enabled' | 'disabled' | 'misconfigured'
  kb_index_dims: number | null
}

export async function embeddingConfig(): Promise<EmbeddingConfig> {
  const c = readEntry(await getJson('copilot_settings'))
  const enabled = asBool(c.embeddings_enabled)
  const model = String(c.embeddings_model ?? '')
  const base_url = String(c.embeddings_base_url ?? '')
  const keySet = asBool(c.embeddings_api_key_configured)
  return {
    model,
    base_url,
    api_key_set: keySet,
    api_key_last4: keySet ? KEY_SET_MARK : '',
    dims: asNum(c.embeddings_dims, 0),
    max_input_chars: String(c.embeddings_max_input_chars ?? ''),
    enabled,
    status: !enabled ? 'disabled' : model && base_url ? 'enabled' : 'misconfigured',
    // ponytail: KB 向量维度没有单独的读接口；不画「维度不一致」横幅。
    kb_index_dims: null,
  }
}

export async function embeddingTest(body: {
  model: string
  base_url: string
  api_key: string
  dims?: number
}): Promise<{ ok: boolean; dims?: number; error?: string }> {
  const c = readEntry(
    await postForm('copilot_settings', {
      op: 'embeddings_test',
      model: body.model,
      base_url: body.base_url,
      api_key: body.api_key,
    }),
  )
  return asBool(c.ok)
    ? { ok: true, dims: asNum(c.dim, 0) || undefined }
    // The error travels as data: translate it by code like a thrown API error.
    : { ok: false, error: apiErrorMessage({ detail: String(c.error ?? ''), code: String(c.error_code ?? '') }, String(c.error ?? '')) }
}

export async function embeddingSave(body: {
  model: string
  base_url: string
  api_key: string
  dims: number
  max_input_chars: string
  enabled: boolean
}): Promise<{ ok: boolean; dims: number; status: string }> {
  const f: Record<string, string> = {
    op: 'embeddings_save',
    model: body.model,
    base_url: body.base_url,
    enabled: body.enabled ? '1' : '0',
    dims: String(body.dims || ''),
    max_input_chars: body.max_input_chars.trim(),
  }
  if (body.api_key) f.api_key = body.api_key
  const c = readEntry(await postForm('copilot_settings', f))
  const enabled = asBool(c.embeddings_enabled)
  return {
    ok: asBool(c.saved),
    dims: asNum(c.embeddings_dims, body.dims),
    status: !enabled ? 'disabled' : c.embeddings_model && c.embeddings_base_url ? 'enabled' : 'misconfigured',
  }
}

/** Saves only `[embeddings] max_input_chars`: it just clips future inputs (no new
 *  vector space), so unlike the full save it needs no connection test. */
export async function embeddingSaveMaxChars(value: string): Promise<void> {
  await postForm('copilot_settings', { op: 'embeddings_save', max_input_chars: value.trim() })
}
