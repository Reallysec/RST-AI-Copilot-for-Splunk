// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * API 汇总。Elastic 版是一个 1553 行的 `api.ts` 导出一个 `api` 对象；本仓按页拆成
 * `lib/api/<page>.ts`（多个人同时改不同页不打架），这里把它们合成同名的
 * `api` 对象，Elastic 版抄来的页面 `api.xxx()` 的调用方式不变。
 *
 * 新页面接线：写 `lib/api/<page>.ts`，在下面 spread 进去。
 */
export * from './core'
export * from './detection'
export * from './state'
export * from './license'
export * from './ai'
export * from './fields'
export * from './execute'
export * from './chat'
export * from './alerts'
export * from './investigate'
export * from './explain'
export * from './posture'
export * from './reports'
export * from './incident'
export * from './fieldDict'
export * from './kb'
export * from './analysis'
export * from './triage'
export * from './platform'
export * from './audit'
export * from './usage'
export * from './enrichment'
export * from './baseline'
export * from './notify'
export * from './tickets'
export * from './settings'
export * from './onboard'

import * as alerts from './alerts'
import * as detection from './detection'
import * as analysis from './analysis'
import * as triage from './triage'
import * as platform from './platform'
import * as audit from './audit'
import * as usage from './usage'
import * as enrichment from './enrichment'
import * as baseline from './baseline'
import * as notify from './notify'
import * as tickets from './tickets'
import * as settings from './settings'
import * as explain from './explain'
import * as chat from './chat'
import * as fields from './fields'
import * as investigate from './investigate'
import * as posture from './posture'
import * as incident from './incident'
import * as fieldDict from './fieldDict'
import * as kb from './kb'
import * as license from './license'
import * as ai from './ai'
import * as reports from './reports'
import * as state from './state'
import * as onboard from './onboard'

export const api = {
  ...state,
  ...detection,
  ...license,
  ...ai,
  ...fields,
  ...chat,
  ...reports,
  ...incident,
  ...fieldDict,
  ...kb,
  ...alerts,
  ...investigate,
  ...explain,
  ...posture,
  ...analysis,
  ...triage,
  ...platform,
  ...enrichment,
  ...baseline,
  ...audit,
  ...usage,
  ...notify,
  ...tickets,
  ...settings,
  ...onboard,
}
