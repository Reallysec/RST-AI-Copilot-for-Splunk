// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useEffect, useSyncExternalStore } from 'react'

import {
  api, UPGRADE_NEEDED_EVENT, type Edition, type LicenseStatus, type PaidFeature, type UpgradeNeededDetail,
} from '@/lib/api'

/*
 * 这台 Splunk 上的版本与企业版功能开关 —— 读 copilot_lic 的 edition / entitled，
 * 前端不自己按 features 列表推算（老许可、`*`、过期状态的判断都在后端）。
 *
 * 全站一份：侧栏锁标、锁定页、升级弹窗都读它，没必要每个组件各拉一次。许可页
 * 激活 / 停用之后调 refreshEntitlements() 让它们一起更新。
 *
 * 没拉到（还在路上、老 handler 不带这两个字段、请求失败）一律当「可用」：宁可少画
 * 一把锁，让后端的 feature_sealed 兜底，也不要把已付费的功能错锁在客户面前。
 */

let snapshot: LicenseStatus | null = null
/** 第一次拉取结束（成功或失败）。预览门据此等状态，而不是先按「可用」渲染。 */
let settled = false
let inflight: Promise<void> | null = null
const listeners = new Set<() => void>()

export function refreshEntitlements(): Promise<void> {
  inflight = api
    .licenseStatus()
    .then((s) => {
      snapshot = s
      listeners.forEach((l) => l())
    })
    .catch(() => {})
    .finally(() => {
      inflight = null
      if (!settled) {
        settled = true
        listeners.forEach((l) => l())
      }
    })
  return inflight
}

function subscribe(l: () => void) {
  listeners.add(l)
  return () => listeners.delete(l)
}

export interface Entitlements {
  status: LicenseStatus | null
  edition: Edition | null
  /** 第一次拉取已结束；在那之前 can() 一律为 true。 */
  ready: boolean
  can: (feature: PaidFeature) => boolean
}

export function useEntitlements(): Entitlements {
  const status = useSyncExternalStore(subscribe, () => snapshot)
  const ready = useSyncExternalStore(subscribe, () => settled)
  useEffect(() => {
    if (!snapshot && !inflight) void refreshEntitlements()
  }, [])
  return {
    status,
    edition: status?.edition ?? null,
    ready,
    can: (f) => status?.entitled?.[f] ?? true,
  }
}

/** 付费动作点击前调这个 —— 与后端 feature_sealed 兜底弹同一个框（AppShell 的 <UpgradeHost/>）。 */
export function openUpgrade(feature: PaidFeature): void {
  window.dispatchEvent(new CustomEvent<UpgradeNeededDetail>(UPGRADE_NEEDED_EVENT, { detail: { feature } }))
}

/** 付费动作的点击前检查：可用返回 true；不可用弹升级框并返回 false。
    读全站那份快照，不是 hook —— 事件处理函数里直接调。 */
export function allowOrUpgrade(feature: PaidFeature): boolean {
  if (snapshot?.entitled?.[feature] ?? true) return true
  openUpgrade(feature)
  return false
}
