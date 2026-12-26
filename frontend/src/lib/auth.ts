// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 当前身份。Elastic 版这里是密码登录客户端（/api/me、/api/auth/login|logout）；
 * Splunk 版登录由 Splunk Web 承担，我们只问 splunkd「我是谁、什么角色」：
 * `/services/authentication/current-context`。
 *
 * 三档角色映射（§3）：admin / rst_copilot_admin → admin；rst_copilot_analyst →
 * analyst；rst_copilot_viewer → viewer；都不沾 → null（「这套部署对这个调用者
 * 没有角色意见」，闸门放行、由 handler 答复），和 Elastic 版的语义一致。
 *
 * 形状照 Elastic 版的 MeResponse，gated-button / header-controls 原样可用。
 */

import { useEffect, useState } from 'react'

import { getSplunkd } from '@/lib/api/core'

export interface MeResponse {
  authenticated: boolean
  /** Splunk 版恒 false：没有我们自己的登录页。 */
  login_enabled: boolean
  sso_enabled: boolean
  is_admin: boolean
  role: string | null
  multi_user: boolean
  user: { username: string; roles: string[]; source: string } | null
}

const ROLE_MAP: Array<[string, 'admin' | 'analyst' | 'viewer']> = [
  ['admin', 'admin'],
  ['sc_admin', 'admin'],
  ['rst_copilot_admin', 'admin'],
  ['rst_copilot_analyst', 'analyst'],
  ['rst_copilot_viewer', 'viewer'],
]

export function roleOf(roles: string[]): 'admin' | 'analyst' | 'viewer' | null {
  for (const [splunkRole, ours] of ROLE_MAP) if (roles.includes(splunkRole)) return ours
  return null
}

let _meValue: MeResponse | null = null
let _inflight: Promise<MeResponse> | null = null

export async function fetchMe(): Promise<MeResponse> {
  const resp = (await getSplunkd('services/authentication/current-context')) as {
    entry?: Array<{ content?: { username?: string; roles?: string[] } }>
  }
  const c = resp.entry?.[0]?.content ?? {}
  const roles = Array.isArray(c.roles) ? c.roles.map(String) : []
  const role = roleOf(roles)
  const me: MeResponse = {
    authenticated: true,
    login_enabled: false,
    sso_enabled: false,
    is_admin: role === 'admin',
    role,
    multi_user: true,
    user: { username: String(c.username ?? ''), roles, source: 'splunk' },
  }
  _meValue = me
  return me
}

function cachedMe(): Promise<MeResponse> {
  if (_meValue) return Promise.resolve(_meValue)
  if (!_inflight) _inflight = fetchMe().finally(() => { _inflight = null })
  return _inflight
}

export function useMe(): MeResponse | null {
  const [me, setMe] = useState<MeResponse | null>(_meValue)
  useEffect(() => {
    if (_meValue) return
    let live = true
    cachedMe()
      .then((m) => { if (live) setMe(m) })
      .catch(() => {})
    return () => { live = false }
  }, [])
  return me
}

/** `/api/me` has answered (or failed). Admin-only pages wait for it before
 *  mounting: the gates let everyone through while it is unknown, so a
 *  non-admin's deep link fired admin-only requests and flashed 403 toasts
 *  before the "admins only" view replaced the page. */
export function useMeSettled(): boolean {
  const [settled, setSettled] = useState(_meValue !== null)
  useEffect(() => {
    if (settled) return
    let live = true
    cachedMe()
      .catch(() => {})
      .finally(() => { if (live) setSettled(true) })
    return () => { live = false }
  }, [settled])
  return settled
}

/** 这个账号能不能改东西。viewer 不能；role 为 null 按角色出现之前的行为放行。 */
export function useCanWrite(): boolean {
  const me = useMe()
  return me?.role !== 'viewer'
}
