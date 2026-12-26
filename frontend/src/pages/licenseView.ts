// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { LicenseStatus } from '@/lib/api/license'
import { translate, type Translate } from '@/lib/i18n'
import type { LicenseKey } from '@/locales/license'
import { upgradeCopy, type UpgradeKey } from '@/locales/upgrade'

/* 许可里的 feature id → 人话，和升级弹窗 / 版本对比共用一张表。没见过的 id 原样
   显示，别把它藏掉——那是排「为什么这功能没解锁」时的线索。 */
export function featureLabel(id: string): string {
  const key = `fName_${id === 'detection' ? 'detection_rule_copilot' : id}` as UpgradeKey
  return key in upgradeCopy.zh ? translate(upgradeCopy, key) : id
}

export interface FeatureChip {
  label: string
  ids: string[]
  /** 许可授予、但本机解不开（没有密封功能的密钥）。 */
  locked?: boolean
}

/** 功能徽标：'detection' 与 'detection_rule_copilot' 是同一个名字，按显示名去重；
 *  ids 留着给 title，排查时仍看得到许可里写的是哪几个 id。只管显示，不碰授权。
 *  `locked`（后端 sealed_locked）里的功能标成本机锁定；通配符 * 不逐个列名，
 *  锁定的那几个另外补出来，免得「全部功能」把它们也算进去。老载荷（features=None）
 *  后端已报成 ['*']；空列表就是一个都没授予。其余情况 locked 里许可没列的 id 不显示（后端探测失败时会把密封功能全报上来）。 */
export function featureChips(features: string[], locked: string[] = []): FeatureChip[] {
  const lockedLabels = new Set(locked.map(featureLabel))
  const byLabel = new Map<string, string[]>()
  const grantsAll = features.includes('*')
  for (const f of [...features, ...(grantsAll ? locked : [])]) {
    const label = f === '*' ? '*' : featureLabel(f)
    byLabel.set(label, [...(byLabel.get(label) ?? []), f])
  }
  return [...byLabel].map(([label, ids]) => ({ label, ids, ...(lockedLabels.has(label) && { locked: true }) }))
}

export interface FeaturesView {
  chips: FeatureChip[]
  wildcard: boolean
  lockedN: number
  unlockedN: number
  /** 「已解锁功能」卡片的说明行。 */
  descKey: LicenseKey
  /** 通配符徽标的悬停说明。 */
  wildcardTitleKey: LicenseKey
  /** 徽标下面那句解释为什么标黄；没有锁定的就是 null。 */
  hintKey: LicenseKey | null
}

/** 功能卡片 + 徽标区要显示什么，纯函数好单测。计数按徽标数：后端 fail-closed 时会报上
 *  许可没授予的 id，那些不显示也不计数。老载荷（features_legacy）别叫「通配符 *」，签名里
 *  没有字面的 '*'。探测本身出错时锁定只是兜底，提示别去猜原因。 */
export function featuresView(
  s: Pick<LicenseStatus, 'features' | 'sealed_locked' | 'features_legacy' | 'sealed_check_failed' | 'sealed_check_reason' | 'activation_mode'>,
): FeaturesView {
  const features = s.features ?? []
  const chips = featureChips(features, s.sealed_locked ?? [])
  const lockedN = chips.filter((c) => c.locked).length
  const wildcard = features.includes('*')
  const legacy = wildcard && !!s.features_legacy
  return {
    chips,
    wildcard,
    lockedN,
    unlockedN: chips.length - lockedN,
    descKey: lockedN
      ? 'featuresLockedHere'
      : legacy ? 'featuresLegacyLabel' : wildcard ? 'featuresWildcardLabel' : 'featuresPerIdLabel',
    wildcardTitleKey: legacy ? 'featureLegacyTitle' : 'featureWildcardTitle',
    hintKey: !lockedN
      ? null
      : s.sealed_check_reason === 'no_fingerprint' ? 'sealedLockedHintNoFingerprint'
      : s.sealed_check_failed ? 'sealedLockedHintUnknown'
      : s.activation_mode === 'offline' ? 'sealedLockedHintOffline' : 'sealedLockedHint',
  }
}

export interface StatusNotice {
  title: string
  desc: string
  allowReactivate: boolean
}

/** Maps a license status to a user-facing notice, or null for none.
 * For activated states it only returns the node-limit warning: the server
 * refused this host but the first-contact window keeps it running for now. */
export function statusNotice(
  t: Translate<LicenseKey>,
  status: string,
  error?: string | null,
  nodeLimit?: number | null,
): StatusNotice | null {
  switch (status) {
    case 'valid':
    case 'expiring':
    case 'grace':
      // 首次联网宽限期内看着一切正常，第 4 天才锁 —— 现在就告诉管理员。
      if (nodeLimit != null) {
        return { title: t('noticeNodeLimitTitle'), desc: t('noticeNodeLimitGraceDesc', { n: nodeLimit }), allowReactivate: false }
      }
      return null
    case 'heartbeat_lost':
      // 服务器其实连得上，只是节点满了 —— 别再让人去查网络。
      if (nodeLimit != null) {
        return { title: t('noticeNodeLimitTitle'), desc: t('noticeNodeLimitDesc', { n: nodeLimit }), allowReactivate: false }
      }
      return {
        title: t('noticeHeartbeatTitle'),
        desc: t('noticeHeartbeatDesc'),
        allowReactivate: false,
      }
    case 'expired':
      return { title: t('noticeExpiredTitle'), desc: t('noticeExpiredDesc'), allowReactivate: true }
    case 'revoked':
      return { title: t('noticeRevokedTitle'), desc: t('noticeRevokedDesc'), allowReactivate: true }
    case 'invalid':
      // 离线证装在了别的主机上（搜索头集群成员读到别人的证、或证被拷走）。
      if (error === 'license_host_mismatch') {
        return { title: t('noticeHostMismatchTitle'), desc: t('noticeHostMismatchDesc'), allowReactivate: true }
      }
      return { title: t('noticeInvalidTitle'), desc: t('noticeInvalidDesc'), allowReactivate: true }
    default:
      return null
  }
}
