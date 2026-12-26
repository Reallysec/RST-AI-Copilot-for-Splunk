// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useEffect, useState } from 'react'

import { api, type ApiError, type NotifyConfig } from '@/lib/api'
import { translate } from '@/lib/i18n'
import { notifyCopy } from '@/locales/notify'

/*
 * 「报告投递（飞书）」这块原来是系统设置页尾的一张卡。渠道多起来之后它自己成了
 * 一屏（目标、记录、发件服务器），搬到了独立页面 `routes/NotifyPage`；
 * components/notify/NotifyConfigPanel 只留三个可组合的块，页面用这个 hook
 * 加载配置和刷新。
 */
export function useNotifyConfig() {
  const [config, setConfig] = useState<NotifyConfig | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  // 只在挂载时取一次；loading / error 的初值已经是「加载中、无错」，不用先置位。
  useEffect(() => {
    api.notifyConfig()
      .then(setConfig, (e) => setError((e as ApiError).message || translate(notifyCopy, 'errLoadConfig')))
      .finally(() => setLoading(false))
  }, [])

  return { config, setConfig, loading, error }
}
