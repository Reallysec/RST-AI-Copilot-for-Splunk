// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { createFileRoute } from '@tanstack/react-router'

import { AppShell } from '@/components/AppShell'

/* 壳内每一页的布局路由。Elastic 版在这里挂登录闸（beforeLoad 探 /api/me）；
   Splunk 版登录由 Splunk Web 承担 —— 能加载到这个 bundle就已经登录了。 */
export const Route = createFileRoute('/_app')({
  component: AppShell,
})
