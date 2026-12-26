// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { createFileRoute } from '@tanstack/react-router'

import { ChatPage } from '@/pages/ChatPage'

/* 首页 = 智能查询的对话面。Elastic 版把查询页、解读、会话列表都并进了这一面
   （记忆 chat-query-surface-merge）；本仓照做，老 QueryPage 已删。 */
export const Route = createFileRoute('/_app/')({
  component: ChatPage,
})
