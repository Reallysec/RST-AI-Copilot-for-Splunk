// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { createHashHistory, createRouter } from '@tanstack/react-router'

import { routeTree } from './routeTree.gen'

/*
 * 路由器。SPA 挂在 Splunk SimpleXML view 里，URL 路径由 Splunk Web 决定
 * （/<locale>/app/rst_splunk_ai_copilot/<view>），我们只拥有 `#` 后面那段 ——
 * 所以是 hash history，等价于原来 react-router 的 HashRouter。
 *
 * `defaultPreload: 'intent'`：鼠标停在链接上就开始拉那条路由的 chunk。
 */
export const router = createRouter({
  routeTree,
  history: createHashHistory(),
  defaultPreload: 'intent',
  /* 顶部进度条已经在报等待了，路由自己再渲染一个 pending 组件是第二个加载指示。 */
  defaultPendingComponent: () => null,
  scrollRestoration: true,
})

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
