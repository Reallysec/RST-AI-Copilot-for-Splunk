// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useEffect, useRef } from 'react'
import { useLocation } from '@tanstack/react-router'

/*
 * 切页时视口顶端的一条 2px 进度条。懒加载的页面代码通常 100 多毫秒就到，
 * 内容区中间转圈像是页面坏了，顶上一条线读起来是「点的东西正在来」。
 *
 * 路由不给「开始跳转」事件，等 location 变了代码也已经到了，所以在捕获阶段听点击来起跑。
 * 这条线挂在 Suspense 外面，否则页面一到它就跟着卸载了。
 *
 * 动画直接写 DOM 样式，不走 React 状态：每帧重渲染整棵外壳不值得。
 */

/** 爬升的时间常数，越小越快接近上限。 */
const RISE_MS = 1100
/** 等页面时最多爬到这里（%）。 */
const CEILING = 90
/** 至少露面这么久再收尾，免得一闪而过。 */
const MIN_SHOWN_MS = 150
const COMPLETE_MS = 180
const FADE_OUT_MS = 200
/** 点了却没跳转（被拦下、出错）时，到点自己收掉。 */
const GIVE_UP_MS = 12_000

/** 这次点击会不会触发一次站内跳转。 */
function isInAppNavigation(e: MouseEvent) {
  // 带修饰键或非左键的点击是开新标签页之类，当前页不会跳。
  const plainLeft = e.button === 0 && !(e.altKey || e.ctrlKey || e.metaKey || e.shiftKey)
  if (!plainLeft || e.defaultPrevented) return false
  const a = e.target instanceof Element ? e.target.closest('a') : null
  if (!a || a.hasAttribute('download')) return false
  const tgt = a.getAttribute('target')
  if (tgt && tgt !== '_self') return false
  const raw = a.getAttribute('href')
  if (!raw || raw.startsWith('#')) return false
  let dest: URL
  try {
    dest = new URL(a.href, location.href)
  } catch {
    return false
  }
  if (dest.origin !== location.origin || dest.pathname.startsWith('/api/')) return false
  // 同一页不会加载任何东西。
  return dest.pathname !== location.pathname || dest.search !== location.search
}

export function TopProgressBar() {
  // 用 searchStr 而不是 search：后者是解析好的对象，拼成字符串全是 [object Object]。
  const { pathname, searchStr } = useLocation()
  const routeKey = pathname + searchStr

  const bar = useRef<HTMLDivElement>(null)
  const run = useRef({ active: false, t0: 0, frame: 0, timers: [] as number[] })
  const lastKey = useRef(routeKey)
  const settleRef = useRef<() => void>(() => {})

  useEffect(() => {
    const r = run.current
    const paint = (css: Partial<CSSStyleDeclaration>) => {
      if (bar.current) Object.assign(bar.current.style, css)
    }
    const after = (ms: number, fn: () => void) => {
      r.timers.push(window.setTimeout(fn, ms))
    }
    const stopAll = () => {
      cancelAnimationFrame(r.frame)
      r.timers.forEach(clearTimeout)
      r.timers = []
    }

    const climb = () => {
      const pct = CEILING * (1 - Math.exp(-(performance.now() - r.t0) / RISE_MS))
      paint({ width: `${pct}%` })
      r.frame = requestAnimationFrame(climb)
    }

    const complete = () => {
      cancelAnimationFrame(r.frame)
      paint({ transition: `width ${COMPLETE_MS}ms cubic-bezier(0.22, 1, 0.36, 1)`, width: '100%' })
      after(COMPLETE_MS, () => {
        paint({ transition: `opacity ${FADE_OUT_MS}ms ease-out`, opacity: '0' })
        after(FADE_OUT_MS, () => paint({ display: 'none', width: '0%', opacity: '1', transition: 'none' }))
      })
    }

    const settle = () => {
      if (!r.active) return
      r.active = false
      r.timers.forEach(clearTimeout)
      r.timers = []
      after(Math.max(0, MIN_SHOWN_MS - (performance.now() - r.t0)), complete)
    }

    const begin = () => {
      if (r.active) return
      stopAll()
      r.active = true
      r.t0 = performance.now()
      paint({ display: 'block', transition: 'none', width: '0%', opacity: '1' })
      r.frame = requestAnimationFrame(climb)
      after(GIVE_UP_MS, settle)
    }

    settleRef.current = settle
    const onClick = (e: MouseEvent) => {
      if (isInAppNavigation(e)) begin()
    }
    document.addEventListener('click', onClick, true)
    return () => {
      document.removeEventListener('click', onClick, true)
      stopAll()
      r.active = false
    }
  }, [])

  useEffect(() => {
    if (lastKey.current === routeKey) return
    lastKey.current = routeKey
    settleRef.current()
  }, [routeKey])

  return (
    <div aria-hidden="true" className="pointer-events-none fixed top-0 right-0 left-0 z-[100] h-0.5">
      <div ref={bar} className="hidden h-full w-0 bg-primary will-change-[width,opacity]" />
    </div>
  )
}
