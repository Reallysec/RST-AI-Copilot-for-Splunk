// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
require([
  'splunkjs/mvc/simplexml/ready!'
], function () {
  'use strict';

  var APP = 'rst_splunk_ai_copilot';
  var BASE = '/static/app/' + APP + '/copilot_ui';
  // Cache-bust token. build_spl.ps1 replaces __BUILD__ with the build stamp at
  // package time; Splunk serves static assets with max-age=1y, so without this
  // the browser keeps the old index.js (and its old lazy chunks) after a deploy.
  var V = '__BUILD__';
  // If packaging didn't substitute the token (running from a dev `docker cp`
  // instead of build_spl.ps1), V stays a fixed literal — so the browser would
  // keep serving a stale index.js after every re-deploy. Fall back to a
  // per-load timestamp so an un-stamped build never caches. The comparison
  // string is split so build_spl's blanket __BUILD__ replace can't rewrite it.
  if (V === '__' + 'BUILD__') { V = 'dev-' + Date.now(); }
  window.__RST_BUILD__ = V;
  // Asset URLs go through Splunk.util.make_url, which rewrites `/static/app/…`
  // to `/<locale>/static/@<splunk build>:<app build>/app/…` — Splunk's own
  // cache-busting. The `?v=` query used before was fatal for an ES-module
  // bundle: the entry was fetched as `index.js?v=…`, but every lazy chunk
  // imports `./index.js` (no query), and the browser treats the two URLs as two
  // modules. React got instantiated twice and any hook running inside a lazy
  // chunk hit React error #321. Relative chunk imports resolve against the
  // `@build` URL now, so there is exactly one instance of everything.
  //
  // Which stamp: make_url gives `@<splunk build>:<app build>` where the app
  // build is the one Splunk Web read at startup (`:0` on a dev box), so it only
  // changes on `/_bump` — which a Free-licensed instance refuses. This script
  // itself was loaded by the dashboard's RequireJS under `@<splunk build>-<app
  // build>` with the *live* app build (`local/app.conf [install] build`, see
  // frontend/scripts/bump_static.mjs). Reuse that prefix so bumping the app
  // build is enough to invalidate the bundle too.
  function stampFromLoader() {
    try {
      var ents = performance.getEntriesByType('resource');
      for (var i = 0; i < ents.length; i++) {
        var m = /^(.*\/static\/@[^/]+)\/app\/rst_splunk_ai_copilot\/copilot_loader\.js/.exec(ents[i].name);
        if (m) return m[1];
      }
    } catch (e) { /* ignore */ }
    return null;
  }
  var stamp = stampFromLoader();
  var mk = stamp
    ? function (p) { return stamp + p.replace(/^\/static/, ''); }
    : (window.Splunk && window.Splunk.util && window.Splunk.util.make_url)
      ? function (p) { return window.Splunk.util.make_url(p); }
      : function (p) { return p + '?v=' + V; };
  try { console.log('[RST Copilot] build', V); } catch (e) {}

  if (window.__rstCopilotMounted) return;
  window.__rstCopilotMounted = true;

  // The SPA owns the viewport, exactly like the Elastic sibling: the root is
  // fixed over the whole window and the Splunk global bar / app nav panel are
  // hidden underneath.
  if (!document.querySelector('style[data-rst-copilot="host"]')) {
    var hostStyle = document.createElement('style');
    hostStyle.setAttribute('data-rst-copilot', 'host');
    hostStyle.textContent = [
      'html, body { margin: 0 !important; padding: 0 !important; overflow: hidden !important; }',
      '#rst-copilot-root { position: fixed !important; inset: 0 !important; overflow: auto !important; display: block !important; }',
      // The Splunk chrome sits behind the root; hiding it also stops its
      // scripts from stealing keyboard shortcuts (⌘K is ours).
      '[data-rst-copilot-hidden] { display: none !important; }',
    ].join('\n');
    document.head.appendChild(hostStyle);
  }

  // Splunk Web's own stylesheets are unlayered, and unlayered CSS beats every
  // @layer rule regardless of specificity — Tailwind's preflight and utilities
  // (all layered) would lose to Splunk's `h1 {…}` / `button {…}` / `.hidden`.
  // Re-attach each Splunk sheet through `@import … layer(splunk)`; index.css
  // declares `@layer splunk` first, so it sits below theme/base/utilities.
  // Sheets Splunk adds later (lazy chunks) are caught by the observer below.
  function layerSplunkCss() {
    var els = document.querySelectorAll('link[rel="stylesheet"]:not([data-rst-copilot]), style:not([data-rst-copilot])');
    for (var i = 0; i < els.length; i++) {
      var el = els[i];
      if (el.hasAttribute('data-rst-layered')) continue;
      el.setAttribute('data-rst-layered', '');
      var st = document.createElement('style');
      st.setAttribute('data-rst-copilot', 'layered');
      if (el.tagName === 'LINK') {
        if (!el.href) continue;
        st.textContent = '@import url("' + el.href + '") layer(splunk);';
      } else {
        // @import / @charset are not allowed inside a block — leave such sheets alone.
        if (/@import|@charset/.test(el.textContent)) continue;
        st.textContent = '@layer splunk {' + el.textContent + '}';
      }
      el.parentNode.insertBefore(st, el);
      el.disabled = true;
      if (el.sheet) { try { el.sheet.disabled = true; } catch (e) {} }
    }
  }
  layerSplunkCss();

  // Hide every top-level node that is not an ancestor of our root. This pass
  // runs ONCE, at load: anything appended to <body> afterwards is a UI portal
  // (Base UI / Radix dialogs, menus, the index combobox listbox), not Splunk
  // chrome. Re-running it from the observer used to hide those portals the
  // moment they mounted — the attribute they carry lands after the append, so
  // an attribute allow-list is not enough; a dialog that "opened" into
  // display:none reads as a dead button.
  var chromeHidden = false;
  function hideChrome() {
    var root = document.getElementById('rst-copilot-root');
    if (!root || chromeHidden) return;
    chromeHidden = true;
    var kids = document.body.children;
    for (var i = 0; i < kids.length; i++) {
      var k = kids[i];
      if (k.tagName === 'SCRIPT' || k.tagName === 'STYLE' || k.tagName === 'LINK') continue;
      if (k.contains(root) || k.hasAttribute('data-rst-copilot-hidden')) continue;
      k.setAttribute('data-rst-copilot-hidden', '');
    }
    hideSplunkPanels();
  }
  // Splunk 10's app nav panel is rendered *inside* the wrapper that also
  // holds the dashboard body, so it survives the top-level pass — and it is
  // rendered asynchronously, so this part keeps running from the observer.
  // Climb from the panel to the highest ancestor that does not contain our root.
  function hideSplunkPanels() {
    var root = document.getElementById('rst-copilot-root');
    if (!root) return;
    var panels = document.querySelectorAll('[data-test="nav-panel"], [data-test="splunk-bar"], [data-test="app-bar"]');
    for (var j = 0; j < panels.length; j++) {
      var n = panels[j], top = n;
      while (n.parentElement && n.parentElement !== document.body && !n.parentElement.contains(root)) { n = n.parentElement; top = n; }
      if (!top.contains(root)) top.setAttribute('data-rst-copilot-hidden', '');
    }
  }
  hideChrome();
  // No z-index on the root on purpose: Base UI portals (dialogs, menus)
  // live at body level with z-50, and a z-indexed root would paint over them.
  try {
    // The dashboard panel that holds our root may itself render after this
    // script runs, so the one-off pass is retried from the observer until it
    // has run once.
    new MutationObserver(function () { hideChrome(); hideSplunkPanels(); layerSplunkCss(); })
      .observe(document.documentElement, { childList: true, subtree: true });
  } catch (e) { /* ignore */ }

  if (!document.querySelector('link[data-rst-copilot="css"]')) {
    var link = document.createElement('link');
    link.rel = 'stylesheet';
    link.type = 'text/css';
    link.href = mk(BASE + '/index.css');
    link.setAttribute('data-rst-copilot', 'css');
    document.head.appendChild(link);
  }

  if (!document.querySelector('script[data-rst-copilot="js"]')) {
    var script = document.createElement('script');
    script.type = 'module';
    script.src = mk(BASE + '/index.js');
    script.setAttribute('data-rst-copilot', 'js');
    document.head.appendChild(script);
  }

  // Mount watchdog: if React hasn't rendered into #rst-copilot-root within 3s,
  // the bundle failed to load/parse (hollow package, wrong MIME, module error)
  // — otherwise the user just sees a blank page with zero diagnostics. Show a
  // self-contained fallback (inline styles only, since the SPA CSS may also
  // have failed) that names the cause and offers a hard refresh.
  setTimeout(function () {
    var root = document.getElementById('rst-copilot-root');
    if (root && root.childElementCount > 0) return; // mounted OK
    if (document.querySelector('[data-rst-copilot="fallback"]')) return;
    var box = document.createElement('div');
    box.setAttribute('data-rst-copilot', 'fallback');
    box.style.cssText = 'max-width:520px;margin:48px auto;padding:20px 24px;border:1px solid #e2e8f0;border-radius:12px;font-family:system-ui,-apple-system,sans-serif;color:#334155;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.08)';
    box.innerHTML =
      '<div style="font-size:15px;font-weight:600;margin-bottom:8px">界面未能加载 · Interface failed to load</div>' +
      '<div style="font-size:13px;line-height:1.6;color:#64748b">前端资源未能挂载（可能是浏览器缓存或包不完整）。请硬刷新：<b>Ctrl+Shift+R</b>（macOS：<b>⌘⇧R</b>）。<br>The SPA bundle did not mount. Hard-refresh with <b>Ctrl+Shift+R</b> (macOS <b>⌘⇧R</b>). If it persists, reinstall the app or check the browser console.</div>' +
      '<div style="font-size:11px;color:#94a3b8;margin-top:10px;font-family:monospace">build ' + V + '</div>';
    if (root) root.appendChild(box); else document.body.appendChild(box);
    try { console.error('[RST Copilot] SPA mount timeout — index.js did not render', V); } catch (e) {}
  }, 3000);
});
