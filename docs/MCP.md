# MCP 接入（1.9.0 起）

RST AI Copilot for Splunk 可以作为 MCP server 被外部 agent 调用：Claude Desktop、Cursor、Claude Code、
客户自研的 agent 直接拿到这套 SIEM 的只读工具和 AI 能力，不用再经过界面。

## 开关与地址

- 系统设置 → MCP 接入 → 「启用 MCP server」。开关即刻生效：启用拉起常驻进程
  （`bin/copilot_mcp_server.py`，Splunk scripted input，`interval=60`，随 splunkd 启停，退出后一分钟内重新启动），
  停用结束它。也可写 `local/copilot.conf`：

  ```
  [mcp]
  enabled = 1
  bind = 127.0.0.1     # 只允许 127.0.0.1 / 0.0.0.0 / ::1
  port = 18100
  ```

- 协议 MCP **Streamable HTTP**，无状态，JSON 响应；地址 `http://<bind>:<port>/mcp`，
  探活 `GET /health`（不鉴权）。
- 默认只监听回环。要给别的机器用，前置 TLS 反代（nginx / Caddy）并在反代上做访问控制；
  server 本身不做 TLS。

> **⚠ 非回环绑定 = 明文 HTTP。** `bind = 0.0.0.0` 时 server 直接在网卡上收发明文：
> `Authorization: Bearer rsk_…` 令牌和工具结果（搜索行、调查报告）都可被同网段嗅探，
> 拿到令牌即可冒用。**不要把 0.0.0.0 直接暴露给其他机器。** 推荐做法：保持
> `bind = 127.0.0.1`，在同一台主机上用 nginx / Caddy 终结 TLS 再反代到
> `http://127.0.0.1:18100`；确实要绑 0.0.0.0（例如反代在另一台机器）时，用防火墙只放行反代
> 的来源地址。server 启动时检测到非回环绑定，会在 `splunkd.log` 打一条 `copilot_mcp` WARNING。
>
> **Non-loopback binding is plaintext HTTP.** With `bind = 0.0.0.0` bearer tokens and tool
> results cross the network unencrypted. Keep `bind = 127.0.0.1` and terminate TLS in a reverse
> proxy (nginx / Caddy) on the same host; if you must bind 0.0.0.0, firewall the port so only the
> proxy can reach it. The server logs a `copilot_mcp` WARNING at startup when bound non-loopback.

## 鉴权与角色

- 每个请求带 `Authorization: Bearer rsk_…`。令牌在设置页签发，**明文只显示一次**，
  KV（`copilot_state`，`kind=mcp_tokens`）只存 sha256。吊销即刻生效。
- 令牌绑定角色档，签发者不能签出高于自己的档：

  | 档 | 能调的工具 |
  |---|---|
  | viewer（`copilot_use`） | `list_indexes` `list_sourcetypes` `get_fields` `run_spl` `search_kb` `lookup_asset` `threat_intel` `generate_spl` `explain_event` |
  | analyst（`copilot_write`） | 以上 + `investigate_alert` `triage_alerts` |
  | admin（`copilot_admin`） | 以上（预留） |

- 无令牌 / 令牌错 / 已吊销 → HTTP 401。档位不够 → 工具返回
  `{"error":"forbidden","detail":…}`（MCP 没有按工具的 403）。
- 限流：复用 `[limits] rate_per_min / burst`，按令牌计。

## 工具

| 工具 | 说明 |
|---|---|
| `list_indexes()` | 索引 + 事件数，只列白名单内的 |
| `list_sourcetypes(index)` | 某索引的 sourcetype |
| `get_fields(index, sourcetype)` | 近 24h 真实字段名 + 脱敏样例 |
| `run_spl(spl)` | 只读 SPL，最多 20 行，行已脱敏；`delete / collect / outputlookup / sendemail / script / rest …` 直接拒 |
| `search_kb(query, k)` | 处置手册 / 知识库检索（含同步进来的 Splunk 对象） |
| `lookup_asset(entity, kind)` | 资产 / 身份上下文 |
| `threat_intel(indicator, kind)` | 威胁情报（只有配了 `[threat_intel]` 才出网） |
| `generate_spl(question, index, sourcetype)` | 自然语言 → 只读 SPL；不读实时元数据，索引 / 字段名请先用 `list_indexes`、`get_fields` 核对 |
| `explain_event(event, sourcetype)` | 单条日志解读 |
| `investigate_alert(alert, context, sourcetype)` | 告警调查（时间线 / MITRE / 影响 / FP 判定） |
| `triage_alerts(alerts[], max_clusters)` | 批量分诊聚类打分 |

资源：`copilot://kb/{doc_id}`（整篇知识条目）、`copilot://reports/latest`（最近一份运营报告 markdown）。
提示：`investigate(alert)`（先用只读工具取证再调 `investigate_alert` 的剧本）。

## 安全边界

- **只读**。所有 Splunk 侧调用走 `bin/tools.py` 那一套闸：只读命令过滤、
  `[limits] agentic_index_whitelist`、`[masking] mode` 脱敏。索引类工具（`run_spl`、
  `list_indexes`、`list_sourcetypes`、`get_fields`）以设置页 MCP 卡里配置的**低权限搜索账号**
  的认证令牌执行（storage/passwords 键 `mcp_search_token`），索引权限由 splunkd 强制；
  **没配就拒，绝不回退 system 会话**。KB / 资产工具以 `splunk-system-user` 读本应用自己的集合。
- **LLM 工具不搜索 Splunk**（`generate_spl`、`explain_event`、`investigate_alert`、`triage_alerts`）：
  不给模型任何 Splunk 工具，也不采集索引 / 字段样例，模型只看到调用方传入的内容。要取证，
  由 agent 自己先调 `run_spl` / `get_fields`（走上面的低权限账号），再把结果放进 `context`。
- LLM 工具过同一道许可闸（未激活 → `license_required`）和限流；每次调用写审计
  `index=_internal sourcetype=copilot:audit via=mcp`，`user` 记为 `mcp:<签发者>:<令牌名>`。
- server 不出网（LLM 调用除外，与界面一致）。
- 令牌 = 能读白名单索引的钥匙，按密钥管：一 agent 一令牌，用完吊销。

## 接入示例

Claude Desktop / Cursor（`mcpServers`）：

```json
{
  "mcpServers": {
    "splunk-ai-copilot": {
      "url": "http://127.0.0.1:18100/mcp",
      "headers": { "Authorization": "Bearer <TOKEN>" }
    }
  }
}
```

Claude Code：

```
claude mcp add --transport http splunk-ai-copilot http://127.0.0.1:18100/mcp \
  --header "Authorization: Bearer <TOKEN>"
```

Python（`mcp` SDK）：

```python
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

async with httpx.AsyncClient(headers={"Authorization": "Bearer <TOKEN>"}, timeout=300) as hc:
    async with streamable_http_client("http://127.0.0.1:18100/mcp", http_client=hc) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()
            print(await s.call_tool("run_spl", {"spl": "index=rst_demo | stats count by sourcetype"}))
```

## 排障

| 现象 | 看哪里 |
|---|---|
| 开关打开但「未响应」 | `index=_internal sourcetype=copilot:mcp` / `splunkd.log` 里 `copilot_mcp_server`；常见：端口被占、`splunk-system-user` 不存在（Free 许可）→ 用 `[mcp] splunk_token=<session key>` 兜底 |
| 全部 401 | 令牌已吊销 / 少 `Bearer ` 前缀 |
| 工具返回 `forbidden` | 令牌档位不够，换 analyst 令牌 |
| `license_required` | 产品未激活或许可已过期 |
| `refused: index … not in the allowed set` | `[limits] agentic_index_whitelist` 没包含该索引 |

