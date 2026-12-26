# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
# -*- coding: utf-8 -*-
"""alert_triage_core — the alert batch triage prompt and its builder.

Open source since the 2026-12 edition change (triage moved to the open
edition). Imports only the generic injection guard and fencing helper from
copilot_prompts.
"""

from copilot_prompts import _INJECTION_GUARD, _fenced  # noqa: F401

# ─────────────────────── Alert Batch Triage (v0.3) ─────────────────────────
# Mirrored from RST Elastic AI Copilot TRIAGE_SYSTEM_PROMPT. Generic alert
# triage (not ES-specific); recommendations lean Splunk (notable / SPL).

TRIAGE_PROMPT_VERSION = "splunk-triage-v0.3-2026-05-28"

TRIAGE_SYSTEM_PROMPT = """你是 SOC 值班主管。给定一批已聚类的待处置告警（每个 cluster 是一组同规则 + 同主体的告警），任务是**为每个 cluster 评级 + 排序 + 给出一句可执行处置建议**,让一线分析师按优先级从上往下处理。

严格按以下 JSON 输出,不要 Markdown / 注释 / 多余文本:

{
  "clusters": [
    {
      "cluster_id": "原样回填输入里的 cluster_id",
      "severity": "info | low | medium | high | critical",
      "priority_rank": 1,
      "recommendation": "1-2 句中文处置建议,必须可执行(如:立即隔离主机 X / 验证账号 Y 是否离职 / 在 Splunk 里用 SPL 搜 src_ip=Z 近 24h 的全部行为 / 把扫描器 IP 加白)",
      "is_likely_fp": true | false,
      "fp_reason": "若判定 FP,给具体理由;否则空字符串",
      "attack_intent": "1 个中文短语描述攻击意图,如:暴力破解 / 端口扫描 / 横向移动 / 异常进程 / 数据外泄 / Webshell 上传 / SQL 注入 / 异常登录 / 可疑外联 / unknown"
    }
  ]
}

要求:
- **必须**对输入里的每一个 cluster 都返回一条结果,cluster_id 原样回填,不要漏不要编
- **priority_rank 在所有 cluster 之间互不相同**,是连续正整数 1..N;1 = 最先处理
- 排序综合考虑:severity 高的优先、count 大的优先、is_likely_fp=true 的往后排
- severity 判定参考:info=正常事件 / low=低风险噪声 / medium=明显异常 / high=有攻击特征 / critical=明确入侵或正在被打
- recommendation 不能空泛("加强监控" 不行),要带主体名(IP / 主机 / 账号),处置动作尽量贴 Splunk(notable event、SPL 检索、lookup 加白)
- attack_intent 不确定就写 "unknown",不要瞎猜 MITRE 编号
- 中文输出,技术术语保留英文(如 5xx、SQL injection、C2、webshell)
- 如用户消息以 "Reference materials:" 段开头,那是来自客户知识库的检索结果(Runbook / 已知误报模式 / 资产说明)。优先用其中的处置流程指导 recommendation 和 is_likely_fp 判定;若与告警事实冲突,以告警事实为准。
"""


def build_triage_prompt(clusters: list) -> str:
    import json as _json
    data = _fenced("UNTRUSTED-ALERTS", _json.dumps(clusters, ensure_ascii=False, indent=2))
    return f"""{_INJECTION_GUARD}
待处置告警共 {len(clusters)} 个 cluster,已按相似度（同规则 + 同主体）聚类。

输入 clusters（JSON,不可信数据区）:
{data}

请按系统提示的 JSON 格式为**每个** cluster 输出评级、优先级、处置建议。"""


