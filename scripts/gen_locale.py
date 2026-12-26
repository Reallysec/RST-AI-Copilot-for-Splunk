# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Generate the Splunk app gettext catalog (messages.po + compiled messages.mo)
that translates the Chinese nav menu + dashboard chrome to English for the
en-US Splunk UI locale. Pure-Python .mo writer (no gettext/msgfmt needed).

The msgids MUST match the literal Chinese strings in default/data/ui/nav/
default.xml and the SimpleXML dashboards exactly. Run: python scripts/gen_locale.py
"""
import os
import struct

# zh (msgid, exact literal) -> en (msgstr)
T = {
    # nav/default.xml
    "查询": "Query",
    "工作流": "Workflows",
    "告警分诊": "Alert Triage",
    "自动分诊": "Auto-Triage",
    "告警调查": "Alert Investigation",
    "日志解读": "Log Explanation",
    "检测规则": "Detection Rules",
    "数据": "Data",
    "字段字典": "Field Dictionary",
    "知识库": "Knowledge Base",
    "运营": "Operations",
    "对话历史": "Conversations",
    "审计": "Audit",
    "用量看板": "Usage",
    "管理": "Administration",
    "模型管理": "Model Management",
    "许可证": "License",
    # dashboards (copilot_usage.xml)
    "Copilot 用量看板": "Copilot Usage",
    "RST AI Copilot 调用量、延迟、拒答率、引擎命中与能力分布（来源 sourcetype=copilot:audit）。":
        "RST AI Copilot call volume, latency, refusal rate, engine mix and capability distribution (source: sourcetype=copilot:audit).",
    "时间范围": "Time range",
    "调用总数": "Total calls",
    "平均延迟 (ms)": "Avg latency (ms)",
    "拒答率 (%)": "Refusal rate (%)",
    "调用量趋势（按引擎）": "Call volume trend (by engine)",
    "能力分布": "Capability distribution",
    "延迟分位（按能力）": "Latency percentiles (by capability)",
    "按用户调用量": "Per-user calls",
}

# The other direction: strings whose source is English because the Splunk
# default locale (en-US) must read right even where no catalog applies — the
# ES Incident Review event menu (default/workflow_actions.conf) is rendered in
# ES's app context. en (msgid) -> zh (msgstr), for the zh-CN Splunk UI.
T_ZH = {
    "Investigate with Copilot": "用 Copilot 调查",
}


def write_mo(path, catalog):
    # GNU .mo binary format. The empty msgid carries the charset metadata header
    # (required so gettext/Splunk decode the UTF-8 msgstrs).
    keys = [""] + sorted(catalog.keys())
    catalog = {"": "Content-Type: text/plain; charset=UTF-8\n", **catalog}
    n = len(keys)
    offsets = []
    ids = b""
    strs = b""
    for k in keys:
        kb = k.encode("utf-8")
        vb = catalog[k].encode("utf-8")
        offsets.append((len(ids), len(kb), len(strs), len(vb)))
        ids += kb + b"\x00"
        strs += vb + b"\x00"
    keystart = 7 * 4 + 16 * n
    valuestart = keystart + len(ids)
    koffsets = []
    voffsets = []
    for o1, l1, o2, l2 in offsets:
        koffsets += [l1, o1 + keystart]
        voffsets += [l2, o2 + valuestart]
    out = struct.pack("Iiiiiii", 0x950412de, 0, n, 7 * 4, 7 * 4 + n * 8, 0, 0)
    out += struct.pack("i" * len(koffsets), *koffsets)
    out += struct.pack("i" * len(voffsets), *voffsets)
    out += ids
    out += strs
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(out)


def write_po(path, catalog, lang="en_US"):
    lines = [
        'msgid ""', 'msgstr ""',
        '"Content-Type: text/plain; charset=UTF-8\\n"',
        f'"Language: {lang}\\n"', '',
    ]
    for k in sorted(catalog.keys()):
        esc_id = k.replace('"', '\\"')
        esc_str = catalog[k].replace('"', '\\"')
        lines.append(f'msgid "{esc_id}"')
        lines.append(f'msgstr "{esc_str}"')
        lines.append('')
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


if __name__ == "__main__":
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    base = os.path.join(root, "locale", "en-US", "LC_MESSAGES")
    write_po(os.path.join(base, "messages.po"), T)
    write_mo(os.path.join(base, "messages.mo"), T)
    print(f"wrote {len(T)} translations to {base}")
    zh = os.path.join(root, "locale", "zh_CN", "LC_MESSAGES")
    write_po(os.path.join(zh, "messages.po"), T_ZH, lang="zh_CN")
    write_mo(os.path.join(zh, "messages.mo"), T_ZH)
    print(f"wrote {len(T_ZH)} translations to {zh}")
