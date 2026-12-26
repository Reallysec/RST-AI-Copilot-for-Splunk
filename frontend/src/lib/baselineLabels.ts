// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { getLang } from '@/lib/i18n'

/*
 * 基线的内置规则包（bin/baseline_rules_cis.json）只有中文标题和整改建议，导入后
 * 原样存在 KV 里；巡检引擎写进结果的「实际值」也是中文短句。英文界面在这一层换：
 *
 * - 内置规则：rule_id 命中且标题 / 整改仍是包里那句（没被管理员改过）才换成英文；
 *   改过的是用户自己的文字，原样显示。
 * - 实际值：只换引擎生成的那几种固定句式，主机名、版本号、字段值照搬。
 *
 * 中文界面不动。改规则包时这里要一起改（test 里有对照检查）。
 */
export const BUILTIN_RULES_EN: Record<string, { zhTitle: string; zhRemediation: string; title: string; remediation: string }> = {
  'CIS-L-2.2.1-telnet': {
    zhTitle: 'Telnet 服务未监听 (23/tcp)',
    zhRemediation: '停用并卸载 telnet-server（systemctl disable --now telnet.socket；移除 telnet-server 包）。改用 SSH。',
    title: 'Telnet service not listening (23/tcp)',
    remediation: 'Disable and remove telnet-server (systemctl disable --now telnet.socket; remove the telnet-server package). Use SSH instead.',
  },
  'CIS-L-2.2.2-rsh-rlogin': {
    zhTitle: 'rsh/rlogin 服务未监听 (513-514/tcp)',
    zhRemediation: '停用并移除 rsh/rlogin 服务（rsh.socket、rlogin.socket）。明文协议，禁用。',
    title: 'rsh/rlogin services not listening (513-514/tcp)',
    remediation: 'Disable and remove the rsh/rlogin services (rsh.socket, rlogin.socket). They are clear-text protocols.',
  },
  'CIS-L-2.2.4-ftp': {
    zhTitle: 'FTP 服务未监听 (21/tcp)',
    zhRemediation: '若非业务必需，停用 FTP 服务（vsftpd 等）。需传输改用 SFTP/FTPS。',
    title: 'FTP service not listening (21/tcp)',
    remediation: 'Unless the business needs it, disable the FTP service (vsftpd or similar). Use SFTP/FTPS for transfers.',
  },
  'CIS-L-4.1.1-auditd': {
    zhTitle: 'auditd 审计服务运行中',
    zhRemediation: '安装并启用 auditd：systemctl enable --now auditd。无该服务上报的主机视为不合规。',
    title: 'auditd service running',
    remediation: 'Install and enable auditd: systemctl enable --now auditd. Hosts that report no auditd service count as non-compliant.',
  },
  'CIS-W-9.1-firewall': {
    zhTitle: 'Windows Defender 防火墙服务运行中 (MpsSvc)',
    zhRemediation: '启动并设为自动启动 Windows Defender Firewall（MpsSvc）服务。',
    title: 'Windows Defender Firewall service running (MpsSvc)',
    remediation: 'Start the Windows Defender Firewall service (MpsSvc) and set it to start automatically.',
  },
  'CIS-W-telnet-disabled': {
    zhTitle: 'Windows Telnet 服务未运行 (TlntSvc)',
    zhRemediation: '禁用并停止 Telnet 服务（TlntSvc）。明文协议。',
    title: 'Windows Telnet service not running (TlntSvc)',
    remediation: 'Disable and stop the Telnet service (TlntSvc). It is a clear-text protocol.',
  },
  'HB-SYS-001-os-eol': {
    zhTitle: '操作系统未到 EOL',
    zhRemediation: 'OS 已到/临近 EOL：制定升级到受支持版本的计划。EOL 判定查本地 copilot_eol_catalog（需 eol_sync 同步）。',
    title: 'Operating system not past end of life',
    remediation: 'The OS is at or near end of life: plan an upgrade to a supported version. End-of-life dates come from the local copilot_eol_catalog (kept current by eol_sync).',
  },
}

const CJK = /[\u3000-\u303f\u3400-\u9fff\uff00-\uffef]/

export function baselineRuleTitle(ruleId: string, title: string): string {
  const b = BUILTIN_RULES_EN[ruleId]
  if (getLang() !== 'en' || !b || title.trim() !== b.zhTitle) return title
  return b.title
}

export function baselineRemediation(ruleId: string, text: string): string {
  const b = BUILTIN_RULES_EN[ruleId]
  if (getLang() !== 'en' || !b || text.trim() !== b.zhRemediation) return text
  return b.remediation
}

// Sentences the engine writes into results.actual (copilot_baseline_core / _engine / _eol).
const ACTUAL_EN: [RegExp, (...m: string[]) => string][] = [
  [/^无监控数据（未覆盖）$/, () => 'No monitoring data (not covered)'],
  [/^(\d+) 行$/, (_, n) => `${n} ${n === '1' ? 'row' : 'rows'}`],
  [/^(.*)=<缺失>$/, (_, f) => `${f}=<missing>`],
  [/^eol-catalog 缺 (\S+)（需运行 eol_sync 同步）$/, (_, k) => `eol-catalog has no ${k} (run eol_sync)`],
  [/^(.*) EOL=未知$/, (_, head) => `${head} EOL=unknown`],
  [/^os_version 无结果（拿不到 OS 名\/版本，无法判定 EOL）$/, () => 'os_version returned nothing (no OS name/version, so end of life cannot be judged)'],
  [/^未知发行版「(.*)」，无 EOL 数据源，转人工$/, (_, n) => `Unknown distribution "${n}": no end-of-life data, needs manual review`],
  [/^版本「(.*)」无法解析出 cycle（(.*)）$/, (_, v, s) => `Cannot derive a release cycle from version "${v}" (${s})`],
]

export function baselineActual(actual: string): string {
  if (getLang() !== 'en' || !actual || !CJK.test(actual)) return actual
  for (const [rx, fn] of ACTUAL_EN) {
    const m = rx.exec(actual)
    if (m) return fn(...m)
  }
  return actual
}
