// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Bundle } from '@/lib/i18n'

/*
 * 企业版功能的升级弹窗与版本对比（与 RST Elastic AI Copilot 同一套文案结构）。
 *
 * 不标价 —— 价格随地区、渠道变，界面上写死一个数迟早和官网对不上。这里只说清
 * 「这是哪一档的功能、能做什么、怎么解锁」。
 *
 * 功能名、一句话说明按 feature id 取（fName_<id> / fDesc_<id>）。企业版功能两样都有，
 * id 与 bin/copilot_gate.py 的 FEATURE_NAMES 一一对应；开源版功能只有 fName_，
 * 给版本对比和许可页的功能徽标用（旧许可里还列着这些 id）。
 */

export type UpgradeKey =
  | 'needEnt'
  | 'needGeneric'
  | 'noteImport'
  | 'noteImportDesc'
  | 'noteTrial'
  | 'noteTrialDesc'
  | 'cancel'
  | 'importLicense'
  | 'compare'
  | 'contactSales'
  | 'blockedFeature'
  | 'blockedGeneric'
  | 'blockedNote'
  | 'viewLicense'
  | 'importNew'
  | 'fName_agentic_investigation'
  | 'fDesc_agentic_investigation'
  | 'fName_incident_report'
  | 'fDesc_incident_report'
  | 'fName_scheduled_reports'
  | 'fDesc_scheduled_reports'
  | 'fName_alert_triage'
  | 'fName_alert_investigation'
  | 'fName_detection_rule_copilot'
  | 'fName_platform_ops_copilot'
  | 'fName_alert_noise_reduction'
  | 'fName_reports'
  | 'fName_es_incident_writeback'
  | 'fDesc_es_incident_writeback'
  | 'fName_ticketing'
  | 'fDesc_ticketing'
  | 'fName_mcp_server'
  | 'fDesc_mcp_server'
  | 'fName_audit_forwarding'
  | 'fDesc_audit_forwarding'
  | 'fName_llm_failover'
  | 'fDesc_llm_failover'
  | 'fName_offline_issuance'
  | 'fDesc_offline_issuance'
  // Legacy id still in issued licenses (free since 1.9.1); named only for the license page chips.
  | 'fName_solutions_library'

export const upgradeCopy: Bundle<UpgradeKey> = {
  zh: {
    needEnt: '{feature}需要企业版',
    needGeneric: '这项功能不在当前版本里',
    noteImport: '导入许可即解锁',
    noteImportDesc: '在当前安装上原地生效，不用重装，数据保留。',
    noteTrial: '到官网申请试用',
    noteTrialDesc: '14 天企业版全功能，一个搜索头。',
    cancel: '取消',
    importLicense: '导入许可',
    compare: '查看版本对比',
    contactSales: '联系销售',
    blockedFeature: '{feature}已停用',
    blockedGeneric: '企业版功能已停用',
    blockedNote: '开源版功能不受影响，照常使用。',
    viewLicense: '查看许可状态',
    importNew: '导入新许可',
    fName_agentic_investigation: '自主调查',
    fDesc_agentic_investigation: '模型自己多轮跑 SPL 取证，查到哪里追到哪里，给出时间线、ATT&CK 映射和处置建议。',
    fName_incident_report: '事件报告',
    fDesc_incident_report: '把调查结论整理成可交付的事件报告，导出 Markdown、复制或发到飞书。',
    fName_scheduled_reports: '定时报表',
    fDesc_scheduled_reports: '日报、周报、月报按周期自动生成，并按计划投递到邮件和群聊。',
    fName_alert_triage: '批量分诊',
    fName_alert_investigation: '告警调查',
    fName_detection_rule_copilot: '检测规则',
    fName_platform_ops_copilot: '平台运维助手',
    fName_alert_noise_reduction: '告警降噪',
    fName_reports: '运营报表',
    fName_es_incident_writeback: 'ES 回写',
    fDesc_es_incident_writeback: '把分诊和调查结论写回 Splunk ES Incident Review 的状态、归属与备注。',
    fName_ticketing: '工单协作',
    fDesc_ticketing: '从告警一键建工单，状态与处置记录双向同步。',
    fName_mcp_server: 'MCP 服务',
    fDesc_mcp_server: '把 Copilot 的只读查询能力以 MCP 协议开放给外部 AI 客户端。',
    fName_audit_forwarding: '审计转发',
    fDesc_audit_forwarding: '把查询、模型调用等审计事件实时转发到外部 SIEM（syslog / webhook）。',
    fName_llm_failover: '多模型故障切换',
    fDesc_llm_failover: '主模型服务出错或超时时自动切到备用模型，按顺序逐个尝试。',
    fName_offline_issuance: '离线激活',
    fName_solutions_library: '解法库',
    fDesc_offline_issuance: '完全不出网的环境里用离线许可激活。',
  },
  en: {
    needEnt: '{feature} requires Enterprise',
    needGeneric: 'This feature is not in your edition',
    noteImport: 'Unlock by importing a license',
    noteImportDesc: 'Takes effect on this install. No reinstall; your data stays.',
    noteTrial: 'Apply for a trial on reallysec.com',
    noteTrialDesc: '14 days of every Enterprise feature on one search head.',
    cancel: 'Cancel',
    importLicense: 'Import license',
    compare: 'Compare editions',
    contactSales: 'Contact sales',
    blockedFeature: '{feature}: not available',
    blockedGeneric: 'Enterprise features are not available',
    blockedNote: 'Open source features keep working as usual.',
    viewLicense: 'View license status',
    importNew: 'Import a new license',
    fName_agentic_investigation: 'Autonomous investigation',
    fDesc_agentic_investigation: 'The model runs SPL over several rounds to gather its own evidence, then gives a timeline, ATT&CK mapping and next steps.',
    fName_incident_report: 'Incident reports',
    fDesc_incident_report: 'Turn an investigation into a shareable incident report: export it as Markdown, copy it, or post it to Feishu.',
    fName_scheduled_reports: 'Scheduled reports',
    fDesc_scheduled_reports: 'Daily, weekly and monthly reports generated on schedule and delivered to email and chat.',
    fName_alert_triage: 'Batch triage',
    fName_alert_investigation: 'Alert investigation',
    fName_detection_rule_copilot: 'Detection rules',
    fName_platform_ops_copilot: 'Platform-ops copilot',
    fName_alert_noise_reduction: 'Alert noise reduction',
    fName_reports: 'Operations reports',
    fName_es_incident_writeback: 'ES write-back',
    fDesc_es_incident_writeback: 'Write triage and investigation verdicts back to status, owner and comments in Splunk ES Incident Review.',
    fName_ticketing: 'Ticketing',
    fDesc_ticketing: 'Open a ticket from an alert in one click, with status and actions synced both ways.',
    fName_mcp_server: 'MCP server',
    fDesc_mcp_server: "Expose the copilot's read-only query tools to external AI clients over MCP.",
    fName_audit_forwarding: 'Audit forwarding',
    fDesc_audit_forwarding: 'Stream query and model-call audit events to an external SIEM (syslog / webhook).',
    fName_llm_failover: 'Model failover',
    fDesc_llm_failover: 'When the primary model service errors or times out, fall back to the next one in order.',
    fName_offline_issuance: 'Offline activation',
    fName_solutions_library: 'Solutions library',
    fDesc_offline_issuance: 'Activate with an offline license on hosts with no internet access.',
  },
}
