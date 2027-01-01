<p align="center">
  <img src=".github/assets/product-mark.svg" width="96" height="96" alt="RST AI Copilot for Splunk">
</p>

<h1 align="center">RST AI Copilot for Splunk®</h1>

<p align="center">
  <b>用大白话查你的 Splunk 数据。</b><br>
  一个原生 Splunk 应用，直接在你现有的索引上做安全运营：<br>
  自然语言检索、告警研判与调查、可部署的检测规则。全程只读、支持离网、每次模型调用都留审计。
</p>

<p align="center">
  <a href="https://github.com/reallysec/RST-AI-Copilot-for-Splunk/releases"><img src="https://img.shields.io/github/v/release/reallysec/RST-AI-Copilot-for-Splunk?label=release&color=65A637" alt="最新版本"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-1BA9F5" alt="License: AGPL-3.0"></a>
  <img src="https://img.shields.io/badge/Splunk%20Enterprise-10.0%E2%80%9310.6-000000" alt="Splunk Enterprise 10.0-10.6">
  <img src="https://img.shields.io/badge/package-.spl-000000" alt="Splunk 应用包">
  <a href="https://reallysec.com/docs/splunk-ai-copilot"><img src="https://img.shields.io/badge/docs-reallysec.com-343741" alt="文档"></a>
</p>

<p align="center">
  <a href="README.md">English</a> · <b>简体中文</b> · <a href="https://reallysec.com/docs/splunk-ai-copilot">文档</a> · <a href="https://github.com/reallysec/RST-AI-Copilot-for-Splunk/releases">下载</a> · <a href="https://github.com/reallysec/RST-AI-Copilot-for-Splunk/issues">反馈问题</a>
</p>

<p align="center">
  <img src=".github/assets/chat-result.zh.png" alt="问一句，拿到生成的 SPL 和结果表" width="92%">
</p>

## 为什么是 RST AI Copilot for Splunk

- **跑在你现有的 Splunk 里。** 一个原生应用（`.spl`）装在搜索头上 —— 没有旁路网关、没有新存储、没有额外的搜索引擎。它读你现有的索引，只写自己的 KV store 集合和一个 `copilot:audit` sourcetype。
- **设计上只读。** 每条生成的检索在执行前都被校验为只读，索引白名单再框住模型能查的范围。
- **数据不出内网。** 脱敏在数据到达模型之前就完成。可对接火山方舟、任意 OpenAI 兼容端点，或自建 vLLM / Ollama 做完全离网运行。
- **每一步都可追溯。** 每次模型调用都是一条仅含元数据的审计事件，原生落在 `index=_internal sourcetype=copilot:audit` —— 从不记录提示词正文。

## 快速开始

需要搜索头上的 Splunk Enterprise 10.0–10.6（10.2+ 且 Python 3.13 才能用 agentic 引擎，低于此版本自动回退），安装所需的 `admin_all_objects` 权限，以及一个搜索头能访问的 OpenAI 兼容大模型端点（[完整要求](https://reallysec.com/docs/splunk-ai-copilot/install/requirements)）。暂不支持 Splunk Cloud：应用内在线更新无法通过 Cloud 审核。

[Releases](https://github.com/reallysec/RST-AI-Copilot-for-Splunk/releases) 的每个版本都带同一版本号的这些安装包：

| 安装包 | 适用场景 |
|---|---|
| `RST-AI-Copilot-for-Splunk-<version>-selfcontained.spl` | 自有 Linux x86_64 服务器上的 Splunk Enterprise（推荐），自带 agentic 引擎，内含 x86_64 Linux 原生库 |
| `RST-AI-Copilot-for-Splunk-<version>-fallback.spl` | Windows 或 ARM（aarch64）搜索头、或不允许编译组件的 Splunk Enterprise 环境，纯 Python |
| `RST-AI-Copilot-for-Splunk-<version>-splunkbase.spl` | Splunkbase 上架的 fallback 包：应用内更新关闭，新版本由 Splunk 在「管理应用」里提示 |

在 Splunk Web 里安装（**Apps → Manage Apps → Install app from file**）后重启，或在搜索头上：

```bash
sha256sum -c RST-AI-Copilot-for-Splunk-<version>-selfcontained.spl.sha256
tar xzf RST-AI-Copilot-for-Splunk-<version>-selfcontained.spl -C $SPLUNK_HOME/etc/apps/
$SPLUNK_HOME/bin/splunk restart
```

安装过程不需要填写任何信息，也不用改配置文件。打开应用，进 **系统设置 → AI 配置**，填入大模型端点和密钥，确认索引白名单。许可、对外通道和威胁情报也都在应用里配置，保存后立即生效，不用重启。首页带有首次使用清单和一键演示数据。

不需要注册或激活。企业版用的是同一个安装包：在 **系统设置 → 产品激活** 激活许可证即可原地解锁，不用重装，数据保留。只想运行开源代码，可以从本仓库自行构建，见 [CONTRIBUTING](CONTRIBUTING.md)。

## 功能

以下能力全部开源，不限用户数、查询量、告警量和模型调用次数。模型由你自带。

- **NL → SPL**：自然语言转只读 SPL，带试跑、结果表与统计表、多轮追问。在 agentic 引擎上会探查真实字段结构、答题前自我校验查询。
- **日志研读**：一条原始事件 → 日志类型、关键字段、指标、严重度和后续步骤。
- **字段字典**：逐层下钻 索引 → sourcetype → 字段，附覆盖率、基数和样例值，读自 Splunk 实时元数据。
- **喂给模型的上下文**：处置手册 / SOP 知识库（RAG）、同步进 RAG 的 Splunk saved searches / lookups / macros / data models，以及沉淀已验证查询的方案库，让生成的 SPL 用你真实的名字。
- **ATT&CK 覆盖热力图**：把已部署规则和 ES 关联搜索映射到 ATT&CK 矩阵上。
- **告警研判**：按签名与实体聚类，模型评分的严重度与误报判断，支持自动研判。
- **告警调查**：对告警和证据做一轮分析，给出时间线、MITRE ATT&CK 攻击链、受影响资产和处置建议。
- **检测规则**：意图 → 可部署的定时 saved search，带触发条件和 notable 动作。
- **告警降噪与报表**：按规则统计误报率并给出收敛建议；报表手动生成并存档。
- **平台健康**：Splunk 部署体检和 AI 解读，以及 SPL 性能顾问。
- **隐私控制**：字段脱敏 —— `cloud` / `private` / `airgapped` —— 在数据到达模型前脱去 IP、邮箱、密钥和 PII。
- **数据接入助手**：原始样本 → 生成 `props.conf` / `transforms.conf`，并在真实数据上试跑覆盖率。
- **搜索栏命令**：`| copilot "问题"` 生成并运行只读 SPL；`| splexplain` 解释一条查询并给出改写建议。
- **团队与信任**：三档 RBAC（viewer / analyst / admin）、写操作按 capability 闸控、原生审计流水、KV store 里的多轮会话历史。

<table>
  <tr>
    <td><img src=".github/assets/posture.zh.png" alt="安全态势与 ATT&CK 覆盖"></td>
    <td><img src=".github/assets/baseline.zh.png" alt="基线巡检"></td>
  </tr>
</table>

## 企业版

适合想让 AI 多干些活，或需要接入公司现有体系的团队：

| | 开源版 | 企业版 |
|---|:---:|:---:|
| [功能](#功能)一节的全部能力 | ✅ | ✅ |
| **自主调查**：AI 自己多轮检索取证 | — | ✅ |
| **事件报告**、**定时报表**和自动推送 | — | ✅ |
| **Splunk ES 写回**、**工单**（ServiceNow / Jira，Beta）、**MCP 服务** | — | ✅ |
| **审计转发**到 SIEM、**多模型自动切换** | — | ✅ |
| **离线激活许可证** | — | ✅ |
| 价格 | 免费 | 每个搜索头或搜索头集群每年 4,800 美元 |
| 授权 | AGPL-3.0 | 商业许可，无 AGPL 义务 |

官方安装包里已经带有加密的企业版模块，默认锁定。[申请 14 天试用](https://reallysec.com/products/splunk-ai-copilot/trial) · [版本对比](EDITIONS.zh-CN.md)

<table>
  <tr>
    <td><img src=".github/assets/triage-result-table.zh.png" alt="批量研判队列"></td>
    <td><img src=".github/assets/rules-result.zh.png" alt="生成的检测规则"></td>
  </tr>
</table>

<p align="center">
  <img src=".github/assets/investigate-report.zh.png" alt="告警调查报告" width="92%">
</p>

**Beta：** 工单和 Slack / Teams 通道目前只在本地模拟端点上验证过，尚未在真实的 ServiceNow、Jira、Slack 或 Teams 上验证。

**我们的承诺：** 已经开源的功能不会移进企业版，开源版也不会加用户数、查询量、告警量或模型调用量的限制。[全文](EDITIONS.zh-CN.md#开源承诺)

## 数据边界

- 应用跑在 Splunk 内部。入站是 Splunk Web；出站是你配置的大模型端点，以及在线激活企业版许可证时的 `license.reallysec.com`（离线许可则不需要）。
- 每条生成的检索都是只读，并被索引白名单框住。
- 脱敏在数据到达模型之前完成；`airgapped` 模式下什么都不出实例。
- 每次模型调用都是一条审计事件（`index=_internal sourcetype=copilot:audit`），仅含元数据 —— 从不记录提示词正文 —— 可转发到 SIEM（企业版）。

## 支持的版本

| 组件 | 支持范围 |
|---|---|
| Splunk | Splunk Enterprise 10.0–10.6。agentic 引擎需 10.2+ 且 Python 3.13；低于此版本自动使用功能完整的 `requests` 引擎。实测环境：Splunk Enterprise 10.4.1、Python 3.13、RHEL 8 |
| 平台 | `selfcontained` 安装包只支持 Linux x86_64（内含 x86_64 原生库）；Windows 或 ARM（aarch64）请用 `fallback` 或 `splunkbase` 安装包 |
| Splunk Free | 只能用开源版功能。企业版功能不可用：Splunk Free 没有登录，定时任务拿不到会话 key，许可心跳、定时报表和通知都不会运行 |
| 大模型端点 | 火山方舟、任意 OpenAI 兼容 API、自建 vLLM / Ollama |
| 安装 | 具备 `admin_all_objects` 权限的搜索头 |

## 支持

- **提问与报错**：开一个 [issue](https://github.com/reallysec/RST-AI-Copilot-for-Splunk/issues)。什么问题去哪问，见 [SUPPORT](SUPPORT.md)。
- **安全漏洞**：不要公开提 issue；按 [安全策略](SECURITY.md) 走。
- **参与贡献**：见[贡献指南](CONTRIBUTING.md)。

## 许可证

本仓库的代码以 [GNU AGPL-3.0](LICENSE)（AGPL-3.0-only）授权，并附加许可，允许与 Splunk 软件和 SDK 组合使用，见 [NOTICE](NOTICE)。官方安装包里的企业版模块不是开源软件，适用[商业许可](LICENSE-COMMERCIAL.md)；付费客户也可以据此使用核心部分，不承担 AGPL 义务。第三方组件见安装包内的 THIRD-PARTY-NOTICES。“RST”“Reallysec”“斯普朗克”及产品标识是[商标](TRADEMARKS.md)。

Splunk® 是 Splunk LLC（思科旗下公司）在美国及其他国家/地区的注册商标。RST AI Copilot for Splunk 为第三方应用，与 Splunk LLC 及思科无隶属、赞助或背书关系。

© 安徽斯普朗克信息技术有限公司
