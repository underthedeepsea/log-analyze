# Release Notes

## 1.49.1 - 2026-12-03

### Fixed

- 修复 PostgreSQL 按日写入节点风险时的峰值比较错误。重复更新同一节点同一天的数据时，事件评分和综合评分分别保留各自的最高值。

## 1.49.0 - 2026-12-03

- 特征任务创建页可选 0–10 次自动重试，默认 1 次。Dashboard 和 Django 创建接口使用相同的整数范围。旧任务执行时遵守同一上限，保存的历史配置仍可查询。
- 固定配置错误和明确的 HTTP 请求错误结束当前实体。限流、超时及模型输出错误继续按配置重试。

## 1.48.3 - 2026-11-26

### Fixed

- 在日志聚合前识别风险语义，保留 Xid 等有类型字段及其设备归属。区分不同集群和实体类型的同名特征、证据、重试及人工审批入口。不同节点名的风险状态按所属节点保存。
- 文件去重采用读取器的物理位置。新上传绑定完整摘要，具备可信摘要的 gzip 日志可在原安全预算内重放已提交前缀并继续。
- 文件和已核实 Topic 身份的连续 Kafka 写入可对账的收据。坏记录保留脱敏状态及位点，批次可继续处理后续有效记录。
- 规则发布校验同一版本和内容，长驻 Worker 刷新生效版本。Airflow 区分可重试故障与终态，知识包使用实际应用版本判断兼容性。

### Performance

- Kafka 有已知积压时连续处理有界批次，逐条进度只更新当前分区，在 Checkpoint 边界生成完整游标。
- 节点当前风险从持久前沿增量更新，迟到或修订的证据触发重建。总览按日期和物理贡献索引查询，跨来源相关性使用有界时间窗，运行任务在数据库排序分页。
- Drain3 只写入本批实际变更的状态分片，提交后清理被替换的滚动文件。收据按涉及位置区间查询。

## 1.48.2 - 2026-11-24（纳入 1.48.3 累计发布）

### Fixed

- Kafka 位点提交使用同来源的控制锁与启停操作排序，等待 Broker 时释放 SQLite 写事务，保留原批次及待确认位点。
- 连续 Worker 遇到短暂 Kafka 超时或断线时按 5 至 60 秒退避恢复原批次，单次执行和结构性冲突仍保留原有退出行为。
- 持久化速率使用同一批次、同一 Worker 的数据库采样时间计算，跨批次或证据缺失时重新建立基线。
- 流运行总览刷新同一多专家运行时保留已确认的节点状态，暂时失败时展示上次成功读取时间，切换运行或访问失效时清除旧详情。

## 1.48.1 - 2026-11-23

### Fixed

- 流运行总览的风险、Token、工作流和图表沿用工作台的面板底色、边框和品牌橙色，并与 Kafka 观测区的深色主题保持一致。

## 1.48.0 - 2026-11-23

### Added

- 流运行总览接入服务器风险概览、已入账 Token 用量及回执覆盖、固定多专家运行与工作台队列。风险趋势、分时用量与运行依赖支持查看明细。
- 工作台按北京时间展示已提交流批次的每日与累计处理条数、已核验的去重消费、Drain3 模板指标、累计批准规则及今日待审批组数。审批折线保留已证实的会话采样和历史缺口。

### Changed

- 流运行总览采用深绿风险区、橙色主图和语义状态色。保留 Kafka 的所选消费组、进展、位点趋势、阶段差距和诊断详情。

## 1.47.0 - 2026-11-20

### Added

- Kafka 流运行总览新增消费组积压、落库速率和结果发布等待的紧凑指标，区分未知、部分覆盖与历史数据，结果覆盖和等待时间一并展示。

### Changed

- 趋势和阶段图使用直读中文及位点差单位，计算公式、分区位点和指标含义保留在可展开详情中。

## 1.46.1 - 2026-11-20

### Fixed

- Kafka 流运行总览的浅色文字、边框、面板、按钮与图表颜色对齐工作台既有设计，保留深色模式和原有数据口径。
- 修复窄屏展开分区位点时页面被表格撑宽，完整表格可在明暗主题下于区域内横向滚动。

## 1.46.0 - 2026-11-19

### Changed

- 简化 Kafka 流运行首页，以可比采样的待持久化趋势和独立阶段位点差距为主；分区、任务证据及事件按需展开，未知、陈旧和部分读数保留明确标识。
- 趋势仅绘制本次会话的实际有效采样；同一采样时间下出现未知或部分读数、以及旧或无时戳快照被拒收时均断线，重复有效采样去重。运行证据可查看精确采样时间与分配方式。阶段图不把重叠差距相加，也不将位点差距当作消息数。

## 1.45.0 - 2026-11-17

### Added

- Kafka 流运行总览成为 Dashboard 和 Django 的首页。新增按来源与快照分页的分区位点、Worker 心跳、失败事件和结果覆盖，文件上传保留在 `/offline-analysis`，原任务页位于 `/streaming-tasks`。
- 独立只读采样器在显式执行后读取 Kafka 末端和组提交位点。数据库缓存实际采样时间、分区覆盖及缺失原因。组提交差距与持久化差距分别计算，结果覆盖使用 120 秒目标。
- 新增默认关闭的连续有界批次控制。来源登记要求明确首次起点和独占消费组，支持从经确认的既有提交续接。恢复保留原批目标，下一批从持久前沿重新锁定目标；异常位点和 Topic 身份变化明确保留错误。
- 来源调度进程与消费端分别提供心跳。独立采样实例共用采样间隔和失败退避。连续批次限制位点跨度和单次执行时间，保留原目标和待确认位点供恢复；Bootstrap 别名写入同一物理组前受相同归属校验。

### Fixed

- 快速停止再启动时，当前来源控制代次只接受对应批次的 Worker 心跳，首页同步排除已保存的旧代次读数。采样恢复要求同一代次内两次有效成功，两次末端位点与组提交查询的时间都必须新鲜且各自递增。
- 来源恢复状态也受两项查询的 45 秒有效窗口约束。时间缺失、过期或在未来时显示陈旧，实际查询失败仍显示对应错误。

## 1.44.17 - 2026-10-23

### Fixed

- 浏览器验收脚本使用正常 Playwright 模块解析，保留显式环境路径覆盖，移除开发机绝对路径；保留脚本及其全部前端行为断言。README 补充当前功能、真实启动参数、源码路径、MCP/Skill 与停机迁移说明。
- 离线 SQLite → PostgreSQL 迁移在同一事务内核验全目标为空或精确迁移默认种子，识别0028迁移及重建生成的合法默认状态，在全部业务表为空时清理种子后复制源状态，保留合法 generation；拒绝已有业务数据或自定义目标状态。锁定目标表，继续保留行数、主键、摘要、外键与失败回滚校验。

### Validation

- 追加真实 PostgreSQL 默认种子/合法源状态、非空目标保护及复制/摘要校验/外键故障回滚测试；原079的20通过1失败与21项分母保持原件，当前作者与独立审查结果另存。
- 当前集成版本完整回归 1479 PASS、0 FAIL、0 ERROR、30 PostgreSQL SKIP；隔离 PostgreSQL 17.11 作者与独立审查分别 30/30，集成与夹具证据补核为 PASS_SCOPE。复用已通过结果，本次仅检查发布差异与文档。
- 实际根入口、项目原生 Skill、浏览器及三条合成 Kafka 输入的解析/事实计数已有实证；报告成功路径使用假 Provider。真实本地 Ling 的叙述语义或思考输出仍未通过验收，Luna 单样本通过不替代真实模型全链路；生产运行重复验证为 WAIVED/未验证。
- 发布收尾最小修复后，定向前端验收 5/5 通过，包含脚本语法检查和真实合成浏览器入口；实际 Dashboard、MCP、离线迁移与来源 Worker 的 CLI help 已核对。未重跑完整套件，也未新增模型或 PostgreSQL 调用。
- CI 在临时目录准备与本地验证相同的 Playwright 1.61.1 和 Chromium，通过既有路径覆盖传给完整测试；不减少测试断言，不将测试依赖加入产品运行包。

## 1.44.16 - 2026-10-23（本地候选，未发布）

### Fixed

- 公共版本统一由 `src/logrisk/version.py` 定义，源码/安装包和仓库根兼容包均导出该值，修复从仓库根启动 MCP 或 Dashboard 时缺少 `__version__` 的导入错误。
- Python 发布元数据、前端包/lock 和 README 同步为 1.44.16；历史版本记录、报告和证据保持原样。

### Validation

- 新增真实子进程回归，分别从仓库根目录及外部目录（显式源码路径）验证版本模块、MCP stdio initialize/tools/list 和 Dashboard `--help`，后者不启动服务；保留假 Provider 报告下载、CSP 和证据摘要检查。作者结果与独立审查分别留存，候选尚未发布。
- 更正 Dashboard 帮助入口的测试方法：导入与 `--help` 前后比较 state 的存在性、目录树、文件摘要与变更元数据，允许完整套件预先生成的 state；追加无 state 与已有哨兵 state 的成对控制。保留原 1474 通过、1 失败、21 跳过的完整回归记录及原 65 项分母，不将旧失败改写为通过；生产代码与未发布版本号保持不变。

## 1.44.15 - 2026-10-23（本地候选，未发布）

### Fixed

- 离线服务器风险报告页脚改用公共应用版本，修复新生成报告仍显示1.43.0的问题；Standalone、Django和MCP入口引用同一版本来源。
- Python发布元数据、前端包/lock及README同步为1.44.15；历史报告、证据快照和历史app_version配置保持原样。

### Validation

- 新增使用临时数据库和假Provider的HTTP报告下载回归，核对当前发布版本、运行入口、离线HTML安全策略及证据/文件摘要。作者测试结果与独立审查回执另存，不代表生产复验或发布。

## 1.44.14 - 2026-10-23（本地候选，未发布）

### Fixed

- systemd 日志在 Drain3 屏蔽前保留 typed unit 身份；风险语义使用唯一、合法且计数一致的 unit 适配 `<SYSTEMD_UNIT> failed`，不向 Provider 注入原始日志。
- 不同 unit 的模板窗口分别计数，保留来源、节点和集群身份；内置失败规则要求明确 unit 类型，缺失/混合身份和无关 failed 不被提升为服务失败风险。
- 同步 Python、前端包/lock、Standalone/Django 与现有 MCP 的版本来源为1.44.14；未提交、推送或发布。

### Validation

- 066 定向作者检查24项通过，覆盖原文/typed模板同义命中、无关或歧义 failed 负例、不同unit/host/cluster计数与提交引用、cgroup OOM回归；独立限定差异复审另存回执。
- 065原systemd失败及旧冻结证据保留。生产复验仍WAIVED；真实模型报告MODEL_LIMITATION、Kafka待批、当前完整UI和标准Skill安装/全局后端可用性不因本修复成为PASS。

## 1.44.13 - 2026-10-22（本地候选，未发布）

### Fixed

- MCP tools/list接受经过类型检查的标准_meta协议元数据，不再将其误报为分页参数；固定七工具单页目录不发nextCursor，未发行、空或非法游标与未知参数继续失败关闭。
- tools/call仅剥离已验证协议元数据，name/arguments及业务字段Schema仍严格校验；非法元数据、身份注入或额外业务字段不进入HTTP层。
- 后端、前端包/lock、Standalone/Django与MCP初始化版本统一为1.44.13。本地协议回归、有限独审与原生宿主发现/实际查询分开记录，不以stdio测试代替宿主验收。

## 1.44.12 - 2026-10-22（本地集成，未发布）

### Added

- 集成固定三专家的锁定脱敏证据、批准规则版本和真实上游意见接入；独立事实区在未分析/失败时仍展示原模板、时间、日志次数与已见对象证明，无证明保持未知。Dashboard 与 Django 共用只读 entity analysis 接口。
- v3模型意见只引用程序事实，解释性假设保留未证实状态、证据缺口与人工核查；不改变确定性实体关联、Evaluator、人工审批或身份/凭据配置。

### Fixed

- 完整技术token集合校验避免域名、主机、IP或时间被子串误接受；保留精确值、合并引用和无字面值的合法输入。
- Python、前端包/lock、Standalone/Django及现有MCP/报告版本字段统一为1.44.12；同步现有React三份资源。未引入独立node-runtime/MCP功能修订。

### Validation

- 049 测试方法补充：工作流集成 fake 按当前v3合同返回解释性 assessment；证据/规则角色不重复读取已预取材料。保留原awaiting_human、3角色、脱敏和pending候选断言，并增加旧读取计划/旧assessment被拒绝的反例；048原始失败记录保留，实际新结果单独记录。

- 本批核心定向检查共 129 项，124项PASS、4项在loopback绑定阶段被宿主权限阻断、1项工作流未达awaiting_human尚待归因；保留pytest原始5项FAIL记录，HTTP行为仍未验证，使用临时数据库、fake Provider和loopback；候选独立审查状态另见本批验收证据。046 HTTP夹具及下方原始说明保留，其“前置未合入”是046时点状态。
- 历史真实模型语义FAIL保留；生产拟用模型unknown、拒绝身份界面及真实Kafka到页面完整验收仍未闭合。本地测试和版本字段不表示这些外部验收通过。

## 1.43.0 - 2026-10-15（未发布）

### Added

- 新增北京时间风险总览：日期快捷选择、等级/恢复/主机筛选、每主机一行的完整分页、全筛选统计，以及保留列表位置和页码的详情抽屉。默认按风险等级和最近发生时间排序；原日期证据、当前判断、自然语言、日报与主机深链接入口保留。
- Standalone 与 Django 共用 `node_risk_overview_v1`、`node_risk_overview_detail_v1` 只读接口。详情按本主机/对象展示异常类型、真实区间、已知次数、匹配规则版本说明和证据引用；CNI 配置失败与镜像拉取退避增加有版本的一般可能影响和核对建议，当前业务影响仍未确认，不冒充 AI 结论。关联只表示有据共现，不执行 RCA。
- 来源策略与已提交来源描述隔离真实和演示/合成数据，真实空结果不回退演示。未知恢复独立；不以历史 active、人工处理或无新错误证明当前健康。缺少完整覆盖、跨界不可拆计数和未完成处理保留未知，未运行 AI 显示未分析。

### Fixed

- Kafka HTTP 启动保留并校验 `source_profile/cluster_id`，与原生来源描述、Worker 和规范化管道一致。登记的 `log-cloud-shanghai-v1` 解析 CRI 包装、可信显式主机元数据和北京时间外层时间；生产者显式集群保留独立归属，消息内保留字段不能替换来源配置。未知 profile 在建任务前拒绝；既有 Checkpoint、offset 提交及旧身份修复边界不变。
- 新 Django 总览详情对已解码路由标识只重新编码一次，字面 `%41/%2F` 不会错选其他主机；解码后含 `/` 的 Django 标识仍明确不支持并返回404。
- Python 包、Standalone/Django 运行版本、报告页脚及前端版本统一为1.43.0。

### Validation

- 本地集成验证补充：HTTP 工作流测试夹具通过已有 `output_root` 参数显式使用 pytest 临时输出目录，保留原请求、断言与关闭流程。此项仅为测试方法修正；1.44.12 的产品前置差异尚未合入当前 1.43.0 工作区，不表示版本或整体验收已完成。
- 已以临时 SQLite、Fake Provider/consumer、loopback 与 headless 夹具验证日期边界、来源/主机/对象隔离、未知状态、过滤分页和抽屉状态；原失败证据与合法输入保留。
- 隔离真实 Kafka 主链路核对30条输入、2台风险主机、2组异常、4次已知命中与页面/API一致；恢复未知2组、AI运行0次。另在独立数据库实测本地 Ling 固定三专家流程的3次 Provider 调用：证据/规则步骤完成，特征候选捏造组件引用被原 Evaluator 拒绝，登记被原审批门禁阻止，新增候选0。该模型候选失败保留，不能称三专家完整通过；真实恢复与生产部署未验收，候选仍待独立审查。

## 1.42.0 - 2026-10-10

- 新增默认关闭的已登记提交适配器和独立有界来源Worker；验证成功完整commit、payload hash、稳定物理贡献，全部分片原子完成才推进新模块派生前沿。覆盖仍要求独立登记证据，不以EOF/无错误/commit替代。
- 新增受控历史事件时间回放与只读白名单隔离预览；真实存量日志缺少覆盖链时保持未知，合成恢复链明确单列。历史判断与当前新鲜度分开。
- 服务器风险默认展示自动状态、规则、hold进度、缺失条件、证据引用和轮次时间线；人工处理按钮放入可选审计详情，沿用旧处理语义且不更改健康。七个MCP工具、项目Skill与固定Ling安全HTML转发同一解释。
- 报告HTTP采用单个父执行者拥有的可终止helper，DNS/connect/header/body共享绝对预算；超时/取消真实回收资源和执行槽，无迟到成品。
- 日期校验稳定拒绝不可表示的本地/UTC日界，所有HTTP/Django/MCP入口统一invalid_date_or_timezone。版本及已提交前端/Django静态同步1.42.0。

## 1.41.0 - 2026-10-09

### Added

- 新增登记来源的受控观测、确定性服务器风险四态、具体对象风险轮次与可审计修订；历史台账和人工处理记录与当前判断分别展示，过期、缺覆盖和未完成处理明确为未知。
- 每日指标按真实事件时间、IANA 时区与左闭右开区间归集，区分已知计数、完整覆盖零命中与未知，支持完整明细分页及真实评分采样；服务器风险页默认定位最近有记录的历史日。
- 新增有限自然语言单日查询、明确节点别名和固定 Ling 日报流程；持久 Run 支持有界执行、取消、单次调用与受控 Artifact 下载，HTML 中文说明、自包含并转义不可信文本。
- Dashboard 与 Django 共用服务；Django 仅持久化后按稳定 ID 分发专用 Airflow DAG，生产新入口严格验证宿主身份与配置角色。新增固定七工具 stdio MCP 与项目 Skill；默认来源与报告启用配置保持受控。

### Fixed

- 正向观察在 boot/来源版本边界重新计时；明确的同设备硬件验证可以在新 boot 完成观察，普通 ready 与其他设备验证不能结束旧轮次。
- 历史读取先限定节点，稳定分页核对真实提交页；旧 best_effort 未送达事实可独立读取，缺页保持不完整。连续覆盖按对象与来源版本合并，严重度按实际发生次数统计，跨日未结束风险保留独立引用。
- 报告叙述绑定具体对象与风险轮次，正常后继观察保留有效历史恢复决定；发布与下载以不跟随符号链接的目录描述符约束路径。
- Provider/MCP 传输使用绝对期限并响应取消；畸形取消通知保留 stdio 服务。观测 receipt 和物理事实在同一事务内验证竞争结果。
- 服务器页的异步响应绑定节点、日期、时区与请求代次；刷新重新判断，观测过期转未知，直接节点地址不依赖目录第一页。只读自然语言查询不再要求写入角色。

### Verified locally

- 临时 SQLite、Fake Provider 与真实 loopback HTTP/stdio fixtures 验证对象状态、并发幂等、相邻覆盖、次数口径、跨日未结束风险、固定 Ling Profile、完整 HTTP 报告路径及只读入口。
- 真实慢速 Fake HTTP 响应验证响应头/响应体的绝对期限、取消关闭连接及随后正常请求恢复；真实 stdio 验证畸形取消消息后的正常工具调用。
- 验证未调用真实模型、Broker 或操作生产数据库；本地结果只覆盖已实际执行的 fixtures。

### Pending

- 当前集中修正候选待实际浏览器异步行为检查与独立审查；未验证外部 PostgreSQL 实例、真实 Ling Provider、生产 PACAS 或 Airflow 部署，未提交或发布 Git。

## 1.40.0 - 2026-10-09

### Added

- 人工审批页新增并行三专家参考卡片，展示结论、关键依据、待确认事项及对应脱敏记录；保留证据选择、审批草稿和连续保存流程。
- 新增 Dashboard/Django 共用的候选专家记录只读接口，以候选原始 Agent Run、锁定依赖和登记指纹关联记录，避免混入同实体后续分析；缺失记录、部分规则查询与校验不完整明确展示，不新增模型调用或自动审批。

### Fixed

- 发布文档检查从项目版本读取当前版本，核对 README、Release 首条记录与前端包的一致性，避免旧版本硬编码阻断新版本发布。

## 1.39.3 - 2026-09-22

### Fixed

- Agent 工作流 Planner 现在从持久化 Run 提供来源任务与实体范围，并为每个白名单工具提供严格的参数 Schema；错误范围和非对象 Candidate 会在工具执行前失败，确定性评估与待人工审批登记门禁保持不变。

版本号格式为 `1.<功能版本>.<Bug版本>`：

- 功能发布提升中间位并将 Bug 位归零，例如 `1.1.3 → 1.2.0`；
- 仅修复 Bug 时提升最后一位，例如 `1.2.0 → 1.2.1`；
- 每次代码更新必须同步更新本文件。

## 1.39.2 - 2026-09-20

### Fixed

- B12 PR #41 定点修复三值摘要合同：已有合法 True 时保留 any=True 并继续披露历史缺值；非法历史启动方式不再被已知方法覆盖；重算快照身份冲突分别保留外层 InputJob failed 与底层 StreamingTask conflict 语义，并补充摘要真值表回归。
- B12 恢复合同闭环：按页核验 committed prefix 的 cursor、批次、窗口与历史 payload hash；结果 generation 绑定前缀摘要、租约和当前前沿，只有 ready 且仍匹配的结果才能完成任务。批摘要改为版本化严格类型并区分业务完整性、执行统计 unknown、manifest 历史及 miner 可恢复性。
- PostgreSQL task claim 使用行锁与状态 CAS；pipeline 只使用 claim/clear 返回的新 task 快照。节点副作用 fresh/resume 共用错误策略和持久身份，保留实际成功数并单列 partial delivery；恢复不再用当前语义修订覆盖历史窗口。
- 显式 recompute 对可信完整摘要或首尾已覆盖全文件的小来源开放；大文件弱身份拒绝。非共享来源复制到 fsync 的受控快照，注册应用入口创建可调度新任务，并默认隔离全局节点及多来源副作用。修正 B12 回归中的多来源表名并补齐前缀、重算和非空关联合同测试。
- B12 重算测试按受控快照与隔离副作用合同执行，保留原文件身份不匹配的拒绝断言；新增注册入口到实际执行的集成回归，以及快照在派发前等长改写时持久化失败、禁止结果和全局副作用的断言。验证结果另行记录，本条不宣称已验收。

## 1.39.0 - 未发布（开发中）

### In progress

- Task 05–09 operational-ledger foundation work is present in the shared
  working tree; shared container, API, Dashboard/Django, frontend, static
  asset, retention, and migration integration remains pending. This entry is
  an unpublished development record and does not claim feature acceptance.

### Fixed

- B12 单次人工 continuation 候选：旧 checkpoint 缺前缀时在读取、派生和投影前 failed 闭锁；InputJobStore.create_recompute 显式校验原 file/upload 快照后创建独立新任务，保留旧证据。完整批次统计按 sum/max/any 归约，节点成功数核对持久贡献，旧缺字段显示不完整。新增双 Provider 0031，将每批 manifest 与 cursor 同事务绑定，旧行保持 NULL，重复提交保留原绑定。验证结果单独记录，本条不宣称已验收。

- B10 引用式 FeatureJob 的 Worker 按页执行，实体状态、候选和事件增量持久化；任务详情返回精确总数与有界预览游标，Dashboard 与 Django 共用分页提示和下一页入口。中断 Worker 可从持久化实体状态继续，审批候选仍完整保留。
  候选审批回归使用包限定测试夹具导入，确保实际执行完整候选生成、审批持久化及已批准导出链路。
  双 Web 分页回归按结果文档合同提供空 `risk_entities`，由服务端结果引用加载全部实体，并验证跨任务与无效游标拒绝。
  集中修复分页容器的相邻调用契约：离线审批修复通过事务绑定 Store 加载并保持轻量快照；同身份审批复用已持久化候选/事件，避免重复缓存与回滚后残留；Agent 候选登记持久化实体关联，重启后仍可完整审批与导出。
  独立审查加固：引用输入用 building/failed/ready 门禁，完整消费后才 queued，失败或进程中断的部分输入不可执行；实体/候选页先读取 UTF-8 长度投影，预算内再逐条取 JSON。候选、审批组、实体关联/完成状态和事件共用事务，Worker/规则复用/Agent 路径均受保护；审批回滚按实际触达任务恢复 sibling 缓存，保留活对象与 Condition。cursor 明确为绑定作用域的 keyset 位置协议，允许同域 seek，不作为授权凭证。
  PostgreSQL 的分页字节预算先将 JSONB 显式转换为 TEXT，再用 `octet_length` 计算 UTF-8 字节，避免对 JSONB 直接调用不支持的长度函数；SQLite 继续按 BLOB 字节长度执行同一预算合同。
  缓存淘汰后的引用任务在审批事务中按需恢复时，分页实体、候选和事件代理会在提交后重新绑定无连接 Store，避免继续持有已关闭事务连接，并覆盖审批后详情、事件及导出链路。

- B07 后续修复：仅在本进程 `run_job` 执行期间或实际事件等待期间固定缓存对象，异常、超时和取消路径均释放；无等待者的被动 queued/running 缓存可按字节淘汰，并原位刷新外部 Worker 已持久化的完成状态，保留等待者对象与 Condition。
- 历史 FeatureJob 缓存按字节淘汰并固定活跃对象，启动逐任务恢复、历史详情按需加载；结果引用经安全持久化保留，默认多源 ingest 响应保持原有三字段兼容合同。
- 0029 将新格式节点物理贡献与语义派生版本分离，CAS 替换撤销旧贡献，历史版本重放不重新生效；0030 增加可恢复窗口/成员/实体结果投影，大结果使用引用和有界分页。引用式 FeatureJob 按稳定实体键分页创建、增量 UPSERT 与恢复，不再在内存、任务 JSON 或保存事务中全量物化并 DELETE 重写实体；界面明确区分有界预览和完整服务端结果。
- 无可信服务端 runner 时，配置与旧 Profile 推广固定闭锁；调参候选明确 not_executed，参考评测 completed_at 为空，候选配置不可绕过发布门禁回滚激活。

- AUDIT-20260916 接管补齐：审批 canonical 轻投影和可原样回传的 opaque cursor（0028）；节点 dirty revision/CAS、读取补偿与不可变评分样本（0027）；旧历史缺少评分样本显示 uncertain。迟到贡献不重开已恢复事件，重复贡献不重复刷新。
- 流式批次使用独立 miner generation，提交前强制快照、fsync 和 SHA-256 manifest，数据库引用已提交代；恢复补偿已提交节点贡献。关联使用实体/来源/时间桶召回；同一共享模型 client 的物理调用隔离并冻结线程本地用量。

- 修复 SQLite 所有连接退出上下文后未关闭、单迁移失败留下半套 DDL/数据，以及 PostgreSQL cursor wrapper 迭代时隐式 `fetchall`；SQLite 迁移现在使用引擎完整语句边界并按迁移原子提交。
- 规则 UI 改为数据库分页和页内批量活动统计，Agent 规则检索跳过健康度投影并同时识别顶层组件、template hash 与 fingerprint；数据库 Trace 的列表、详情和当日汇总下推到 SQL。
- 审批重放先做轻量幂等查询且回滚日志只覆盖目标及实际触达的 sibling 缓存；审批队列弃用会因集合收缩漏项的数字 cursor，统一使用稳定 Review Key。
- 分区 spool 使用受文件描述符预算约束的 LRU writer；流式任务增加字节批次上限并在一个逻辑任务内复用 executor。SQLite/PostgreSQL 新增 `0025_streaming_batch_windows.sql`，保存完整脱敏批次窗口与 payload 摘要，恢复从全部提交事实重建且旧批次重放不再回退游标。
- B11 进程池改为逻辑任务内惰性创建并复用；单分区批次保持纯串行，初始化失败进入任务失败状态，成功、异常和取消出口统一关闭池并取消待执行任务。多分区的 in-flight future 保持有界，异步完成结果按 manifest 分片顺序归并。
  任务 claim 后的 pending external commit、初始化、挖掘、结果投影与完成持久化统一纳入终止边界；取消/进程退出类异常在执行器收尾后标记 interrupted，普通异常标记 failed，并按 lease 防止迟到 Worker 覆盖新任务或已完成状态。业务异常与执行器清理同时失败时保留原异常。
  Dashboard 文件输入与 Kafka 包装层不再借用当前数据库 lease 代替底层 Worker 发布流式终态，Busy 调用不会覆盖真正 owner；文件输入取消时只同步关闭自身 input job 的 running 状态并继续传播取消信号。
- 统一跨批窗口的次数、严重度、首末时间和语义值分布；未知事件时间不再替换为处理时钟。节点贡献绑定稳定 source batch/语义修订，知悉不降低未恢复致命风险，新贡献会重开已恢复窗口，当前开放风险不受 30 天报表范围裁剪，同批节点投影只重算一次且每日峰值不再下降。
- 确定性多来源关联保留桥接图中的合法边并显式标记预算截断；双 Provider 新增 `0026_correlation_edges.sql` 保存 edge/group scope/partial 投影。
- Drain 评测预测采用字段白名单并拒绝重复或未知 record ID，外部导入统一标记 reference 且不能发布；没有 critical 正例不再以空分母通过。模型失败、校验失败、缺失用量和应用缓存继续复用现有 `operational_physical_calls` 与 request-local 用量出口，不建立第二套总账。

## 1.38.1 - 2026-09-13

### Fixed

- 审批与候选登记复用数据库事务和身份锁，规则、候选、审批组与决定原子写入；审批支持版本检查和请求幂等重放，移除可能覆盖较新决定的无版本补偿回退。可选审批观测在事务成功后记录，失败事务不留下成功轨迹。SQLite/PostgreSQL 新增 `0023_approval_transactions.sql`。
- 修复 V1 批准规则复用引用未定义上下文，保留原特征类型、模板、组件和锚点严格匹配范围。
- 审批界面保留失败草稿，明确区分保存中、已保存和冲突；相同请求重试沿用幂等键，冲突展示服务器最新决定。新候选和已批准规则健康复审分别标识，查询保持只读。 基于最新决定编辑时禁用反向审批，保持后台终态保护；冲突说明和操作按钮换行展示，避免窄列挤压。
- 修复真实 Agent Evaluator 诊断与工具脱敏契约不兼容；校验凭据绑定候选、证据与 Evaluator 版本，只读专家产物经受控依赖传递，规则检索覆盖后续分页。
- 统一 Django 与独立 Dashboard 的 Kafka 布尔配置和实例适配器隔离，提供依赖、连接检查与活动任务状态；保持默认关闭和有限批次读取。

## 1.38.0 - 2026-09-11

### Added

- 人工审批支持前端后台提交队列，最多同时保存两组；提交后立即显示绿色状态并保留条目、选择和审批面板，可继续处理下一组。明确区分保存中、已保存与失败，失败保留草稿并支持重试，存在未确认提交时关闭页面会提示。
- 审批队列按需加载，每次最多显示新增 100 组；提供按稳定 Review Key 翻页，避免审批移除前页记录后跳过后续待审批组。

### Fixed

- 将审批反馈固定在编辑面板内部，修复驳回提示挤占三栏布局、导致审批窗口换行的问题；避免切换候选时沿用上一条的模板生成草稿；浏览器前进/后退同步当前审批对象，离开未保存草稿时提示。
- SQLite/PostgreSQL 候选查询按任务批量读取小型模型元数据，不再为每个候选传输和解析整个任务快照。
- 同身份审批改为在一个事务内批量更新候选、分组和追加审计事件；按证据重算身份、加锁后二次检查状态，保留并发保护和人工审批门禁。人工审批不再反复重写整个任务及全部候选。
- 修复 PostgreSQL 无参数迁移 SQL 的 JSON `?` 运算符被误转换为参数占位符，确保历史规则迁移可在实际 PostgreSQL 上执行。
- 新增审批队列复合索引，以及千条队列、批量审批、事务回滚、并发重复提交和后台保存状态的回归覆盖。

## 1.37.3 - 2026-09-11

### Fixed

- 修复带历史物理审批键的现代候选被误判为 V1、无法命中有效 V2 规则的问题；继续按重新派生的证据身份匹配，缺失与冲突证据仍受原门禁约束。
- 为 0004 迁移误标为 V2 的旧批准规则提供显式修复：必须匹配未变更的原始系统迁移快照，追加治理版本和审计事件，恢复原 V1 格式及严格匹配范围；不将任意损坏 V2 规则自动降级。
- 补充停止容器超时、内存限制配置无效、资源更新写入忙、重复移除、沙箱停止失败、静态清单目录缺失、preStop 失败与 Cgroup 设备缺失的确定性分类。概括性镜像拉取失败仍保留复核，不推断具体原因。
- 提供默认只预览的离线待审批重分类函数；在同一事务中更新候选、审批组、实体引用、任务快照和修复事件，保留原候选 ID、Trace 与模板来源。已结束、人工编辑、有反馈及校验失败的候选不自动改写，运行中任务阻止修复。
- 增加迁移来源校验、人工审批保护、拆分计数、重复执行、事务回滚及重启后规则复用的回归覆盖。

## 1.37.2 - 2026-09-09

### Fixed

- 补充 `network calico/k8s-pod-network no enough ips` 的 CNI 上下文，避免同类 IP 耗尽证据落入独立未解析审批。
- 将明确的 `RecentStats unable to find data in memory cache` 识别为缓存未命中，消除同一诊断同时命中统计失败造成的伪冲突；同模板内其他独立统计失败仍保持冲突门禁。
- 补充 `error cleaning subPath mounts` 失败模式，使长路径和 `/proc/mounts` 内容不一致变体正确拆分并归入卷子路径清理失败。
- 未解析候选计算审批身份时排除已生成的 `logrisk.*` 兜底问题码，防止保存和重复读取把旧哈希再次作为证据，导致审批键持续漂移；仍保留严格模板集匹配与冲突门禁。
- 新增当前待审批模板变体、负例与五组缓存证据收敛回归测试。修复作用于新生成候选，保留当前审批状态与原始候选记录。

## 1.37.1 - 2026-09-09

### Fixed

- 按所选模板分别生成已识别语义候选与未解析证据候选，未知或不可分割的冲突模板保持严格 template-set 审批，不再使其他明确语义整体回退。各候选独立计算所选日志次数，保留全部模板且不重复分配。
- 使用确定性类别标题、摘要与类型；未知证据统一标记待复核，避免模型命名漂移拆散相同证据的审批，以及将混合证据推断为节点资源不足。缺失模板、无效组件与语义回滚仍保留原门禁。
- 补充完整 WorkloadEndpoint 资源名、长文件系统统计路径、checkpoint 资源分配记录缺失、镜像请求 EOF 与 unknown artifact 模板变体。
- 审批界面区分未记录、校验失败、结构通过但语义待复核与语义证据完整，日志命中次数不再混称事件出现次数。同步独立 Dashboard 与 Django 静态资源。
- 本次修复作用于新生成候选，不自动改写历史候选、审批状态或已批准规则。

## 1.37.0 - 2026-09-06

### Fixed

- 收紧所选脱敏模板的共享语义门禁：任一已选模板未知、缺失或冲突时保留候选和诊断，但只能进入严格 template-set 审批与规则复用路径。
- 在语义拆分和源事实附加后为每个最终候选分别记录评估结果；证据不完整的候选明确标记为待人工复核。
- 加强候选输出校验：所选模板组件必须归属于该候选的所选证据，同一次响应不得重复分配模板 Hash，标题、摘要和选择理由统一拦截禁止的 RCA/处置断言。
- 支持 `WorkloadEndpoint <*> not found` 与 `does not exist` 的受控匹配变体，并将安全语义审批组标题标准化为注册的问题类别展示。
- 禁止不完整输入通过历史语义规则或恢复路径复用（包括未标注 `match_mode` 的 V1 规则）；非语义候选仅可精确匹配完整的 template-set 规则。
- 审批协调、批量驳回与已批准组恢复只按重新派生的逻辑身份授权；历史物理审批键仅保留为审计定位。V1 特征与实体复用统一要求特征类型、完整模板集、组件和锚点精确一致，并支持从实体补全候选明确选中的 bodyless 模板证据。
- V1 精确身份比较在归一化前拒绝规则、特征或实体缺失的 `feature_type`，防止双方缺失时因 `unknown_feature` 误授权。
- 现代非语义审批组使用全部所选模板标识重算逻辑键，同时保留历史物理键供审计展示。
- 使未显式指定的提取 Prompt 在实际解析点遵从所选模型 Profile；新建特征任务持久化并在运行、重试和恢复时复用 Prompt ID、哈希、内容、路径与版本快照，历史无快照任务保持原行为。
- 候选持久化保留所选证据缺失与无法解析的 ID 诊断，避免只在审批队列读取时临时重算。
- AI 缓存键升级为包含无敏感信息的有效生成参数与输出 Schema 摘要，避免调参误用旧模型输出。
- 长脱敏模板使用带明确省略标记的确定性首尾摘录，并记录模型可见片段的逐模板截断信息；Evidence 总字符预算覆盖实体、模板元数据和截断元数据，无法容纳最小 envelope 时在模型调用前失败。
- 修复只读审批重分类工具的中英文/BOM CSV 兼容、证据不足标记和旧物理/逻辑身份对比；CSV 与直接重分类入口共用候选 ID/状态归一化，所有中英文候选状态都优先于审批组/队列回退列，并一致拒绝冲突的候选 ID。历史批次仅生成审计报告，不修改原 CSV 或审批状态。
- 将所选模板的来源优先级和标识筛选收敛为 resolver 共享 API，避免 CSV 证据门禁与审批解析器发生漂移。

### Added

- 注册保持非默认状态的 v4 原子证据特征提取 Prompt；Qwen3.5 4B MLX Profile 继续默认使用 v3。

## 1.36.4 - 2026-09-04

### Fixed

- 新增基于安全语义解析的混合特征确定性分区与完整问题展示注册表，按选定脱敏模板顺序生成单一异常语义子特征，并保留不安全输入的原候选回退。
- 修复复合容器统计与容器不存在模板的确定性语义优先级：保留 `container_stats_failure` 主问题，并将 `container_not_found` 作为子类型；新增单模板解析公开接口，同时保持通用 wrapper 的严格安全门禁。
- 补充单模板解析四种结果分支的直接参数化回归覆盖，并锁定复合统计与独立容器不存在场景的版本化匹配规则。
- 模型特征在源事实挂接与 Candidate 持久化前执行确定性分区；未解析的混合特征保持原候选回退。
- 修复 Review Workbench 改为进入页面首次加载、手动刷新和审批后刷新，分别展示 Review Group 与候选数量，并移除 Review 轮询和可见性自动刷新。
- 修复持久化候选在审批队列重解析时按最新脱敏模板证据更新语义，并保持 Review Group 与审批指标一致。

- 修复容器统计获取失败因日志中包含 `unknown/no such container` 而被错误合并到 `container_not_found` semantic Group 的问题；统计操作保持主审批语义，容器不存在作为 subtype 保留。
- 对模型选中、且可被高置信 deterministic resolver 安全分区的多语义模板，在 Candidate 持久化前拆成独立单语义 Candidate；无法安全分区的输入仍保持 strict fallback。
- 人工审批页移除 3 秒自动轮询和标签页恢复自动刷新，改为首次加载、手动刷新以及审批动作后刷新。
- 人工审批页同时显示待审批 Review Group 数和底层 Candidate 数，避免将 Candidate 总数误解为审批次数。

## 1.36.3 - 2026-09-03

### Fixed

- 新增基于选定模板证据的确定性语义解析器，区分具体根因与通用 wrapper，保守处理混合语义并保持未知问题严格回退。
- 修复审批身份推导读取实体 `top_templates` 造成的语义污染；审批身份由 `semantic_safe` 驱动，同时保留历史 V1 物理 identity 比较兼容。
- 统一审批队列、规则复用与 Candidate 持久化的 `semantic_safe` 门禁，保留具体 OOM 语义并为审核组保存脱敏解析诊断。
- 固化脱敏语义回归 corpus，新增 pending Approval 的只读重分类审计 CLI，并输出旧/新 identity、解析原因与汇总指标。
- 所有 Feature Extract Prompt 增加单一异常语义约束与契约校验；新增 `LOGRISK_SEMANTIC_RESOLVER_ENABLED=false` 回滚开关和审批队列覆盖率、fallback、歧义指标。

## 1.36.2 - 2026-09-03

### Added

- 新增 SQLite/PostgreSQL `0021` forward-only classification migration，以及 `LEGACY_V1`、`VALID_V2`、`MALFORMED_V2` 三态规则分类。
- 完善持久化人工审批工作台：支持全量队列游标、脏草稿保护、真实执行上下文展示和明确的并发冲突提示。

### Fixed

- 修复 Approval Identity V2 对未知或歧义根因的严格回退，并保留历史 V1 `approval_key` 的比较与物理分组兼容。
- 修正多重具体语义关键字、递归根因字段和未知命名空间的收集与校验；严格回退保留来源锚点，并避免将 PodSandbox OOM 误判为 CNI 插件故障。
- 收紧 CNI 关键字上下文，避免通用 network/网络文本或普通 PodSandbox 失败被误判为 CNI IP 耗尽，同时保留 sandbox 网络包装器识别。
- 修复 Worker 旧 Candidate 快照覆盖人工审核状态，并为审核更新增加 SQLite/PostgreSQL 兼容的原子 CAS、完整队列读取和明确的 404/409 错误。
- 修复审核操作的二阶段 CAS 覆盖和部分批准，补强文件存储跨进程 CAS，并阻止同进度旧快照覆盖实时审核字段。
- 修复代表 Candidate CAS 失败后仍写入规则、同身份 Candidate 或 Approval Group，并在规则写入失败时回滚审批状态。
- 修复过期的幂等批准绕过 Candidate 版本校验，并避免重复编辑已复用规则的 Candidate 时重复累计复用次数。
- 修复批准规则 V1/V2 匹配与停用规则替换：仅复用 active 规则，保留 V1 物理身份；停用前身生成可追溯的独立 active replacement，并将规则复用统计限定为模型调用前命中。
- 收紧 V2 语义匹配的 `match_mode` 门禁，并让 template-set 的 feature_type、组件、模板锚点证据缺失或不兼容时拒绝实体复用；canonical template-set 规则使用确定性的严格存储键，避免覆盖语义规则。
- 修复损坏的 `approved_rule_v2` 回退到 V1 匹配路径的问题，以及数据库 reader、legacy import、治理状态变更和 rollback 对规则 identity 的静默覆盖或无条件升级。
- 修复审批批准后的跨任务 pending Candidate 持久化收敛、重启恢复和重复审批幂等，并保证 group reject 不修改已结束 Candidate。
- 修复持久化审批队列在全量 Candidate 聚合后的 logical Group 分页、游标校验、全局统计和代表性证据脱敏。
- 统一 standalone Dashboard 与 Django facade 的审批校验错误映射，补齐 422 validation 响应，并验证无当前 Job 时的 review/queue/export 路由。
- 补强 SQLite/PostgreSQL 共享存储的并发复用计数、终态审批组保护和无事件刷新恢复，避免跨进程并发与 Worker/Reviewer 时序造成状态回退。
- 持久化 Candidate、Job 快照和文件事件写入现在递归剔除原始日志、样例、消息及凭据字段，保持审批、模型和审计边界不泄漏敏感内容。

## 1.36.1 - 2026-09-01

### Fixed

- 修复同一 Drain3 根因因 feature_type、组件 wrapper 或模板集合差异被拆成多个待审批组的问题。
- CNI IP 耗尽现在优先于 generic CNI/PodSandbox wrapper 语义，并兼容历史 V1 审批规则。
- 修复人工审批页面依赖当前浏览器 Job Snapshot，刷新或重新进入后看不到数据库 pending Candidate 的问题。
- 人工审批页改为从持久化全局审批队列加载，并按 canonical problem_code 聚合。
- 修复 `/review` 路由刷新后丢失，以及审批页显示默认模型而不是实际 Candidate 执行模型的问题。
- 批准或驳回一个语义审批组后，同组 pending Candidate 自动收敛。

## 1.36.0 - 2026-09-01

### Added

- 新增可选的 `kafka-python` Kafka 消费适配器和 Dashboard 启动接口；启用后按分区高水位流式消费，每批最多 10,000 条。
- 新增通用增量流水线：先提交脱敏数据库 Checkpoint，再提交 Kafka offset；任务可从已提交分区 offset 恢复，且不持久化 Broker 地址、凭据或原始日志。

### Changed

- 将 Kafka 来源从预留契约接入本地 Dashboard 和流式任务状态，默认仍关闭，避免未显式配置时建立 Broker 连接。

### Fixed

- 修复跨时间窗的同一风险实体重复写入特征任务表导致 SQLite `UNIQUE constraint` 和 HTTP 500；创建特征任务前会合并实体窗口、模板计数和时间范围。

## 1.35.2 - 2026-09-01

### Changed

- 完成 Dashboard 识别工作台的视觉与导航文案更新，保持 React 构建产物和 Django 静态包一致，并统一版本标识为 `1.35.2`。

### Fixed

- 修复 Drain3 风险候选按节点和时间窗重复进入审批的问题：新增稳定 `problem_code`、`approval_key` 与 Approval Group。
- 审批后自动收敛同一问题的 pending Candidate，并在模型调用前复用已批准规则，保留候选发生记录和规则复用审计。

## 1.35.1 - 2026-08-23

### Fixed

- 新增 `0019` SQLite/PostgreSQL 迁移，为 Candidate 反馈建立 `(candidate_id, job_id)` 复合唯一引用，阻止并发跨 Job 重挂载产生不一致反馈；SQLite 重建失败会完整回滚并可修复后重试，同时保留已有反馈历史与幂等重试。

## 1.35.0 - 2026-08-23

### Added

- 新增 M23 Central Continuous Learning 持久化基础：Candidate 人工反馈追加记录与幂等键、Drain Dataset family/revision/hash/lifecycle 元数据，以及标注和复核的 Dataset 摘要引用。
- 新增 SQLite/PostgreSQL 对等 `0018` migration、跨 Provider SQL Repository、旧 Dataset 元数据回填和内容摘要锁定；不引入模型 Worker、自动批准或生产资产发布。

### Security

- Candidate 反馈保持追加式历史，禁止通过幂等重试覆盖原决策；Dataset 记录递归拒绝原始日志、样例、凭据、Token、DSN、鉴权头和 Cookie。

## 1.34.0 - 2026-08-13

### Added

- 新增固定角色 Multi-Agent DAG：证据专家与规则专家可按显式依赖并行执行，特征专家在依赖完成后生成经过确定性 Evaluator 的待审批 Candidate。
- 新增 DAG Compiler、Scheduler、Worker、Retry、全局 ToolCall 预算、超时、取消、幂等、Checkpoint 恢复和只读 Replay；禁止环、未知角色、客户端工具注入、动态 Agent 与递归工作流。
- 新增 SQLite/PostgreSQL 对等 `0017` migration 与 4 张工作流表，持久化工作流定义、Run、节点 Checkpoint 和追加式事件。
- 新增 Dashboard、Django PACAS/RBAC 与 Airflow `logrisk_agent_workflow` 接口；生产调度仅传稳定的工作流 Run/请求 ID，分派失败会持久化为可审计失败状态。
- 新增“AI 工程 → 工作流编排”页面，可组合固定角色、编辑依赖和预算，并查看 DAG 状态、节点日志、事件、Artifact、人工 Gate、暂停、取消与节点重试。
- 工作流 Run 现在会锁定提交时的模型 Profile、连接和 Prompt 哈希，节点重试、恢复与子 Agent 均复用同一运行快照，避免运行期间配置变更造成漂移。
- 创建工作流 Run 时强制校验快照一致性、连接可用性和凭据配置；恢复中断节点会清理旧子 Run 引用，避免使用失效配置或重复挂接执行记录。

### Security

- 工作流默认关闭，只接受聚合脱敏 Evidence；递归拒绝原始日志、样本、凭据、Token、DSN、鉴权头和 Cookie。
- Agent 工作流不能批准、导出、发布规则、执行 RCA/修复或绕过人工审批；不提供任意网络、Shell、文件或数据库工具，也不自动切换模型 Provider。

## 1.33.0 - 2026-08-12

### Added

- 新增可选的受控 Agent 日志智能运行：模型只生成严格结构化、顺序执行的白名单工具计划，并受步骤数、工具成本和超时预算限制。
- 新增 SQLite/PostgreSQL 对等 `0016` migration 与 5 张 Agent 领域表，持久化 Run、步骤、工具调用、脱敏产物和追加式事件，支持恢复、暂停、继续、取消、幂等重试与只读 Replay。
- 新增脱敏 Evidence、批准规则、知识资产、确定性 Evaluator 和待审批 Candidate 五类工具；Candidate 只有通过 Evaluator 后才能登记，且不会自动批准、导出或进入规则库。
- 新增 Dashboard Agent API、Django 4.2 PACAS/RBAC 控制面和 Airflow 2.3.2 `logrisk_agent_run` DAG；生产调度只传递 Run/请求 ID，执行发生在 Celery Worker。
- 新增“AI 工程 → Agent 运行”页面，展示运行状态、预算、计划步骤、ToolCall、Artifact、失败摘要和审计事件，并提供暂停、继续、取消、重试、只读回放与人工审批跳转。
- Agent 服务重启后可恢复排队、规划中与运行中任务；中断步骤会回到待执行状态，同一锁定步骤最多自动重试一次且不会重新规划或切换 Provider。

### Security

- Agent 功能默认关闭；Planner 不接收原始日志，工具注册表递归拒绝 `samples`、`raw_sample`、原始日志、API Key、Token、密码、DSN、鉴权头和 Cookie。
- Agent 无批准、导出、规则发布、RCA 或自动修复能力；Django 写操作继续依赖外部 PACAS/RBAC，Airflow DAG conf/XCom 不携带 Evidence、Prompt 或模型内容。

## 1.32.0 - 2026-08-10

### Added

- 新增知识包中心与 `.logrisk-package.zip` 离线包格式，支持 Drain3 配置、语义词典、特征 Prompt、风险语义、批准规则候选和 Gold Dataset 的 Manifest、SHA256、版本范围与精确依赖校验。
- 新增跨 SQLite/PostgreSQL 的知识包注册表迁移 `0015`，记录包版本、资产状态、导入阶段、受控 Artifact 路径和脱敏审计事件；包内容不写入数据库。
- 新增知识包上传、只读预览、确认安装、资产逐项登记候选、版本退休和审计查询 API，并加入 Dashboard “数据治理 → 知识包中心”工作区与内置示例包下载。
- 新增 `python -m logrisk.knowledge_packages.archive build|validate` 离线命令；Prompt、Drain3、语义、风险语义和 Gold Dataset 资产通过现有候选服务登记，规则候选保留为待人工审查引用。

### Security

- 知识包拒绝 Zip Slip、绝对路径、符号链接、脚本/插件、远程地址、未知扩展名和超限压缩包；Gold Dataset 禁止 `samples`、原始日志、Token、密码、DSN 等敏感字段。
- 安装后的资产默认禁用；登记候选不等于生产发布，不会绕过人工审批或改写当前 Drain3、Prompt、语义词典和规则配置。数据库、Trace、错误与审计只保存摘要和操作元数据。

## 1.31.1 - 2026-08-04

### Fixed

- 修复 PostgreSQL 内置风险语义种子向 `BOOLEAN` 字段写入整数导致应用容器启动失败的问题。
- 修复 `PostgresCursor` 无法被现有 Store 迭代，导致 PostgreSQL 模式恢复任务时启动失败的问题。
- 修复 Airflow 2.3.2 DAG 缺少 `start_date`、动态映射错误传递队列参数，以及默认队列未被 Celery Worker 消费的问题。
- 修复 Drain3/特征批次为空时动态映射跳过下游任务、任务长期停留在排队状态的问题；空任务现在可正常完成并收敛编排状态。

## 1.31.0 - 2026-08-03

### Added

- 新增框架无关的 LOGRISK Application Container；Django、Airflow 与本地 Dashboard 后续可复用同一组数据库、模型、规则、任务、运行时、评测和发布就绪服务，避免复制业务装配逻辑。
- 本地 Dashboard 已改为仅承载 HTTP 路由与静态页面，服务装配迁移至 `logrisk.application`；Airflow Worker 不会触发本地服务启动时的流式任务中断或历史文件导入。
- 新增跨 SQLite/PostgreSQL 的 Airflow 编排运行状态表与乐观并发仓储，持久化调度、心跳、取消、完成和可恢复分派状态；外部编排错误仅保存脱敏摘要，不保存凭据或任务内容。
- 新增受控共享 Artifact 存储：上传完成后以 SHA256 校验、同目录临时文件和原子替换写入 `LOGRISK_SHARED_ROOT`；数据库与任务快照仅保存共享根目录内的相对路径。
- 新增仅依赖标准库的 Airflow 2.3 REST v1 适配器，可安全触发、查询和取消 DAG Run；DAG conf 只传递任务、编排运行和请求 ID，错误与凭据均不会回显或持久化。
- 新增可安装的 Django 4.2.16 App 基础层，提供严格生产配置、可替换 PACAS/RBAC Django User 身份适配和共享服务工厂；不创建 Django Model、迁移或本地账号体系。
- 新增框架无关的核心只读 API Facade；本地 Dashboard 与 Django 共享健康、运行就绪、模型画像、Prompt、规则治理和发布就绪响应逻辑，避免并行维护两套业务查询实现。
- Django 新增受 PACAS/RBAC 身份与角色约束的特征任务提交接口：任务和编排记录先持久化，再触发 Airflow；触发失败会保留可审计的 `dispatch_failed` 状态且不执行本地回退。
- 新增 Airflow 2.3.2 可部署 DAG 与延迟装配的任务入口；DAG 解析不连接数据库、模型或共享目录，Task/XCom 仅传递稳定 ID、状态和计数。
- Django 新增受 PACAS/RBAC 保护的特征审批、受控导出与发布就绪校验接口；这些操作与本地 Dashboard 复用同一 API Facade，并写入仅含操作元数据的运行审计记录。
- 新增 Django 可分发静态包：React 纯静态产物可通过 `sync_django_static.sh` 确定性同步至 `logrisk_django/static/logrisk/`，支持 `collectstatic` 与 API 优先的 SPA 回退。
- Airflow DAG 补齐预处理、Drain3 分区、模板合并、规则复用、模型批次与校验阶段，并按 `logrisk_cpu_pool`/`logrisk_llm_pool` 和 Celery 队列进行基础动态映射；模型实体失败会准确收敛为失败编排状态。
- Django 生产适配层改为不在启动或 Airflow Worker 初始化时自动迁移数据库；新增 `logrisk_check`、`logrisk_migrate` 和 `logrisk_reconcile_dispatch` 管理命令，用于显式检查/迁移与恢复待分派任务。
- 新增 Django/Airflow 生产部署指南、无密配置示例和数据库调用关系说明，覆盖独立数据库、共享目录、Celery 队列、显式迁移、安全边界与回滚流程。
- 新增上传预处理的独立 `logrisk_input_preprocess` DAG、跨 SQLite/PostgreSQL 输入编排状态与 Django 分片上传接口；上传日志仅以受控共享目录路径保存，DAG conf/XCom 只传输入任务、编排运行和请求 ID。Django/Worker 不再把跨进程已排队的特征任务误标为中断，并会从运行时数据库刷新 Airflow 写回的任务状态和事件。
- Django 生产适配补齐模型连接、模型画像、Prompt 版本、规则治理、Retention 与数据库候选配置的受控写接口；所有写操作统一经过 PACAS/RBAC 身份、乐观版本校验和脱敏运行审计。
- 新增规则治理的详情、复审队列、状态变更、反馈、回滚以及 Airflow 编排运行的取消/重试接口；取消和重试只推进持久化状态，不在 Django 进程内启动模型任务。
- 新增风险语义规则的创建、覆盖、编辑、校验、发布、停用、恢复默认、回滚与导入接口，内置规则保持只读，审计事件不保存操作备注或规则正文。
- 新增 Drain3 数据集、标注、评测、候选配置和调参任务的 Django 受控接口，并新增 Benchmark Suite、Run、取消、对比和门禁评估接口，复用现有 SQLite/PostgreSQL Repository。
- 新增 Airflow 运行状态同步接口与输入预处理编排详情接口；Django 只校验稳定的 DAG Run 标识和生命周期状态，使用乐观锁更新本地记录，并将 Airflow 健康状态单独暴露给运行中心。
- 新增 `logrisk_reconcile_runs` 管理命令，支持 `--dry-run` 查询活动 DAG Run 并在停滞或 Worker 异常后安全收敛本地状态；不复制 DAG conf、XCom 或日志内容。

## 1.30.0 - 2026-07-31

### Added

- 新增发布就绪中心：可在 Dashboard 的“系统 → 发布就绪”执行确定性、只读发布前检查，覆盖运行时/数据库迁移、前端静态包、基础配置、默认模型 Profile 与连接、默认 Prompt、Drain3、语义词典、多来源规则和 Benchmark 门禁。
- 新增 SQLite/PostgreSQL 对等 `0012` migration，以及 `release_validations`、`release_validation_checks` 两张表；结果以目标版本和幂等键保存，支持查看最近记录、历史和脱敏诊断。
- 新增 `/api/release-readiness`、`/history`、`/diagnostic` 和受外部身份保护的 `/validate` API；校验不会调用模型、迁移数据库、切换配置或自动发布。
- 新增发布就绪 React 页面，显示总体状态、通过/复核/阻断计数、检查明细、版本输入、校验历史和复制诊断信息入口。

### Security

- 发布校验仅保存脱敏状态和有限元数据；不会记录原始日志、样例、Prompt 正文、模型内容、API Key、Token、密码或 DSN。
- `blocked` 状态阻止“可发布”结论；`warning` 仅提示人工复核，系统不自动绕过或修复任何检查。

## 1.29.0 - 2026-07-30

### Added

- 新增 M17 多来源智能关联：对 kernel、kubelet、containerd、podlog、audit 和 journal 的脱敏模板观察按明确实体、显式层级与时间窗口生成跨来源证据链。
- 新增节点、命名空间、Pod、容器和设备实体路由，支持人工配置的确定性别名；跨集群与缺少可靠实体标识的数据不会被强制关联。
- 新增 SQLite/PostgreSQL 对等 `0011` migration、5 张领域表、追加式规则审计以及摘要、实体、时间线、关联详情和规则 API。
- Dashboard 新增“多来源关联”工作区，展示来源覆盖、实体目录、跨来源时间线和可控关联规则。
- 多来源关联新增可视化规则编辑：可维护规则名称、启停状态、来源组合、时间窗口、最低风险分、最低出现次数和置信度；保存采用版本校验并写入脱敏审计。
- Dashboard 顶栏新增“帮助”入口，后端提供 `/help` 离线管理员手册；手册采用 LOGRISK 应用图标，并补充多来源关联规则的边界、字段说明和操作流程。
- Dashboard 导航归纳为“分析工作台、AI 工程、规则与风险、数据治理、系统”五个可折叠分组；保留所有原有入口、路由和玻璃选中效果，切换页面时自动聚焦当前分组。
- 调整分组导航文字尺寸并移除项目数量标记，提升可读性并减少无关视觉信息。
- 帮助手册新增离线章节搜索，并补齐折叠导航、帮助入口、AI 分析观测与安全 Replay 的使用说明。
- 修复帮助搜索后目录仍显示全部章节的问题；匹配外的目录项现在会明确隐藏。

### Changed

- Drain3 仍只学习 `message_core`；实体路由位于归一化之后，实体键与层级关系随模板事件和聚合窗口透传，不改变模板树、参数或脱敏规则。
- 大文件、Checkpoint 恢复和直接分析完成风险评分后，自动写入脱敏多来源观察并执行幂等关联。

### Security

- 多来源关联不使用 LLM、模糊字符串匹配或 RCA 推断；持久化与 API 均排除原始日志、样例和 `message_core`。

## 1.28.0 - 2026-07-29

### Added

- 新增 Production Runtime 领域：统一的任务目录、存储配额、Retention 预览/执行、运行状态、健康检查、就绪检查和脱敏审计。
- 新增 PACAS/RBAC 外部身份边界：仅信任配置的代理 CIDR 与身份 Header；生产写请求可按角色失败关闭，本机开发继续支持显式 loopback bypass。
- 新增 `runtime_policies`、`runtime_maintenance_runs`、`runtime_quota_snapshots` 和 `runtime_audit_events`，并提供 SQLite/PostgreSQL 对等 `0010` migration 与数据字典记录。
- 新增 Dashboard“运行中心”，展示就绪状态、跨域任务、任务排序、存储用量、Retention 策略、人工确认清理、审计记录与可复制诊断信息。
- 新增离线 HTML《LOGRISK 完整管理员使用手册》及 8 张脱敏界面截图，覆盖日志分析、审批导出、AI 工程、规则与语义、Drain3 评测、流式处理和生产运行操作。

### Changed

- 上传与分析在接受前重新计算存储用量；超过硬限制时返回稳定的 `507 runtime_quota_exceeded`，避免继续写满本机或生产磁盘。
- Retention 只处理受控根目录中的已完成/失败任务产物，跳过运行任务、原始来源和导出物；执行后同步清理对应 Artifact 元数据。
- 所有 Dashboard 写请求追加脱敏通用审计事件；运行策略使用乐观版本校验，冲突返回 `409 runtime_version_conflict`。

### Security

- 不新增本地用户、Bearer Token、密码、会话或第二套 RBAC；不会持久化认证 Header、Cookie、Token、API Key、DSN、模型内容或原始日志。

## 1.27.0 - 2026-07-28

### Added

- 新增 AI Observability 2.0：以 Observation 汇总任务，以 Span 展示输入、Drain3、规则复用、Evidence、Prompt、模型、解析、Schema、Evaluator、候选和审批链路。
- 新增按阶段与状态筛选的时间线、Span 详情、阶段成功率、P50/P95 延迟、模型 Token 用量和可选 Profile 单价成本指标；旧版 AI Trace 保持兼容。
- 新增安全 Replay：历史结果重放不会调用模型；原模型重放必须人工确认并锁定来源 Prompt、Profile、Provider、Evidence 与模型参数。
- 新增 SQLite/PostgreSQL 双模式 Observation、Span、Replay 和 Replay 事件表，并在数据字典中记录用途与 PostgreSQL 映射。

### Security

- Observation 和 Replay 仅保存聚合、脱敏快照，不保存原始日志、模型凭据或数据库密钥。
- Replay 结果与正式候选、规则及审批链路隔离，不会自动写入业务资产，也不会切换或降级模型 Provider。

## 1.26.0 - 2026-07-27

### Added

- 新增文件增量来源契约、文件身份校验、已提交字节 Offset Checkpoint 和有界批次处理；中断任务可从最后成功提交点继续，已提交批次不会重复写入未知模板队列。
- 新增跨 SQLite/PostgreSQL 的流式任务、批次提交、未知模板队列和审计事件数据模型，以及“流式处理”工作区和任务恢复 API。
- 新增 Kafka 消费适配器预留契约：支持显式注册内部 Adapter、Topic、Consumer Group、Partition Offset、Bootstrap 环境变量名和 adapter ID，但默认禁用且不含 Kafka 客户端或 Broker 连接。

### Changed

- 大文件上传任务会创建独立流式状态，持续上报 Checkpoint、批次提交数和处理吞吐；服务重启时遗留运行任务改为中断，需人工恢复。

### Security

- 流式状态、未知模板和审计记录仅保存 Drain3 脱敏模板与聚合统计；拒绝 `raw_sample`、`samples`、`message`、`content` 等原始日志字段。
- 文件身份或 Drain3 配置摘要不一致时任务进入冲突状态；Kafka 凭据、Token、密码和原始消费记录不持久化，也不由 Dashboard 读取。

## 1.25.1 - 2026-07-24

### Added

- 新增受控 `extension` 模型 Provider、显式适配器 allow-list 与可提交的 Token 鉴权模板；内部团队可在独立文件中实现 Token 刷新、签名、私有请求和响应解析。
- 模型画像新增扩展适配器连接配置，支持适配器 ID、逻辑凭据到环境变量名映射、非敏感配置、能力展示和连接测试。
- 新增 [本地扩展模型 Provider 开发指南](LOCAL_PROVIDER_DEVELOPMENT_GUIDE.md)，约束弱模型二次开发的允许范围、禁止范围和验收步骤。

### Security

- 扩展连接仅持久化环境变量名，不保存 Token、密钥、Cookie、签名原料或鉴权响应；扩展调用错误与原始输出会按已配置凭据值脱敏。
- 适配器默认拒绝未经内部补全的真实调用；未注册适配器、缺失凭据映射和敏感扩展配置均会明确失败，不自动回退到其他 Provider。

## 1.25.0 - 2026-07-23

### Added

- 新增 LOGRISK 橙色应用图标资源，并作为浏览器标签页、Edge 快捷方式和移动端图标使用。
- 新增 SQLite/PostgreSQL 双模式运行数据库；SQLite 继续为默认本地 Provider，PostgreSQL 通过显式环境变量或命令行配置启用，且不会自动回退。
- 新增 PostgreSQL 版本化迁移、可选 `psycopg[binary]` 依赖、连接候选配置页面和停机 SQLite→PostgreSQL 元数据迁移工具（`--dry-run`、`--execute`、`--verify`）。

### Changed

- README 顶部展示新的 LOGRISK 应用图标，确保 GitHub 项目首页使用统一品牌标识。
- 首页顶栏改用新的 LOGRISK 应用图标，并移除 `FEATURE REVIEW` 副标题。
- GitHub 发布流程补充标准 Markdown 正文、可读 Release 标题与累积版本说明校验规则。
- 数据访问层统一支持 SQLite qmark 与 PostgreSQL 参数、UTC 时间、JSONB、布尔值、稳定排序和跨库 `ON CONFLICT`；迁移只保留文件路径元数据，不复制原始日志或产物本体。
- PostgreSQL 集成测试改用符合 libpq URI 规范的参数编码，并已在本机隔离 PostgreSQL 容器完成真实 SQLite→PostgreSQL 迁移校验。

## 1.24.2 - 2026-07-22

### Fixed

- 修复侧栏选中项顶部硬白色内阴影造成的断层，改为连续的轻量玻璃渐变过渡。
- 选中菜单文字恢复常规字重，避免出现不必要的粗体效果。
- 降低选中项底色、阴影与内反射强度，保留单色动态高光和透镜动画。

## 1.24.1 - 2026-07-22

### Fixed

- 修复部分屏幕分辨率下左侧功能菜单展示不完整的问题；菜单区域改为独立纵向滚动，并仅在内容溢出时显示橙色滚动条。
- 新增桌面侧栏折叠与窄屏抽屉菜单，窄屏不再横向渲染完整导航；支持遮罩关闭、切换页面自动关闭和无障碍状态说明。
- 移除菜单字符图标与底部系统边界卡片，未选中项保持纯白背景。
- 选中项改为悬浮玻璃质感，使用单色动态高光、平滑透镜放大和柔和阴影；系统启用减少动态效果时自动停用动画。

## 1.24.0 - 2026-07-22

### Added

- 新增统一“评测与基准”工作区，整合现有 Eval、Promptfoo、AI Trace、模型 Profile、Cache、Evaluator 和 Drain3 Quality 指标。
- 新增 Benchmark Suite、Run、Case Result、Gate、Artifact 和追加式审计 SQLite 数据模型；运行状态、进度、失败原因与执行快照可在服务重启后恢复查询。
- 新增 Fake Model、历史 Trace 回放和人工确认的真实模型运行模式；真实运行锁定 Prompt、模型 Profile、Case 数、超时、重试与预算，不自动切换 Provider。
- 新增统一指标归一化、Prompt 对比、模型排行榜、失败 Case 分类、质量趋势与基线/候选 Regression Gate。
- 新增 `/api/benchmark-center/` 领域 API，以及包含加载、空、失败、诊断复制和真实模型二次确认状态的 React 页面。
- 总览新增 AI Trace、模型 Profile、Prompt、Drain3 评测、Drain3 模板和 Canonical Case 的统一资产计数。
- 真实模型 Run 会固化 Prompt 内容、模型 Profile、Provider 连接、超时、重试和调用预算；执行期间配置变更不影响已创建 Run。

### Security

- Benchmark 只读取聚合、脱敏 Evidence 和评测元数据，不保存或展示原始日志；门禁结果不会自动修改 Prompt、模型 Profile、Drain3 配置或批准规则。
- Suite 写入会递归拒绝原始日志和 sample 字段；停用连接或未配置密钥的远端连接不能启动真实模型评测。

## 1.23.1 - 2026-07-21

### Fixed

- 修复人工审批选择 Drain3 证据模板后，模型生成的特征标题和标签被前端通用组件、级别字段覆盖的问题。
- 特征摘要改为组合模型摘要与当前选中的 Drain3 脱敏模板；切换模板时保留模型标题和标签，并更新对应模板证据。
- 审批证据区明确展示一个候选特征与多个 Drain3 证据模板的归并关系，并分别展示 Xid、风险类型、严重级别和模板 Hash，避免把多个证据模板误解为重复特征。

## 1.23.0 - 2026-07-19

### Added

- 新增可编辑风险语义库，内置 NVIDIA Xid/SXid、Kubernetes、Linux 内存/存储/网络/进程和容器运行时语义；Xid 35 与 Xid 79 等共享结构模板的日志可保留不同风险含义。
- 新增内置规则覆盖、用户规则、正负样例测试、版本历史、人工发布、停用、恢复默认、回滚、导入和导出能力；所有治理写操作进入追加式审计记录。
- 新增节点风险事件台账、幂等去重、日聚合和当前快照，明确区分风险事件数、日志命中次数与不同风险类型数。
- 新增确定性节点综合评分、配置化 Hard Override、评分解释、人工确认和恢复操作；AI 不参与生产风险等级判定。
- 新增 `/api/semantics` 与 `/api/node-risks` API，以及“风险语义库”和“服务器风险”React 页面。

### Changed

- 小文件和大文件流水线在 Drain3 模板化后、风险实体聚合前执行风险语义匹配，并将节点风险写入现有统一 SQLite 数据库。
- AI Evidence 可携带有界的风险类型、语义版本和脱敏字段，但排除动作元数据、原始日志和自动处置信息。
- SQLite 数据字典升级到 v5，新增风险语义版本、校验、审计、节点风险事件、日聚合、快照和幂等写入表。

### Security

- 节点风险台账只保存确定性语义、脱敏字段和 Evidence 引用，不保存原始日志；建议动作仅作为审计元数据，不执行自动修复或 RCA。

## 1.22.0 - 2026-07-18

### Added

- 新增批准规则生命周期治理，支持 `active`、`disabled`、`under_review`、`deprecated` 和 `archived` 五种状态；只有启用规则参与特征匹配。
- 新增不可变规则版本、误报/有效反馈、追加式审计事件和乐观版本校验；状态变更与回滚均返回 Request ID、规则 ID 和最新版本。
- 新增规则健康度计算，展示 7/30 天命中、最后命中、跨集群命中、30 天误报率、复审时间、健康分和复审原因。
- 新增 `/api/rule-governance/` 领域 API，覆盖分页列表、详情、复审队列、状态操作、反馈和确认回滚；保留 `/api/rules` 兼容接口。
- 规则治理页面新增资产指标、状态筛选、健康度列表、复审工作台、版本树、回滚确认、审计记录、加载/空/失败状态和诊断信息复制。

### Changed

- SQLite 新增规则治理迁移；既有规则自动迁移为 `active`、版本 `v1`，旧文件导入继续保持幂等。
- 规则复用事件新增任务、实体和集群信息，用于计算跨集群健康指标。
- 数据字典补充规则资产、版本、反馈和审计表及 PostgreSQL 映射说明。

### Security

- 规则治理仅保存脱敏规则、Lineage 和操作元数据，不新增原始日志持久化或模型输入。
- 回滚以追加新版本实现，不覆盖历史记录；并发写入通过 `expected_version` 冲突校验阻止。

## 1.21.0 - 2026-07-16

### Added

- 新增内置 `qwen3.5:9b-mlx` 模型 Profile，使用本机 Ollama 连接、262144 tokens 上下文、12000 tokens 推荐输入预算和 2000 tokens 输出预算。
- 新 Profile 默认使用 `feature_extract_v3_compact_strict_json_en`、JSON Schema 结构化输出并关闭 Thinking，现有默认 Profile 保持为 `qwen3_1_7b_fast`。
- 新增幂等 SQLite 迁移，为已有数据库补充 9B Profile，保留用户当前默认 Profile 和已有同名配置。

### Fixed

- 修复 `feature_extract_v1`、`feature_extract_v2_compact_en` 和 `feature_extract_v2_strict_en` 仍使用六字段示例，导致模型稳定遗漏 `tags` 与 `selection_reason` 的严重输出契约冲突。
- 统一全部内置特征提取 Prompt 为八字段契约，明确 `feature_type` 使用 `lowercase_snake_case`，并移除 v1 整体 Markdown 代码围栏。
- 启动时自动把 SQLite 中仍使用旧契约的当前 Prompt 追加升级到修复后的种子版本，保留全部历史版本；后续保存缺少必填字段的特征 Prompt 会被拒绝。

## 1.20.1 - 2026-07-16

### Fixed

- 修复模型画像页点击“保存 Profile”没有可见反馈的问题；按钮现在显示保存中、成功或错误状态。
- 修复 `recommended_input_tokens` 和 `max_output_tokens` 错误写入 Evidence Budget、顶层配置未更新的问题。
- 修复页面回传的派生 `options.num_predict` 覆盖新输出预算的问题；派生的 Thinking、输出长度和结构化模式不再作为可编辑 options 持久化。
- 将 `qwen3.5:4b-mlx` 默认输出预算从 900 提升至 1600 tokens，降低多特征 JSON 因截断而缺少 `tags` 或 `selection_reason` 的概率。
- 新增 SQLite 迁移，自动清理历史 Profile 中的派生 options，并仅将仍使用 900 默认值的内置 4B Profile 升级为 1600。

### Documentation

- 重构 README 为面向使用和部署的产品说明，删除内部里程碑与 Phase 表述，并按快速开始、日志处理、模型配置、治理、存储、安全和测试重新组织内容。

## 1.20.0 - 2026-07-16

### Added

- 新增 Ollama 与 OpenAI-compatible API 连接管理，支持新增、编辑、启停和连接测试；模型 Profile 通过 `connection_id` 绑定连接。
- 新增 `/v1/chat/completions` Provider，支持 `json_schema`、`json_object` 和 `prompt_only` 三种结构化输出模式，并兼容原始 JSON 与 Markdown fenced JSON。
- 新增 SQLite 运行时数据层、版本化 SQL 迁移和 `database/schema.yaml` 数据字典；任务、Prompt、规则、Trace、缓存、指标、上传元数据、Drain3 治理和语义词典统一持久化。
- 新增旧 JSON、JSONL、YAML 和 Prompt 历史的 SHA256 幂等导入；原始上传、分片、Drain3 状态和导出物继续保留在文件系统。
- 模型画像页面新增 API 连接管理、Provider 状态、连接选择和结构化输出模式配置。

### Changed

- 仓库中的 Prompt、模型 Profile、风险规则、Drain3 基线和内置语义词典改为首次启动种子；初始化后以 SQLite 为运行时权威来源。
- 新建任务锁定连接、模型 Profile、模型和 Prompt 快照；自动重试始终使用同一 Provider，不进行隐式降级。

### Security

- API Key 仅按环境变量名引用，不保存真实密钥到 SQLite、Trace、日志、错误消息或前端响应。
- Ollama 与远端 Provider 均只接收聚合、脱敏 Evidence，继续禁止发送原始日志。

## 1.19.2 - 2026-07-16

### Fixed

- 修复 Ollama Thinking 开关错误放入 `options` 导致 Qwen3.5 忽略 `think=false`、思考耗尽 `num_predict` 且结构化内容为空的问题；Thinking 现在按 `/api/chat` 顶层字段发送。
- 当模型因 Thinking 耗尽输出预算且未返回内容时，记录明确的 `parse_failed` 原因，便于在 AI Trace 中区分普通 JSON 解析失败。

## 1.19.1 - 2026-07-15

### Fixed

- 修复语义词典内容无法选中复制的问题；切换 Linux、Kubernetes、NVIDIA GPU 或容器运行时词典时，语义测试台现在会同步对应组件和示例日志，并清空旧测试结果。

## 1.19.0 - 2026-07-15

### Added

- 新增 M11.5 确定性语义增强层，首期识别 HTTP 状态码、errno、exit code、signal、NVIDIA Xid 和 Kubernetes Reason，并生成 Typed Parameters。
- 新增 Linux、Kubernetes、NVIDIA 和容器运行时四类只读内置语义词典。
- 新增按词典独立演进的文件化候选版本库，支持追加式版本、校验报告、人工发布、活动指针、审计回滚和任务可锁定快照。
- 小文件与大文件流水线支持锁定词典快照，在不改变 Drain3 结构聚类的前提下，将有界语义字段、标签和 Typed Parameters 传递到模板窗口、风险实体与脱敏 Evidence。
- 新增语义词典列表、版本、候选保存、校验、人工发布、回滚、单日志测试和模板语义摘要 API；大文件任务持久化创建时锁定的完整安全快照。
- 质量中心新增“语义词典”页面，提供独立词典状态、只读内置规则、自定义扩展编辑、单日志语义测试、Typed Mask、版本历史、校验、发布和回滚操作。

### Security

- 语义提取不调用 LLM，不生成 RCA 或处置建议，也不额外持久化原始日志。

## 1.18.0 - 2026-07-15

### Added

- 新增文件化 Drain3 配置版本库，以只读 `configs/drain3_recommended.ini` 为系统基线，支持候选配置、完整 INI 快照、参数与脱敏正则校验、发布指针和审计回滚。
- 新增 Drain3 配置治理 API；候选配置必须关联同版本、同 Hash 且通过质量门槛的评测任务，发布与回滚均要求人工确认。
- 普通上传与大文件任务在创建时锁定当前活动配置 ID、版本、Hash 和快照路径，配置切换只影响后续新任务。
- 质量中心新增“Drain3 配置”页面，提供配置版本库、结构化算法参数、脱敏规则列表、INI 原文、基线差异、配置校验、评测关联、人工发布和回滚操作。
- 配置详情支持切换并查看全部历史版本；历史版本保持只读，可作为回滚目标，最新候选版本继续采用追加式保存。

## 1.17.1 - 2026-07-14

### Fixed

- 统一 M11 质量中心与系统设置的字号、间距、按钮、表单、状态标签和卡片样式，修复页面出现重复工作台标题及浏览器原生控件破坏视觉一致性的问题。
- 标注工作台改为可选择的模板队列与审核详情联动布局；可疑模板增加问题分类筛选；配置对比改为字段级参数差异表。
- 模板管理增加搜索、组件和状态筛选，发布管理增加人工治理阶段展示，并补齐窄屏响应式布局。

## 1.17.0 - 2026-07-14

### Added

- 新增 M11 Drain Template Quality Center，支持 Gold Dataset、人工簇标注与复核、有标签/无标签/稳定性/下游/性能指标以及 Profile 对比。
- 新增 kernel、kubelet、containerd、audit、podlog 五类候选 Drain3 Profile，并提供带硬门槛的 Grid Search 排序基础能力。
- 新增版本化 Drain3 模板治理：编辑、忽略、合并、恢复、软删除、历史和回滚均保留追加式审计记录。
- 新增“评测中心 · 模板质量”和“系统设置”页面，覆盖质量概览、标注工作台、可疑模板、配置对比、模板管理和发布管理。
- 前端支持连接任意 HTTP/HTTPS LOGRISK 后端；可通过 `frontend/dist/config.js` 设置部署默认值，或在浏览器中测试并保存覆盖地址。
- Dashboard 新增 `/api/health`、Drain Quality API、可配置 CORS 和跨域预检支持。

### Changed

- Dashboard 分析结果自动登记脱敏 Drain3 模板，并应用当前模板覆盖版本；原始模板和 `template_hash` 始终保留。
- Profile promote/rollback 仅记录人工治理决策，不自动改写生产 Drain3 配置。

### Security

- CORS 默认不向未知来源开放，分离部署必须显式配置 `DASHBOARD_CORS_ORIGINS`。
- 模板治理不保存原始日志；生产有效变更要求人工确认和乐观版本校验。

## 1.16.2 - 2026-07-13

### Fixed

- 修复 Dashboard PID 文件过期后 `status`、`restart` 无法识别实际运行进程的问题。
- 启动时增加端口占用诊断、最长 5 秒存活确认和标准输入重定向，避免误报“已启动”后立即退出。
- 启动脚本继续采用轻量 `nohup` 后台进程，不注册 `launchd` 或其他常驻系统服务，降低对本机环境的影响。
- `foreground` 模式同步登记 PID，确保后续可使用统一脚本查询和停止服务。

## 1.16.1 - 2026-07-13

### Changed

- M10 生产加固改用双层模板标识：实例 Hash 保留集群/节点隔离，跨集群 Fingerprint 用于批准规则复用，并兼容旧版 `template_hash` 规则。
- Feature Job 改为 `state/feature_jobs/<job_id>/snapshot.json` 与 `events.jsonl` 文件持久化，不引入 SQLite；服务重启后恢复已完成任务，将运行中任务标记为 `interrupted`，且不会自动重放模型调用。
- Promptfoo 改为动态评测生产默认 Prompt，补齐严格 8 字段 Schema、模板/组件引用、业务预期、零误报、禁止表达和原始日志泄漏断言。
- M7 与 M8 统一读取 `eval_cases/canonical/`，Promptfoo 用例由确定性脚本生成。
- Drain3 参数提取默认关闭；多进程显式使用 `spawn`，默认最多 4 个 Worker 并保留 1 个 CPU 核。
- 大文件改为流式 Normalize、分区 Spool、Worker 按文件挖掘和增量聚合；增加 GZ 解压量、压缩比和单行字节限制。
- 批准规则库新增来源模型、Prompt、Lineage 状态和详情链路，支持 Rule 与 Trace 双向跳转。
- 新增 PR CI 质量门禁，覆盖 pytest、compileall、Shell、确定性 Eval 和 Promptfoo 用例漂移检查。
- 生产默认 Prompt 明确禁止将模板 Hash 复制为 `feature_type`，优先使用合法异常类别，并强化正常 INFO/驱动注册日志零误报约束。

### Fixed

- 修复旧模板 Hash 包含集群信息，导致相同异常模板无法跨集群复用的问题。
- 修复 Dashboard 重启后内存中的分析任务、候选特征和审批上下文全部丢失的问题。

## 1.16.0 - 2026-07-11

### Added

- 新增 M9 AI Harness 架构文档，集中说明处理链路、Prompt 版本、Trace、Eval、Cache 和 Rule Lineage。
- AI Harness 路线图 M1–M9 全部完成，形成从证据构造、模型调用、质量门禁、缓存、规则追溯到双层回归评测的完整本地链路。

### Changed

- README 当前版本更新为 `1.16.0`，补充本地状态文件位置和架构文档入口。
- AGENTS 增加 AI Harness 文件职责与外部观测平台延后接入约束。

### Decisions

- 暂不接入 Phoenix、MLflow 或 LangSmith；现阶段继续使用本地 JSONL Trace、Evaluator、Eval Runner 和 Promptfoo，避免增加服务部署和证据外发风险。

### Fixed

- 修复手工流水线脚本忽略项目 `.venv`、错误调用系统 Python 导致 Drain3 依赖缺失的问题。

## 1.15.0 - 2026-07-11

### Added

- 新增 M8 Promptfoo 本地 Ollama 回归评测、5 个特征识别用例及 JSON、禁止表达、模板 Hash 断言。
- Promptfoo 动态加载项目真实的 `prompts/feature_extract_v1.md`，并将测试 Evidence JSON 追加到模型请求中。

### Changed

- README 当前版本更新为 `1.15.0`，增加 Promptfoo 开发期评测命令。

## 1.14.0 - 2026-07-07

### Added

- 新增 M7 AI Eval Dataset + Eval Runner：`eval_cases/` 提供 5 个本地 AI 回归用例。
- 新增 `python -m logrisk.ai_eval.runner`，可读取 eval cases 并输出 `output/eval_results.json`。
- Eval 结果新增 `pass_rate`、`json_valid_rate`、`schema_valid_rate`、`template_reference_accuracy` 和 `forbidden_claim_count`。
- 新增 pytest 覆盖 runner 聚合指标、禁止表达、模板引用准确率和默认 eval case 清单。

### Changed

- README 当前版本更新为 `1.14.0`，增加 AI Eval Runner 使用说明。
- 大文件 Drain3 改为按“集群 + 节点 + 来源 + 组件”安全分区；不同分区由多进程并行处理，同一分区严格保留原始日志顺序和独占状态文件。
- 大文件预处理进度新增 Drain3 分区完成数，结果摘要新增并行状态、有效工作进程数和分区数。

## 1.13.0 - 2026-07-06

### Added

- 新增 Rule Lineage：人工批准特征写入规则库时记录来源 `job_id`、`candidate_id`、`trace_id`、Prompt、provider、模型和 evidence hash。
- 导出包中的已批准特征同步包含 lineage，便于外部审计规则来源。

### Changed

- README 当前版本更新为 `1.13.0`。

### Compatibility

- 旧版无 `lineage` 的 `approved_rules.json` 继续可读，规则匹配与复用逻辑不受 lineage 影响。

### Fixed

- 修复人工审批页“特征日志证据”只有第一条模板有选中态、第二条及后续模板不可选中的问题。
- 修复切换不同特征日志证据后，右侧人工审批面板仍显示旧证据信息的问题。
- 修复切换特征日志证据后，特征标题、摘要、标签和审批备注四个输入框不随当前证据更新的问题。

## 1.12.0 - 2026-07-05

### Added

- 新增 AI Cache / Dedup：同一 evidence hash、Prompt hash、provider 和模型组合重复分析时复用 `state/ai_cache.json`。
- 新增 `entity_cache_hit` Job 事件，AI 观测页和事件流展示 Cache 命中。
- Dashboard 指标新增 AI Cache 命中次数、命中日志量和合并后的节省 Ollama 调用收益。
- 新增 `AI_CACHE_ENABLED=0` 开关，便于调试 Prompt 或模型时临时关闭缓存。
- 新增模型画像与上下文预算：`configs/model_profiles.yaml` 支持按模型参数量、上下文窗口、默认 Prompt、Thinking 开关和 Evidence Budget 配置 Ollama 调用。
- 新增“模型画像”页面，展示当前 Profile、Thinking ON/OFF、Context Budget 和最终调用配置预览。
- 模型画像页新增“新增 Profile”和“保存 Profile”，支持复制现有配置并写回本地 `configs/model_profiles.yaml`。
- 内置 Profile 调整为用户指定的 `qwen3.5:4b-mlx`、`qwen3:1.7b`、`qwen3.6:35b-a3b` 和 `deepseek-v4:flash`。
- AI 分析观测和 Trace 详情新增 `model_profile_id`、Thinking 状态、Evidence 预算与裁剪元数据。
- 新增 `feature_extract_v3_compact_strict_json_en` Prompt，并作为默认日志特征识别模板，强化 `tags` 与 `selection_reason` 必填约束。
- 新建分析支持配置自动重试次数，模型单次返回缺字段、无效 JSON 或 Evaluator 拦截时可按配置重试该风险实体。
- 新增 10MB+ 大日志文件上传链路：前端自动分片上传，后端落盘到 `state/uploads/`，并通过异步 input job 生成 `output/uploads/{input_job_id}/result.json`。
- 新增大文件预处理进度展示，显示分片上传进度、后端预处理阶段和已解析记录数。

### Changed

- Cache 命中仍会重新执行 schema 校验和 Evaluator，只跳过模型调用，不跳过质量门禁。
- 当日 LLM 关联日志量只统计真实进入模型的日志量，不把 Cache 命中计入模型调用。
- Ollama 调用会合并 Profile 生成的 options，默认向 Qwen3 小模型传入 `think: false`、`temperature: 0` 和 `num_predict`。
- AI Cache signature 纳入 Thinking 开关，避免 Thinking ON/OFF 结果混用。
- `qwen3.5:4b-mlx` Profile 的 `num_predict` 从 1600 下调到 900，减少小模型冗长输出导致的结构化失败风险。
- 默认 Profile Prompt 切换到 `feature_extract_v3_compact_strict_json_en`，历史 v2 compact/strict 仍保留为可选模板。
- 小文件上传仍走原 `/api/inputs/analyze`，10MB 以上文件改走 `/api/uploads`、`/api/inputs/analyze-upload` 和 `/api/input-jobs/{id}`。
- README 当前版本更新为 `1.12.0`。

### Fixed

- 修复 `dashboard.sh status` 在服务已运行时可能误判“未运行”的问题。
- 兼容 Ollama 返回的 Markdown fenced JSON：仅当 `message.content` 是完整 ```json 包裹的 JSON 对象时剥离外壳，字段校验和 Evaluator 仍照常执行。
- 修复模型偶发遗漏 `tags` / `selection_reason` 时只能整实体失败的问题：任务会先按配置自动重试，最终仍不通过才标记失败。
- 修复 Prompt 详情“关联调用”按 `prompt_id` 误关联历史版本 Trace 的问题；现在只统计当前 Prompt hash 的调用。
- 修复前端上传文件选择器限制后缀的问题；现在可直接选择 Linux `messages`、`syslog` 等无后缀日志文件。

## 1.11.0 - 2026-07-02

### Added

- 新增 M4 Output Evaluator，模型输出通过基础字段校验后继续执行质量门禁。
- Evaluator 拦截不存在的 `template_hash`、`component`、实体引用、非法 `feature_type`、空标题/摘要和 RCA/处置建议越界表达。
- AI Trace 新增 `evaluator_result`，记录 passed、errors、warnings、score 和逐规则结果。
- AI 分析观测新增进入 Evaluator、Evaluator 通过/拦截、证据引用错误、RCA / 建议越界和质量门禁通过率。
- Trace 详情新增 “Evaluator 结果” Tab，人工审批候选特征展示质量门禁通过标识。

### Changed

- Ollama 特征识别在 Evaluator 未通过时终止该实体分析，不把被拦截结果送入人工审批。
- 观测接口的实体状态新增 model、schema、evaluator 状态和拦截原因。
- README 当前版本更新为 `1.11.0`。

## 1.10.0 - 2026-07-02

本次版本包含 `1.8.0` 之后的全部更新：`1.9.0` 与 `1.10.0`。

### Added

- 新增 `AI 分析观测` 页面：`/ai-observability`。
- 左侧工作区新增 `AI 分析观测` 导航入口。
- 新增任务级 AI 分析观测能力：
  - 当前运行任务；
  - 进入 AI 分析实体数；
  - 模型成功率；
  - 候选特征生成数；
  - Schema / Evaluator 拦截数；
  - 正常完成但无特征数量。
- 新增当前任务阶段进度：
  - 任务创建；
  - 实体筛选；
  - 规则复用；
  - Evidence 构造；
  - Prompt 加载；
  - 模型调用；
  - JSON 解析；
  - Schema 校验；
  - Evaluator；
  - 候选特征；
  - 人工审批；
  - 规则沉淀。
- 新增规则生成漏斗，用于解释风险实体到最终规则数量减少的路径。
- 新增最近 AI 事件流，用于查看 Job 分析过程中的关键事件。
- 新增实体级 AI 分析状态表，可区分规则复用、模型调用中、模型失败、解析失败、Schema 失败、Evaluator 拦截、无关键特征、已生成候选、等待审批、已批准和已驳回。
- Prompt 详情新增概览、Prompt 内容、关联调用和版本信息 Tab。
- Trace 详情新增概览、Evidence、Prompt、模型输出和校验结果 Tab。
- AI 调用追踪页新增 `job_id`、`trace_id`、`status` 和 `prompt_id` 过滤。
- 新增 AI 观测接口：
  - `GET /api/ai-harness/observability/summary`；
  - `GET /api/ai-harness/jobs/{job_id}/progress`；
  - `GET /api/ai-harness/jobs/{job_id}/events`；
  - `GET /api/ai-harness/events/recent`。
- 识别队列新增 `查看 AI 观测`。
- AI 观测页支持跳转 AI Trace、人工审批和批准规则库。
- Prompt 详情可查看关联 Trace，Trace 详情可查看对应 Prompt、模型输出和校验结果。

### Changed

- Dashboard 支持直接访问 `/prompts`、`/ai-traces` 和 `/ai-observability`。
- 运行中的 AI 观测页每 2 秒刷新，已完成任务自动停止轮询。
- README 当前版本更新为 `1.10.0`。
- `releas.md` 补齐 `1.9.0` 与 `1.10.0` 记录。

### Fixed

- 修复前端选择 Prompt 后未传入实际 Ollama 特征识别链路的问题。
- Trace 记录新增 `job_id`，识别队列可按 Job 准确查看关联 AI 调用。

### Verified

- `pytest -q`：88 passed。
- 前端 JS 语法检查通过。
- Shell 脚本语法检查通过。
- 浏览器验证 `/ai-observability` 页面可正常打开并展示布局。

## 1.9.0 - 2026-07-02

### Added

- 补齐 M1.5 AI Harness UI：Prompt 详情和 Trace 详情支持分 Tab 查看。
- AI 调用追踪页新增 `job_id`、`trace_id`、`status` 和 `prompt_id` 过滤。
- Dashboard 支持直接访问 `/prompts` 和 `/ai-traces`。

### Fixed

- 修复前端选择 Prompt 后未传入实际 Ollama 特征识别链路的问题。
- Trace 记录新增任务 ID，识别队列可按 Job 准确查看关联 AI 调用。

## 1.8.0 - 2026-07-01

### Added

- 新增 AI Harness Evidence Builder，统一构建发送给模型的脱敏证据包和稳定 evidence hash。
- 新增 Model Client 抽象、本地 Ollama Provider 和测试用 Mock Provider。

### Changed

- Ollama 特征识别改为复用 Evidence Builder 和 Model Client，保留原有提取接口、JSON Schema、低温度和 trace 行为。
- 模型 HTTP 调用从 `feature_extractor_ollama.py` 拆出，后续可继续扩展其他 provider。

## 1.6.0 - 2026-07-01

### Added

- 新增 `feature_extract_v2_compact_en` 和 `feature_extract_v2_strict_en` 两个默认 Prompt 库条目。

### Changed

- 默认特征识别 Prompt 切换为 `feature_extract_v2_compact_en`，备注为 `compact for 小参数模型`。
- `feature_extract_v2_strict_en` 备注为 `for 大参数模型`，供大参数模型场景手动选择。

## 1.5.0 - 2026-07-01

### Added

- Prompt 管理详情新增字段说明、当前版本编辑和保存功能。
- Prompt 保存时自动将旧内容写入 `state/prompt_versions.json`，形成版本历史。
- Prompt 详情新增历史版本列表，可查看历史 hash、保存时间、变更说明和旧内容。

### Fixed

- 修复 Prompt 列表中显示名、Prompt ID 与描述文本间距过小、内容连在一起的问题。

## 1.4.0 - 2026-07-01

### Added

- 新增 Milestone 1 UI：左侧工作区加入“AI 调用追踪”和“Prompt 管理”。
- 新增 `/api/ai-harness/status`、Prompt 列表/详情和 Trace 列表/详情查询接口。
- 首页新建分析区展示分析流程和 Prompt 选择；顶部展示当前 Prompt 与 Trace 状态。
- 识别队列和人工审批页增加 AI Trace 来源与查看入口。

### Changed

- Prompt Registry 支持配置元数据、默认 Prompt 查询和 Prompt 列表。
- Trace Logger 支持 JSONL 查询、筛选、今日摘要和禁用写入。
- 明确忽略内部 Milestone UI 开发说明文件，避免提交到 GitHub。

### Fixed

- 修复 Dashboard 重启脚本后台启动时依赖导出 shell 函数导致进程未稳定拉起的问题。

## 1.3.0 - 2026-07-01

### Added

- 新增轻量 AI Harness 里程碑 1：Prompt Registry、JSONL Trace Logger 和默认配置。
- 将 Ollama 特征识别 system prompt 外置到 `prompts/feature_extract_v1.md`。
- 每次 Ollama 特征识别完成后写入 `state/ai_traces.jsonl`，记录 prompt hash、证据 hash、模型输出、校验结果和耗时。

### Changed

- Trace 写入失败不影响主流程。
- 忽略内部开发路线目录，避免推送到 GitHub。
- README 明确项目 `.venv/` 的创建方式、固定路径和依赖校验命令。

## 1.2.1 - 2026-06-24

### Fixed

- 修复人工审批页隐藏候选特征列表、无法选择审批对象的问题。
- 审批页新增 Drain3 脱敏模板证据，展示模板、Hash、组件、类别、严重度、计数和时间范围。
- 进入审批页时自动选中首条特征，任务快照更新后自动修复失效选择。
- 修复启动脚本在中文 PID 提示中错误扩展变量、导致启动命令异常退出的问题。

## 1.2.0 - 2026-06-23

### Added

- 新增全局批准规则库；命中历史人工批准规则的实体自动生成已批准特征并跳过 Ollama。
- 新增 JSON、JSONL、TXT 和 LOG 统一输入，纯文本按非空行进入规范化、Drain3 和风险评分流程。
- 新增当日 LLM 关联日志量、实时/近 60 秒分析速度、ETA、规则复用量和节省调用统计。
- 新增 `scripts/dashboard.sh start|stop|restart|status` 后台进程管理。

### Changed

- 前端使用纯 React 静态文件重写为白底橙色运维台，不使用 Vite、CDN 或运行时构建。
- 新增 Drain3 实时压缩流、动态进度条、圆形规则收益和只读批准规则库视图。

## 1.1.1 - 2026-06-23

### Fixed

- 将风险实体状态与人工审批合并为同一个全宽工作区，通过“节点与识别状态 / 特征人工审批”选项卡切换，避免审批区域不可见。
- 修复工作区四个导航项无法点击的问题，改为可键盘访问的按钮并支持滚动定位和选项卡切换。

## 1.1.0 - 2026-06-23

### Added

- 新增真实风险节点汇总卡片，展示节点、集群、风险等级、关联日志量和识别状态。
- 新增原始日志量、待分析日志量、已分析日志量、Drain3 压缩减少量、模板窗口数和压缩率指标。
- 新增 Drain3 模板窗口详情，展示组件、模板、计数、时间窗口和关联实体。
- 导出包新增 `approved_risk_nodes`，仅汇总存在批准特征的真实节点。

### Fixed

- 修复“风险实体与识别状态”内容显示不全的问题，增加常驻滚动条和可拖动高度调节。

## 1.0.0 - 2026-06-22

### Added

- 初始日志规范化、Drain3 模板化、窗口聚合和风险评分流程。
- 初始本地 Ollama 关键特征识别、SSE 实时进度、逐特征人工审批和 JSON 导出 Dashboard。
