# 日志风险特征分析与审批系统

大结果引用创建的 FeatureJob 使用数据库分页执行。`GET /api/jobs/{job_id}` 返回精确 `entities_total`、`features_total` 与最多 100 条实体/候选预览，后续页使用 `?cursor={next_cursor}`；`preview: true` 表示当前页面不是完整审批输入。Dashboard 与 Django 显示预览范围并提供下一页，完整候选通过审批队列处理。普通小结果任务保持原详情协议。

引用任务先以 `building` 分页构建输入，全部实体持久化后才发布为 `queued`，规则复用在 Worker 执行时完成。背压或异常会留下不可执行的 `failed` 构建；进程中断留下的 `building` 同样禁止执行、单实体重试和 Agent 登记。可从原始完整结果引用重新创建任务，旧 staging 保留诊断，不作为完整输入。每个实体的候选、审批组、实体关联/完成状态与完成事件在同一事务提交；重启只继续未提交实体。分页在读取 JSON 前按 UTF-8 字节长度限制单页 1 MiB，单行超限明确拒绝。

分页 cursor 绑定任务/结果代次和筛选条件；它是 keyset 位置描述，不是权限凭证或带签名令牌。同一作用域内可从指定排序位置继续，超出最后一项返回空页；跨任务、代次或筛选条件的 cursor 会被拒绝。客户端应原样回传服务端提供的 `next_cursor` 以完整遍历。

<p align="center">
  <img src="frontend/logo/logrisk-app-icon-orange-v2.png" width="112" alt="LOGRISK 应用图标" />
</p>

当前版本：`1.49.1`。完整变更记录见 [`releas.md`](releas.md)。

### 当前功能与启动方式

「识别工作台 → 流运行总览」位于 `/` 与 `/streaming`。首屏显示服务器风险与模型 Token 用量。风险按北京时间统计，主机按集群和主机去重，恢复状态按异常组计数。Token 使用已入账的物理调用记录，覆盖正常特征识别与专家规划，展示输入、输出、分时趋势、模型贡献和这些调用的回执覆盖。缺少回执或单价时明确标注。

在「风险识别与特征流转」中可查看固定三专家的依赖、运行记录、校验和人工审批阶段。工作台同时展示已提交流批次的每日与累计处理条数、Drain3、已批准规则和今日待审批组数。跨任务重复处理仍计入批次条数，已核验的去重消费单独展示。待审批折线随当前会话采样增长，历史覆盖缺失时保留缺口。

Kafka 运行观测沿用所选消费组的落库前积压趋势、处理阶段差距、消费组积压、落库速率和结果发布等待。位点、任务与采样详情均可展开，位点差与已核验日志条数分别显示。

服务器风险总览位于 `/node-risks`，支持时间范围、主机筛选、分页和详情；日期证据、当前确定性判断与持久 HTML 日报使用同一套事实。基础总览可直接启动，日报模型执行默认关闭，来源配置 `configs/server_risk.yaml` 默认 `sources: []`，启动不会自动连接 Kafka。

在仓库根目录使用已有虚拟环境：

```bash
bash scripts/dashboard.sh start
bash scripts/dashboard.sh status
# 前台运行
bash scripts/run_dashboard.sh
```

后台与前台启动器不接收额外 Dashboard 参数。需要指定监听地址、端口或数据库时，直接使用实际 CLI；源码运行需要 `PYTHONPATH=src`：

```bash
PYTHONPATH=src .venv/bin/python -m pipeline.dashboard_server --host 127.0.0.1 --port 8080 --database state/logrisk.sqlite3
PYTHONPATH=src .venv/bin/python -m pipeline.dashboard_server --help
```

CLI 还支持 `--model`、`--ollama-url`、`--ollama-timeout`、`--database-provider {sqlite,postgres}`、`--database-url`、`--cors-origins`、`--enable-agentic` 和 `--enable-agent-workflows`。数据库连接秘密仍从环境变量读取，勿写入命令记录或配置；生产部署继续使用既有 PACAS/RBAC。

只有需要尝试日报时才显式启用 `LOGRISK_NODE_RISK_REPORTS_ENABLED=1`；该开关不代表真实 Ling 模型已经通过验收。先启动 HTTP 服务，再连接项目 MCP：

```bash
LOGRISK_MCP_API_BASE=http://127.0.0.1:8080 bash scripts/run_node_risk_mcp.sh
```

MCP 的实际参数只有 `--api-base`，由启动脚本从上述环境变量传入；七个固定工具及项目 Skill 见 `skills/logrisk-server-risk/SKILL.md`，不要求安装全局 Skill。SQLite 继续是默认数据库；迁移到 PostgreSQL 前必须停服务、备份并执行本页“停机迁移到 PostgreSQL”的 `--dry-run`、`--execute`、`--verify`，Django/Airflow 不自动迁移。

浏览器开发验收需要已有 Node、Playwright 及匹配浏览器；脚本默认使用正常模块解析 `playwright`，可用 `LOGRISK_PLAYWRIGHT_PATH` 指定已有模块路径。产品已提交的前端运行包不要求这些开发依赖。

### 1.44.17 验收状态

本版本的软件验收限定为本地环境：完整回归 1479 项通过、0 失败、0 错误，30 项因未配置外部 PostgreSQL 测试连接而跳过；同一迁移程序与测试已在隔离 PostgreSQL 17.11 中由作者和独立审查分别完成 30/30。实际仓库根入口、项目原生 Skill、浏览器和三条合成 Kafka 日志的解析及事实计数已核验，独立审查结论为 PASS_SCOPE。生产 PACAS、Airflow、PostgreSQL 与部署重复验证沿用豁免，未视为生产通过。

报告成功、预览与下载路径使用假 Provider 验证。真实本地 Ollama 的 Ling 尚未通过报告生成及语义验收：关闭思考时存在不受证据支持的叙述；开启思考后，即使提高输出上限或移除请求格式约束，仍可能在生成最终正文前耗尽预算。Luna 同题单样本通过不等于本地模型或真实 Provider 全链路通过。模型调查独立继续，本版本不自动采用实验提示词或改变模型配置。

systemd 服务失败日志保留屏蔽前的 typed unit 身份，`<SYSTEMD_UNIT> failed` 与对应原文命中同一内置规则；不同 unit、节点和集群保持独立计数，无关或身份不明确的 failed 不因此成为服务失败风险。

开发中审计修复：审批列表使用 canonical 数据库轻投影和不受前页审批影响的 opaque cursor；新增迁移 0027（节点投影修订与真实评分样本）与 0028（审批投影）。节点当前状态可补偿未完成投影，历史没有评分样本时显示 uncertain；流式恢复校验已提交 miner generation 的 SHA-256 manifest。

人工审批页在证据与表单上方并行展示证据、规则、特征三个专家的审批参考，每栏提供结论、关键依据、待确认事项及可展开的对应记录。摘要直接整理已保存的脱敏证据、规则查询、模型候选与确定性校验，不额外调用模型。意见绑定审批组代表候选的原始分析和依赖记录；缺失或不完整记录明确提示，不视为通过。

人工审批支持连续操作：点击批准或驳回后，条目立即变绿并显示“保存中”，数据库确认后变为“已保存”；当前面板保留，可继续选择下一组。保存失败保留提交内容并可重试；有未确认提交时请保留页面，关闭或刷新浏览器会提示。列表中的“刷新”会重新获取待审批队列并移除已保存条目，“加载更多”继续读取后续组。审批身份和规则复用范围仍按脱敏证据确定。

PostgreSQL 部署升级到 1.41.0 时，应先通过 `python manage.py logrisk_migrate --json` 显式应用待执行迁移，再更新服务；Django/Airflow 不会自动迁移。批量审批只更新命中候选、分组状态和审计事件，完整任务快照不再逐条回写。审批携带版本与请求幂等键，冲突保留草稿并展示最新决定；新候选审批和已批准规则健康复审分别展示。Kafka 默认关闭，各部署实例独立配置；读取本批高水位后结束，未探测连接时明确显示“未检查”。


新生成的日志候选按已识别语义拆分，未解析证据单独保留待人工复核；日志命中次数按各自所选模板计算。审批页区分结构校验与语义证据完整性。历史候选和审批状态不会自动重写。

已批准且启用的有效规则可自动复用：明确语义按问题类别匹配，未解析证据要求完整模板集及类型、组件等条件一致。历史混合证据拆分或匹配条件变化时需重新审批。离线修复可依据原始迁移快照恢复误标版本的 V1 规则，并重分类未人工编辑的待审批候选；修复前需停止服务、备份数据库并预览，已批准/驳回记录与原审批范围保持不变。

LOGRISK 在本地完成日志规范化、Drain3 模板化、确定性语义增强、风险评分、规则复用、模型特征识别和人工审批。系统只生成可审查、可导出的日志特征，不执行根因分析（RCA），也不会把原始日志直接发送给模型。

## 核心能力

- 支持 JSON、JSONL、纯文本、无后缀 Linux 日志和 Gzip 大文件。
- 使用 Drain3 压缩日志，并保留 HTTP 状态码、errno、exit code、signal、NVIDIA Xid 和 Kubernetes Reason 等关键语义。
- 大文件和 Kafka 来源支持可恢复 Checkpoint、批次提交和未知模板治理队列；Kafka 默认关闭，启用后每批最多消费 10,000 条。
- 已批准且处于启用状态的规则优先匹配，命中后跳过模型调用；未知特征才进入 AI 分析和人工审批。
- 支持本地 Ollama、OpenAI-compatible `/v1/chat/completions` 服务和可扩展的内部 Token 鉴权 Provider 模板。
- 提供 Prompt 版本、模型 Profile、AI Trace、Observation/Span 链路、缓存、评测、Drain3 配置和语义词典治理。
- 提供统一的评测与基准中心，可比较 Prompt、模型 Profile、失败 Case、趋势及发布门禁。
- 提供生产运行中心：统一查看任务、就绪状态、存储配额、Retention 维护和脱敏审计记录。
- 提供发布就绪中心：发布前以确定性、只读检查汇总运行时、前端静态包、模型 Profile、Prompt、Drain3、语义词典、多来源规则和评测门禁；不会自动发布或调用模型。
- 提供知识包中心：通过受控 `.logrisk-package.zip` 导入可审计的 Drain3、语义、Prompt、风险规则和 Gold Dataset 资产，安装前预览并校验兼容性、依赖和 SHA256。
- 提供可选的受控 Agent 运行：模型只规划白名单工具的顺序步骤，执行受步骤数、工具成本和超时预算约束；输出只能登记为待人工审批候选。
- 提供多来源智能关联：按确定实体、显式层级和时间窗口汇总跨来源脱敏证据链。
- 提供服务器风险总览、风险事件台账、可解释评分，以及可编辑、可发布、可回滚的风险语义库。
- Dashboard 导航按识别工作台、AI 工程、规则与风险、数据治理和系统归类；一级分组可折叠，所有原有页面路由保持不变。
- 只导出人工批准的特征及关联风险节点，供外部 RCA 专家系统使用。

```text
日志文件
   ↓
规范化 → Drain3 模板化 → 语义增强 → 风险评分
   ↓
批准规则匹配 ──命中──→ 规则复用（跳过模型）
   │未命中
   ↓
AI Cache → Ollama / OpenAI-compatible 特征识别
   ↓
人工审批 → 批准规则库 → 导出到外部 RCA 系统
```

## 快速开始

### 1. 创建 Python 环境

依赖环境固定放在项目根目录 `.venv/`。该目录已被 Git 忽略，丢失后可随时重建：

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. 准备模型

使用本地 Ollama 时：

```bash
ollama serve
ollama pull qwen3:1.7b
```

也可以在 Dashboard 的“模型画像”页面配置远端 OpenAI-compatible 服务或内部扩展适配器，无需安装 Ollama。

### 3. 启动 Dashboard

```bash
bash scripts/dashboard.sh start
bash scripts/dashboard.sh status
```

访问 [http://127.0.0.1:8080](http://127.0.0.1:8080)。常用管理命令：

```bash
bash scripts/dashboard.sh restart
bash scripts/dashboard.sh stop
```

启动脚本使用轻量 `nohup` 后台进程，不注册 `launchd` 或其他常驻系统服务。日志位于 `state/dashboard.log`，PID 位于 `state/dashboard.pid`；前台运行可使用 `bash scripts/run_dashboard.sh`。

页面右上角的“帮助”会打开同一后端提供的离线管理员手册（`/help`），无需访问外网。

## 日志输入与处理

Dashboard 和命令行支持：

- `.json`、`.jsonl`、`.ndjson`、`.txt`、`.log`；
- Linux `messages` 等无后缀 UTF-8 文本日志；
- `.gz` 压缩日志；
- 已生成的 `result.json`。

纯文本中的每个非空行都会作为一条日志进入完整分析流程。命令行示例：

```bash
python3 -m pipeline.manual_import_pipeline \
  --input examples/sample_plain_logs.log \
  --output-dir output \
  --config configs/drain3_recommended.ini \
  --rules configs/risk_rules.yaml \
  --state-dir output/drain3_state
```

10MB 以内文件使用 inline 分析；超过 10MB 后自动按 1MB 分片上传并创建异步任务。默认单文件上限为 500MB。大文件采用流式规范化和多进程 Drain3 分区处理，同一“集群 + 节点 + 来源 + 组件”分区保持原始顺序。并行度、Gzip 解压限制和单行大小限制配置在 `configs/runtime.yaml`。

### 可恢复处理与 Kafka 来源

Dashboard 和 Django 的 `/`、`/streaming` 用真实采样点展示 Kafka 待持久化趋势和各处理阶段的位点差距；未知、陈旧和部分分区读数单独标示。分区、任务证据和事件可按需展开。`/offline-analysis` 保留文件上传及离线分析，`/streaming-tasks` 保留流任务和未知模板。观测 API 读取数据库中已有的采样与任务事实。没有当前读数时显示具体缺失原因。启用身份校验的部署要求可信 PACAS/RBAC 身份读取观测 API。

B12 恢复会在读取、派生、结果投影和完成发布前核对 committed batch、窗口、payload hash、cursor 前沿及 ready result generation。无法证明的旧前缀以稳定错误码 `STREAMING_PREFIX_INCOMPLETE` 失败，普通恢复不会自动重算。注册入口 `container.create_recompute_input_job(old_input_job_id)` 只接受仍可证明原始快照的 file/upload；大于 128 KiB 且历史没有完整摘要的弱身份来源返回 `RECOMPUTE_SOURCE_IDENTITY_UNVERIFIABLE`。新 Run 使用受控来源快照、空 cursor、独立 miner generation，并默认隔离节点台账和多来源全局副作用；之后由 `container.run_input_job(new_job["input_job_id"])` 执行。旧任务、批次和结果证据保持不变，Kafka 不支持重算。

“流式处理”工作区会显示大文件任务的来源、Drain3 配置摘要、最后成功 Checkpoint、提交批次和脱敏未知模板队列。文件任务同时受记录数、序列化字节数和分区 writer 数量预算约束；每个批次在 Drain3 模板化、语义/规则判定后，以单个数据库事务提交完整脱敏窗口、未知模板、摘要和字节 Offset。服务重启会将运行中任务标记为中断，恢复会从全部已提交批次重建结果；只有人工点击“从 Checkpoint 恢复”才会继续。文件身份、内容前缀、批次 payload 或 Drain3 配置变化会标记为冲突，不能静默重读、回退游标或跳过数据。大结果以服务端结果引用和 opaque cursor 分页；界面明确显示当前预览数与精确总数，后续特征任务会在服务端消费完整投影，不会把预览页当作全部实体。

“多来源关联”工作区按 `cluster/entity_type/entity_id` 展示节点、命名空间、Pod、容器和设备。关联引擎只接受明确实体标识、`configs/multi_source.yaml` 中的人工别名和显式层级关系，并同时校验来源组合、时间窗口、计数和风险阈值。关联结果保留每条合法边；桥接证据不要求整组共享同一个实体，超过候选预算时明确标记 `partial`，不会把截断解释为“没有关联”。规则编辑器可维护规则名称、启停状态、来源组合、时间窗口、最低风险分、最低出现次数和置信度；保存使用乐观版本校验，规则变更只影响后续关联。不同集群永不关联，缺少可靠实体或事件时间的数据保持不可路由。Drain3 仍只学习日志消息正文，实体元数据不会进入模板学习；持久化观察不包含原始日志、样例或 `message_core`。

Kafka 是默认关闭的可选数据源。启用项目内置 `kafka-python` 适配器并重启 Dashboard：

```bash
export LOGRISK_KAFKA_ENABLED=1
export LOGRISK_KAFKA_BOOTSTRAP=127.0.0.1:19092
bash scripts/dashboard.sh restart
```

调用启动接口时传 Topic、Consumer Group、Bootstrap 环境变量名和 adapter ID；可选 `cluster_id` 和已登记的 `source_profile`。Broker 地址从环境变量读取，不写入任务状态：

```bash
curl -X POST http://127.0.0.1:8080/api/streaming/kafka/start \
  -H 'Content-Type: application/json' \
  -d '{"adapter_id":"kafka-python","topic":"logs","consumer_group":"logrisk-debug","bootstrap_env":"LOGRISK_KAFKA_BOOTSTRAP"}'
```

旧固定批次在启动时锁定各分区的高水位，只读取本批范围内的消息。处理过程按最多 10,000 条记录的块持久化，先提交本地脱敏 Checkpoint，再提交 Kafka offset。旧任务可从最后成功的分区 offset 恢复。任务状态、审计事件和未知模板仅保存脱敏事实及来源配置标识。

#### 连续有界批次与独立采样

使用具有 LOGRISK 数据库及状态目录权限的部署账户执行命令。命令与 Web 服务使用同一数据库和状态目录。PostgreSQL 部署先按既有离线流程应用迁移 0033，Worker 不自动迁移 PostgreSQL。以下命令中的来源配置与环境变量名为示例。

```bash
PYTHONPATH=src .venv/bin/python -m logrisk.streaming_observability \
  --database state/logrisk.sqlite3 register \
  --topic logs --group logrisk-dedicated --cluster-id cluster-a \
  --bootstrap-env LOGRISK_KAFKA_BOOTSTRAP --initial-offset earliest --exclusive-group
```

登记只写来源配置，返回 `source_id`。首次起点必须明确选择 `earliest`、`latest` 或 `committed`。`earliest` 从当前保留起点开始，`latest` 从此次锁定的末端开始，两者均要求组没有已提交位点。已有固定批次的组可在旧任务结束后以 `committed` 登记。该起点要求当前 Topic 每个分区都有有效的组提交位点，连续批次从这些位置接续，旧结果仍保留在原任务。登记后同一消费组的旧固定任务不可再开始或恢复。部署方需确保该组只有一个 LOGRISK 写者，包括不同 Bootstrap 别名指向同一组的情况。

```bash
PYTHONPATH=src .venv/bin/python -m logrisk.streaming_observability start SOURCE_ID
LOGRISK_KAFKA_ENABLED=1 PYTHONPATH=src .venv/bin/python -m logrisk.streaming_observability run SOURCE_ID
PYTHONPATH=src .venv/bin/python -m logrisk.streaming_observability sample SOURCE_ID --watch
PYTHONPATH=src .venv/bin/python -m logrisk.streaming_observability stop SOURCE_ID
```

`start` 允许独立 Worker 调度该来源。成功处理满额批次且确认仍有积压时，Worker 立即检查下一批。空闲或尚未发现更多数据时，等待 30 秒再检查。遇到明确分类的 Broker 超时或连接故障时，连续 Worker 每隔 5、10、20、40 秒重试，随后最多每 60 秒重试一次。成功处理或检查后恢复正常间隔，停止会中断等待。`run --once` 仅执行一次检查和可能的一批，故障直接返回。来源调度心跳在等待期间持续更新，页面单独显示消费端最近一次实际 poll。

每个新批次全来源合计最多推进 10,000 个位点，按分区分配预算。每次执行在检查点边界应用 90 秒处理预算。失败、中断、预算到达或停止时保留原批目标、已持久化前沿和待确认提交。再次执行会核对 Kafka 位点并恢复原批，完成后才锁定新批目标。120 秒是结果覆盖的诊断目标，过慢的下游会显示实际逾期。停止同一来源时会等待已经发出的同步提交返回，随后阻止后续读写边界。SQLite 在等待 Broker 返回期间允许其他来源和业务继续写入。 不能解析的记录用分区、位点和脱敏原因记入该批结果，已核验的实际处理量按有效记录统计。鉴权失败、Topic 重建、分区集合变化、位点超出保留范围，或组提交与记录的前沿不一致时，Worker 保留原状态并报告错误。对可能指向同一 Topic 与组的其它 Bootstrap 别名，旧批次在消费前核实实际 Broker 身份。

`sample` 单独执行只读 Kafka 元数据、末端位点和组提交位点查询，允许来源消费处于停止状态。各采样进程共享同来源的 15 秒最短间隔和连续失败的 15、30、60 秒退避。失败后连续两次有效采样才恢复来源可达状态。旧 Broker 至少需支持可禁止自动创建 Topic 的 Metadata API 才可采样。无法读取稳定 Topic UUID 时，采样保留本轮读数但不跨样本比较；连续消费要求支持 Metadata v10 和有效 Topic UUID。应用启动和页面刷新均只读已有数据库快照。内置接入使用现有 Kafka Bootstrap 环境配置。Kafka Broker/ACL、SASL/TLS 和生产数据库联通需要各自环境验收。

`source_profile: "log-cloud-shanghai-v1"` 为明确选择的来源解析配置：剥离 CRI stdout/stderr 包装，从显式主机字段、syslog 主机头或 `source_metadata.node_id/hostname` 读取主机；不会把正文里的对端 IP 当成本机。外层 `timestamp/@timestamp` 为无时区时间时按北京时间解释并转换到 UTC；缺失或无效的外层时间不会借用 CRI 正文时间。未知 profile 或错误类型在创建任务前拒绝。

`cluster_id` 保存在来源描述中，并作为没有显式 `record.cluster` 时的日志集群默认值。生产者提供的合法 `cluster` 保持自己的集群归属，不会被来源默认值覆盖；错误的显式集群标识会拒绝解析。消息内的 `_source_profile/_source_cluster` 无权启用或替换来源配置。未传 profile 时沿用原有解析行为，未传集群且消息也未给集群时仍使用 `default`。

## 模型连接与 Profile

“模型画像”页面将 API 连接和模型 Profile 分开管理：

- 连接保存 Provider、Base URL、超时和 API Key 环境变量名；
- Profile 保存模型名、Prompt、Thinking、Evidence 预算、输出预算和结构化输出模式；
- 新建任务会锁定连接、Profile、模型和 Prompt 快照，重试不会切换 Provider；
- 支持 `json_schema`、`json_object` 和 `prompt_only` 三种输出模式。

远端服务的 Base URL 应包含 `/v1`。API Key 只从环境变量读取，不会写入 SQLite、日志或 AI Trace：

```bash
export REMOTE_LLM_API_KEY='replace-with-secret'
bash scripts/dashboard.sh restart
```

随后在“模型画像 → API 连接”中新建 `openai_compatible` 连接，将 API Key 环境变量填写为 `REMOTE_LLM_API_KEY`，测试成功后绑定模型 Profile。不支持 `response_format` 的服务请选择 `prompt_only`。

对于内部的 Token、签名或私有 SDK 协议，请选择 `extension` 连接并使用已提交的适配器模板。模板与核心任务链路隔离，连接仅保存适配器 ID、非敏感配置和环境变量名；实际 Token 不会保存或展示。请按 [本地扩展模型 Provider 开发指南](LOCAL_PROVIDER_DEVELOPMENT_GUIDE.md) 在内部环境完成适配。

仓库内置 `qwen3.5:4b-mlx`、`qwen3.5:9b-mlx`、`qwen3:1.7b`、`qwen3.6:35b-a3b` 和 `deepseek-v4:flash` Profile。默认 Profile 仍为 `qwen3_1_7b_fast`，默认 Prompt 为 `feature_extract_v3_compact_strict_json_en`。`feature_extract_v4_atomic_evidence_en` 是注册的非默认候选 Prompt，仅用于受控评测，不会自动切换默认；Qwen3.5 4B Profile 继续使用 v3。`qwen3.5:9b-mlx` 使用 262144 tokens 上下文、12000 tokens 推荐输入预算和 2000 tokens 输出预算，默认关闭 Thinking 以提高结构化 JSON 稳定性。

分析任务的每个实体可自动重试 0–10 次（页面默认 1 次）。新任务提交超限值会返回 422。历史任务即使保存了更大值，每轮执行也最多尝试 11 次。明确的配置、鉴权或请求路径错误会在首次出现时结束该实体。限流、超时、服务端暂态错误及无效模型输出可在剩余额度内沿用同一连接、Profile 和单次超时重试。AI Cache 默认启用；相同 Evidence、Prompt、Provider、模型、Thinking、有效生成参数和输出 Schema 标识会复用结果。调试时可临时关闭：

```bash
AI_CACHE_ENABLED=0 bash scripts/dashboard.sh restart
```

## Prompt、观测与审批

Dashboard 提供以下工作区：

- **Prompt 管理**：编辑当前版本并查看不可变历史版本；
- **模型画像**：管理模型连接、上下文预算和结构化输出方式；
- **AI 分析观测**：查看任务阶段、裁剪预算、缓存命中、质量门禁和失败原因；
- **AI 调用追踪**：按任务、Trace、状态和 Prompt 查询实际调用快照；
- **人工审批**：逐条选择脱敏模板证据，编辑标题、摘要、标签和审批备注；
- **规则治理**：查看规则健康度、生命周期状态、版本历史、误报反馈、复审队列和完整 Lineage。

人工审批表单默认保留模型返回的特征标题与标签；摘要同时展示模型摘要和当前选中的 Drain3 脱敏模板，便于审查语义判断与确定性日志证据。证据区明确区分“候选特征”和“关联证据模板”，并展示每个模板的 Xid、风险语义、严重级别和独立 Hash。

AI 分析观测使用一个 Observation 汇总一次任务，并以 Span 展示输入、规范化、Drain3、聚合、规则/缓存、Evidence、Prompt、模型、JSON 解析、Schema、Evaluator、候选和审批阶段。页面支持阶段筛选、Span 详情、成功率、P50/P95 延迟及 Token 用量统计；模型 Profile 同时支持可选的每百万输入/输出 Token 单价，缺少 usage 或单价时成本明确显示“不可计算”。历史结果 Replay 不调用模型；“重新调用原模型”必须人工确认，并使用来源 Trace 锁定的 Prompt、Profile、Provider、模型参数和脱敏 Evidence。两种 Replay 都不会写入候选、批准规则或审批记录。

所有启用的特征提取 Prompt 都必须明确声明 `feature_type`、`title`、`summary`、`importance`、`template_hashes`、`components`、`tags` 和 `selection_reason` 八个字段，并要求 `feature_type` 使用 `lowercase_snake_case`。启动时会把仍使用旧六字段契约的内置 Prompt 追加升级为新版本，同时保留原历史；页面保存缺少必填字段的 Prompt 时会返回明确错误。

规则 Lineage 包含来源任务、候选特征、Trace、Prompt、模型、Provider 和 Evidence Hash。只有 `active` 规则参与匹配；命中后会直接生成复用特征并跳过模型调用。导出包只包含已批准特征和关联风险节点。

## 规则生命周期治理

“规则治理”页面将批准规则作为版本化资产管理：

- 生命周期状态包括 `active`、`disabled`、`under_review`、`deprecated` 和 `archived`；
- 健康度展示 7/30 天命中、最后命中、跨集群命中、30 天误报率和下次复审时间；
- 人工反馈支持“命中有效”和“误报”，异常健康度会进入复审队列；
- 状态变更和回滚要求填写原因并校验当前版本，避免并发覆盖；
- 回滚通过追加新版本实现，历史快照和审计事件不会被覆盖。

旧规则首次迁移后默认设为 `active` 和版本 `v1`。兼容接口 `/api/rules` 继续可用；治理接口统一位于 `/api/rule-governance/`。

## 知识包中心

“数据治理 → 知识包中心”用于在不同环境之间搬运经过审查的知识资产。知识包是一个 `.logrisk-package.zip`，根目录必须包含严格校验的 `manifest.json`，资产只能放在 `assets/` 下，并使用受支持的类型：`drain3_profile`、`semantic_dictionary`、`feature_prompt`、`risk_semantics`、`approved_rule_candidates` 和 `gold_dataset`。

操作流程为“上传 → 预览 → 确认安装 → 逐项登记候选”。预览会展示包和资产 SHA256、大小、平台版本范围、精确依赖与文件清单；校验会拒绝 Zip Slip、符号链接、脚本/插件、远程地址、未知资产类型以及 Gold Dataset 中的原始日志或凭据字段。安装只写入知识包注册表并保留受控 Artifact，资产默认 `disabled`；“登记候选”只记录待接入领域服务的候选资源，不会自动发布 Drain3 配置、Prompt、词典、规则或评测基线。退休版本仍保留审计历史，全部写入当前 SQLite/PostgreSQL Provider。

可直接下载内置示例包进行演练：页面点击“下载示例包”，或访问 `GET /api/knowledge-packages/example`。生产环境需先通过 PACAS/RBAC 身份代理，写接口不会保存 API Key、Token、DSN、原始日志或包内原文。

也可以在离线环境构建和校验包：

```bash
PYTHONPATH=src python -m logrisk.knowledge_packages.archive build \
  examples/knowledge_packages/linux_node_baseline /tmp/linux-node-baseline.logrisk-package.zip
PYTHONPATH=src python -m logrisk.knowledge_packages.archive validate \
  /tmp/linux-node-baseline.logrisk-package.zip
```

API 导入保持两阶段确认：先 `POST /api/knowledge-packages/uploads`（二进制请求体并携带 `X-Package-Filename`），再读取上传记录中的 `inspection.package_sha256`，最后向 `/api/knowledge-packages/uploads/{upload_id}/install` 提交 `{"preview_sha256":"...","confirmed":true}`。

## Drain3 与语义治理

### Drain3 配置和模板质量

`configs/drain3_recommended.ini` 是只读基线，包含算法参数和脱敏规则。可在“评测中心 → 模板质量”复制候选配置、编辑完整 INI、执行配置校验、关联 Gold Dataset 参考评测。客户端导入的预测一律标记为 `reference`，即使人工确认也不能发布候选配置；当前尚无可信服务端 runner，因此配置推广保持阻断，已发布配置不受影响，既有版本仍可人工回滚。

质量中心展示 Grouping F1、Over-merge、Over-split、Singleton、Wildcard 和 Churn，支持模板标注、编辑、忽略、合并、恢复、软删除和版本回滚。发布不会覆盖仓库基线，只影响之后新建的任务；运行中任务继续使用创建时锁定的版本。

### 确定性语义词典

内置词典位于 `configs/semantic_dictionary/`，用于从模板参数中识别有界语义，而不改变 Drain3 聚类结构。当前覆盖 Linux、Kubernetes、NVIDIA GPU 和容器运行时。

“语义词典”页面支持创建候选版本、编辑自定义规则、输入单条日志测试、校验、发布和回滚。内置规则只读，自定义规则用于扩展业务日志语义；发布只影响后续任务。

### 风险语义与服务器风险

“风险语义库”与上述字段词典分工不同：字段词典保留 HTTP 状态码、errno 等 Typed Parameters；风险语义库把日志模式分类为稳定的 `risk_type`，例如 Xid 35 为 `gpu.video_processor_exception`、Xid 79 为 `gpu.fallen_off_bus`。两条日志即使共享同一 Drain3 结构模板，也不会被合并成相同风险含义。

内置风险语义位于 `configs/risk_semantics/builtin.yaml`，首批覆盖 NVIDIA Xid/SXid、Kubernetes Node/Pod 状态、Linux 内存/存储/网络/进程以及容器运行时。页面支持正负样例测试、内置规则覆盖、版本保存、人工发布和回滚。风险语义与节点事件写入统一的 `state/logrisk.sqlite3`，历史事件锁定命中时的语义版本。

“服务器风险”页面区分风险事件数、日志命中次数（`occurrence_count`）和风险类型数，并展示未恢复事件、主要风险及确定性评分贡献。Xid 79 等直接基础设施故障可触发配置化 Hard Override；评分不由 AI 决定，页面中的动作代码也只用于审计和外部流程参考，不会自动执行运维操作。

## 运行期存储：SQLite 与 PostgreSQL

默认使用 `state/logrisk.sqlite3`。启动时应用 `database/migrations/`；SQLite 启用外键、WAL、`busy_timeout` 和短事务写入。`database/schema.yaml` 是双模式数据字典，PostgreSQL 对应迁移保存在 `database/postgres/migrations/`。批准规则、风险语义、节点风险、版本、反馈、Trace、评测和审计记录均使用同一运行数据库。

迁移 0035 的物理贡献索引使用应用注册的 `logrisk_window_physical`。对 SQLite 备份执行 `PRAGMA integrity_check` 时，通过 `SQLiteDatabase(path, migrate=False).connect()` 连接备份副本。未注册该函数的 SQLite 客户端执行完整性检查会报告 `unknown function`。

生产环境可显式改用外部 PostgreSQL，不提供 Docker Compose，也不会自动回退到 SQLite：

```bash
pip install -r requirements-postgres.txt
export LOGRISK_DATABASE_PROVIDER=postgres
export LOGRISK_DATABASE_URL='postgresql://logrisk:replace-with-secret@db.example:5432/logrisk?sslmode=require'
bash scripts/dashboard.sh start
```

`LOGRISK_DATABASE_URL` 优先于页面候选配置；命令行 `--database-provider postgres --database-url ...` 优先于环境变量。页面“系统设置 → PostgreSQL 运行数据库”可保存不含密码的主机、端口、库名、用户、SSL 模式和密码环境变量名，测试连接后仍需重启才会切换。密码、完整 DSN 不会保存到数据库、配置文件、Trace、日志或前端响应。

### 停机迁移到 PostgreSQL

迁移只复制数据库元数据；不会复制原始日志、上传分片、Drain3 `.bin` 或导出文件。先停服务并备份原 SQLite 文件，再执行：

```bash
bash scripts/dashboard.sh stop
PYTHONPATH=src .venv/bin/python -m pipeline.database_migrate --source-sqlite state/logrisk.sqlite3 --dry-run
LOGRISK_DATABASE_URL="$LOGRISK_DATABASE_URL" PYTHONPATH=src .venv/bin/python -m pipeline.database_migrate \
  --source-sqlite state/logrisk.sqlite3 --execute
LOGRISK_DATABASE_URL="$LOGRISK_DATABASE_URL" PYTHONPATH=src .venv/bin/python -m pipeline.database_migrate \
  --source-sqlite state/logrisk.sqlite3 --verify
LOGRISK_DATABASE_PROVIDER=postgres LOGRISK_DATABASE_URL="$LOGRISK_DATABASE_URL" \
  bash scripts/dashboard.sh start
```

`--execute` 在提交前核对每张表的行数、主键集合和规范化摘要，并由 PostgreSQL 外键约束验证关系；任一步失败会回滚目标导入。报告还会检查已登记 Artifact 路径是否存在。若需回滚，停服务、移除 `LOGRISK_DATABASE_PROVIDER` 和 `LOGRISK_DATABASE_URL` 后重新启动，即可继续使用未被修改的原 SQLite 文件。

仓库中的配置和 Prompt 只作为首次启动种子，初始化后以当前 Provider 为运行时权威来源。旧 JSON、JSONL、YAML 和 Prompt 历史会按 SHA256 幂等导入。原始上传文件、分片、Drain3 `.bin` 和导出物继续保存在文件系统，数据库仅登记元数据。

以下基础种子会提交到仓库：

- `configs/risk_rules.yaml`
- `configs/model_profiles.yaml`
- `configs/drain3_recommended.ini`
- `configs/drain3_profiles/`
- `configs/semantic_dictionary/`
- `prompts/`

本机数据库、WAL/SHM、日志、上传内容和生成结果均被 Git 忽略。

## 部署配置

前端是已提交到 `frontend/dist/` 的纯 React 静态应用，不依赖 CDN 或运行时编译，普通启动不需要 Node.js。前后端可分开部署：默认后端地址在 `frontend/dist/config.js` 设置，页面“系统设置”可保存浏览器级覆盖。

跨域部署时配置允许来源：

```bash
DASHBOARD_CORS_ORIGINS=https://logrisk.example.internal \
  bash scripts/dashboard.sh start
```

常用环境变量包括 `LOGRISK_DB_PATH`、`OLLAMA_MODEL`、`OLLAMA_HOST`、`OLLAMA_TIMEOUT`、`DASHBOARD_HOST` 和 `DASHBOARD_PORT`。Dashboard 默认仅监听 `127.0.0.1`。

审批语义治理默认启用确定性 Resolver；如需紧急回滚到严格 template-set 身份，可设置 `LOGRISK_SEMANTIC_RESOLVER_ENABLED=false` 后重启服务。上线前可使用只读审计工具核对 pending Candidate，不会修改历史 Approval Group：

```bash
PYTHONPATH=src python -m logrisk.tools.reclassify_pending_approvals \
  --dry-run \
  --input pending-approvals.csv \
  --output reclassified.csv \
  --summary reclassified-summary.json
```

### Django + Airflow 生产适配

生产环境可将纯静态 React 包、PACAS/RBAC 控制面和调度分离部署：Django 4.2.16 提供 API/静态入口，Airflow 2.3.2 `CeleryExecutor` 负责调度，LOGRISK PostgreSQL 独立于 Django 与 Airflow 元数据库。`logrisk_input_preprocess` 只接收上传任务、输入编排和请求 ID 后在 Worker 读取共享目录，`logrisk_analysis` 处理已生成的风险结果；所有 Web 与 Worker 实例必须共享 `LOGRISK_SHARED_ROOT`。DAG conf/XCom 不传日志正文。

Django 不会自动迁移数据库。上线窗口通过 `python manage.py logrisk_migrate --check`、`python manage.py logrisk_migrate` 和 `python manage.py logrisk_check` 显式完成迁移和检查。Airflow 恢复或 Worker 异常后，先用 `python manage.py logrisk_reconcile_runs --dry-run --json` 预览活动 DAG Run，再去掉 `--dry-run` 同步本地状态；命令只传递稳定标识和生命周期状态。详见 [Django 与 Airflow 生产部署指南](DJANGO_AIRFLOW_DEPLOYMENT_GUIDE.md)，可复制配置见 `examples/django_integration/` 与 `examples/airflow/`。

Django 写接口已覆盖模型连接/画像、Prompt、规则治理、风险语义、Drain3 数据集与配置、Benchmark、Retention、审批导出和 Airflow 编排取消/重试；所有写操作都经 PACAS/RBAC 身份与 `logrisk:operator` 角色校验，并写入脱敏审计。Django 只推进数据库中的任务状态，不在 Web 进程内回退到本地模型执行。运行中心可通过 `GET /api/runtime/airflow` 查看已配置 DAG 的健康状态；`POST /api/orchestration/runs/<id>/sync` 与 `POST /api/input-orchestration/runs/<id>/sync` 会校验 Airflow DAG Run 的稳定 ID 后同步生命周期状态，不接收或保存 DAG conf、XCom 和日志正文。

### 受控 Agent 运行

Agent 功能默认关闭。本地 Dashboard 使用 `LOGRISK_AGENTIC_ENABLED=1 bash scripts/run_dashboard.sh` 启用；Django 在 `LOGRISK` 设置中配置 `agentic_enabled: True` 与 `airflow_agent_dag_id: "logrisk_agent_run"`。页面入口位于“AI 工程 → Agent 运行”。

Agent Planner 只接收实体、风险分和模板数量等脱敏摘要，以及持久化 Run 的规范化来源任务与实体标识；随后通过白名单工具按需读取聚合 Evidence、批准规则与已安装知识资产。每个允许工具同时提供严格的参数 Schema，模型计划在执行前按工具名和参数类型校验。每个 Run 锁定模型 Profile、Provider 连接和 Prompt 内容摘要，支持暂停、继续、取消、重试和只读 Replay；步骤、工具调用、预算和审计事件写入 SQLite/PostgreSQL。`evaluate_candidate` 必须成功后才允许 `register_feature_candidate`，候选仍需进入原有人工审批流程。Agent 不会调用批准、导出、规则发布、RCA 或修复工具。

标准接口为 `GET/POST /api/agent-runs`、`GET /api/agent-runs/<run_id>`、`GET /events|artifacts`，以及 `POST /pause|resume|cancel|retry|replay`。除只读 Replay 外，创建和控制操作都必须携带 `Idempotency-Key` 或请求体中的 `idempotency_key`。工具临时失败只按同一锁定步骤自动重试一次，不重新规划或切换模型 Provider；服务重启会从数据库恢复排队、规划中和运行中的 Run。

```bash
curl http://127.0.0.1:8080/api/agent-runs
curl -X POST http://127.0.0.1:8080/api/agent-runs/<run_id>/pause \
  -H 'Content-Type: application/json' -H 'Idempotency-Key: pause-001' \
  -d '{"idempotency_key":"pause-001"}'
curl -X POST http://127.0.0.1:8080/api/agent-runs/<run_id>/replay -d '{}'
```

### 固定角色工作流编排

M21 工作流在受控 Agent 之上增加显式 DAG、依赖层并行、节点重试、全局 ToolCall 预算、取消、幂等、Checkpoint 恢复和只读回放。它只允许证据专家、规则专家和特征专家三个内置角色；用户可组合角色并编辑无环依赖，但不能动态创建 Agent、注入工具或改写运行中的 DAG。所有输出仍是待审批 Candidate，不会直接修改批准规则。

该能力默认关闭。本地同时启用单 Agent 与工作流：

```bash
LOGRISK_AGENTIC_ENABLED=1 LOGRISK_AGENT_WORKFLOWS_ENABLED=1 \
  bash scripts/run_dashboard.sh
```

页面入口为“AI 工程 → 工作流编排”。主要接口为 `GET/POST /api/agent-workflows`、`POST /api/agent-workflows/<workflow_id>/runs`、`GET /api/agent-workflow-runs/<run_id>`、`GET /events|artifacts|replay`，以及 `POST /actions/pause|resume|cancel|retry` 和 `POST /nodes/<node_id>/retry`。除只读查询和回放外，写操作必须携带幂等键。

Django 配置需同时设置 `agentic_enabled: True`、`agent_workflows_enabled: True` 和 `airflow_agent_workflow_dag_id: "logrisk_agent_workflow"`。生产 Airflow DAG conf 只包含 `workflow_run_id` 与 `request_id`；DAG 在 Celery Worker 中从 LOGRISK 独立数据库恢复状态，不携带 Evidence、Prompt、原始日志或模型内容。

## 发布就绪检查

“系统 → 发布就绪”在发布前执行确定性、只读检查，并把脱敏结果保存为可追溯记录。它检查数据库迁移和目录/配额、前端静态包与基础配置、默认模型 Profile/连接、默认 Prompt、活动 Drain3 配置、语义词典、多来源规则及 Benchmark 门禁。

校验不会调用模型、迁移数据库、修改任何配置或自动创建 GitHub Release；`blocked` 必须修复后再发布，`warning` 需要人工确认。生产环境中执行校验属于写入审计记录的操作，仍须由受信任 PACAS/RBAC 代理传入允许角色。接口为 `GET /api/release-readiness` 和 `POST /api/release-readiness/validate`；保存内容不包含原始日志、Prompt 正文、API Key、Token 或 DSN。

## 生产运行与外部身份边界

LOGRISK 不实现第二套登录、用户库、Bearer Token 或 RBAC。生产部署应由 PACAS / RBAC、Ingress 或反向代理完成认证和授权，并仅从受信任代理向 Dashboard 传递操作人、角色和请求 ID。默认配置保持本机开发模式；将 Dashboard 暴露到外部网络前，必须编辑 `configs/runtime.yaml` 并重启：

```yaml
runtime:
  identity:
    enabled: true
    allow_loopback_bypass: false
    trusted_proxy_cidrs: [10.0.0.0/8]
    actor_header: X-LOGRISK-Actor
    roles_header: X-LOGRISK-Roles
    request_id_header: X-Request-ID
    write_roles: [logrisk:operator]
  retention:
    enabled: true
    completed_days: 30
  quota:
    soft_limit_bytes: 5368709120
    hard_limit_bytes: 10737418240
```

开启后，只有来自 `trusted_proxy_cidrs` 且具备指定角色的写请求会被接受；直接外部写请求会以 `runtime_identity_required` 拒绝。Dashboard 不保存用户、角色、认证头、Token、Cookie 或密码。生产反向代理应只允许自身访问 Dashboard 监听地址，不能把这些身份 Header 直接暴露给不可信客户端。

“运行中心”提供跨特征识别、流式处理、评测和 Replay 的任务目录，以及存储用量、Retention 预览/执行和审计记录。`GET /api/runtime/health` 用于存活检查，`GET /api/runtime/readiness` 同时检查数据库、迁移、运行目录和硬配额；未就绪时返回 `503`。超过硬配额时，新的上传和分析会以 `507 runtime_quota_exceeded` 拒绝，避免继续写满磁盘。

Retention 必须先预览再人工确认执行，只会清理已完成或失败任务关联、且位于受控 `state/` 或 `output/` 根目录内的文件产物；运行中的任务、SQLite 数据库/WAL、配置、原始来源文件和导出物不会被自动删除。每次策略修改、维护操作和写接口结果都会形成脱敏审计记录，不包含原始日志、模型内容或凭据。

## 评测与测试

Dashboard 的“评测与基准”工作区统一读取现有 Eval、AI Trace、模型 Profile、Cache、Evaluator 和 Drain3 Quality 数据，并提供：

- Fake Model、历史 Trace 回放和人工确认的真实模型三种运行模式；
- Prompt 对比、模型排行榜、失败 Case 分类和质量趋势；
- 通过率、JSON/Schema 有效率、模板引用准确率、平均/P95 延迟、缓存命中和规则跳过指标；
- 基线与候选版本门禁，结论为 `passed`、`blocked` 或 `manual_review`。
- AI Trace、模型 Profile、Prompt、Drain3 评测、Drain3 模板与 Canonical Case 的统一资产计数。

真实模型评测必须锁定 Suite、Prompt 内容、模型 Profile、Provider 连接、Case 数、超时、重试和调用预算，并在页面二次确认。停用连接或缺少 API Key 环境变量的远端连接不能启动；创建后即使配置发生变化，Run 仍使用已保存快照。Benchmark Gate 只记录决策依据，不会自动发布 Prompt、模型 Profile、Drain3 配置或批准规则。运行状态保存在 SQLite 的 `benchmark_*` 表中，Case 只包含聚合、脱敏 Evidence。

内置评测用例位于 `eval_cases/canonical/`，覆盖 OOM 驱逐、containerd runtime 失败、磁盘压力、Pod 业务错误和普通 warning 误报控制。

运行 AI Eval Runner：

```bash
OLLAMA_MODEL=qwen3:1.7b .venv/bin/python -m logrisk.ai_eval.runner
```

结果写入 `output/eval_results.json`，包含通过率、JSON/Schema 有效率、模板引用准确率和禁止结论计数。

运行 Promptfoo/Ollama 回归评测：

```bash
npm ci
OLLAMA_BASE_URL=http://127.0.0.1:11434 npm run promptfoo:eval
```

运行自动化测试：

```bash
pytest -q
bash -n scripts/*.sh
```

HTTP、SSE 和 Provider 测试使用模拟提取器或模拟 HTTP 服务，不要求启动 Ollama 或远端模型。

## 安全边界

- 模型只接收聚合、脱敏后的实体和模板 Evidence；
- 禁止发送 `samples`、`raw_sample` 或原始日志流；
- API Key 只从环境变量读取，不进入数据库、Trace、错误消息或前端响应；
- 系统不生成根因、业务影响或处置建议；
- 只有人工批准的特征可以导出到外部 RCA 专家系统。

### 服务器风险总览（1.43.0）

`/node-risks` 提供北京时间日期范围、今天/昨天/近7天快捷选择、风险等级、恢复状态与主机查询。列表每台主机一行，先按筛选范围聚合，再按最高风险等级、最近发生时间和稳定主机标识排序分页；顶部统计覆盖全部筛选结果。详情抽屉展示该主机的多种异常、对象、已知次数和真实发生区间，关闭后保留筛选、页码与列表位置；原有主机深链接及日期、当前判断、自然语言查询和日报入口仍可使用。

Standalone 与 Django 共用只读接口：

```text
GET /api/node-risks/overview?from=2026-08-31&to=2026-08-31&timezone=Asia/Shanghai&level=all&recovery=all&q=&page=1&page_size=20
GET /api/node-risks/{cluster}/{node}/overview?from=2026-08-31&to=2026-08-31&timezone=Asia/Shanghai&level=all&recovery=all
```

日期范围为北京时间闭区间，服务器转换为 UTC 半开区间；最多90天，每页1至100台主机。等级为 `all/high/medium/low/unknown`（critical 归入 high），恢复状态为 `all/unrecovered/recovered/unknown`。集群与主机分别 URL 编码；字面 `%41`、`%2F` 标识不会二次解码成其他实体。Django 当前不支持解码后含 `/` 的路由标识，返回404。

`known_occurrence_count` 表示所选范围可确认的已观测次数下界；只有同对象、同 boot/来源版本的完整覆盖和处理前沿均可证明时，`occurrence_count` 才是整数，否则为 `null`。跨日期边界且不可拆分的聚合保留未知，不逐日相加重复计数。历史 active、人工 recovered、没有新错误或仅有过期观测都不能证明当前未恢复或健康；恢复未知单独保留。

正式接口依据登记来源策略和已提交来源描述排除演示/合成证据，空结果保持真实空态。可读标题和说明仅使用该实体命中的规则版本与自身事实；内置 CNI 配置失败、镜像拉取退避提供带版本的一般可能影响及核对建议，当前业务影响仍标为未确认，未标识对象先定位。关联仅展示同主机、同对象且实际时间区间重叠的异常共现，不推断因果。没有实际分析记录时显示 `not_analyzed`；原有证据、规则、特征三专家仍使用固定流程，不新增组件专家或多数投票因果判断。

本轮隔离 Kafka→Drain3→风险→API→页面已核对30条输入、2台风险主机、2组异常与4次已知命中，主链路 AI 运行0次；解析得到的主机数不等同于风险主机数。另在独立数据库中实测本地 Ling 的三专家固定流程，共3次 Provider 调用：证据与规则步骤完成，特征输出引用了证据中不存在的组件，被确定性 Evaluator 拒绝，后续登记也被原审批门禁阻止，新增候选0。该实测属于失败候选，不能视为三专家流程已通过；真实恢复、生产 PACAS/Airflow及外部 PostgreSQL 仍需对应验证。

### 服务器风险日报（1.41.0）

新增共用服务的本地日期查询：`GET /api/node-risks/{cluster}/{node}/days/{YYYY-MM-DD}?timezone=Asia/Shanghai`，以及带 `from`、`to`、`timezone` 的每日查询。默认返回真实已知次数及覆盖缺口；历史台账、人工恢复和无新日志都不能证明服务器现在正常。

日报使用 `POST /api/node-risk-reports` 创建持久 Run，`GET /api/node-risk-reports/{id}` 查询状态，`POST /api/node-risk-reports/{id}/cancel` 取消，完成后从 `/api/node-risk-reports/{id}/html` 下载独立 HTML。必须显式指定 `ling_3_0_tiny_8b_q4km` 或实际模型匹配的 Ling Profile；固定模型为 `maternion/ling-3.0-tiny:8b-Q4_K_M`，失败不切换其他模型、不自动重试。每个 Run 最多一次模型调用。默认关闭，`LOGRISK_NODE_RISK_REPORTS_ENABLED=1` 可开启；未设置时沿用已有 `agentic_enabled`。

新的生产入口要求可信身份；写入还要求明确配置且匹配的角色，不能使用开发 loopback 放行。只读的自然语言查询不要求写入角色。报告事实经过白名单重建、引用校验和固定转义模板；每条恢复或硬件未结束说明绑定具体对象与轮次。HTML 自包含，下载与发布都校验受控路径，禁止沿报告目录的符号链接写入。模型与 MCP 的 HTTP 连接、响应头和响应体共用绝对期限，取消会关闭传输。

本地临时 SQLite、Fake Provider 与真实 loopback HTTP/stdio fixtures 已验证对象状态、覆盖合并、次数口径、并发幂等、报告发布/下载、慢速响应期限和畸形协议消息。相关本地浏览器行为与独立审查已完成，当前验收范围见页首 1.44.17 摘要；隔离 PostgreSQL 实测不替代生产 PostgreSQL、真实 Ling、PACAS 或 Airflow 部署验证。

可直接打开 `/node-risks/{cluster}/{node}` 定位主机，无需该节点出现在目录第一页；抽屉中的“每日风险与日报”可展开原有日期证据面板。该面板默认跳到节点最近有记录的真实历史日；灰色覆盖缺口和空白评分点不代表风险为零。每日查询支持最多 90 天，明细按 `next_cursor` 完整分页；严重度柱段按已知发生次数统计，跨日仍未结束轮次单独展示，不增加当日发生次数。相邻完整覆盖仅在对象、来源版本与 boot 一致且无缺口时合并。自然语言接口 `POST /api/node-risk-queries` 仅解析明确节点/登记别名、单日与 IANA 时区，不调用模型，不接受运维修复请求。

受控观测由 `POST /api/node-risk-observations` 接收。在 `configs/server_risk.yaml` 显式登记 `source_id`、`source_epoch`、`config_revision`、`environment`、`cluster`、`node_ids`、对象范围、`signals` 映射和 `permitted_actors`，并配置 `freshness_seconds`、`max_gap_seconds`、`allowed_lateness_seconds`。默认没有启用来源或恢复规则。`error_only` 只能证明异常；`authoritative_state` 需同对象状态采样与连续通过期限；`complete_event_stream` 需完整覆盖、无丢失/解析缺口和应用内部完成前沿。普通正常日志、heartbeat、文件读完和手动恢复不能代替上述证据。明确节点别名采用 `aliases: [{alias: 名称, cluster: 集群, node_id: 节点}]`；重复映射需澄清。

允许的时钟偏差范围内，未来观测先入库，观测收据的 `projection_complete` 为 `false`。直接调用观测接口时，调用方在事件时间到达后使用相同请求体和幂等键重试。已启用的提交观测 Worker 会补处理从已提交窗口派生的到期收据。节点评估的 `projection_complete` 表示本次只读计算已完成。查询批次的持久派生状态以观测收据为准。

Django 的 `LOGRISK` 可配置 `node_risk_reports_enabled` 和 `airflow_node_risk_report_dag_id`（默认 `logrisk_node_risk_report`）。Web 仅持久化 Run 并向专用 DAG 分发 `report_id`/`request_id`；Worker 使用离线已迁移数据库和共享报告目录，DAG 无自动重试。执行在 120 秒期限内收束，GET 可以观察崩溃后的安全终态，不能重放不确定调用。生产身份依赖既有宿主 resolver/PACAS 与配置角色。

项目 MCP 使用标准 stdio，连接已有 loopback HTTP 服务：

```bash
LOGRISK_MCP_API_BASE=http://127.0.0.1:8080 bash scripts/run_node_risk_mcp.sh
```

固定七个工具为 `logrisk_find_nodes`、`logrisk_daily_series`、`logrisk_day_evidence`、`logrisk_current_assessment`、`logrisk_generate_day_report`、`logrisk_get_report`、`logrisk_cancel_report`。项目 Skill 位于 `skills/logrisk-server-risk/SKILL.md`；按目录、日证据、当前判断、持久报告和真实 Artifact 顺序使用。MCP 无数据库直连、身份注入或远程 API 地址；生产身份启用而缺少可信宿主桥时明确拒绝。未验证 PostgreSQL 外部实例、真实 Ling 模型或生产 Airflow/PACAS 部署。

### 自动恢复与隔离历史预览（1.42.0）

服务器风险默认展示确定性当前判断、缺失条件、恢复观察进度和轮次证据；人工处理记录位于可选审计详情，不改变健康判断。当前端点始终使用服务器当前时间；每日事实明确标注历史事件时间回看，历史结束不能证明当前正常。

独立提交适配器默认关闭（`configs/server_risk.yaml` 保留 `sources: []`）。部署需要明确登记来源能力、节点/对象、来源epoch、配置版本、允许actor、信号映射和业务hold/freshness/activity条件；仅成功完整且hash一致的提交可原子推进新模块自己的派生前沿。派生完成、EOF、没有新错误和旧台账状态均不能证明覆盖。完整流覆盖还需要登记生产者的独立覆盖证书；硬件结束必须同设备权威验证。Standalone拥有一个有界来源worker；Django读取入口不启动采集或模型任务。

开发存量日志可运行隔离预览（源库只读，仅白名单复制到新临时库，不复制连接凭据或修改原始时间）：

```bash
.venv/bin/python scripts/preview_server_risk_replay.py --source state/logrisk.sqlite3 --output-root output/server-risk-auto-recovery-continuation/author/preview --synthetic
```

脚本使用随机 `127.0.0.1` 端口，打印实际页面URL和manifest。真实历史保持未知；SYNTHETIC合成恢复链单独标注。`--fake-model` 仅显式注入本地Fake用于预览日报，默认关闭模型调用。退出清理自有服务器、来源worker和报告HTTP helper。正式部署实时来源、PACAS/Airflow、Ling、Broker及PostgreSQL运行仍需要对应环境验证。

生产Django部署可在已离线迁移的共享数据库上显式启动独立来源Worker：

```bash
.venv/bin/python -m logrisk.server_risk.committed_adapter --database /approved/shared/logrisk.sqlite3 --state-root /approved/shared --config configs/server_risk.yaml
```

该入口不会迁移数据库、登记来源或连接Broker；空来源配置直接保持关闭。PostgreSQL须明确`--database-provider postgres`及环境变量`LOGRISK_DATABASE_URL`。真实来源登记和覆盖证书由部署方提供，本次仅验证隔离本地夹具。

## 固定三专家事实与解释视图

`GET /api/jobs/{job_id}/entities/{entity_id}/analysis` 在没有候选或模型尚未运行时返回本实体已保存的脱敏模板、日志出现次数、时间与可证实对象数量；无对象证明时保持未知。Dashboard 的 `/agent-runs?source_job_id=...&entity_id=...` 显示相同事实及三角色的实际状态，模型失败仍保留事实，不生成替代意见。Django 提供同一只读接口。

固定专家使用锁定证据、批准规则版本和真实完成的上游意见；v3输出只引用事实并给出待人工核查的解释、条件影响和建议。程序检查引用、作用域和可识别技术字面值，不能证明一般自然语言语义正确；Evaluator、人工审批及既有身份机制仍适用。本地集成和fake检查不代表生产模型或真实Kafka到页面全链路通过；生产模型待明确，拒绝身份界面仍待补齐。独立node-runtime/MCP功能修订未随本次核心集成引入。
