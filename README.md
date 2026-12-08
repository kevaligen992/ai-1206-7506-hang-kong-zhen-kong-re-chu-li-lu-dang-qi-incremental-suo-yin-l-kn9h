> 本地环境准备见 [RUNNING.md](RUNNING.md)。当前执行环境不提供 Docker，不要先尝试 `docker compose`。

# 航空真空热处理炉档期增量索引与漏率撤单回滚引擎 (`vacuum_furnace_index`)

面向航空热处理排产场景的纯 Python 3.11 标准库后端服务与离线算法引擎。系统围绕真空淬火炉装炉档期增量流、温区/真空度位图倒排段、压升率超标撤单回滚、多路 RRF 检索、批不变性 Welford 适配打分、SQLite WAL 世代锁及哈希链审计凭证构建。

## 核心子系统

- `furnace_delta_stream`：装炉档期增量摄取、金属牌号/工艺等价类归并（输入顺序无关）、异常真空度（Pa）与炉温（°C）拦截。
- `tempzone_bitmap_idx`：按热区温度带、真空度等级与淬火介质（N2/Ar/He）构建位图倒排段，支持 `config_hash` 绑定缓存与原子合并。
- `leakrate_revoker`：压升率（Pa/h）超标事件墓碑撤单、UTC 半开 `[start, end)` 时间窗隔离及故障误报快照回滚。
- `quench_slot_search`：融合热区倒排匹配与稀疏工装/合金匹配的多路召回，基于 RRF 秩融合与 IPS 位置纠偏输出稳定排序。
- `charge_fit_calibrator`：Welford 单趟中心化归一化（耐受 `1e5` 大偏移与零方差常量特征），保证 `batch=1` 与混长补齐 `batch=8` 输出完全一致。
- `furnace_gen_vault`：基于 SQLite WAL `BEGIN IMMEDIATE` 乐观版本锁执行世代推进与回滚，联动更新 `config_hash` 并广播失效下游缓存。
- `vac_publish_ledger`：SHA-256 哈希链审计日志与 `fsync` + `os.replace` 原子 JSON 导出（含阻塞路径内存降级）。
- `furnace_search_eval`：离线检索指标（MRR、NDCG@k、Recall@k）评估，安全分桶统计空相关集、空预测集与全负样本桶。

## 快速运行

### 运行单元测试（零第三方依赖）

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -p "test_*.py" -v
```

### CLI 子命令

```bash
PYTHONPATH=src python3 -m vacuum_furnace_index.cli demo
PYTHONPATH=src python3 -m vacuum_furnace_index.cli degraded
PYTHONPATH=src python3 -m vacuum_furnace_index.cli search --alloy "Inconel 718" --temp-c 980 --vacuum-pa 0.05 --gas N2
PYTHONPATH=src python3 -m vacuum_furnace_index.cli epoch --action status
PYTHONPATH=src python3 -m vacuum_furnace_index.cli eval --input sample_data/eval_queries_dirty.json
```

### 启动 HTTP JSON API（端口 `20006`）

```bash
docker compose up --build -d
curl -s http://127.0.0.1:20006/healthz
curl -s http://127.0.0.1:20006/routes
```

## 规则切换入口与可核对档期回执

规则包 `RuleBundle` 是一次检索/校准所用的完整不可变规则集：漏率上限
`max_leak_rate_pa_per_h`、双路 RRF 召回权重与 `rrf_k`/IPS 参数、校准
`feature_weights`/`calibrator_temperature`/`welford_eps`，并带
`rule_fingerprint`（参数规范化 SHA-256，与世代号无关）。

- **收紧漏率上限**：切换时对全部存量档期重新判定，`leak_rate_pa_per_h`
  超过新上限且未被墓碑的档期立即获得 `rule_threshold_tightened` 墓碑，
  同步位图吊销集与世代快照，因此同时退出热区倒排、稀疏融合两路召回，
  且不进入只消费召回候选的 Welford 校准。
- **回执可核对**：每次切换/回滚/复检返回带 `receipt_id` 与 `receipt_hash`
  的回执，含逐档期证据（实测漏率、新旧上限、超标量）、`exited_slot_ids`、
  `queryable_slot_ids`、三层索引排除核验与 `reconciliation`（回执名单与
  槽位注册表+墓碑存储的实时比对），并绑定哈希链台账事件序号/哈希。
  `POST /api/rules/receipts/verify`（或 `orch.verify_rule_receipt`）可重算
  回执哈希、校验台账链并做当前实时对账。
- **并发同版**：编排层用同一把可重入锁覆盖「读取世代→双路检索→特征构造→
  校准打分」整个复合操作，切换/回滚/复检也持同一把锁；检索显式接收固定的
  `RuleBundle`，候选名单、RRF 分、漏率特征与校准分必属同一版规则，响应体
  回带 `rule`/`rule_fingerprint`/`config_hash`。
- **回滚恢复全套规则**：每个世代历史快照都持久化当时的完整 `rule_bundle`；
  回滚到目标世代时恢复旧漏率上限、召回权重与校准参数（vault 同步下发
  检索器/撤单器，编排层下发校准器），并出具 `RULE_ROLLBACK` 回执列出
  重新可查的档期。
- **晚到漏率复检**：`POST /api/leakrate/recheck`（或 CLI `rules --action recheck`）
  支持 `slot_id` 或 `furnace_id`+UTC 半开窗两种范围；系统先把范围解析为
  当前实际存在的档期（复检“仍管哪些档期”），再按**当前生效规则包**判定，
  回执给出 `governed_slot_ids`、结论、新撤档期、实时可查集对账，以及同一
  测量值在系统已知各版规则上限下的 `alternative_evaluations`（新旧上限
  结论不同时可直接核对）。

```bash
# 收紧漏率上限 0.67 -> 0.30，同时调整召回权重与校准温度
PYTHONPATH=src python3 -m vacuum_furnace_index.cli rules --action switch \
  --max-leak-rate 0.30 --hotzone-weight 0.9 --sparse-weight 0.1 --rrf-k 120 \
  --calibrator-temperature 2.0 --feature-weight thermal_match=0.5 \
  --expected-version 1

# 回滚到种子世代 v1（恢复旧上限/权重/校准参数）
PYTHONPATH=src python3 -m vacuum_furnace_index.cli rules --action rollback --target-version 1

# 晚到复检（0.50 在旧上限 0.67 下合格、在新上限 0.30 下超标）
PYTHONPATH=src python3 -m vacuum_furnace_index.cli rules --action recheck \
  --slot-id VF03-20261206-0900 --measured-leak 0.50

PYTHONPATH=src python3 -m vacuum_furnace_index.cli rules --action list
PYTHONPATH=src python3 -m vacuum_furnace_index.cli rules --action verify --receipt-id RSW-00001-xxxxxxxx
```

HTTP 对应入口：`POST /api/rules/switch`、`POST /api/rules/rollback`、
`POST /api/leakrate/recheck`、`GET /api/rules/receipts`、
`GET /api/rules/receipts/{id}`、`GET /api/rules/receipts/{id}/verify`、
`POST /api/rules/receipts/verify`、`GET /api/rules/queryable-slots`
（`/api/policy/switch`、`/api/leakrate/rechecks`、`/api/rule-receipts`
为兼容别名）。原有 `POST /api/epoch/transition` 的 `mode=policy`/`rollback`
入口同样走回执流程；陈旧 `expected_version` 仍返回 `409 STALE_GENERATION_CONFLICT`
且不产生部分变更。

