# Edge HTTPS 换根 · 离线配链 API（Edge Chain Planner）

边缘 HTTPS 网关更换根证书期间，**旧终端与新终端必须同时能连上**。本服务是一个
**离线 FastAPI 配链器**：接收域名、启用时刻、叶证书、最多 12 张候选中间/交叉证书、
各终端组的信任根与整条链的 DER 字节上限，为网关选出**唯一一份从叶证书起的有序
PEM 链**——相邻证书逐级签发、链中不附自签根——要求它在限额内被**所有组**用
**OpenSSL** 核验通过，并返回其中 **DER 总字节最小**的链与大小；若不存在共同链，
则逐组说明在同一限额内能否单独配成。

- 运行时**不访问任何网络服务**，唯一的外部进程是本机 `openssl verify`。
- 交叉签名证书（同名同公钥、不同签发者/签名）按**不同证书节点**分别参与搜索。
- 组判定完全以 OpenSSL CLI 对“返回的同一份链 PEM”的核验结果为准，且只信任该组
  给定的根（显式关闭系统默认 CA）。

---

## 1. 快速开始（Docker Compose，推荐）

```bash
docker compose up --build
# API:  http://localhost:8080
# 文档: http://localhost:8080/docs   （Swagger UI 资源已内置，离线可用）
# 健康: http://localhost:8080/healthz
```

`docker-compose.yml` 把容器 8000 端口映射到宿主 **8080**。镜像基于
`python:3.12-slim`，安装 `openssl` CLI 与 `requirements.txt` 中的依赖，内置
健康检查与 `/tmp` 临时卷。

在 `/docs` 页面：找到 **POST /api/v1/chain/plan** → **Try it out** → 粘贴请求
JSON → **Execute**。`GET /healthz` 也可在 `/docs` 里直接 Try it out 查看就绪状态与
最近一轮样例核验明细。

### `/healthz` 就绪判定（真实 OpenSSL 样例链，不再是版本探测）

旧 `/healthz` 只起一个一次性 verifier 跑 `openssl version`：OpenSSL 能报版本但
`verify` 跑不起来、或临时目录建不出来时仍返回 200，Compose 会把容器误判健康。
现在 `/healthz` 由进程内的**单后台探针线程**驱动，每一轮都用**与试配完全相同的**
`app.openssl_verify.OpenSSLVerifier`——同一 `OPENSSL_BIN`（`app.openssl_verify
.configured_openssl_binary()` 是唯一解析点）、同一套隔离 argv、同样在
`tempfile` 临时目录写 `leaf.pem / roots.pem / untrusted.pem`——核验随镜像内置的
样例 PKI（`app/healthcheck_pki/`：`health-leaf` + `health-intermediate`，锚定
`health-root`，域名 `healthcheck.edge-chain-planner.local`，按
`-attime now -purpose sslserver -verify_hostname` 核验，可用
`scripts/make_health_pki.sh` 重新生成）。

- **首次核验通过前一律 503**（`status:"probing"`，说明正在探测）；通过后才 **200**
  （`status:"ok","ready":true`，响应体含最近一轮的 argv、OpenSSL 输出、版本、
  轮次、完成时间与年龄）。
- 成功结果**最多沿用 10 秒**（`HEALTH_RESULT_TTL`）；到期后台立即开新一轮。交接
  窗口内 `/healthz` 最多等待 `HEALTH_HTTP_WAIT`（默认 2s，上限 4s），仍无新结果则
  回 **503** `status:"rechecking"`——绝不用超龄结果报就绪。
- **并发探针共用正在执行的一轮**：只有一个 worker 线程、同一时刻只有一轮，HTTP
  请求经 Condition 等待同一轮完成并被同一 `notify_all` 唤醒，不会各自拉起 OpenSSL。
- 处理器最长阻塞 `HEALTH_HTTP_WAIT`（2s），加上 JSON 序列化仅毫秒级，保证在
  Compose 健康检查的 **5 秒期限**内收到回包。容器健康检查改为仅用标准库的
  `python -m app.healthcheck_cli`（HTTP 超时 4s、要求 `ready:true`；失败时把 503
  响应体打进 stderr，`docker inspect`/`docker logs` 可见原因），Dockerfile 的
  `HEALTHCHECK` 与 compose 一致。
- 探测失败回 **503** `status:"unhealthy"` 并给出人类可读原因与完整 OpenSSL 结果；
  超时轮以 `start_new_session` 起进程组，超时后 `killpg(SIGTERM)`、宽限 2s 再
  `SIGKILL`，并在 `finally` 中 `shutil.rmtree` 临时目录——**卡住的探测进程会被
  收回、临时文件会清理**。
- 失败后每 `HEALTH_RETRY_INTERVAL`（默认 2s）自动重试；OpenSSL 或临时目录恢复后
  **无需重启**即重新 200。正常试配在各自请求的 verifier 与 FastAPI 线程池中执行，
  **不等待探测轮结束**。
- 可调环境变量（compose 已显式给出默认值）：`HEALTH_RESULT_TTL=10`、
  `HEALTH_PROBE_TIMEOUT=10`（单轮 OpenSSL 超时，后台执行，不受 5s HTTP 期限约束）、
  `HEALTH_HTTP_WAIT=2`、`HEALTH_RETRY_INTERVAL=2`。

故障演练（实测“卡住的探测能否收回、依赖恢复后能否免重启重新就绪”）：

```bash
# 本地真实栈（venv 装好 requirements 后；用可切换 pass/fail/hang 的假 OpenSSL）
.venv/bin/python scripts/verify_health_chaos.py      # 24 项断言，全绿才退出 0

# Docker Compose 版：一条命令完成——脚本先建好模式目录再起 chaos override
# （挂载可切换 pass/fail/hang 的假 OpenSSL），自动做并发 20 探针、超时收
# 进程/清目录、503 原因、免重启恢复（同一容器 PID），最后恢复标准栈试配
bash scripts/health_chaos_compose.sh
# 也可手动分两步（先建 test-work/health-chaos/mode/mode 写 pass）：
#   docker compose -f docker-compose.yml -f docker-compose.health-chaos.yml up -d --build
#   bash scripts/health_chaos_compose.sh
```

### 用自带 PKI 夹具试配（含交叉签名场景）

```bash
# 1) 用 OpenSSL 生成两套根、同名同公钥的交叉中间证、根名桥接交叉证和叶证书
bash scripts/make_fixtures.sh test-work/fixtures

# 2) 生成可直接粘贴进 /docs 的请求体（激活时刻取当前 UTC）
python3 scripts/payload_from_fixtures.py cross     test-work/fixtures --out test-work/cross.json
python3 scripts/payload_from_fixtures.py nocommon  test-work/fixtures --out test-work/nocommon.json

# 3) 在 /docs 中粘贴 test-work/cross.json ；或命令行：
curl -sS -X POST http://localhost:8080/api/v1/chain/plan \
  -H 'Content-Type: application/json' --data @test-work/cross.json | jq
```

> 也可以直接运行端到端自测（会自动重新生成夹具、起好的服务需已在运行）：
> `python3 scripts/selftest.py --base-url http://localhost:8080`

### 本地直接运行（无 Docker 时）

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt          # 需要本机存在 openssl CLI
uvicorn app.main:app --host 127.0.0.1 --port 8000
# 然后打开 http://127.0.0.1:8000/docs
```

---

## 2. API 契约

### `POST /api/v1/chain/plan`

请求体（JSON）：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `domain` | string | 叶证书必须覆盖的 DNS 名（小写、去尾点），传给 `openssl verify -verify_hostname` |
| `activation_time` | string \| number | 启用时刻：ISO-8601（`2026-12-02T15:30:00Z`、带偏移均可；无时区按 UTC）或 Unix 秒（数字/数字字符串）。传给 `-attime` |
| `max_chain_bytes` | int | **共享限额**：整条链（叶 + 选中中间证）DER 字节总和的上限，`>0` |
| `leaf_certificate` | string | 叶证书 PEM，必须恰为一张证书，始终是链的第一块 |
| `intermediate_certificates` | string[] | **0–12** 张候选中间/交叉证书 PEM，每个元素一张 |
| `groups` | object[] | 至少 1 个终端组：`name`、`trust_roots`（PEM 字符串数组，每个可含多块）、可选 `max_chain_bytes`（组级限额覆盖） |

校验失败：Pydantic 结构/长度错误返回 `422`；PEM 解析失败、时间/域名非法等语义
错误返回 `400`，体为 `{"error":{"code":"INVALID_PEM"|"INVALID_REQUEST", ...}}`。

### 响应一：存在共同链 `status = "common_chain_found"`

关键字段：

- `chain`：网关应部署的**有序 PEM 链**（叶在前，随后按签发顺序的中间/交叉证），
  也是 OpenSSL 实际核验的同一份字符串。
- `chain_der_bytes`：整条链 DER 总字节（= 各选中证书 `der_bytes` 之和），
  且 `≤ cap_bytes`（`cap_bytes = min(共享限额, 所有组级限额)`）。
- `selected_certificates[]`：每张选中证书的角色、链上位置、对应候选下标、
  Subject/Issuer/CN/序列号/有效期/DER 字节/SHA-256。
- `group_results[]`：每组对**同一条链**的 OpenSSL 核验结果，含 `ok`、
  `returncode`、完整 `command`（argv）、`output`、`openssl_version` 与该组信任根
  Subject。
- `group_standalone_minimums[]`：各组在自身限额下的单独最优链（便于对照）。
- `search`：探索序列数、OpenSSL 实际子进程调用数（其余命中缓存）、候选数、
  被排除的自签候选及原因。
- `notes[]`：口径说明。

### 响应二：配不出共同链 `status = "no_common_chain"`

- `group_plans[]`：逐组结论——
  - `individually_configurable`：该组在其有效限额（组级 `max_chain_bytes` 或共享
    限额）内是否能配成；为真时给出 `chain`、`chain_der_bytes`、
    `selected_certificates` 与该组 OpenSSL 核验明细；
  - `within_shared_limit`：该组最优链是否也满足**共享限额**（回答“同一限额内能否
    单独配成”）；
  - 失败时 `failure.code` 为 `CHAIN_EXCEEDS_LIMIT`（附无上限最小字节）、
    `NO_VERIFIABLE_CHAIN`（根不匹配/过期/域名或用途不符等）或
    `SEARCH_SPACE_TOO_LARGE`，并附 `diagnostic_verification`（最后探索链的
    OpenSSL 输出）与 `unconstrained_min_chain_bytes`。

---

## 3. 配链算法与 OpenSSL 核验

1. **解析与节点身份**：用 `cryptography` 解析全部 PEM/DER；每张证书以其
   DER 的 SHA-256 为唯一身份。同名同公钥的交叉证书 DER 不同 → 搜索图中是
   不同节点，可分别被选中。候选中的自签证书（Subject==Issuer 且自验签通过）
   一律排除并在 `search.ignored_certificates` 中说明——链中不附自签根。
2. **邻接签发边**：对“子证书 `c` → 父证书 `p`”要求
   `c.issuer` 与 `p.subject` 的 DER Name 精确相等，且 `p` 的公钥能验过 `c` 的
   签名（`verify_directly_issued_by`）。边结果按证书哈希缓存。
3. **链搜索（字节最优）**：状态为候选下标序列（不重复使用证书），代价为
   `叶 DER + Σ 选中候选 DER`。用按字节数排序的 best-first（Dijkstra）枚举所有
   邻接合法的有序链；每个弹出的前缀本身就是一条可部署链，立即交给 OpenSSL
   判定。第一条被**所有组** OpenSSL 通过且不超 `cap_bytes` 的链即全局最小字节
   共同链（扩展只增字节，故首次命中即最优）。堆耗尽则无共同链。
4. **OpenSSL 终判（唯一验收标准）**：把返回的链字符串原样写入临时目录，拆出
   叶证书为目标、其余块为 `-untrusted`，各组根拼接为 `roots.pem`，执行：

   ```bash
   openssl verify \
     -no-CAfile -no-CApath [-no-CAstore] \
     -CAfile roots.pem \
     -attime <启用时刻 epoch 秒> \
     -purpose sslserver \
     -verify_hostname <domain> \
     -untrusted untrusted.pem \
     leaf.pem
   ```

   - 只信任该组给定根：显式禁用默认 CA 文件/目录/存储，并清理
     `SSL_CERT_FILE/DIR/PATH` 环境变量；
   - 启用时刻有效性由 `-attime` 判定（过期/未生效都会失败，输出含
     `certificate has expired`）；
   - TLS 服务端用途由 `-purpose sslserver` 判定（叶需 `serverAuth` EKU，
     CA 需 `CA:TRUE`/`keyCertSign`）；
   - 域名由 `-verify_hostname` 判定（不匹配输出 `hostname mismatch`）；
   - 命令、退出码、合并输出与 OpenSSL 版本都回传响应，可审计、可复算。
   - 核验结果按（链哈希、根哈希、时刻、域名） memoize，共同搜索与逐组搜索共享。
5. **无共同链的逐组评估**：对每组单独跑同一搜索（限额为其有效限额）；失败时
   再做一次不限字节搜索以区分“根本配不出”与“能配但超限”，并给出最小字节数。

> 说明：OpenSSL 的 `-untrusted` 是证书池而非强制顺序，链构造可能在某一前缀就
> 到达受信根（这正是交叉签名的价值：同一条 `叶→旧中间证→旧根名桥接交叉证`
> 链，旧组可在旧中间证处直接锚定旧根，新组可经桥接交叉证锚定新根）。我们的
> 顺序约束由第 2 步的邻接图保证，组接受性由 OpenSSL 对该链的真实核验决定。

---

## 4. 自测：交叉签名与“各组有解却无共同链”

### 夹具拓扑（`scripts/make_fixtures.sh`，全部用 OpenSSL 生成）

- `ROOT_OLD`（密钥 KO，CN=GSB Test Root Old）与 `ROOT_NEW`（KN，
  CN=GSB Test Root New）；
- 中间证 **A=`i_old.pem`**：Subject=`GSB Edge Intermediate`、公钥 KI，由
  ROOT_OLD 签发；
- 交叉证 **B=`i_newcross.pem`**：与 A **同名、同公钥 KI**，但由 ROOT_NEW 签发
  （A/B 的 DER/SHA-256 不同——脚本自测会断言这四点）；
- 桥接交叉证 **C=`x_oldroot_by_new.pem`**：Subject=ROOT_OLD 名、公钥 KO，
  由 ROOT_NEW 签发；**D=`x_newroot_by_old.pem`** 反向同理；
- 叶 `leaf.pem`：CN/SAN=`gsb-example.test`，`EKU=serverAuth`，由 KI 签发。

两套候选：

- **cross**（4 张 `[A,B,C,D]`）：存在共同链。最优为
  `L → A → C`（DER 911+863+859 = **2633 B**）：旧组经 A 直接信任 ROOT_OLD，
  新组经 C（KO 公钥、KN 签名）锚定 ROOT_NEW；`L→B→D` 等长（2633 B），
  搜索按确定性次序选中前者。
- **nocommon**（仅 `[A,B]`）：旧组单独最优 `L→A` = **1774 B**，新组单独最优
  `L→B` = **1774 B**；两者之间没有邻接桥接边，故**不存在**任何一条共同链。

### 端到端自测 `scripts/selftest.py`（仅标准库 + OpenSSL，打真实 HTTP）

它除调用 API 外，还内置一个**独立暴力预言机**：枚举候选的全部有序子集
（4 张时 65 条、2 张时 5 条），每条都用测试脚本自己拼的严格
`openssl verify` 命令逐组核验，算出真实的共同/逐组最小字节，再与 API 答案比对。

最近一次在本仓库环境的运行结果（`scripts/selftest.py` 已会先轮询 `/healthz`
直到首次样例核验通过）：

```
== RESULT: 58 passed, 0 failed, 58 total ==
```

覆盖要点（原 55 项全部保留，新增 4 项健康探针契约检查）：

- `/healthz` 轮询到 200 且 `ready:true`、`probe.ok` 且内含真实 `openssl verify`
  argv 与 `leaf.pem: OK` 输出、响应耗时 < 5s；`/docs`、内置 Swagger 资源
  （bundle/CSS）、`/openapi.json` 可访问；
- 夹具确实构成“同名同公钥、不同 DER/签发者”的交叉对；
- cross：API 返回 `common_chain_found`，大小与暴力预言机一致（2633 B），
  ≤ 限额，报告大小=选中 DER 之和；返回链被自测脚本对两组**独立复算 OpenSSL
  均 OK**；响应中的命令含 `-attime/-purpose sslserver/-verify_hostname`；
  最优链确实使用了根名桥接交叉证；
- nocommon：API 返回 `no_common_chain`；两组 `individually_configurable=true`，
  各自大小与预言机最小值一致（1774 B），返回的单组链独立核验通过且满足共享限额；
  预言机同时证明不存在共同链；
- 紧限额（1838 B：可容纳 1774 B 单分支、容不下 2633 B 三证共同链）：
  仍判无共同链，但两组各自可配；
- 启用时刻改到 `2030-01-01`：OpenSSL 报 `certificate has expired`，两组均不可配；
- 域名改 `wrong.example`：OpenSSL 报 `hostname mismatch`，无共同链；
- 13 张候选 → 422；垃圾叶 PEM → 400 `INVALID_PEM`；空 groups → 422；
  非法时间 → 400；数字 epoch 与组级限额覆盖的语义也已手工验证。

复现：先启动服务（Compose 映射 8080 或本地 8000），再运行
`python3 scripts/selftest.py --base-url http://127.0.0.1:8000`
（脚本会自行生成夹具到 `test-work/selftest-pki/` 并写出
`selftest-report.txt` 与可粘贴的 `request-*.json`）。

---

## 5. 仓库结构

```
Dockerfile              # python:3.12-slim + openssl + 依赖；HEALTHCHECK 跑 app.healthcheck_cli
docker-compose.yml      # 8080:8000、/healthz 健康检查（5s 期限）、/tmp tmpfs、探针环境变量
docker-compose.health-chaos.yml  # 健康探针混沌演练 override（假 OpenSSL + 模式挂载）
requirements.txt        # fastapi/uvicorn/pydantic/cryptography 固定版本
.dockerignore
app/
  main.py               # FastAPI、离线 /docs（内置 Swagger 资源）、路由、异常处理、lifespan 启动探针
  health.py             # /healthz 单飞后台探针：内置样例链、10s TTL、probing/rechecking/unhealthy 状态机
  healthcheck_cli.py    # 容器 HEALTHCHECK 客户端（仅标准库；200+ready 才退出 0）
  healthcheck_pki/     # 内置样例 PKI：health-root/intermediate/leaf.pem + health-sample.json
  schemas.py            # 请求/响应 Pydantic 模型与校验
  certstore.py          # PEM 拆分/解析、证书元数据、签发边图、时间/域名归一
  openssl_verify.py     # openssl verify 封装（隔离信任、有界缓存、进程组超时回收、临时目录清理）
  planner.py            # 按 DER 字节最小的 best-first 链搜索
  service.py            # 编排：解析→共同搜索→逐组评估→响应组装
  static/swagger/       # 内置 Swagger UI 5.x 资源（离线 /docs）
scripts/
  make_fixtures.sh      # OpenSSL 生成交叉签名/无共同链两套 PKI
  make_health_pki.sh    # 重新生成 app/healthcheck_pki 内置 10 年样例链并自验
  payload_from_fixtures.py  # 生成可粘贴 /docs 的请求 JSON
  selftest.py           # 58 项端到端自测 + 独立暴力 OpenSSL 预言机
  verify_health_chaos.py   # 健康探针 24 项混沌/恢复实测（卡挂回收、清目录、免重启恢复、坏 TMPDIR）
  health_chaos_compose.sh  # Docker Compose 版混沌演练 + 恢复标准栈试配
  health-chaos/fake-openssl.sh  # pass/fail/hang 三态假 OpenSSL（按模式文件切换）
test-work/              # （gitignore）生成的夹具、请求体、演练模式与报告
```

---

## 6. 交付核对：已修复 / 已验证 / 未完成

### 本次修复（`/healthz` 误判健康）

根因：旧 `/healthz` 每次请求都新建 `OpenSSLVerifier` 只执行 `openssl version`
（构造时另跑一次 `verify -help`），完全没有执行 `verify`、也没有真正创建核验临时
目录；因此“版本能报但 verify 跑不了”或“临时目录不可用”时仍返回 200，Compose
健康检查（只认 200）把配链容器判为健康。

改动清单（均在工作区，未提交 git）：

- `app/health.py`（新增）：`HealthMonitor` 单后台 worker + Condition 的单飞探针；
  每轮用 `OpenSSLVerifier` 对 `app/healthcheck_pki/` 内置样例链做真实核验；
  首次成功才 200；成功结果 TTL 10s；HTTP 最多等待 `HEALTH_HTTP_WAIT`(2s)；
  503 三态 `probing / rechecking / unhealthy`，失败带原因与完整核验 DTO；
  失败按 `HEALTH_RETRY_INTERVAL` 自动重试，恢复免重启。
- `app/healthcheck_pki/`（新增 4 个文件）：`health-root.pem`、
  `health-intermediate.pem`、`health-leaf.pem`（10 年有效，SAN=
  `healthcheck.edge-chain-planner.local`，leaf 带 serverAuth EKU）与
  `health-sample.json`；由 `scripts/make_health_pki.sh` 可复现生成并自验。
- `app/openssl_verify.py`（加固）：核验改为 `Popen(start_new_session=True)` +
  `communicate(timeout=...)`；超时 `killpg(SIGTERM→SIGKILL)` 收回整组进程；
  临时目录改为 `mkdtemp` + `finally shutil.rmtree`（超时/写失败也清理）；
  新增逐调用 `timeout`；缓存改为有界 LRU（256）+ 锁与计数锁；新增
  `configured_openssl_binary()` 作为规划与探针共用的 `OPENSSL_BIN` 唯一解析点。
- `app/healthcheck_cli.py`（新增）：容器健康检查客户端（仅标准库），GET
  `/healthz`、4s 超时、要求 200 且 `ready:true`，失败把响应体打到 stderr，
  退出码 0/1。
- `app/main.py`：`/healthz` 改为返回监控器状态码与 JSON；FastAPI lifespan
  启动/停止探针线程（verifier 懒加载，不阻塞启动）；根路径与 OpenAPI 说明同步。
- `docker-compose.yml` / `Dockerfile`：健康检查统一为 `python -m app.healthcheck_cli`
  （HTTP 4s < Docker 5s 期限），compose 显式注入四个 `HEALTH_*` 调优变量；
  `start_period=8s / interval=10s / timeout=5s / retries=5` 不变。
- `scripts/selftest.py`：启动后先轮询 `/healthz` 就绪（最多 60s），新增 4 项
  探针契约断言（200+ready、真实 verify argv/OK 输出、<5s 响应）。
- `scripts/verify_health_chaos.py`（新增，24 项断言）、
  `scripts/health_chaos_compose.sh`（新增，Docker 版演练）、
  `docker-compose.health-chaos.yml`（新增 override）、
  `scripts/health-chaos/fake-openssl.sh`（新增 pass/fail/hang 三态假 OpenSSL）、
  `scripts/make_health_pki.sh`（新增）。

### 已验证（本工作环境实测，2026-12-03）

环境：沙箱内无 Docker daemon、非 root、user namespace 被禁；改用 Python 3.11.2
venv 安装 `requirements.txt` 同版本依赖（fastapi 0.115.6 / uvicorn 0.34.0 /
pydantic 2.14.4 / cryptography 44.0.0），以真实 uvicorn 启动 `app.main:app`，
系统 OpenSSL 3.0.22。

- **回归**：`python3 scripts/selftest.py --base-url http://127.0.0.1:8000`
  → **58 passed, 0 failed**（原 55 项含交叉签名/暴力预言机全部保留通过，新增 4 项
  健康探针检查通过）；报告写入 `test-work/selftest-pki/selftest-report.txt`。
- **试配**：直接 POST 仓库自带可粘贴载荷
  `test-work/selftest-pki/request-cross.json`（`/docs` 同款）→
  `common_chain_found`、`chain_der_bytes=2633`、3 张证书、两组
  `verification.ok=true`、耗时 0.07s；`/docs`、Swagger  bundle/CSS、
  `/openapi.json` 均 200。
- **就绪 TTL/期限**：每 0.5s 轮询 `/healthz` 持续 24s 跨越两个 10s 换轮点：
  48/48 为 200，200 响应中记录的最大 `age_seconds=9.61`（从未超 10s），
  换轮无缝（新轮 ~15ms），响应最大延迟 5ms（远低于 5s）。
- **卡住探测收回 + 清理**（`scripts/verify_health_chaos.py`，假 OpenSSL 置 hang，
  探针超时 3s）：20 个并发 `/healthz` 全部在 5s 内拿到 200/503；观测到恰好 1 个
  `sleep 300` 进程组；超时 503（`timed_out:true`，原因含 “timed out” 与
  “temporary directory … cleaned”）发布后 6s 内卡住进程消失；服务器
  `TMPDIR` 下 `chain-verify-*` 目录残留为 0；容器同款命令
  `python -m app.healthcheck_cli` 在 503 时退出 1 且 stderr 含 `healthz HTTP 503`。
- **verify 失败**（假 OpenSSL 置 fail，版本/帮助正常、`verify` 退出 1）：
  `/healthz` 503 且原因含模拟失败输出，CLI 退出 1。
- **免重启恢复**：模式切回 pass 后，**同一个 uvicorn PID** 在 ~数秒内恢复
  200 `ready:true`（新轮 `leaf.pem: OK`），CLI 退出 0；随后 10 并发探针全部 200。
- **临时目录故障分支**：在测试进程内令 `tempfile.mkdtemp` 抛
  PermissionError，`HealthMonitor._execute_round()` 记录失败且原因明确指向
  temporary directory，`_build_response` 给出 503 体（真实黑盒 TMPDIR 因
  CPython 回退 `/tmp` 无法复现，故用该确定性注入覆盖同一代码路径）。
- **Compose 编排核对**：下载 Docker Compose v2.32.4 独立二进制，
  `docker compose -f docker-compose.yml config` 与
  `docker compose -f docker-compose.yml -f docker-compose.health-chaos.yml config`
  均校验通过；渲染出的健康检查为 `CMD python -m app.healthcheck_cli`
  （5s/10s/8s/5），混沌合并正确包含假 OpenSSL、模式文件 bind mount 与快速
  `HEALTH_*` 变量，基础栈 `/tmp` tmpfs 保留。
- 全部新增/修改 Python 文件通过 `compileall` 与导入；两个 shell 脚本通过
  `bash -n`。

### 未完成 / 已知限制

- **本沙箱无法实际运行 `docker compose up --build`**：环境内没有 Docker/Podman
  二进制与 daemon、当前用户非 root、unprivileged user namespace 被禁
  （`unshare -Urn` Operation not permitted），因此镜像构建与
  `scripts/health_chaos_compose.sh` 的容器内演练未在本机执行。编排已用真实
  Compose v2.32.4 `config` 校验，应用行为已在“同版本依赖 + 真实 uvicorn + 真实
  OpenSSL CLI”的本地栈与等价混沌夹具下完整实测。请在有 Docker 的环境执行最终
  容器化验收：

  ```bash
  docker compose up --build                 # http://localhost:8080/docs
  curl -sS http://localhost:8080/healthz    # 首次探针通过后应为 200 ready:true
  python3 scripts/selftest.py --base-url http://localhost:8080          # 58/58
  bash scripts/health_chaos_compose.sh      # 容器内卡住回收/免重启恢复演练
  ```

- 服务定位为离线内网/运维工具，**未内置鉴权与 TLS 监听**；生产部署应由网关/
  反向代理或网络策略限制访问。
- 搜索设有 100,000 状态的安全阀，超出返回 `500 SEARCH_SPACE_TOO_LARGE`；
  12 候选与真实 PKI 的稀疏签发图下不会触发（自测最大枚举仅 65 个排列）。
- 内置 Swagger UI 资源取自 `swagger-ui-dist@5`（已随仓库 vendored，含许可证
  文件）；若有严格供应链要求，可替换为内部托管的同版本资源。
- 仓库 git 索引在基线归档中被置为“全部文件暂存删除”，工作区文件仍在；按约定
  本次**未创建 git commit**，所有改动位于工作区（新增文件未跟踪），可自行核对
  `git status` 与文件内容后再决定提交。
