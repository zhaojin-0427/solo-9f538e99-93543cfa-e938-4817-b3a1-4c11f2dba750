# Ownet · 双栈 IP 网段归属库服务

网关用它做 IPv4/IPv6 最长前缀归属查询。核心是一种**自有单文件二进制包格式 `OWNETPK1`**：把规范化的
CIDR + 非空 UTF-8 标签（或豁免洞）编译成紧凑的二进制 trie 包，支持按名上线、同名换版、下线、
统计与卷占查询、单查与流式批查、按 CIDR 裁子包；对畸形包严格校验，任何坏包都返回 `422 + reason`，
且不改变 PID 与线上库。服务纯 Python 3.11 标准库实现，可通过 Docker Compose 启动。

---

## 1. 需求对照

| 题目要求 | 实现位置 / 验证 |
|---|---|
| 规范 IPv4/IPv6 CIDR + 非空 UTF-8 标签 / 豁免洞 → 自有单文件二进制包 | `ownet/compiler.py`、`ownet/format.py`（`OWNETPK1`） |
| 按名上线、同名换版、下线、统计与卷占；未知库 404 | `ownet/server.py`、`ownet/store.py`；自测 02–06、16、17、19 |
| 主机位非零 / 同网段异值 / 坏参 → 422 与原因，PID 与线上库不变 | 编译期校验 `host_bits_set` / `conflicting_values` / `bad_cidr` / `empty_label` / `bad_parameter`；自测 05 |
| 错魔数、截断、尾余、越界、节点/引用成环、位深超 32/128、坏 UTF-8、校验错、解压超限 → 422 | `ownet/format.py::load_package` 全量校验；`samples/bad/` 12 个坏包；自测 04 |
| 各坏包 + 20 万条嵌套双栈好样（包 ≤ 4 MiB） | `samples/bad/*.ownpkg`、`samples/good/good_dual_stack_200k.ownpkg`（**1.88 MiB，200,000 条**） |
| 单查 / 流式批查取最长前缀；命中豁免洞返回未命中且不退父网段 | `Package.lookup`（最深终端即答案，洞不回退）；自测 07–10 |
| 按 CIDR 裁子包（/16 样 ≤ 128 KiB）入空仓后子网内查表一致 | `ownet/cut.py`；`samples/cut/cut_10_42_0_0_16.ownpkg`（**31.5 KiB，770 条**）；自测 11–13 |
| 批查挂起期换版 / 下线 / 遇坏包，原流按开查版出完，新请求走新态 | 快照不可变 + 请求开始时钉住 `Snapshot`；自测 14–15 |
| 原卷重启线上库仍在 | 原子指针 `current.json` + 版本文件落盘；自测 19 |
| 卷峰值 ≤ 16 MiB、常驻内存 ≤ 80 MiB | 紧凑数组 trie、旧版文件即时 GC；自测 10/17/20/21 实测（卷 ≈ 1.9 MiB，RSS 峰值 ≈ 66 MiB） |
| Docker Compose 启动 | `Dockerfile`、`docker-compose.yml` |
| 自测脚本支持 `--output-dir`，默认 `mktemp -d /tmp/solo-check.XXXXXXXX`，用完清理 | `scripts/selfcheck.py` / `scripts/selfcheck.sh`；报告在 `verification/` |

最近一次完整自测：**22/22 通过，退出码 0**，见 `verification/selfcheck-report.md` 与
`verification/results.json`（由 `scripts/selfcheck.py` 生成）。

---

## 2. 快速开始

### 方式 A：Docker Compose（推荐）

```bash
docker compose up --build -d          # 监听 0.0.0.0:8080，数据卷 ownet-ipdb-data -> /data
docker compose ps
curl -s http://127.0.0.1:8080/healthz
docker compose logs -f ownet
docker compose down                    # 停止；加 -v 同时删除数据卷
# 换宿主端口： OWNET_PORT=18080 docker compose up --build -d
```

镜像基于 `python:3.11-slim`，**零第三方依赖**；内置 healthcheck。

### 方式 B：本机直接运行（无需安装任何依赖）

```bash
python3 -m ownet.cli serve --host 127.0.0.1 --port 8080 --data-dir ./ownet-data
# 或： OWNET_DATA_DIR=/data OWNET_HOST=0.0.0.0 OWNET_PORT=8080 python3 -m ownet.cli serve
```

### 把随附样本上线

```bash
# 20 万条双栈好样（1.88 MiB）
curl -X PUT --data-binary @samples/good/good_dual_stack_200k.ownpkg \
  http://127.0.0.1:8080/v1/libraries/dual
# 任意坏包都会得到 422 + reason
curl -i -X PUT --data-binary @samples/bad/bad_cycle.ownpkg \
  http://127.0.0.1:8080/v1/libraries/dual
# 单查
curl 'http://127.0.0.1:8080/v1/libraries/dual/lookup?ip=10.2.2.10'
```

---

## 3. HTTP API

所有响应为 JSON（包二进制路由除外）。错误体统一为
`{"error": ..., "reason": "<稳定原因码>", "message": "...", "pid": <PID>}`。

### 3.1 运维

| 方法与路径 | 说明 |
|---|---|
| `GET /healthz` | 存活探针，返回 `pid` |
| `GET /` | 服务与端点索引 |
| `GET /v1/system` | PID、`VmRSS/VmHWM`、数据目录、卷已用/上限、库数量、启动加载错误 |
| `GET /v1/libraries` | 库列表（统计）+ 卷占与内存指标 |

### 3.2 库管理

库名规则：`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`。

| 方法与路径 | 说明 |
|---|---|
| `PUT /v1/libraries/{name}` | 以**原始 `OWNETPK1` 字节**上线/同名换版（`Content-Type: application/octet-stream`） |
| `POST /v1/libraries/{name}/package` | 同上（显式路由） |
| `POST /v1/libraries/{name}/compile[?compress=1]` | 提交 JSON 条目，服务端编译成包并上线/换版 |
| `POST /v1/compile[?compress=1]` | 只编译，返回包二进制（响应头含 `X-Package-Sha256/Entries/Holes`） |
| `GET /v1/libraries/{name}` | 统计与卷占：revision、sha256、条目/标签/洞/节点/字符串数、包字节、压缩标志、`volume_used_bytes` 等；**未知库 404 `library_not_found`** |
| `DELETE /v1/libraries/{name}` | 下线并删除当前包文件与指针；未知库 404 |

编译请求体：

```json
{
  "entries": [
    {"cidr": "10.0.0.0/8", "label": "core-v4-10"},
    {"cidr": "10.1.1.0/24", "hole": true},
    {"cidr": "2001:db8::/32", "label": "core-v6"}
  ]
}
```

- 标签必须是**非空字符串**（按 UTF-8 编码非空）；洞用 `"hole": true` 表示，不能同时给 `label`。
- 同一规范 CIDR 重复且值相同 → 幂等去重；值不同（标签不同 / 标签 vs 洞）→ `422 conflicting_values`。
- `10.0.0.1/8` 这类主机位非零 → `422 host_bits_set`（错误信息给出规范网络 `10.0.0.0/8`）。
- 也接受顶层数组或 JSONL（每行一个条目对象）作为 spec 文件（CLI `compile --spec`）。

上线成功返回 `201`，例如：

```json
{"published": true, "name": "dual", "revision": 1, "sha256": "...",
 "package_bytes": 1884799, "entries": 200000, "label_entries": 199995,
 "holes": 5, "nodes": 380626, "compressed": true, "pid": 956}
```

同名再次成功发布使 `revision` 递增；旧包文件在指针切换后立即删除（在途流仍持有内存快照）。

### 3.3 查询

**单查**

```bash
GET  /v1/libraries/dual/lookup?ip=10.42.99.200
POST /v1/libraries/dual/lookup   {"ip": "10.42.99.200"}
```

命中标签：

```json
{"name":"dual","revision":1,"ip":"10.42.99.10","family":4,
 "found":true,"kind":"label","cidr":"10.42.99.0/25","prefix_len":25,
 "label":"cut-deep-42-99-lo"}
```

命中豁免洞（最长前缀是洞）：

```json
{"name":"dual","revision":1,"ip":"192.168.200.1","family":4,
 "found":false,"kind":"hole","cidr":"192.168.200.0/24","prefix_len":24}
```

无任何覆盖：`{"found":false,"kind":"no_cover", ...}`。IP 非法 → `422 bad_parameter`；
库未知 → `404`。注意：洞就是最长匹配答案，服务**不会**回退到更短的父网段标签。

**流式批查**

```bash
curl -N -X POST http://127.0.0.1:8080/v1/libraries/dual/batch \
  -H 'Content-Type: application/json' \
  -d '{"ips":["10.0.0.1","10.2.2.10","2001:db8::1"]}'
```

响应 `Content-Type: application/x-ndjson`，HTTP chunked，逐行 flush：

```json
{"type":"result","index":0,"name":"dual","revision":1,"ip":"10.0.0.1","family":4,
 "found":true,"kind":"label","cidr":"10.0.0.0/25","prefix_len":25,"label":"v4-p25lo-000-000"}
...
{"type":"done","count":3,"name":"dual","revision":1,"pid":...}
```

- 也接受 `application/x-ndjson` 请求体（每行裸 IP 或 `{"ip":"..."}`）。
- 所有 IP 先校验，任何坏参在响应头发出前返回 `422`。
- 可选 `"pace_ms": 40`（或请求头 `X-Batch-Pace-Ms`）在逐条之间减速，用于确定性地制造“挂起期”；
  上限 5000 ms/条。
- **版本钉住**：批查在开查瞬间取得不可变 `Snapshot`（含解析后的全部体数据），整个流都使用该
  `revision`；期间同名换版、下线或上传坏包都不影响原流。连接中断时服务安静结束该流。

### 3.4 裁子包

```bash
POST /v1/libraries/dual/cut
{"cidr":"10.42.0.0/16"}                       # 直接返回 application/octet-stream 子包
{"cidr":"10.42.0.0/16","publish_as":"cut16"} # 裁完直接发布到新库（空仓上线）
```

裁切规则：取源包中所有落在该 CIDR 内的终端条目，**并补入覆盖该 CIDR 的最长祖先条目**（标签或洞）
作为继承锚点。因此对裁出网段内的任意地址，子包与源包的最长前缀结果（含洞不回退语义）完全一致。
CLI 等价物：

```bash
python3 -m ownet.cli cut --in samples/good/good_dual_stack_200k.ownpkg \
  --cidr 10.42.0.0/16 --out /tmp/cut.ownpkg
```

### 3.5 422 原因码

| reason | 触发 |
|---|---|
| `bad_magic` | 魔数不是 `OWNETPK1` |
| `bad_header` | 版本/头长/标志/计数等头部字段非法或不一致 |
| `truncated` | 文件短于头部声明（截断） |
| `trailing_bytes` | CRC 之后（或体/字符串池之后）有尾余字节 |
| `checksum_mismatch` | CRC32 校验失败 |
| `decompression_limit` | 解压后超过 16 MiB 上限（解压炸弹） |
| `bad_compression` | zlib 流损坏/截断 |
| `out_of_bounds` | 长度、节点/字符串引用越界 |
| `cycle` | 节点 child 引用或图中存在环（含自环、互指） |
| `depth_exceeded` | IPv4 路径深 > 32 或 IPv6 路径深 > 128 |
| `bad_utf8` | 标签字符串不是合法 UTF-8 |
| `empty_label` | 引用了空标签 |
| `count_mismatch` | 头部计数与图中实际终端数不符 |
| `graph_not_tree` / `unreachable_node` | 同一节点被多父引用 / 存在不可达节点 |
| `package_too_large` | 上传体超过 32 MiB 请求上限 |
| `bad_cidr` | CIDR 语法非法 |
| `host_bits_set` | CIDR 主机位非零 |
| `conflicting_values` | 同一规范 CIDR 被映射到不同值 |
| `empty_label` / `bad_parameter` | 空标签、字段类型错误、非法 IP、坏 JSON、库名非法等 |

所有 422 都在**写盘和切换活动快照之前**完成校验，因此 PID 不变、线上库不变（自测逐条断言）。

---

## 4. `OWNETPK1` 二进制格式

```
[ Header 64B ][ Body = 节点表 + 字符串池 ][ CRC32(4B, 小端) ]
```

- Header：`<8sHH13I`（小端，恰好 64 字节）：
  魔数 `OWNETPK1`、version=1、header_size=64、flags（bit0=body 为 zlib）、
  `body_len`（存储长度）、`body_raw_len`（解压后长度）、`node_count`、`string_count`、
  `root4`、`root6`（无该族时为 `0xFFFFFFFF`）、`entry_count`、`label_count`、`hole_count`、
  3 个保留 u32=0。
- 节点记录 16 字节 `<IIII>`：`flags`（bit0 终端、bit1 洞）、`child0`、`child1`（节点 id 或
  `0xFFFFFFFF`）、`value_id`（字符串池 id；洞/内部节点为 `0xFFFFFFFF`）。
- 字符串池：`string_count` 个 `u32 字节长度 + UTF-8 字节`。
- 节点图是按地址位 0/1 下降的二进制 trie；深度即从族根走过的位数，分别封顶 32/128。
- CRC32（IEEE）覆盖 Header+Body，存于文件末尾 4 字节。
- 读取器做：长度/尾余/CRC → 可选有界解压（1 MiB 分块输出、16 MiB 硬顶、正确处理
  `unconsumed_tail`）→ 引用越界 → UTF-8/非空 → 迭代 DFS 三色环检测 + 深度限制 + 树形形状 +
  全节点可达 → 计数核对。**没有任何递归下降解析不可信包**，长链由深度封顶、环由着色检测，
  不会死循环或崩溃。

CLI 查看包：`python3 -m ownet.cli inspect <pkg> [--entries N]`。

---

## 5. 交付样本（`samples/`）

```
samples/
├── manifest.json                     # 总清单（大小/sha256/再生命令）
├── good/
│   ├── good_dual_stack_200k.ownpkg  # 200,000 条嵌套双栈好样，zlib，1,884,799 B (<4 MiB)
│   ├── good_200k.spec.jsonl         # 逐行源条目（确定性生成，无随机）
│   └── manifest.json                 # 计数 + 600 个探针及期望
├── bad/                              # 12 个坏包 + manifest（文件名 → 期望 reason）
│   ├── bad_magic.ownpkg
│   ├── bad_truncated.ownpkg
│   ├── bad_trailing_bytes.ownpkg
│   ├── bad_checksum.ownpkg
│   ├── bad_out_of_bounds.ownpkg
│   ├── bad_cycle.ownpkg
│   ├── bad_self_cycle.ownpkg
│   ├── bad_depth_v4.ownpkg           # 34 节点链，深度 33 > 32
│   ├── bad_depth_v6.ownpkg           # 130 节点链，深度 129 > 128
│   ├── bad_utf8.ownpkg
│   ├── bad_compression.ownpkg
│   └── bad_decompress_limit.ownpkg   # 20 MiB 零串 zlib 弹（≈20 KB 文件）
├── bad_specs/                        # 6 个语义坏规格（编译接口 → 422）+ manifest
└── cut/
    ├── cut_10_42_0_0_16.ownpkg      # 裁自 good 的 10.42.0.0/16，31,552 B (<128 KiB)，770 条
    └── manifest.json
```

好样结构（确定性）：IPv4 含 `10/8` 核心 + 256 个 `/16` + 全部 65,536 个 `/24` + 32,768 个 `/25`
叶子、`192.168/16` 256 个 `/24`、`172.16/12` 64 个 `/24`，并在 `10.1.1.0/24`、`10.2.2.0/24`、
`10.42.99.0/24`、`192.168.200.0/24`、`172.16.5.0/24` 设置豁免洞及更深标签；IPv6 含
`2001:db8::/32` + 512 个 `/48` + 4,096 个 `/56` + 32,768 个 `/64`，以及专用
`2001:db8:eeee::/48` 下约 6.4 万个嵌套 `/64` 填充块，总数精确 200,000。

重新生成样本（约 12 秒）：

```bash
python3 scripts/generate_samples.py --out samples
```

---

## 6. 自测

```bash
# 根目录便捷入口（等价于 scripts/selfcheck.py）
./selfcheck.sh
# 默认： mktemp -d /tmp/solo-check.XXXXXXXX 私有目录，结束自动清理
python3 scripts/selfcheck.py
# 指定输出目录（保留全部临时副本、逐例批查输出、日志、results.json）
python3 scripts/selfcheck.py --output-dir /tmp/solo-check.manual
# 快速冒烟（2k 大批） / 额外尝试 docker compose 验证
python3 scripts/selfcheck.py --quick
python3 scripts/selfcheck.py --with-docker
./scripts/selfcheck.sh --output-dir /tmp/foo
```

自测会自己选空闲端口、起真实服务子进程、用 `samples/` 的**副本**走完整 HTTP 链路，
包含：12 坏包 + 6 坏规格的 422 原因核对、200k 包上线、600 清单探针 + **200,000 条流式批查**
与自测内独立 dict-trie 全量比对（逐例结果落 `cases/batch_dual_200000.jsonl`，不一致落
`cases/mismatches.jsonl`）、洞语义、1,542 个 /16 子网探针源/裁包一致性、两个挂起期钉版场景
（paced stream + 后台读线程 + 主线程穿插换版/下线/坏包）、杀进程同卷重启、RSS/卷占断言、
CLI 冒烟。报告同时写 `$OUT/results.json` 与工作区 `verification/results.json`、
`verification/selfcheck-report.md`。任一必过检查失败则退出码 1。

最近一次实测指标（本机 CPython 3.11.2 / Linux）：

- 好包文件 1,884,799 B；解压体 ≈ 10.0 MiB；节点 380,626。
- 200k 批查服务端流式耗时约 11.4 s，200,000/200,000 与独立参考一致。
- 服务 RSS：空闲 ≈ 22 MiB；200k 批后当前 ≈ 53.5 MiB、峰值 VmHWM ≈ 65.9 MiB（设置
  `MALLOC_ARENA_MAX=2` 后更低），均 < 80 MiB。
- 数据卷最终占用 ≈ 1.9 MiB（仅当前版本包 + 指针），< 16 MiB；每个库目录恰好一个 `.pkg`。

---

## 7. 持久化、并发与资源

- 数据卷布局：`<data>/libraries/<name>/<revision>.pkg` + `current.json`（原子
  `tmp → rename`，包文件先 fsync）。启动扫描指针并重新校验加载；坏库只记录 `load_errors`
  不影响其他库与启动。
- 活动表 `dict[name] -> Snapshot`，`Snapshot` 持有不可变 `Package`（解压后的紧凑 `bytes`
  + 字符串偏移索引）；查表只做 `struct.unpack_from`，不逐节点建 Python 对象。
- 发布/下线在 `RLock` 内原子切换；批查 handler 开头取快照局部引用，故换版/删除后旧流继续
  按开查 revision 出完；旧包文件 unlink 不影响已持有内存体的旧快照。
- `ThreadingHTTPServer`（每连接一线程、daemon），NDJSON 分块逐行 flush；慢客户端通过
  TCP 背压与 `pace_ms` 均可制造挂起窗口。
- 资源：包契约 ≤ 4 MiB、裁包 ≤ 128 KiB；请求体硬上限 32 MiB；解压上限 16 MiB；
  卷只保留当前版本（换版即删旧文件）；内存结构为 `bytearray/array('I')` 与定长记录。

## 8. 目录与开发

```
ownet/            # 服务与格式库（仅标准库）
  format.py       # OWNETPK1 头/编解码、严格校验、trie 查找
  compiler.py    # 规格解析、语义校验、紧凑 trie 编译
  cut.py          # CIDR 裁包 + 祖先锚点
  store.py        # 注册表、原子持久化、卷/RSS 计量
  server.py       # HTTP API + NDJSON 流式批查
  client.py       # 标准库 HTTP 客户端（自测/工具用）
  cli.py          # serve / compile / inspect / cut
  fixtures.py     # 200k 好样与 12 坏包的确定性生成
scripts/          # generate_samples.py、selfcheck.py、selfcheck.sh
selfcheck.sh      # 根目录自测入口（转发到 scripts/selfcheck.py）
samples/         # 题目要求的全部样本（随工作区交付）
verification/     # 最近一次自测报告、results.json、compose 配置校验证据
Dockerfile        # python:3.11-slim，无第三方依赖
docker-compose.yml
```

无第三方运行时依赖；开发/验证命令仅需 Python 3.11+。
