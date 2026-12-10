# Canonical Value Stream

CVS1 为本地程序交换一个带类型的根值。支持空值、布尔、int64、原始字节、严格 UTF-8 文本、数组和文本键映射。Python 3.11 起只需标准库。二进制协议及错误优先级见 [字节规范](FORMAT.md)。

## 命令行

```sh
cat > /tmp/cvs-example.events <<'EOF'
["map_start"]
["key","图"]
["array_start"]
["bytes","00ff"]
["bool",false]
["array_end"]
["map_end"]
EOF
cat /tmp/cvs-example.events | python3 -B -m canonical_value_stream encode - --output /tmp/cvs-example.bin
python3 -B -m canonical_value_stream verify /tmp/cvs-example.bin
python3 -B -m canonical_value_stream decode /tmp/cvs-example.bin --output /tmp/cvs-result.events
```

输入可为文件或 `-`。`verify` 验证唯一根、完整摘要和 EOF。三个命令在 stdout 输出一行 JSON，字段为 `root_type`、`nodes`、`sha256`。失败返回非零状态，在 stderr 输出包含 `error` 及适用时 `offset` 的 JSON。偏移从零开始，encode 的偏移对应输入事件行，decode/verify 对应二进制字节。

| 事件 | 行语法 |
|---|---|
| 空值 | `["null"]` |
| 布尔 | `["bool",true]` 或 `["bool",false]` |
| 整数 | `["int",-42]`，参数为 int64 范围的 JSON 整数 |
| 字节 | `["bytes","00ff"]`，参数为偶数位小写十六进制（可为空） |
| 文本 | `["text","雪"]` |
| 数组 | `["array_start"]` 与 `["array_end"]` |
| 映射 | `["map_start"]`、`["key","雪"]` 与 `["map_end"]` |

每行一个浅层数组，字符串参数必须是 Unicode 标量序列。使用严格 UTF-8 和 LF。接受 JSON 横向空白与字符串转义，拒绝 BOM、CRLF、额外字段、浮点数和非有限数。映射键按 UTF-8 原始字节升序输入。decode 使用紧凑 JSON、直接 UTF-8 和 LF，整数与转义采用固定形式。

## Python API

```python
from io import BytesIO
from canonical_value_stream import Decoder, encode, decode_value

output = BytesIO()
encode({'图': [b'\0\xff', False]}, output.write)
frame = output.getvalue()
assert decode_value([frame[:5], frame[5:]]) == {'图': [b'\0\xff', False]}

pending = []
session = Decoder(pending.append)
session.feed(frame[:11])
session.feed(frame[11:])
summary = session.finish()
```

`encode(value, write)` 接受确切的 `None`、`bool`、`int`、`bytes`、`str`、`list` 和文本键 `dict`。构造帧期间保持输入对象稳定。映射自动排序，环报 `cycle`，共享子对象每次展开都计费。`encode_events(iterable, write)` 接受与表中事件同名的元组或列表，字节参数直接传 `bytes`。写入器接收最长 `Limits.block` 的临时只读视图或视图片段，返回实际写入字节数。短写继续，零写失败。编码出错时丢弃本次输出。`decode(chunks, receive)` 返回摘要，`decode_value(chunks)` 仅在成功后返回对象。块可在任何字节切分。`receive(event)` 同步处理临时事件，成功 `finish()` 前由调用方暂存或丢弃。回调异常终止会话。`reset(receive=None, deadline=None)` 开始无关的新根并更换回调。每个会话由一个调用方串行驱动，拒绝重入。不同会话可独立运行。

### 边界与期限

`Limits` 和 CLI 的 `--max-名称` 可收紧下列默认值。所有字节限额按实际编码字节计。帧与事件文件各自限制到对应输入、输出和私有暂存上限。

| 名称 | 默认值 | 计数方式 |
|---|---:|---|
| `frame` | 10 MiB | 含头、根、尾标记与摘要 |
| `events` / `line` | 64 MiB / 2 MiB | 事件文件整体 / 每行，含 LF |
| `scalar` / `key` | 256 KiB / 1024 B | 单个 bytes 或文本 UTF-8 / 单键 UTF-8 |
| `payload` | 8 MiB | 每次出现的 bytes、UTF-8 键与文本、int64 的 LEB128 字节之和 |
| `nodes` | 65536 | 每个值和每个键占一个节点，结束符不占节点 |
| `depth` / `items` | 32 / 8192 | 同时打开的容器数 / 每个数组的元素数或每个映射的键值对数 |
| `block` | 64 KiB | 工作块与编码写入视图 |
| `seconds` | 60 s | 单调时钟绝对期限，可传更早的 `deadline` |

根标量深度为零，根容器深度为一。事件解码只持有当前标量及键、每层上一键与栈状态。分块 UTF-8 校验只额外保存未完成字符和当前工作块的解码结果。标量转换时允许常数倍的当前标量内存。整值读取器还持有至多 `nodes` 个展开节点和 `payload` 字节的原始内容，Python 对象、UTF-8 转换与容器结构有额外开销。整值编码还为每个开放映射保存至多 `items` 个键引用的排序列表，栈深度至多 `depth`，单键校验临时字节至多 `4 * key`。这些限额描述组件持有的数据，调用方已持有的输入、保留的事件和进程 RSS 分开计算。CLI 事件解析至多缓冲一行加一个 I/O 块，规范输出在写入暂存前计算 UTF-8 实际大小。

库在有界工作单元之间检查时限。回调、迭代器和写入器须及时返回或自行实现超时。CLI 对 stdin 管道采用非阻塞读和有期限的就绪等待，完整帧到达后仍等真实 EOF。文件读写、`fsync` 及任意用户代码里的阻塞由外部监督进程设硬期限并强杀回收。

### 原子发布

输出目录须为调用方控制的本地文件系统目录，支持 `flock`、同目录原子替换和文件及目录同步。禁止不合作进程更改该目录。`.cvs1-` 前缀保留给锁和暂存文件。每个输出目录使用一个保守的非阻塞发布锁，覆盖同目标的路径别名。锁文件保留以稳定锁身份。只在持锁时清理匹配当前目标、具备私有文件属性的残留暂存件。

encode 用正式解析器分块读回帧。decode 等输入通过 `finish()`，同时分块读回暂存，核对长度与 SHA-256。核验后同步暂存件，原子替换后同步目录。替换前失败保留旧输出或目标缺席。`commit_uncertain` 表示替换已执行但目录同步报错。用 `verify` 核对当前二进制文件及预期摘要，或重新 decode 对照完整事件文件，确认内容后重试发布。强杀测试覆盖本机进程中断至重启，掉电后的持久性依赖文件系统兑现同步语义。

## 离线验收

```sh
python3 -B -m unittest discover -s tests
python3 -B tools/verify_baseline.py --report-dir /tmp/cvs-evidence
```

基线在临时目录构建、运行全量测试，并以两个同步工作进程执行一轮预热和三轮实测。每轮处理 24 个根，每根执行一次分块编码、事件解码与整值解码。最后一行是 `systems-baseline-v1` JSON，含完整测试 stdout/stderr、工作进程日志、轮次数据和执行环境。吞吐取实测三轮中位数。峰值 RSS 由控制器使用 `wait4` 回收六个实测工作 PID 后，按操作系统单位归一，取最大单进程生命周期值。运行环境由报告记录，性能数字仅用于实际测量平台。

## 大记录的有界内存交接

固定验收样本是恰含两项的根数组：第一项文本依次为 262138 个 U+0000、一个 U+1F600、一个 LF 和一个双引号（UTF-8 恰好 256 KiB）；第二项是 `00..ff` 重复 1024 次的 256 KiB 原始字节。帧长 524337 字节；`decode` 发布的规范事件文件为 2097179 字节，其中文本单行 1572848 字节（NUL 全部固定转义为小写 `\u0000`）。

为把两个 CLI 的 Python 分配峰值压到 4 MiB 以内，事件交接改为有界流式：

- `decode` 的规范事件行不再用 `json.dumps` 一次性构造含补充平面字符的宽字符串（该行会以每字符 4 字节分配约 6 MiB），而是按 2048 字符分块复用同一套 JSON 转义、以 16 KiB 缓冲经既有 `write_all`（仍按 `Limits.block` 切片）直接写入唯一的发布暂存件；哈希与字节计数按实际写出字节进行，发布前读回核验不变。
- `encode` 的事件行解析不再把整行 UTF-8 解码成宽 `str` 再交给 `scanstring`，而是在累计的一行字节缓冲上直接扫描 JSON：先做与 `bytes.decode` 偏移一致的严格 UTF-8 校验，再逐字符处理空白、结构、`\uXXXX` 与代理对（含孤立代理的既有 `utf8` 诊断和判定顺序），把解码值累积为 UTF-8 字节后一次性还原为标量 `str`。行缓冲在事件交出后、消费者处理前释放。
- 命令、CVS1 格式、`Limits` 默认值、错误类别/顺序/零基偏移、原子发布与锁语义均未改变；`event_line`/`event_line_size`/`parse_line` 等模块入口保留。

一键可执行回归与资源协议：

```sh
python3 -B -m unittest discover -s tests          # 34 个测试，含 tests/test_acceptance.py
python3 -B tools/acceptance.py                     # 测试 + 冻结基线/改动版本的 tracemalloc 协议
python3 -B tools/acceptance.py measure --report-dir /tmp/cvs-acceptance
```

`tools/acceptance.py` 先运行全量 unittest，再用固定样本在冻结提交 `8c365d6` 的临时 worktree 与当前工作树上各执行一轮预热和三轮实测；每轮两个独立工作进程经屏障同时启动、各用自己的目录，串行完成成功往返、翻转最后一个摘要字节的 `decode` 与缺少最后 LF 的 `encode`（两次迟到错误都复用已发布目标并核验旧字节不变）。每次转换在 `run()` 消费输入前启动 `tracemalloc`（1 帧），到成功返回或拒绝后取峰值，区间覆盖输入块、转换、读回与发布；进程启动、样本生成和独立对照在区间外。改动版本实测三轮所有进程每次操作的峰值都必须不超过 4 MiB（本机实测约 decode 1.57 MiB、encode 3.13 MiB；冻结基线约 13.3/10.6 MiB）。证据写入 `acceptance.json` 与 `acceptance.sha256`，含环境 cgroup 限额、逐操作峰值、诊断偏移、目标保全和 unittest 日志。测试还覆盖恰好/越过收紧后的 `--max-line`、`--max-events`（含 LF 的实际字节与偏移）、非法 UTF-8/坏转义/孤立代理/缺末 LF、摘要正确但结构畸形的帧、任意切分边界、stdin 不可寻址输入、写/读回故障注入与 SIGKILL 恢复、管道全开但输入已送达时的旧目标保全，以及读写请求不超过 `block`。
