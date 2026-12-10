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

### 双帧比较

```python
from canonical_value_stream import compare

result = compare(left_chunks, right_chunks)   # 两个独立的字节块可迭代对象
```

`left`/`right` 各为一份 CVS1 帧的字节块输入：可以是一次性生成器、块列表，或直接传 `bytes`/`bytearray`/`memoryview`；两侧切块位置可以完全不同。比较器对每侧只消费一次，复用同一套头、标签、LEB128、严格 UTF-8、键序、预算与摘要/EOF 校验规则（`left_limits`/`right_limits`/`limits` 可分别收紧限额，`deadline` 为共享的绝对期限）。

返回 `CompareResult`，`status` 为：

- `equal`：两侧都通过完整 CVS1 v1 校验并到达真实 EOF，值树相同；
- `different`：两侧均有效，`difference` 给出规范遍历顺序下的首处差异；
- `invalid`：至少一侧有字节格式或限额错误，`issues` 按左、右顺序给出每侧首个错误的 `role`（`'left'`/`'right'`）、与单独 `verify` 一致的 `category` 和零基 `offset`；此时 `difference` 为 `None`——即使差异在遍历中已经定位，迟到的摘要/语法/预算错误仍否决比较。

`Difference.path` 是元组：数组步为零基 `int` 下标，映射步为按原始 UTF-8 拼写保留的 `str` 键（空键为 `''`，不做 Unicode 归一化），根路径为 `()`；`Difference.steps` 提供带类型的 `IndexPath(index)`/`KeyPath(key, raw)`。映射按键的原始 UTF-8 字节归并，共有成员先深入比较其内容，再继续后续成员；容器类型不同时差异落在该容器位置。`Difference.divergence` 为 `value`（同类型标量值不同）、`type`（类型/容器种类不同）或 `member`（某侧缺少该映射成员或数组元素）。`Difference.left/right` 是 `Observation`：`kind` 保留 `null`/`bool`/`int`/`bytes`/`text`/`array`/`map` 或 `missing`；存在一侧的 `span` 是其值在**原帧**中的零基半开区间 `[start, end)`，覆盖完整值（容器含闭合 `08`，映射成员从值标签开始而非键标签），可直接切出片段重新封装验证。诊断、路径与区间均与切块方式无关；每次调用新建全部状态，失败后同进程可用新输入再次比较。`result_to_jsonable(result)` 输出可 JSON 序列化的报告；CLI 亦提供 `python3 -B -m canonical_value_stream compare LEFT RIGHT [--max-名称 …]`（`different`/`equal` 退出 0，`invalid` 退出 1，报告为 stdout 单行 JSON）。

小帧回归覆盖单字节切分、空键与数组下标、缺失与 null、布尔与整数、文本与字节、容器/映射值区间、根路径、截断、尾随字节、双侧错误顺序、迟到错误裁决、修复后再比较、限额收紧以及与独立解码器的错误对齐：

```sh
python3 -B -m unittest discover -s tests
python3 -B tools/verify_compare.py --report-dir /tmp/cvs-compare-evidence
```

`tools/verify_compare.py` 先运行完整测试套件，再在单个 Python 进程内用 `random.Random(61573)` 连续生成 32 个 256 KiB 原始字节值组成根数组、以现有编码器生成左帧；有效差异右帧把第 0 个值首字节置零并重新生成，迟到错误变体翻转差异右帧最后一个摘要字节的最低位。两侧均以不超过 8192 字节的块交付，预热一轮后串行实测三轮；每次调用前启用 `tracemalloc`，从开始消费到返回/拒绝的 Python 分配峰值对每个样本都不得超过 2 MiB（样本生成与独立 `tests/reference.py` 对照在计量区间外）。报告为最后一行 `compare-regression-v1` JSON。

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
python3 -B tools/verify_compare.py --report-dir /tmp/cvs-compare-evidence
```

`verify_compare.py` 是双帧比较的可执行回归，含小帧核对与 61573 资源 workload 的 2 MiB `tracemalloc` 峰值闸门（详见上文“双帧比较”）。

基线在临时目录构建、运行全量测试，并以两个同步工作进程执行一轮预热和三轮实测。每轮处理 24 个根，每根执行一次分块编码、事件解码与整值解码。最后一行是 `systems-baseline-v1` JSON，含完整测试 stdout/stderr、工作进程日志、轮次数据和执行环境。吞吐取实测三轮中位数。峰值 RSS 由控制器使用 `wait4` 回收六个实测工作 PID 后，按操作系统单位归一，取最大单进程生命周期值。运行环境由报告记录，性能数字仅用于实际测量平台。
