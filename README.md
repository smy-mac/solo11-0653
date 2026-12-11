# QSP1 离线矩阵符号包

QSP1 用自有二进制格式在短字节串和精确的 21×21 二值矩阵之间交换数据。实现依赖 Python 3.11 标准库和 POSIX 文件接口。每个符号容纳 0 至 18 字节，每包最多 256 个符号。首版提供检错能力，使用场景限于本格式的离线字节与矩阵转换，外部 QR 扫描器、相机以及纠错流程均超出此范围。

```sh
python3 -B -m qr_symbol_packets encode input.raw -o output.qsp
python3 -B -m qr_symbol_packets verify output.qsp
python3 -B -m qr_symbol_packets decode output.qsp -o restored.raw
cat input.raw | python3 -B -m qr_symbol_packets encode - -o output.qsp
```

成功时 stdout 为一行 JSON，`records` 是符号数，`raw_sha256` 是规范 RAW 字节的 SHA-256。失败时退出码非零，stderr 给出错误类别和可定位时的零基输入字节偏移。偏移指向字段起点、矩阵起点、物理 EOF 或首个多余字节。stdin 支持管道短读，必须在 60 秒内读到精确 EOF。普通文件输入在本次操作中应保持稳定。逐字节布局见 [FORMAT.md](FORMAT.md)。

```python
from qr_symbol_packets import Decoder, decode_symbol, encode_packet, encode_symbol

matrix = encode_symbol(b"A")
assert decode_symbol(matrix) == b"A"
# encode_packet([(1, b"A")], binary_sink)
# 经 EOF 确认后调用 decoder.finish()，返回 Record(id, matrix, payload) 元组。
decoder = Decoder()
```

矩阵可用列表或元组表示，格值必须是整数 `0` 或 `1`。`encode_packet` 接收有序、有界的 `(id, bytes)` 序列与二进制 sink，支持短写，零进度写会失败。库调用者应作废 I/O 失败时的部分输出。`Decoder.feed()` 只推进字段解析，`finish()` 才返回完整的不可变记录序列。调用者负责在真实 EOF 时调用 `finish()`。完成或首次失败后，使用 `reset()` 开始新会话。实例可交错使用。CRC 和 RS 综合值可以检测损坏，无法证明来源，也无法识别以另一个合法码字替换数据并重做校验的行为。

## 发布与恢复

输出需要支持 `flock`、同目录原子替换和目录同步的本地文件系统，以及调用者控制的目录。`.qsp1-` 前缀保留给组件的稳定锁和暂存文件。所有写入者应遵守同目标锁，持锁期间目录和输入应保持稳定。争用立即返回 `busy`，目标符号链接、非普通目标及与输入同 inode 均被拒绝。成功路径依次完成输入校验、暂存写入、文件 `fsync`、替换及父目录 `fsync`。

替换前中断会保留旧目标或维持目标缺席。使用同一稳定输入重跑原命令即可回收该目标的暂存并重新生成输出。遇到 `publication_unconfirmed` 时，替换已执行且父目录同步失败。可用 `verify` 检查包并对照预期 RAW 摘要，也可将发布出的 RAW 与原始期望字节比较，然后从稳定输入重跑以重新确认发布。

## 离线验收

```sh
python3 -B -m unittest discover -s tests
python3 -B tools/verify_baseline.py --report-dir /tmp/qsp-run
```

报告目录应是源码树外的空目录。省略参数时使用系统临时目录。脚本在该处保存编译产物、命令、完整 stdout/stderr、输入和测量报告，并在标准输出最后一行给出 JSON。种子为 74531，每轮两个工作进程各对四个 16 符号包执行原子编码、复读解码和坏格拒绝。做一次预热和三次测量。吞吐按完整混合操作的墙钟计算，RSS 取六个实测工作 PID 的生命周期最大单值，由 `wait4` 采集并统一为 KiB。强杀测试在确认已写暂存的栅栏后向具体 PID 发 SIGKILL，并以正常 CLI 重启验收。报告记录执行环境，吞吐与 RSS 随环境变化。
