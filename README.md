# archrecover — Batch Archive Password Recovery

Batch password recovery orchestrator for encrypted archives (Windows 10/11 x64, Python 3.15+, zero third-party Python dependencies). Point it at a folder, drop your password book in `pass/`, and it scans, extracts hashes, cracks on GPU with hashcat, verifies every hit with native 7-Zip, extracts to a timestamped folder, and asks once before deleting originals.

**Highlights**
- ZIP (ZipCrypto / WinZip AES), RAR5, 7z (incl. header-encrypted), old-style split ZIP/RAR volumes, nested archives
- Default run uses only your `pass/` password book (imported into a local DB and kept permanently); deep layers (rules, masks, PRINCE, clues, inbox dictionaries streamed, never stored) are opt-in via `--deep`
- Every hit re-verified with 7-Zip before extraction; originals are never deleted without verification and your explicit choice
- Third-party codec 7z (zstd/brotli/lz4…) via 7-Zip ZS direct-try lane
- Live terminal dashboard, performance tiers, auto-downgrade on GPU heat, pause/resume
- Export or clear the candidate/cracked password store from the menu

**Quick start**
```powershell
cd D:\Deciphering\archrecover
python archrecover.py --target D:\archives --extract D:\output
```
Requires 7-Zip 26.06 and Python 3.15+ in PATH. Put passwords (one per line) in `pass/*.txt`.

---
批量压缩包密码恢复编排器（Windows 10/11 x64，Python 3.15+，零第三方 Python 依赖）。

## 能力与默认边界

- 默认轮次只跑 `pass/` 用户密码本：运行开始先把 pass 密码导入数据库永久保存（删文件不删库内副本），破解从库内 pass 候选取；不会读取 `inbox/`。
- `inbox/` 字典仅在深挖时流式读取破解，永不导入数据库。
- 主菜单 `[8]` 可导出候选密码库/已破解密码，或清空库内密码（清空前自动备份 state.db；清空 pass 副本后下次运行会从 pass/ 文件重新导入）。
- 深挖层默认关闭，必须显式加 `--deep`（可配合 `--budget` 与 `--clue`）。
- 命中必须用原生 7-Zip 复核；校验不过绝不删除原包；每轮结束对成功解压并校验通过的包统一询问一次：[1] 移入回收站 / [2] 保留原包 / [3] 永久删除（选 3 需二次确认）；带命令行参数的非交互运行不询问、默认保留并在总结注明。
- 支持 ZIP（ZipCrypto / WinZip AES 128/192/256）、RAR5、7-Zip 加密包；RAR3 解析与提取适配已实现。
- 第三方 zstd/brotli/lz4/lz5/lizard codec 或 XChaCha20 等非标准加密的 7z：当前 7-Zip ZS 支持时走仅直试专线（自动档强制直试，hashcat 档跳过并注明）；当前 7z 不支持时隔离报告。
- 随机长密码无法在可行时间内穷举；本工具面向弱口令、字典与显式线索场景。
- 不自动下载字典；不做 Web/GUI；不自动更新外部工具。

## 目录

```text
archrecover/
├─ archrecover.py          薄入口
├─ src/archrecover/        Python 包（领域模型、扫描、探针、适配器、调度、后处理、密码库、终端）
├─ tests/                  标准库 unittest
├─ fixtures/               小样本矩阵与 manifest（自检使用）
├─ pass/                   用户密码本（内容不提交）
├─ inbox/                  用户下载字典（内容不提交）
├─ tools/                  自带 hashcat、John、7-Zip 安装包、许可证、manifest
├─ data/                   状态库与密码段（内容不提交）
├─ logs/                   运行日志（内容不提交）
├─ docs/                   说明与性能实测记录
└─ config.toml             首次运行生成（内容不提交）
```

## 短路径安装说明

1. 把发布包解压到短路径，推荐 `D:\Deciphering\archrecover`；不要放在含空格的超长路径下（Windows 路径预算 260）。
2. 需要 `C:\Program Files\7-Zip\7z.exe`（26.06）。若缺失，代码会提示用 `tools\packages\7z2606-x64.exe` 静默安装，UAC 弹窗是预期步骤。
3. 确认 Python 3.15+ 在 PATH 中；不需要安装任何第三方 Python 包。

## 首次运行与默认轮次

```powershell
cd D:\Deciphering\archrecover
python archrecover.py --target D:\待恢复目录 --extract D:\解压输出目录
```

首次运行会创建 `config.toml` 并执行启动自检（主力格式已知密码小包：探针 -> 提取 -> hashcat -> 7z 复核；首次可能需要约一分钟，之后按工具与 fixture 校验缓存，可用 `--skip-selfcheck` 仅本次跳过）。自检失败会停止正式运行并打印失败步骤。

之后只需：

```powershell
python archrecover.py
```

在 `pass\` 中放任意多个 UTF-8 `.txt` 文件，一行一个密码；保留行首行尾空格；非法 UTF-8 行会被计数并警告。`pass\` 为空时明确警告并停止默认轮次，不会自动进入密码库。

每轮解压输出强制落在解压目录下新建的 `YYYY-MM-DD_HHMMSS` 日期时间子文件夹（同秒冲突自动加序号，无布局配置项）；本轮零命中会删除该空文件夹。

常用选项：

- `--tier eco|balanced|max`：本次性能档位；主界面按 榨干 / 均衡 / 节能 顺序显示与轮换（默认 balanced，各档参数不变）。
- `--deep`：本次显式开启深挖层（已知密码集、密码库分层、规则、线索、中文弱口令、掩码/PRINCE）。
- `--budget 秒`：深挖层时间预算（0 不限）；截断会在总结中写明停在哪层与续扫层。
- `--clue 片段`：深挖线索碎片，可重复。
- `--nested-policy strip_same_root|keep|flatten`：目录整理策略。
- `--config PATH`：指定本次配置文件；命令行覆盖默认不回写，需保存加 `--save-config`。
- `--diagnose`：生成脱敏诊断 zip（日志、环境快照、配置摘要、工具版本；不含 pass/data 明文）。
- `--skip-selfcheck`：仅本次跳过启动自检。

## 安全与日志

- 日志不记录完整密码；外部工具原始输出全存但会脱敏密码与 hashcat 候选回显。
- 终端明星密码榜只显示脱敏形式（如 `Su*** (len=13)`），不显示完整密码。
- 解压先到同盘暂存目录，校验文件数/总大小并再次 7z 测试后才移动；原包在本轮结束统一询问后处理（回收站不可用自动降级保留，校验不过绝不删）。
- 分卷整组删除或整组保留；重复副本默认只报告不删除；路径穿越与 Windows 非法名会拦截或净化并登记 rename_map。
- 嵌套包递归登记，深度超过上限隔离。

## 测试

```powershell
cd D:\Deciphering\archrecover
python -m unittest discover -s tests -v
```

## 已知限制

- 本机 WinRAR 7.00 不支持 `-ma4`，发布包内 fixture 的 RAR3 仅合成头样本验证解析与 rar2john 提取形态；RAR5/ZIP/AES/7z 使用真实样本命中。
- 官方 John 包内 `7z2john` 只有 Perl 版且运行环境无 Perl；使用纯 Python `sevenzip_hash.extract_7z_hash` 回退（支持常见单一压缩 coder 的数据加密 7z，以及 `-mhe=on` 加密头 7z，包括 AES-only 与 AES+压缩 coder 编码头）。
- 第三方 codec/非标准加密 7z：当前 7-Zip（优先 ZS，回退原版）支持时走直试专线，不支持时隔离；极长随机密码不可行。
