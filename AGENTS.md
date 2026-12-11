# AGENTS.md — hackios-oneplus-ace6-plq110 工作区约定

HackiOS（XNU 12377 + 未修改的 iOS 26.6.2 用户态）移植到 **一加 Ace 6（SM8750，型号 `PLQ110`，设备代号 `OP6113L1`）** 的顶层工作区。内核与用户态基线代码位于子模块（`hackios-xnu-kernel/`、`hackios-xnu-userland/`，基于 K90 `k90-port`），一加 Ace 6 专属板级代码位于 `devices/ace6/`，增量构建、打包与安全刷机脚本位于 `tools/ace6/`。背景速览见 [README.md](README.md)，文档入口见 [docs/README.md](docs/README.md)，待办清单见[待办与候选](docs/backlog/README.md)。

> **大目录访问约束**：严禁对 `out/`、`ace6-backup/` 等大型产物目录执行递归内容检索；检索代码仅限定在 `devices/`、`tools/`、`docs/` 或子模块 `src/` 目录内。

## 1. 文档写作约定

1. **禁止按字符宽度硬换行**。一个段落占一行物理行，一个列表项占一行；代码块、表格行与标题行保持原样。存量文档可用 `python3 tools/unwrap_md.py [--check] <file.md>` 校验。
2. 二级标题按文档自上而下连续编号，格式为 `## 1. 标题`、`## 2. 标题`。增删或移动章节后同步核对页内锚点链接。
3. **禁止巨型段落与堆砌长句**。单段控制在 3～5 句以内、不超过 500 字符；包含多个独立事实点（哈希、寄存器偏移、验证判据、待办）时拆为列表或表格。
4. **文档按用途分类**。`docs/backlog/` 维护未完成事项与验收条件，`docs/plan/` 放架构设计与操作规范，`docs/analysis/` 放移植分析与实测数据，`docs/progress/` 放阶段性真机验证记录，`docs/backup/` 放分区备份与回滚手册。
5. **入口与可达性**。全项目专题入口统一维护在 [docs/README.md](docs/README.md)；提交前运行 `python3 tools/check-docs.py` 检查所有 Markdown 链接、锚点、二级标题编号、硬换行与长段落。

## 2. 代码行数约定

代码类文件（C / Objective-C / Python / Shell）单文件控制在 **1200 行以内**，按层与职责合理拆分，私有声明放入 `*_private.h` 或 `.inc` 片段。生成表或不可拆分的单入口状态机需在文件头注明原因。

## 3. 隐私与合规提交约束

本约束适用于顶层仓库及子模块中的全部代码、文档、配置与提交说明：

- **禁止提交设备与个人敏感信息**：包括本机绝对路径（如 `/Users/...`）、设备序列号、IMEI／IMSI／ICCID、出厂 Wi-Fi／蓝牙 MAC 地址、实际内网 IP、私有会话链接、分区备份与原始日志。
- **禁止提交第三方受版权保护的二进制**：Apple IPSW 系统镜像、提取的 iOS plist 原件、一加原厂固件（`gen80000_zap.mbn`、`tfa98xx.cnt`、`ktm*.bin`、`modem_a`、`bluetooth_a`、`vpu35_4v.mbn`）及运行时 `runtime.dtb` 必须保存在 `.gitignore` 忽略的 `out/` 或 `ace6-backup/` 目录下。
- 文档中的命令统一使用项目相对路径与 `$ANDROID_SERIAL`、`$BACKUP_DIR` 等环境变量占位符。

## 4. 提交规范

提交应对应可独立复核的阶段性成果（代码、验证结论与文档同步更新），避免零散文档小提交。提交信息采用英文（参照 Linux 内核与 K90 上游风格）：

1. 标题格式为 `<area>: <summary>`（祈使语气、首字母小写、句末不加句号，控制在 72 字符以内），`area` 取主要子系统如 `camera`、`audio`、`display`、`ufs`、`loader`、`tools`、`docs`。
2. 正文空一行后说明原因、关键实测数据与改动内容，末尾用 `Tested:`（或 `Not tested:`）标注宿主测试、实机验证标签（如 `osmuv54q`）与 `tools/check-docs.py` 结果，用 `Refs:` 关联待办编号（如 `A1`、`A2`）。

## 5. 真机安全操作与调试约束

一加 Ace 6 当前采用 **A 槽原厂 Android + B 槽驻留 iOS（Mu-Silicium UEFI + `xnuloader`）** 双系统方案，所有真机操作须遵守以下红线：

- **刷前必检与回滚保障**：每次刷入 `boot_b` 前必须执行 `python3 tools/ace6/mac/local/k90_flash_slot_b.py preflight --image <boot.img>`，确认 96 MiB 镜像大小、Android boot v4 头、AVB hash footer 以及本地原厂回滚备份清单（`boot_a.img`、`boot_b.img`、`vbmeta_b.img`、LUN 0/4 GPT）完整无误。
- **禁止锁定 Bootloader 与无授权改分区**：不得执行 `fastboot flashing lock`，不得在未经明确确认的情况下修改 `userdata`、`super` 或非 `darwin_var`/`darwin_nvram` 分区。
- **UFS 写保护**：`devices/ace6/xnu26/plq110-ufs-write-guard.h` 与 loader 侧仅允许写入 `darwin_var` 与 `darwin_nvram`，严禁放开无关分区写权限。
- **`rsh.py` 与 Fastboot 命令长度**：通过 `tools/k90auto/rsh.py - <cmd>` 在活机 iOS 执行命令；单条 `fastboot oem sh` 命令正文不得超过 119 字节，推送临时诊断二进制必须严格按「先 `fastboot -s xnuloader oem push`，再 `fastboot -s xnuloader stage <file>`，最后 `rsh.py - pull <dst>`」顺序执行。
- **一轮一变量与离线推进**：真机调试按单变量收敛；设备离线时在 Mac 端完成代码修改、增量编译（`patch_md1_align.py` / `k90_board_kernel.py` / `k90_mu_package.py`）与宿主单元测试，待设备上线后集中刷入验收。

## 6. 根因定位与原生对齐原则

- **优先对齐 K90 已实证能力**：在补齐 K90 上游已实证功能（原生相机预览、后主摄 IMX906 出图、WCD939x 麦克风录音）之前，不引入上游尚未闭环的实验性改动（例如自动亮度）。
- **坚持底层契约对齐**：遇到驱动或框架异常时，优先通过设备树（`runtime.dtb`）、传感器固件表、内核日志与活机符号探针定位苹果原生框架或高通硬件的真实契约，在内核驱动、板级配置或最小注入层解决根因，避免表象掩盖。
- **保持整机 `V54AP` 身份一致**：整机设备树保持 `V54AP`（iPhone 17 Pro Max / `1320×2868` `fb_dpu_scale=1`），相机资源复用 `23G90.V57OS` 的 `CMCaptureResources/V57` 并由 `libannibale-camv57.dylib` 做定向映射。
