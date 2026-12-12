# 文档入口

项目概况见[仓库 README](../README.md)，工作区与协作约定见 [AGENTS.md](../AGENTS.md)。本文按用途和主题索引一加 Ace 6（`PLQ110`）移植项目的全部说明文档。

## 1. 当前进展、待办与架构

- [架构总览与 K90 硬件差异对照](plan/architecture.md)：Ace 6 相对 REDMI K90 的硬件拓扑差异（显示、触控、功放、马达、前后摄、PMIC/SPMI、ADSP、UFS 与 UEFI）。
- [待办与对齐缺口](backlog/README.md)：与 K90 已实证功能对齐的剩余工作（A3：WCD939x 麦克风录音；A1 原生相机预览与 A2 后主摄 IMX906 出图已验收）及明确的边界说明。
- [2026-12-11 实机进展与验证记录](progress/2026-12-11-status.md)：`osmuv54n`～`osmuv54u` 的实机闭环结果、双摄出图与原生相机预览验收记录。

## 2. 使用、开发与设备操作

- [体验说明](user-guide.md)：面向体验用户的完整准备、固件提取、镜像合成、分区部署与刷入说明（含 AI Agent 提示词）。
- [双系统分区与持久化部署手册](plan/dual-boot-setup.md)：PLQ110 UFS LUN 0 缩容划分 `darwin` / `darwin_var` / `darwin_nvram`、写入系统盘、建立 APFS 数据卷与双系统切换。
- [开发指南](development.md)：macOS 源码构建流水线（`patch_md1_align.py` → `k90_board_kernel.py` → `k90_mu_package.py`）、`k90_flash_slot_b.py` 校验刷机与 `rsh.py` 活机调试。
- [分区备份与恢复](backup/README.md)：PLQ110 双槽 `boot`、`vbmeta_b`、`lun0`/`lun4` GPT 头尾备份与一键回滚方法。
- [容器环境](../docker/README.md)：Linux 容器承担的构建步骤（UEFI / Mesa 补丁 / `apfs-tool`）。

## 3. 移植历史与工具说明

- [Ace 6 早期移植与临时启动记录](../tools/ace6/README.md)：PLQ110 早期检查点（Checkpoint 1 / 2 / 5 / 10）与内存布局核验记录。
- [PLQ110 与 K90 启动器移植分析](analysis/k90-port.md)：UFS Block I/O 桥接、USB 桥接与 K90 驻留启动器适配细节。
- [全程 macOS 构建与调试交接](../tools/ace6/mac/local/HANDOFF.md)：macOS 本地增量构建、主机校验与真机测试历史交接记录。
- [23G90 系统卷校验更新](../tools/ace6/mac/local/UPDATE.md)：iOS 26.6.2（23G90）IPSW 下载与 AEA 校验说明。
- [k90auto 工具说明](../tools/k90auto/README.md)：`rsh.py` 活机命令执行与主机调试脚本说明。
