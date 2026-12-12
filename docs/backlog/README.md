# 待办与候选

本文跟踪一加 Ace 6（`PLQ110`）相对于 REDMI K90 上游**已实证完成功能**的对齐进度。总体进展见[仓库 README](../README.md)，最新实测结果见[2026-12-11 实机进展](../progress/2026-12-11-status.md)。

## 1. 对齐 K90 已实证功能的剩余项

| 编号 | 主题 | 当前状态 | 下一步与验收标准 |
|---|---|---|---|
| **A3** | **内置麦克风录音（WCD939x SoundWire）** | 进行中 | K90 使用直连 DMIC；Ace 6 音频节点为 `va-macro@7660000/va_swr_master/wcd939x-tx-slave` 与 `wcd939x_i2c@e`（`0xa8c000`）。已合入 `annibale_mic_init()` 与 WCD939x 模拟麦通路（`AMIC1/AMIC5`），待实机验证。**验收**：`/annibale/bin/record_test` 录得有效非零音频样本。 |
| **E1** | **内核补丁去基线化（从零独立编译）** | 待实现 | 当前 `k90_board_kernel.py` 依赖本地 `out/ace6/mac-build/` 历史增量对象（`k90-resident-kernel-*` / `launchd-kernel-*`）。需将 Ace 6 全部内核改动抽离为可直接应用于全新 `xnu-12377.121.6` 源码树的独立补丁脚本。**验收**：空 `out/` 目录下执行 `xnu26/apply.sh` + Ace 6 补丁 + `xnu26/build-macos.sh` 产出可启动内核。 |

## 2. 已完成并实机验收的对齐项

| 编号 | 主题 | 验收版本与实测结果 |
|---|---|---|
| **A1** | **原生「相机」App 预览** | 已在 `osmuv54t` / `osmuv54u` 实机验收通过：`/annibale/bin/camera_avtest` 枚举 `2 video device(s)`（`Back Camera` `position 1` 55 格式、`Front Camera` `position 2` 52 格式），原生「相机」App 持续交付预览帧（`434 frames / 539 pictures given` 与 `242 frames / 241 pictures given`）。 |
| **A2** | **后主摄 Sony IMX906 硬件出图** | 已在 `osmuv54r` 实机验收通过：`/annibale/bin/camera_test native-back` 返回 `state=6 error=0 flags=0x3`，`1728×1296` `stride=2160` `bayer=3` `bytes=2799480`，`addr_bit8_0=5468/5468`、`addr_bit8_1=5467/5467`（零半块丢失）。 |

## 3. 明确不列入本阶段对齐范围的项

- **自动亮度（ALS -> CoreBrightness）**：K90 上游同样未跑通自动亮度闭环（`CBABModuleiOS` 的虚拟 HID ALS 校验与 lux 消费编码未定论，K90 上游在 `input26_service.c` 主动屏蔽了 ALS 并将 `BKEnableALS` 设为 `false`）。Ace 6 已撤回所有实验性自动亮度补丁，保持与 K90 稳定基线一致。
- **后摄自动对焦（AF）与超广角**：优先完成 A3（WCD939x 录音）与 K90 已实证能力全面对齐，后续再按需适配 Ace 6 后摄马达地址与超广角模组（`ktmWide.bin`）。
