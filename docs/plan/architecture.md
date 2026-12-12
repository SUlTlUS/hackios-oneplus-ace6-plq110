# 架构总览与 K90 硬件差异对照

各层未完成事项与对齐缺口见[待办目录](../backlog/README.md)，工作区约束见 [AGENTS.md](../../AGENTS.md)。

一加 Ace 6（`PLQ110` / `OP6113L1`）与 REDMI K90（`annibale`）同属 Qualcomm SM8750（`sun`）平台。本项目复用 K90 的 XNU 12377 内核、iOS 26.6.2（`23G90`）用户态、Mesa freedreno Metal 驱动与驻留 `xnuloader` 架构，并在板级驱动、设备树身份、UEFI USB 栈与外设拓扑上针对 PLQ110 完成独立适配。

## 1. 分层

| 层 | 位置 | 职责 | 入口 |
|---|---|---|---|
| 引导与 UEFI | `devices/ace6/`、`tools/ace6/mac/local/k90_mu_package.py`、`hackios-xnu-kernel/xnuloader/` | B 槽 Mu-Silicium UEFI（`plq110Pkg`）+ 34 个 Ace 6 原厂高通 DXE 驱动（含完整 USB 栈）、驻留 `xnuloader` 开机菜单与槽位切换 | `k90_mu_package.py`、`k90_loader_candidate.py`、`devices/ace6/k90-usb-bridge.c` |
| 板级存储与启动器桥接 | `devices/ace6/loader-k90-ufs-*.h`、`devices/ace6/xnu26/plq110-ufs-*.{h,inc}` | PLQ110 UFSHCI 轮询、LUN 0/4 GPT 解析与写保护（仅放行 `darwin_var`、`darwin_nvram`） | `loader-k90-ufs-bridge.h`、`plq110-ufs-write-guard.h` |
| 内核平台与板级覆盖 | `devices/ace6/xnu26/`、`tools/ace6/mac/ram/k90_board_kernel.py`、`hackios-xnu-kernel/` | SoC 启动、中断交接、Ace 6 专属板级覆盖（S3910 触控、TFA9865 功放、PMIH010X 触觉、ADSP 窗口、IMX471/IMX906 双摄、SSC 传感器） | `k90_board_kernel.py`、`plq110-launchd-board.inc`、`plq110-k90-services.inc` |
| IOKit 与图形显示 | `devices/ace6/xnu26/k90-gpu/`、`hackios-xnu-kernel/xnu/files/iokit/Kernel/` | Adreno 830 GPU、`1320×2868` `fb_rows=0` 120 Hz 显示、IOSurface、背光与电池服务树 | `MiniIOMobileFramebuffer.cpp`、`AnnibaleGPU.cpp` |
| 启动用户态与辅助卷 | `hackios-xnu-userland/userland/src/boot/`、`tools/ace6/mac/local/patch_md1_align.py` | `stage0` 挂载 `md1`、`init` 挂载系统卷并切根、`CMCaptureResources/V57` bindfs 挂载与 `libannibale-camv57.dylib` 注入 | `stage0.c`、`init.c`、`patch_md1_align.py` |
| HAL、服务与图形驱动 | `hackios-xnu-userland/userland/src/services/`、`tools/mesa/` | 音频 HAL、相机守护桥接（`camera_device.c`）、输入服务、Metal/AIR 用户态驱动 | `camera_device.c`、`input26_service.c` |
| 刷机与活机调试 | `tools/ace6/mac/local/k90_flash_slot_b.py`、`tools/k90auto/rsh.py` | 刷前 AVB 与备份校验、内存临时验证、`boot_b` 刷写激活、安全回滚与活机命令执行 | `k90_flash_slot_b.py`、`rsh.py` |

## 2. 启动链

1. 高通 LK 从 `boot_b` 启动 `plq110Pkg` Mu-Silicium UEFI（内含 34 个原厂高通 DXE 驱动与原厂 USB 栈），UEFI 加载并启动 XNUP 载荷中的驻留 `loader-candidate.efi`。
2. `xnuloader` 显示开机菜单（5 秒倒计时，默认启动 B 槽 iOS，按音量键可切回 A 槽原厂 Android），将启动卷发布为 `md0`、辅助盘发布为 `md1`，并注入 `V54AP`（`devices/ace6/identity_v54.h`）设备树身份后跳入 XNU 26 内核。
3. `stage0` 挂载 `md1` 到 `/annibale` 并移交 `/annibale/sbin/init`；`init` 从 UFS `darwin` 分区只读挂载 `LuckG23G90.V57OS` 系统卷与 Cryptex，将过滤后的 `/lib/CMCaptureResources/V57` 只读绑定到 `CMCapture.framework/V57`，随后执行切根并启动 `launchd`。
4. `/private/var` 挂载可写 APFS 数据卷 `darwin_var`，`darwin_nvram` 持久化 NVRAM 变量；内核通过 LUN 0 / LUN 4 只读 GPT 扫描暴露 `persist`（RTC 同步）与 `modem_a/b`（ADSP 固件）。

## 3. 层间接口

- **UEFI / loader 与内核**：通过 `ace6_mkpayload.py` 封装的 XNUP 容器传递 `kernel`、`ramdisk`（`md1`）、`rdimage`（`md0`）、`identity`（`v54`）与 `cmdline`；`boot.img` 固定为 96 MiB 并附加 AVB hash footer。
- **内核与用户态**：通过 `/dev/annibale-*` 设备节点（`camera`、`torch`、`audio`、`touch` 等）、`kern.annibale.*` sysctl 与 IOKit 服务通信；相机传感器寄存器表通过 `RWCTAB03` 二进制格式经 `/dev/annibale-camera` 安装并做 SHA-256 校验。
- **用户态与 iOS 框架**：整机保持 `V54AP`（iPhone 17 Pro Max）身份以适配 `1320×2868` 逻辑画布，仅在相机相关进程通过 `libannibale-camv57.dylib` 将 `CMCapture` 机型名定向映射到 `V57` / `iPhone18,3`。

## 4. Ace 6（PLQ110）与 REDMI K90 硬件差异对照

| 子系统 | REDMI K90 (`annibale`) | 一加 Ace 6 (`PLQ110`) | 适配位置 |
|---|---|---|---|
| **整机身份与分辨率** | `V57AP` (`iPhone18,3`), `1206×2622` | `V54AP` (`iPhone18,2`), `1320×2868` (`fb_flip=2 fb_rows=0`) | `devices/ace6/identity_v54.h`, `k90_mu_package.py` |
| **触控屏** | Goodix | Synaptics S3910 (GENI SPI) | `devices/ace6/xnu26/plq110-s3910-*.{h,inc}`, `plq110-input.c` |
| **智能功放（扬声器）** | TFA9865: `hub_i2c0` (GPIO 64/65), `0x36`/`0x34`, RST GPIO 108/107, +12 dB 增益 | TFA9865: `hub_i2c4` (GPIO 72/73), `0x34`/`0x35`, RST GPIO 164/2（避开电池 I2C GPIO 66/67）, `tfa98xx.cnt` 调参, 0 dB 增益 | `k90_board_kernel.py` (`annibale_audio_amp.c`, `annibale_audio_reach.c`) |
| **线性马达（触觉）** | PMIH010X: `f0=173.7 Hz`, `period=5714 us`, `vmax=1300 mV` | PMIH010X: `f0=170.0 Hz`, `period=5882 us`, `vmax=1250 mV` | `k90_board_kernel.py` (`annibale_haptic_data.h`) |
| **ADSP 内存区域** | `adspslpi_region` = `0x04580000` | `adspslpi_region` = `0x05080000` | `k90_board_kernel.py` (`annibale_adsp.c`) |
| **UFS 只读分区发现** | 默认 LUN | 扫描 LUN 0 + LUN 4 GPT（暴露 `persist` 用于 RTC 同步、`modem_a/b` 用于 ADSP） | `k90_board_kernel.py` (`annibale_ufs_rw.inc`) |
| **前置摄像头** | OV20B40 (`0x2042@0x10`), CSIPHY4 D-PHY, `ldom1/3/5` | Sony IMX471 (`0x0471@0x10`, `0x0016`), CSIPHY4 D-PHY, `ldom1(1.05V)/ldom4(2.8V)/ldom5(1.8V)`, Sony SMIA 曝光, `2304×1728@30fps` | `k90_board_kernel.py`, `patch_md1_cam1.py` |
| **后置主摄** | OVX8000/OV50E (`0x5650@0x10`), CSIPHY3 C-PHY (`phy_sel=4`), TLMM GPIO 6 复位, `ldoi1/ldob10/ldob8/bobb2` | Sony IMX906 (`0x0906@0x1a`, `0x0016`), **CSIPHY5** (`0x0adb3000`, `phy_sel=6`, `CAMCC_PHY5` `0x100a4/0x100bc/0x100c0`), **PM8550VE@8 GPIO 5** (SPMI `ppid=0x088c`) 复位, PM8010M `ldom2/3/5/6/7`, `1728×1296@30fps` | `k90_board_kernel.py`, `patch_md1_align.py` |
| **麦克风** | 直连 DMIC | WCD939x SoundWire (`va_swr_master/wcd939x-tx-slave`, `wcd939x_i2c@e`) | 待实现（A3） |
