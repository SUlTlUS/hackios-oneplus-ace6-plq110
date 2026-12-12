# hackios-oneplus-ace6-plq110 — 一加 Ace 6 上的 iOS 26

把 [HackiOS](https://github.com/oosexgang/hackios-xnu-kernel)（XNU + 未修改的 iOS 用户态）以及 [REDMI K90 移植版](https://github.com/iola1999/hackios-redmi-k90-annibale) 的完整能力移植到 **一加 Ace 6（SM8750，型号 `PLQ110`，设备代号 `OP6113L1`）**。真机运行未修改的 iOS 26.6.2（23G90）和本项目维护的 XNU 12377 内核，采用 **V54AP（iPhone 17 Pro Max）** 整机身份与 `1320×2868` 逻辑画布纯缩小适配，原厂 Android 保留在 A 槽，iOS 引导镜像驻留在 B 槽，随时可切回。

项目仍在实验阶段，目前仅在一台 PLQ110 真机上验证过，其他批次或机型需要独立核对设备树与固件。

## 1. 当前进展

截至 2026-12-11（已实机验证至 `osmuv54u`），一加 Ace 6 已跑通双系统驻留引导、iOS 26 桌面、前后双摄硬件出图与原生「相机」App 实时预览，相对 K90 已实证功能仅剩最后一项对齐（WCD939x 内置麦克风录音）。

| 方面 | 状态 |
|---|---|
| 桌面与系统应用 | 简体中文锁屏、主屏、控制中心、通知中心、设置、Safari、照片、备忘录、提醒事项与原生「相机」可用；整机身份为 `V54AP`（iPhone 17 Pro Max），已禁用 `fskitd` 崩溃循环 |
| 双系统与数据 | B 槽驻留 Mu-Silicium UEFI + 原厂高通 USB 栈与 K90 `xnuloader` 开机菜单，支持免电脑选择 iOS 或 Android；独立 UFS `darwin` 系统盘、`darwin_var` 可写数据盘与 `darwin_nvram` 持久化 NVRAM，支持 LUN 0 / LUN 4 只读 GPT 发现（用于 RTC 同步与 ADSP 固件加载）；支持 256 GB / 512 GB / 1 TB 全容量版本 |
| 图形与显示 | Metal 经 Mesa freedreno 在 Adreno 830 上硬件渲染（`1320×2868` 逻辑分辨率、`fb_flip=2 fb_rows=0`、`120 Hz` 对齐 K90 整屏缩放），已全量对齐 K90 GPU / Display / Metal / AIR 驱动，实测闲置降频至 `160 MHz` 零错误 |
| 亮度与手电筒 | 系统亮度滑块、跨重启亮度恢复与硬件手电筒（`/dev/annibale-torch`）可用；自动亮度与 K90 上游一致，暂不列入对齐目标 |
| 触摸与按键 | Synaptics S3910 触控（GENI SPI）、电源键与音量键均已适配可用 |
| 声音与触觉 | 双 TFA9865 智能功放（`qupv3_hub_i2c4` GPIO 72/73，`0x34`/`0x35`，RST GPIO 164/2，加载 Ace 6 `/odm/firmware/tfa98xx.cnt` 调参且 0 dB 增益防削波）扬声器出声可用；PMIH010X HV-Haptics（`lra-period-us=5882`、`vmax-mv=1250`）触觉反馈可用；内置麦克风录音（WCD939x SoundWire）待适配 |
| 网络与无线 | WCN7850 PCIe Wi-Fi（支持导入本机出厂 MAC、MLO、联网）与蓝牙扫描（`bt=4`）已打通 |
| 相机 | 前摄 **Sony IMX471**（`0x0471@0x10`，CSIPHY4 D-PHY，2304×1728@30fps）与后主摄 **Sony IMX906**（`0x0906@0x1a`，CSIPHY5 C-PHY，PM8550VE@8 GPIO 5 SPMI 复位，PM8010M `ldom2/3/5/6/7`，1728×1296@30fps）硬件 RAW10 出帧（零半块丢失）均已跑通；`camera_avtest` 枚举 2 颗内置摄像头（`Back Camera` 55 格式 / `Front Camera` 52 格式），原生「相机」App 实时预览与双摄切换已实机验证通过 |
| 视频与网页 | H.264 / HEVC 硬件解码（Iris VPU）与 Safari 网页浏览可用 |
| 安装应用 | 预装 TrollStore，支持安装解密的 `.ipa` / `.tipa` 应用 |
| 传感器 | ADSP 传感器域（`adspslpi_region` 修正为 `0x05080000`）已上线，接近传感器与加速度计通路对齐 K90 |
| 电池与温控 | 电池电量/充电状态读取、CPU/GPU 调频与 RTC 同步可用 |

详细架构差异、待办清单与实机记录见[架构总览](docs/plan/architecture.md)、[待办与候选](docs/backlog/README.md)和[最新实机进展](docs/progress/2026-12-11-status.md)。

## 2. 体验

在具备已解锁 bootloader 和 root 的一加 Ace 6（PLQ110）上，可按[体验说明](docs/user-guide.md)在 **macOS 或 Linux**（Windows 请用 WSL，未验证）上使用 `tools/release/assemble.py` 合成你这台手机专属的引导镜像并完成 `boot_b` 刷入，全程不需要 Xcode、Clang 或 Docker。

- 手机：已解锁 bootloader 并获取 root 的一加 Ace 6（`PLQ110`，全容量通用）。
- 电脑：macOS 或 Linux（Windows 请用 WSL，未验证），装有 Python 3.10+、7-Zip 23+、`adb` 与 `fastboot`。
- 首次安装需从 Android 的 `userdata` 划出 iOS 系统盘（16 GiB）、数据盘与 `darwin_nvram`（32 MiB），操作前请务必按[分区备份与恢复](docs/backup/README.md)备份 `boot_a`、`boot_b`、`vbmeta_b` 及个人数据。

体验说明第 1 节提供了可直接交给 AI Agent 的分步执行提示词。

## 3. 开发

从源码增量构建 Ace 6 内核、`md1` 辅助卷、Mu-Silicium UEFI、`boot.img` 以及 Release 包，步骤见[开发指南](docs/development.md)。

- [文档入口](docs/README.md)：体验说明、开发指南、硬件架构与差异对照（`docs/plan/`）、移植分析（`docs/analysis/`）、待办清单（`docs/backlog/`）与实机进度记录（`docs/progress/`）。
- `devices/ace6/`：Ace 6 板级驱动、UFS 桥接、USB 桥接、开机菜单、`V54AP` 身份表及 XNU 26 覆盖源码。
- `tools/ace6/`：Ace 6 采集、内核增量构建、`md1` 打包、Mu-Silicium UEFI 封装、通用刷机与宿主单元测试脚本。
- `tools/release/`：Release 合成工具（`assemble.py`、`ace6_camera.py`、`ace6_shim.py`）与维护者打包脚本（`build-release.py`）。
- `tools/k90auto/`：含 `rsh.py` 等活机远程调试工具。

## 4. 仓库与许可

| 目录 / 仓库 | 内容 |
|---|---|
| `hackios-oneplus-ace6-plq110` | 本项目：Ace 6 板级适配、跨平台工具链、文档与子模块引用 |
| `devices/ace6/` | 一加 Ace 6（PLQ110）专属驱动、UFS/USB 桥接、`identity_v54.h` 与参考板资料 |
| `hackios-xnu-kernel/` | 基于 [iola1999/hackios-xnu-kernel](https://github.com/iola1999/hackios-xnu-kernel)（`k90-port`）的 XNU 12377 内核与 loader |
| `hackios-xnu-userland/` | 基于 [iola1999/hackios-xnu-userland](https://github.com/iola1999/hackios-xnu-userland)（`k90-port`）的用户态适配与图形工具 |
| `TrollStore/` | TrollStore 应用安装器占位目录（对应 `k90-port` 子模块） |

本项目基于 [OOSEX GANG](https://github.com/oosexgang) 的 HackiOS、[iola1999/hackios-redmi-k90-annibale](https://github.com/iola1999/hackios-redmi-k90-annibale) 的 REDMI K90 移植工作，以及 [Project Silicium](https://github.com/Project-Silicium) 的 Mu-Silicium UEFI。仓库本身**不含**任何 Apple iOS 系统文件、手机原厂厂商固件或个人设备备份数据，这些材料须由使用者从自己的 IPSW 与手机中提取。

顶层原创脚本和文档采用 MIT 许可证，详见 [LICENSE](LICENSE)；其余子模块与第三方组件保留原有许可声明。
