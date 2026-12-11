# 一加 Ace 6（PLQ110）移植与临时启动

## 1. 当前能验证什么

本目录将本项目的 XNU 12377.121.6 接入一加 Ace 6 的早期引导器。检查点 1、2、5 使用早期汇编返回。独立核验的 RAM 内核另支持检查点 10，实机已在启动 CPU 进入第一个 C 检查点后返回 EFI。镜像不包含 iOS 用户态、安装器或存储驱动。

| 层次 | 当前证据 |
|---|---|
| 手机硬件 | 在一台 PLQ110 的 Android 下读取了运行时 FDT、可见内存区间和活动槽的两份原厂固件。两颗大核与六颗其余核心的 MPIDR 均与参考板表一致。 |
| 电脑端 | 编译了 ARM64 EFI 应用、入口汇编和 Mu 固件，生成私有 Android boot v4 镜像。打包时解开固件卷核对驱动清单、EFI 原始字节及检查点，再回读并验证完整镜像。 |
| 检查点 1（2026-12-03） | 真机从高地址 RAM 跳入发布内核，收到 `STOPPED AT CHECKPOINT 1`、`ACE6 CHECKPOINT 1 PASS; XNU entry returned.` 及 EFI 成功返回。USB 留存 1,752 字节完整文本，现场目测也为绿色 PASS。 |
| 检查点 2（2026-12-03） | 写入 XNU 早期异常向量地址并完成 OSLAR 写入后，收到检查点 2 正常返回。USB 留存 1,752 字节，现场看到 PASS。本轮没有主动触发异常。 |
| 检查点 5（2026-12-03） | 同一内核核对启动参数后建立页表，开启 MMU 并经过指令同步屏障，随后以代码 5 返回。USB 留存 1,812 字节，现场看到 PASS。 |
| Mac 返回的板型隔离候选（2026-12-03） | 同一台 PLQ110 已用新内核通过检查点 1、2、5，三轮均从 USB 留存固件原文并恢复原 Android A 槽。最新范围及时间见[候选核验](#51-mac-返回的候选内核)。 |
| Android 恢复 | 从各轮 RAM 启动计时，检查点 1、2、5 分别在 72.45、71.73、72.09 秒后确认原 A 槽开机完成，三次 boot ID 均已改变。无刷写或切槽。 |
| Mac 真机复测 | 6 GiB EFI 分配与释放、原基线和检查点 10 均通过 USB 核验。检查点 10 未加载用户态，机主未看到屏幕结果。详见[最新一批真机记录](mac/local/HANDOFF.md#8-mac-真机结果)。 |
| 显示与故障记录 | 结果页由 Arm 计数器计时。此前一次红色 STOP 的 USB 日志记录了高地址预留成功和 `StartImage returned=Invalid Parameter`。同一份 XNUP 改用独立 CRC32 校验后通过。 |

精简固件只包含早期 DXE 驱动。[DXE Core 的服务表](https://github.com/microsoft/mu_basecore/blob/64f478939955e45faa632c160ae2a75a5ff7ef7f/MdeModulePkg/Core/Dxe/DxeMain/DxeMain.c)在该阶段尚未提供 CRC32，[RuntimeDxe](https://github.com/microsoft/mu_basecore/blob/64f478939955e45faa632c160ae2a75a5ff7ef7f/MdeModulePkg/Core/RuntimeDxe/Runtime.c)会在完整固件中安装实现。早期 loader 现在自行核对全部载荷的长度和 CRC32，失败仍停止。该校验只检测传输或配对错误。

[参考板项目](https://github.com/iidamie/hakios-device-ace6/blob/31c961e43d9cef6e04c7d0930211f7b999531fd8/docs/source-layout.md)基于 XNU 8796.121.2。它的[设备能力表](https://github.com/iidamie/hakios-device-ace6/blob/31c961e43d9cef6e04c7d0930211f7b999531fd8/device.conf)记录了旧内核的触控与桌面等测试。这些结果不能作为本项目 iOS 26 的验收依据。

## 2. 采集本机输入

在原 Android 中开启 USB 调试并授权电脑。完整采集需要已有的 root 访问权限。连接多台设备时通过环境变量 `ANDROID_SERIAL` 指定目标。脚本先验证型号为 PLQ110，再仅读取本机数据；没有可用权限时会停止。

```sh
python tools/ace6/capture.py --firmware --out out/ace6/private
python tools/ace6/board.py --inputs out/ace6/private --out out/ace6/board
```

不带 `--firmware` 仅采集 `runtime.dtb` 和 `iomem.txt`。带该参数时还读取活动槽的 `uefi.img` 和 `xbl_config.img`。原始 DTB 可能含设备标识。采集结果和用它生成的整个镜像都应留在被 Git 忽略的 `out/ace6/` 下。两份固件采集不足以恢复整机或用户数据。

## 3. 固定源码与工具链

从工作区根目录执行下列命令。需要 Python 3.10 或更高版本、Git、LLVM 的 clang、lld-link 和 llvm-objcopy、GNU make、与 Mu 版本对应的 BaseTools。Windows 构建使用了 Android NDK 附带的 Windows GNU make。下列命令不会连接手机。

```sh
git submodule update --init -- hackios-xnu-kernel devices/ace6/reference
git clone --no-checkout https://github.com/oosexgang/hakios-xnu-kernel.git out/ace6/common
git -C out/ace6/common checkout --detach 63fc2b4633bac3af8e57dadab9f5a8d4cb940438
git clone --no-checkout https://github.com/Project-Silicium/Mu-Silicium.git out/ace6/mu
git -C out/ace6/mu checkout --detach 8471e47f5248ebbffc2e6196b683204163efe155
git -C out/ace6/mu submodule update --init -- Mu_Basecore Common/Mu Common/Mu_OEM_Sample
git -C out/ace6/mu/Mu_Basecore submodule update --init -- MdePkg/Library/MipiSysTLib/mipisyst MdeModulePkg/Library/BrotliCustomDecompressLib/brotli
```

从 [Mu BaseTools v2026080000.0.4](https://github.com/microsoft/mu_basecore/releases/tag/v2026080000.0.4) 取得压缩包，并对照 Mu Basecore 中的 `BaseTools/Bin/basetoolsbin_ext_dep.yaml` 校验 SHA-256。固定版本的压缩包摘要为 `c863726a9a6d6139722cb9a6679be7e5a9571ccfa3421704ecd85e0e48a89506`。将对应主机目录内的工具解压到 `out/ace6/edk-bin/`，使 GenFw 位于该目录直属层级。

首轮使用 [K90 v0.2.6 发布包](https://github.com/iola1999/hackios-redmi-k90-annibale/releases/tag/v0.2.6) 中的 `hackios-k90-v0.2.6/payload/kernel.bin`。发布归档 SHA-256 为 `6e640687d41e47375c0d59ca9acf88ab4fc57027972e91c0d16a0646963ea82f`，其中内核为 `888ffaec30dfd490b36ea601cfe151329119d207b6dc4dc57cb2cc415718f70a`。只将此内核放到 `out/ace6/inputs/xnu26-release.bin`，不要使用发布包中的 K90 引导镜像或设备配置。

## 4. 构建和检查

在 Windows 上将 GNU make 加入 PATH，或给 `build-fd.py` 传入 `--make-dir`。在前一步固定的干净 Mu 工作树中首次执行下列命令。暂存脚本发现同名板包时会停止，避免覆盖已有修改。打包输出目录也必须是新的。

```sh
python tools/ace6/loader.py --common out/ace6/common --kernel out/ace6/inputs/xnu26-release.bin --out out/ace6/xnu26
python tools/ace6/stage.py --common out/ace6/common --mu out/ace6/mu --bundle out/ace6/xnu26 --result-screen
python tools/ace6/build-fd.py --mu out/ace6/mu --basetools-bin out/ace6/edk-bin --result-screen
python tools/ace6/package.py --mu out/ace6/mu --bundle out/ace6/xnu26 --result-screen --out out/ace6/screen-timer
python -m unittest discover -s tools/ace6 -p "test_*.py"
```

输出包括 `ace6-xnu26-checkpoint1.img` 及 `manifest.json`。宿主测试使用合成板表，无需连接手机。完整的镜像核验还会检查实际 FD 的驱动清单、DXE 依赖及启动目标，拒绝混用不同设备的输入、不同 EFI、载荷或被替换的内核入口。

CRC 修订版在 Windows 主机通过 30 项 Ace 6 测试，覆盖实际 XNUP、EFI 固件卷、返回入口、USB 日志完整性和错误帧拒收。若已有本页的本机材料，可将环境变量 `ACE6_TEST_PRIVATE` 设为 `1` 重跑。

检查点 2 和 5 接受第 3 节的发布内核和第 5.1 节经独立审查的 Mac 候选。构建器核对完整内核摘要，解析早期指令引用的 Mach-O 符号，并校验整个向量表、启动指令和 TTBR0 例程。检查点 5 还须重放该内核自己的页表。EFI 只允许运行选定目标或自检，XNUP 的后备目标始终为 1。每个镜像使用独立标签和 USB 日志。

下例构建检查点 5。先在当前 Python 虚拟环境安装 [Unicorn 2.1.4](https://pypi.org/project/unicorn/2.1.4/)，供主机重放页表建立过程。若构建检查点 2，将数字改为 2，并为输入、输出和标签各取一个新名称。检查点 1 和 2 无需 Unicorn。

```sh
python tools/ace6/loader.py --common out/ace6/common --kernel out/ace6/inputs/xnu26-release.bin --launch-checkpoint 5 --out out/ace6/xnu26-mmu
python tools/ace6/stage.py --common out/ace6/common --mu out/ace6/mu --bundle out/ace6/xnu26-mmu --usb-log --build-tag mmu
python tools/ace6/build-fd.py --mu out/ace6/mu --basetools-bin out/ace6/edk-bin --usb-log --build-tag mmu
python tools/ace6/package.py --mu out/ace6/mu --bundle out/ace6/xnu26-mmu --usb-log --build-tag mmu --out out/ace6/usb-log-mmu
```

## 5. 内存和设备识别

| 用途 | 物理范围 | 验证 |
|---|---|---|
| 原厂 UEFI FD | `0xa7000000..0xa7400000` | 共 4 MiB。Android Image 入口仅将 FD 复制到原厂保留区，末页传递载荷地址和长度。 |
| 原始 Android Image | `0xa8000000..0xb8000000` | 要求入口地址及完整尾部都在 XBL 的 Kernel 保留区。来源不符时请求重启。打包端不能证明 LK 最终将这份镜像放在了哪个地址。 |
| DXE 低地址载荷 | `0xc0000000..0xc4000000` | 在原厂 DXE 堆范围内，载荷必须在分配成功后才可复制。 |
| XNU 高地址窗口 | `0x900000000..0x940000000` | 1 GiB，在 Android FDT 和 iomem 中完整可见。DXE 和 EFI 必须确认占有状态才能写入内核。 |

两种设备同为 SM8750，GIC 地址不能区分板型。为以后从源码构建的内核准备了 [板型识别补丁](../../devices/ace6/xnu26/board-id.patch)。在单独的内核工作树中应用该补丁后，K90 公共探测入口同时验证 `/arm-io/device_type`、SoC 基址与 GIC 布局。宿主用 K90、Ace 6、截断属性和错误地址测试了这条判断。首轮的已发布内核未包含此补丁。

```sh
git -C hackios-xnu-kernel worktree add --detach ../out/ace6/kernel-src d6ad68b5ccc018ff95178a6fac2816ddcb197224
git -C out/ace6/kernel-src apply ../../../devices/ace6/xnu26/board-id.patch
```

该补丁只收紧公共探测入口。进入更晚的检查点前还应逐个核查未使用该判断的初始化路径。完整内核构建环境见[开发指南](../../docs/development.md)。现阶段不得把 K90 的触控、UFS、充电或分区配置直接交给 PLQ110。

Windows 与 macOS 双系统之间的源码迁移、Xcode 选择和候选内核构建见 [Mac 接续说明](mac/README.md)。使用 Mac 上的 Codex 时先读[交接文档](mac/HANDOFF.md)。导出命令为 `python tools/ace6/mac/pack.py --out out/ace6/mac-transfer/ace6-mac.zip`。

检查点 5 的构建在电脑上执行发布内核从检查点 2 到 3 的原始指令，记录每次数据访问，并独立解析生成的页表。实测输入生成两套映射，每套 487 个 2 MiB 块，共使用 5 个页表页。固件在跳入内核前会确认实机的启动参数和空页表区与重放一致。MMU 开启后的返回另由真机验证。

### 5.1 Mac 返回的候选内核

2026-12-03 核验了 Mac 交回的 ARM64 XNU 12377.121.6，内核 SHA-256 为 `33693502a66c508f648886f718b65436a015926d24cde42913982a823dfa38c5`。返回包中的板型补丁与仓库逐字节一致。Mac 构建清单记录了 Xcode 26.5、iPhoneOS SDK 26.5 和 `NO_WIFI=1`。

- **板型识别。** 在电脑上执行候选二进制的 K90 公共探测函数，以模拟设备树提供七组输入。函数收到 Ace 6 loader 的 `ace6-early` 时在查询 GIC 前返回假。正确的 K90 输入返回真。同长度的错误板名、缺少或替换结尾零字节、缺失属性和错误 GIC 布局均返回假。
- **内核入口与页表。** 文件内的可执行入口和检查点 1 返回槽通过实际 PLQ110 内存布局核验。从检查点 2 返回分支的后续指令重放到检查点 3 前，候选在自己的页表区内写入，生成了与发布基线相同数量的映射和页表页。两个内核的页表区和启动参数地址不同。重放未执行开启 MMU 的指令。
- **复核入口。** 完整私有核验报告在 `out/ace6/returns/33693502a66c/RESULTS.md`。三个观察目录分别为 `out/ace6/observations/mac3369-checkpoint1/`、`mac3369-checkpoint2/` 和 `mac3369-checkpoint5/`，均位于 `out/ace6/observations/` 下。

| Mac 候选的真机结果 | 完整 USB 日志 | 同一 PLQ110 在原 A 槽完成 Android 开机 |
|---|---:|---:|
| 单核入口按检查点 1 正常返回 EFI | 1,752 字节 | 71.140 秒 |
| 检查点 2 设置早期异常向量后返回 EFI，本轮未触发异常 | 1,752 字节 | 70.984 秒 |
| 检查点 5 在本机核对新页表参数，开启 MMU 后返回 EFI | 1,812 字节 | 71.671 秒 |

### 5.2 进入用户态前的板级隔离

已在真机通过检查点 5 的 Mac 基线仍含 K90 音频、输入、电池及存储调用。新单核 RAM 构建隔离了 BSD 启动时的这些调用，机器码检查确认 UFS 初始化、panic 写回和看门狗入口直接返回。后期停机走 `_loader_return` 和 `_loader_jump`。GIC 已初始化时，`bootcpu=0` 会进入中断静默和 CPU 接口关闭分支，其后返回 EFI 的实际状态尚待真机验证。

[Mac 增量交接](mac/ram/HANDOFF.md)用于在原来的 Xcode 构建树上生成单核 RAM 内核。脚本在隔离的移植源码副本中同步四个编译单元，校验链接时的源码摘要后还原原树和原内核。全程 macOS 交接第 4 节给出早期代码比对和带根盘的页表重放命令。

双系统电脑可按[全程 macOS 交接](mac/local/HANDOFF.md)只切换一次。导出命令为 `python tools/ace6/mac/local/export.py --out out/ace6/mac-transfer/ace6-macos.zip`。这个包只供机主本地使用，包含本机板级输入、已验证的临时镜像、固件源码和系统卷下载信息。新的 Mac 工作区独立于上次的 Xcode 编译目录，也无需重新克隆已收录的仓库。

已拷走早一版私有包的主机也能继续。系统卷下载器可独立运行，保留已有下载，见[23G90 归档校验更新](mac/local/UPDATE.md)。

首个进程的试验卷可通过下列命令生成。构建器从固定发布归档取出项目的静态 `stage0`，新建仅含这一份程序的只读 APFS，再将其读出对比。首卷的 `/sbin/launchd` 是项目引导程序。原版苹果 launchd 需要后续系统卷和独立进程证据。

```sh
python tools/ace6/stage0_volume.py --release out/ace6/inputs/k90-v0.2.6.tar.gz --out out/ace6/ram-stage0
```

## 6. 实机验收

原厂 bootloader 已解锁、设备身份和槽位已复核、用户在手机旁且同意临时中断 Android，才可以做一次 RAM 启动。使用他机的运行时 DTB、不明确的槽位或无法确认身份时停止。不要用 K90 的刷写、切槽、双系统分区与自动恢复脚本。

- 临时镜像有可能导致黑屏、卡住并需要人工长按电源键。返回原系统无法保证，未解锁设备也不应为此测试解锁。
- 优先使用第 7 节的日志镜像，无需拍屏。绿色 `PASS` 需要 EFI 收到 XNU 返回原因 2、请求的检查点代码并成功返回 DXE。红色 `STOP` 表示未满足通过条件。日志和现场目测应分别记录。
- 回到 Android 后独立记录型号、槽位与 `sys.boot_completed`。原厂 Fastboot 的两个 OKAY 和 Android 的重新枚举只用于确认传输、重启和恢复。
- 新的 RAM 内核到手后，先核对板级隔离和地址布局，复核进入 C 初始化及异常返回的路径，再打包首个进程的内存盘。时钟、IRQ、S3910 触摸、Adreno 桌面合成和 iOS 26 用户态仍需单独验收。

## 7. 电脑端采集固件日志

使用 `--usb-log` 构建时，诊断固件会把 DXE 各步结果和 loader 控制台输出保存到 RAM。在检查点尝试结束后才启动参考板的 USB2 设备控制器。专用 USB 接口只响应产品识别和诊断日志读取。镜像不写入 Android 分区、NVRAM 或 pstore。

```sh
python tools/ace6/stage.py --common out/ace6/common --mu out/ace6/mu --bundle out/ace6/xnu26 --usb-log
python tools/ace6/build-fd.py --mu out/ace6/mu --basetools-bin out/ace6/edk-bin --usb-log
python tools/ace6/package.py --mu out/ace6/mu --bundle out/ace6/xnu26 --usb-log --out out/ace6/usb-log
python tools/ace6/watch_log.py --image-dir out/ace6/usb-log --out out/ace6/observations/usb-capture --seconds 100
```

最后一条命令只等待匹配该构建的 USB 诊断接口，不会重启手机。设备操作员按该台设备的授权范围执行 RAM 启动。原厂 Fastboot 发完镜像后应立即切换到采集器。设备端最多等待 40 秒收取请求，随后退出服务并请求重启。需要保留上一套固件时，可给暂存、编译和打包命令传同一个 `--build-tag`，并选新的输出目录。

- `firmware.log` 是通过长度和 CRC32 校验的固件文本。`result.json` 记录构建身份、返回结果、字节数和是否截断。超过 16 KiB 时保留前 4 KiB 和后 12 KiB，中间省去的长度也会写入 JSON。
- `transfer.txt` 保存实际收到的诊断报文，`transport.json` 保存端点匹配及接收情况。如果只有链路记录，不能把它当作已读到固件报错。
- 设备必须在兼容的 USB 时钟、PHY 和地址转换状态下才开放日志。电脑按镜像的临时序号选中接口，不能将原厂 Fastboot 或 Android ADB 当作日志来源。Windows 接口枚举依据 [WinUSB 描述符](https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/automatic-installation-of-winusb)与 [Android USB 接口类](https://android.googlesource.com/platform/development/+/refs/heads/main/host/windows/usb/api/adb_api.h)。
