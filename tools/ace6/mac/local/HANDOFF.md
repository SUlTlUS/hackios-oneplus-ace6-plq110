# 一加 Ace 6 全程在 macOS 继续

## 1. 这次从哪里继续

**当前真机停在原 Android A 槽（启动 ID 摘要 `592cdb37f544bb4ffcdfcc3f3ee618f4a34b9a555f1589dd1a491ba27d3392f5`）。第二十一批已用第 `1/3` 格（`osios22`，镜像 `c8e8b635d82a`，内核 `4da06894`，16,637,952 B）；完成 K90 远程库 GPU／Display／Metal／AIR（26 个 [k90-gpu](../../../../devices/ace6/xnu26/k90-gpu) 内核覆盖文件＋`libannibaleair.dylib`／`libannibalemetal.dylib`／`AnnibaleMetal.bundle`）全量对齐并保留 `osios21` 触控修复，实机 23 份日志零故障验证 `adreno8` 闲置降频至 `160 MHz`、`backboardd` 9472 个 Metal CB 零错误及 `frames=1435 bad=0`。可基于第二十一批剩余 2 格继续或推进显示 DCS／闲置链路适配。**

同一台 PLQ110 已在 6 GiB RAM 配置下启动 XNU 26，从 4 MiB 的只读 APFS 内存盘运行项目自己的 `/sbin/launchd`（stage0，PID 1）。真机照片同时显示了专用 EL0 终态和该程序尝试挂载缺失的第二块内存盘时打印的错误。苹果原版系统、其 launchd 与桌面未在这些轮次中启动。见[真机结果](#8-mac-真机结果)和[完整系统的剩余条件](#9-从首个用户进程到完整系统)。

第九批已在同一台手机完成。第二格有项目二阶段 PID 1 读辅助盘配置的照片。第三格中，机主口述看到四行 `APPLE` 均为 `OK`。依照已核验的二阶段程序，这表明真机从只读挂载的 23G90 原 OS 卷读取并校验了 `launchd` 和 `dyld`。本轮没有照片。三轮均已恢复原 Android A，原版 Apple 程序和桌面尚未运行。

这份私有包供机主在同一台双系统电脑使用。切到 macOS 后，内核构建、固件打包、真机 USB 采集和系统卷下载都可以在 Mac 侧进行。手机上的 Android 仍可能因为真机测试临时重启。交接目录含本机板级输入和设备身份摘要，请存放在本地，勿上传仓库或公开分享。

## 2. 恢复同一份代码与证据

将 ZIP 解压到本地，在含有本页和 `start.py` 的目录运行下列命令。目标使用全新的 APFS 目录，建议完整路径不含空格。原来的 `ace6-work` 保留作增量编译。

```sh
python3 start.py check
python3 start.py prepare --workspace ../ace6-native
cd ../ace6-native
python3 tools/ace6/mac/local/host.py offline
```

- 恢复程序会校验清单、Git 对象及子模块版本，遇到已有目录即停止。包内带了顶层项目、内核、用户态、Ace 6 参考仓库、common、Mu 和本次所需的嵌套源码。此步无需网络或手机。
- 离线检查从原始 USB 字节重新解码检查点 5，核对内核、镜像、板级输入和 4 MiB 只读根卷。得到 1,812 字节与 CRC32 `219bcedc` 表示既有 Windows 轮次证据完整。
- 源码位于新目录。下文所有命令均从这个目录执行。原先编过内核的 Mac 工作树位置通过 `OLD` 指定，不移动也不覆盖。

## 3. 在 Mac 编译并核验新内核

复用上次可用的 Xcode 26.5 与 iPhoneOS SDK。在 Mac Codex 中找到之前实际成功的内核工作树，并把下例的 `OLD` 换成旧 `ace6-work` 的路径。此步不需要 Android 工具或完整 IPSW。

```sh
OLD=../ace6-work
python3 tools/ace6/mac/ram/run.py --workspace . --kernel-worktree "$OLD/out/ace6/kernel-src" --check
python3 tools/ace6/mac/ram/run.py --workspace . --kernel-worktree "$OLD/out/ace6/kernel-src"
```

新内核、审查结果和完整编译日志保存在新目录的 `out/ace6/mac-build/ram-*/`。继续直接使用本轮的 `ace6-xnu26-candidate.bin`。返回 ZIP 是本地备份，无需传回 Windows。如果校验未通过，保留日志和输入，先在这台 Mac 查明差异。

如果旧编译目录已经删除，在 Mac 按恢复后工作区的 `tools/ace6/mac/README.md` 重新准备 Apple XNU 与依赖并构建基线。重新构建的结果若与包内已验证内核不同，需要在 Mac 重新审核来源和机器码。请勿替换摘要或用旧二进制冒充重建产物。

## 4. Mac 工具与临时镜像

固件工具需 LLVM 的 `clang`、`llvm-lib`、`llvm-rc`、`llvm-objcopy`、LLD 的 `lld-link` 和 GNU make。优先用现有可运行的 Intel 版本。可参考 [Homebrew LLVM](https://formulae.brew.sh/formula/llvm) 和 [LLD](https://formulae.brew.sh/formula/lld)。当前版本的 Intel macOS 预编译包未列在这两个页面上，安装耗时取决于本机现有工具。XNU 构建仍使用原来的 Xcode。

- 手机工具使用 [Google 的 Mac 版 Android SDK Platform-Tools](https://developer.android.com/tools/releases/platform-tools)。把含 `adb`、`fastboot` 的目录加入当前终端的 `PATH`，运行 `adb version` 和 `fastboot --version` 确认可用。首次换到 Mac 可能需要机主在已解锁的 Android 屏幕上接受这个主机的 USB 调试授权，无需复制 Windows 的 ADB 私钥。
- 用 Python 3.10 或更高版本创建虚拟环境。如果 LLVM 或 LLD 不在 PATH，把各自实际安装目录下的 `bin` 放到 PATH 前部。项目使用的 Mu 预编译工具包没有 Darwin 可执行文件，`basetools` 会从包内对应的固定源码生成 Mac 原生工具。

```sh
python3 -m venv out/ace6/mac-venv
. out/ace6/mac-venv/bin/activate
python -m pip install unicorn==2.1.4 -r out/ace6/mu/pip-requirements.txt
python tools/ace6/mac/local/host.py doctor
python tools/ace6/mac/local/host.py basetools
python -m unittest discover -s tools/ace6 -p 'test_*.py'
```

`doctor` 实际编译并链接一个 ARM64 EFI 程序，也检验 Android 引导头所需的 ELF 代码提取。它只查看手机工具版本。先在 Mac 用上一轮内核重建可读回验证的镜像，输出目录必须使用新的标签。这一步也不接触手机。

```sh
python tools/ace6/mac/local/host.py image --kernel out/ace6/returns/33693502a66c/ace6-xnu26-candidate.bin --checkpoint 5 --tag macproof
```

对新 RAM 内核运行以下宿主审查。将 `RAM_BUILD` 设为第 3 节构建命令实际打印的目录。输出记录内核摘要、早期异常向量、入口、停机相关调用和两种布局实测的页表写入范围。

```sh
python tools/ace6/mac/ram/audit.py --kernel "${RAM_BUILD:?set the completed build directory}/ace6-xnu26-candidate.bin" --stage0 out/ace6/ram-stage0/ace6-stage0.apfs
```

第一种布局使用无根盘的 1 GiB 窗口。第二种从原机 FDT、Android 内存表和 UEFI 描述符核对 6 GiB 窗口，将固定的 4 MiB 根盘放在内核之后。模拟器验证两套页表，并在第二种布局中逐字节回读根盘。实机分配、根盘交接与平台初始化的各自结果见第 8 节。以下命令只构建镜像，每次选择从未使用过的标签。

```sh
python tools/ace6/mac/local/host.py image --kernel "$RAM_BUILD/ace6-xnu26-candidate.bin" --checkpoint 10 --ram-root out/ace6/mac-build/stage0-mac/ace6-stage0.apfs --tag rootreview
python tools/ace6/mac/local/host.py image --kernel "$RAM_BUILD/ace6-xnu26-candidate.bin" --checkpoint 11 --tag platformreview
```

## 5. USB 记录和恢复

设备操作仅由 device 成员串行执行。默认先用只读命令确认原设备、Android 完成开机、原 A 槽及已解锁状态。原厂 Fastboot 身份取自已完成轮次的 USB 记录，私有包里只保留规范化后的摘要。

```sh
python tools/ace6/mac/local/device.py probe
```

迁移可以沿用既有真机结果。若确实需要在 Mac 首次验证整条 USB 链路，下面的可选命令只接受包内已经真机通过的检查点 5 镜像，同一输出目录不能再次使用。它会临时重启手机一次，保存原始回复，并等待同一台手机在原 A 槽用新的启动 ID 完成 Android 开机。

```sh
python tools/ace6/mac/local/device.py baseline --out out/ace6/observations/mac-usb-baseline
```

- 只读 USB 接收器是 `tools/ace6/watch_log.py`。每轮保留原始应答、固件文本、CRC、镜像摘要、返回状态和 Android 恢复证据；无需拍屏。若设备停在原厂 Fastboot，只在身份与槽位均匹配时请求普通重启。无法确认恢复就记录最后状态并停止，不循环上机。
- 已完成的硬件批次仅涵盖同一台 PLQ110 的临时 RAM 启动。不得刷写、切槽、擦除、重新解锁、改分区或运行 K90 的部署脚本。不要让未审查的新镜像复用基线启动命令。单批至多三轮，无须为每次已授权的 RAM 启动重新询问。

## 6. 苹果系统卷与用户态验收

包内带有 26.6.2（23G90）的原始 BuildManifest、已校验的 AppOS 和固定的 Apple 下载索引。两个大系统卷可在 Mac 直接从苹果续取。如果原 Windows 分区在 Mac 上可读，可用 `--cache` 指向其中的 `out/ace6/inputs/ios26-23G90`，在第一次下载时复用完整或部分文件。脚本只读旧缓存。没有旧缓存也可以直接执行。

这个版本的 OS 加密文件完整接收后，与苹果 ZIP 目录的 CRC32 一致，但其整文件 SHA-384 与 BuildManifest 的 OS 字段不同。保留 Apple 清单字段用于识别安装资料。下载器把两个已存储的系统卷和其他归档区段按原顺序送入 SHA-256，验证完整 IPSW。其余区段合计约 1.08 GB，每段可缓存。整包摘要来自 [IPSW Downloads 的独立记录](https://ipsw.me/download/iPhone18%2C3/23G90/)，所有下载字节来自苹果。解包时还须通过 AEA 内容认证。

```sh
python tools/ace6/mac/local/firmware.py status
python tools/ace6/mac/local/firmware.py fetch
python tools/ace6/mac/local/firmware.py verify
```

已经保存完整原版 IPSW 时，可在 `fetch` 或 `verify` 后传入 `--ipsw /path/to/restore.ipsw`，全程离线读这个归档。预期整包 SHA-256 为 `df5557bbfb2461e77b85dc7bef660af40e431d27e9750087850852d6890e8a3a`。成功后 `verified-archive.json` 保存整包校验和与两个密文文件的独立摘要。

- 检查点 5 之后先完成安全返回与内存盘根卷的板级适配，确保 Android 所在 UFS 不进入初始化或 panic 写回路径。用真机日志证明首个用户进程已执行。4 MiB 卷中的 `/sbin/launchd` 是项目的 `stage0`，会尝试挂载第二块 RAM 盘。完整卷下载成功本身也不表示手机已启动用户态。
- 要验收苹果原版用户态，保留来自匹配系统卷的可执行文件身份，以及苹果 `launchd` 的实际 exec、进程或服务证据。尚未达到时，继续在 Mac 上修复、打包和保存日志。

需要重编项目用户程序时，在恢复出的工作区阅读 `hackios-xnu-userland/README.md` 和 `docs/development.md`。准备好匹配的 23G90 系统文件和共享缓存后，可在 Mac 用下面的方式只编译和准备辅助盘目录。这里的 `IOS_INPUT` 指向准备好的 iOS 输入根目录，单独的下载缓存不能直接代用。完成后先审查 PLQ110 的内存盘与 init，再制作该板的诊断载荷。

```sh
(cd hackios-xnu-userland/userland && COMPILE_ONLY=1 IOS="${IOS_INPUT:?set the prepared iOS input directory}" bash build.sh)
```

## 7. 建议技能

- 交接使用 `handoff`。源码结构使用当前工作区的 CodeGraph，设备操作遵循项目协作手册。只有确需核对已编译产物时才使用 `reverse-engineer-anything`。

## 8. Mac 真机结果

2026-12-03 的两批测试均使用原厂 Fastboot 临时 RAM 启动。以下三轮为第一批。同一台 PLQ110 每次都在原 A 槽以新的启动 ID 完成 Android 开机。全部 USB 证据均从原始分块独立解码并校验 CRC32。

| 真机测试 | 固件证据 | 机主观察 | 从开始到 Android 开机 |
|---|---|---|---:|
| 原检查点 5 | 开启 MMU 后返回 EFI。1,812 字节，CRC32 为 `219bcedc` | 看到 PASS | 85.116 秒 |
| 6 GiB EFI 分配 | 6,144 个块边界页通过映射检查。6 GiB 高区与 64 MiB 低区同时分配，随后均成功释放。697 字节，CRC32 为 `fe1a48cd` | 没看到 PASS 或 STOP，直接重启 | 48.927 秒 |
| 检查点 10 | XNU 进入 `arm_init` 的首个 C 检查点，在启动 CPU 返回 EFI。`StartImage` 返回成功。1,917 字节，CRC32 为 `8f0b8df8` | 没看到 PASS 或 STOP，稍后重启 | 86.558 秒 |

- **内存范围。** 老分配试验的 192 MiB 低区与 Android 子保留区重叠 124 MiB，未提交该镜像。修订版把 DXE 堆末端裁到首个子保留区，仅分配启动器实际使用的 64 MiB 低区。6 GiB 高区的整段 EFI 描述符通过核验。这轮没有测试逐字节数据完整性。
- **内核范围。** 检查点 10 采用单独固定的 RAM 内核和 1 GiB 窗口，未加载内存盘。内核拒绝在所请求的 C 停止点返回失败后继续初始化。旧的检查点 5 基线入口仍只接受原镜像。可在主机运行 `host.py allocation --tag <新标签>` 构建独立分配测试。
- 第一批的检查点 10 固件请求在屏幕上停留 30 秒，未记录 GOP 填充或像素读回。这一轮的 USB 证据和机主观察都保留。

第二批分别回答了屏幕是否显示、根盘是否正确交接，以及内核能否完成早期平台初始化。三次均已恢复原 Android A 槽，无刷写或切槽。

| 第二批真机测试 | 固件日志 | 机主目测 | 从开始到 Android 开机 |
|---|---|---|---:|
| 检查点 10，读取中断控制器状态 | XNU 返回 EFI 前后的 18 个采样字段一致，字形与背景均读回匹配。2,408 字节，CRC32 为 `e240245a` | 看到 PASS | 85.762 秒 |
| 检查点 10，交接 4 MiB APFS | 6 GiB 窗口内逐字节读回根盘并验证 SHA-256，Apple 设备树的 `/chosen/memory-map/RAMDisk` 与实际范围一致。2,178 字节，CRC32 为 `0ca6d382` | 未单独报告，GOP 读回匹配 | 87.334 秒 |
| 检查点 11，无根盘 | 单核 XNU 执行 `PE_init_platform(FALSE, args)`，使用 16,372 字节的 Apple 设备树，成功返回 EFI。2,073 字节，CRC32 为 `9fa45003` | 看到 PASS，GOP 读回匹配 | 86.446 秒 |

检查点 11 使用 1 GiB 窗口。真机启动前，EFI 逐字节核对了发布的设备树和已重放的主机版本，明确排除了计数器种子和可选启动时间的值。主机用实际 XNU 指令验证这两个值在到达此检查点前均未被读取。带根盘的另一轮使用 6 GiB 窗口，在检查点 10 返回，两轮均未挂载根卷。

第三批仍使用同一份 RAM 内核。检查点编号与执行顺序不同，实际路径从 11 经过 30 再到 31。31 位于 XNU 计算事件索引之后，启用 CPU 事件流之前。

| 第三批真机测试 | 核心读数 | 机主目测 | USB 记录 |
|---|---|---|---|
| 独立定时器试验，预定检查点 10 | 软件循环先耗尽，距到期还差 53,029 个计数。已恢复原比较值和控制值，未进入 XNU | STOP | 1,427 字节，CRC32 为 `8f18c776` |
| 改用计数器判定到期，无盘检查点 31 | 采样已越过比较值 1,920 个计数。启动前恢复了原值。XNU 将事件索引从 0xffffffff 改为 4，控制寄存器保持 0 | PASS | 3,452 字节，CRC32 为 `a8177802` |
| 带 4 MiB 根盘的检查点 31 | XNU 返回时 SecureDT 的根指针和末指针与 EFI 发布的设备树吻合，长度为 16,424 字节，初始化标志为 1。树含已核验的 RAMDisk 区间 | PASS | 2,896 字节，CRC32 为 `f6e69345` |

无盘试验的五次采样中，PPI 27 一直挂起，始终处于禁用且未激活状态。带盘试验仅在 XNU 前后读取中断控制器状态，没有重做主动定时器试验。两轮各自的 18 项中断控制器读数都没有变化。当前无法把挂起位归因于定时器，也没有向 XNU 投递中断。 三次测试用时分别为 80.743、86.118 和 88.382 秒，均已在原 A 槽完成 Android 开机，无分区写入或切槽。

新的一批使用单独构建的时钟和缓存诊断内核。为避免改变 CPU 事件标志，本构建让 `wfe_timeout_init` 保留固件设置。缓存查询识别 FEAT_CCIDX，每次操作后恢复原缓存选择器。Mac 在两个独立目录重编三个受影响的源文件并重新链接完整内核，得到逐字节相同的结果。

| 第四批真机测试 | 内核回读与返回 | USB 记录 |
|---|---|---|
| 1 GiB 无盘检查点 16，机主看到 PASS | XNU 实算 L1D 为 64 KiB、L1I 为 128 KiB、L2 为 12 MiB，缓存行 64 字节，L2 为 12 路。CPU 选择器恢复到 2，时钟控制值保持 0。内核在 `arm_vm_init` 之前返回 EFI | 3,003 字节，CRC32 为 `bbf00ee9`。87.131 秒后原 A 槽完成 Android 开机 |
| 独立固件调查，第 1 次 | 两次 PSCI 采样均为 CPU 0 开启、其余七核关闭。输入检查停止，尚未加载待查 EFI，没有页映射结果 | STOP，427 字节，CRC32 为 `726ea58f`。原 A 槽已完成 Android 开机。此次操作器中断，通过原机身份与运行时长核实恢复，缺少前后启动 ID 的直接比对 |
| 独立固件调查，第 2 次 | 本地 CRC32 验证了 94,208 字节的待查 EFI。加载后测量其返回入口、C 调用返回点和保存区，以及调查程序自身的返回地址和栈。全部五处的地址翻译均指向同址物理页，读写查询都成功，每次均恢复了 `PAR_EL1`。EFI 随后成功卸载。两次八核采样与上次相同 | PASS，685 字节，CRC32 为 `dfc1b171`。从开始到 USB 返回 21.128 秒，到原 Android A 槽完成开机 49.148 秒，前后启动 ID 已直接比对 |

第一次调查依赖的 CRC 启动服务需要 `RuntimeDxe`，精简固件未包含此模块。第二次改用已经链接的 BaseLib 算法，仍执行相同的文件长度和 CRC 检查。两轮均未启动被查 EFI 或 XNU，未写入手机分区。

五处的 EFI 内存类型依次为 1、1、1、3、4。固件未返回这些页的访问属性，因此执行保护属性仍未知。当前测到的是这次固件调查中的映射和两次离散的 CPU 快照。下一次实际内核启动仍应检查当次的地址和核心状态。第四批三次临时启动已结束。

第五批第一次真机启动使用检查点 20 专用 EFI 与固定根盘。USB 在 31.645 秒收到 PASS。124 段原始数据还原出 2,953 字节日志，CRC32 为 `74988036`。这次启动记录了以下事实。

- EFI 核验了载荷、4 MiB APFS 副本和 Apple 设备树中的根盘描述。XNU 返回时设备树为 16,424 字节，内核页大小为 16 KiB，虚拟内存全局值符合本轮布局。
- 启动与返回时均只有核 0 开启。EFI 的保存区以及地址翻译寄存器读回通过，中断控制器前后 18 项读数相同。
- 89.358 秒后，同一台设备在原 Android A 槽完成了新的开机。仅提交过一次 RAM 启动，未刷写或切换槽位。本次检查点在挂载根卷之前。

第五批第二次用原厂 fastboot 从内存启动正常 OS 镜像一次。机主在屏幕上看到了 SEC 的 `Loading DxeCore … EntryPoint…`。这个版本的父驱动把后续文字保存在 RAM，画面可能长时间不更新。没有证据能确定当时正在运行哪一个阶段。

- 原厂引导程序在第 15.085 秒确认收到并启动镜像。随后 240 秒的自动恢复观察未检测到原 Android，操作器未再次提交镜像，也未发送额外的重启请求。
- 只读观察器在测试开始后第 482.716 秒确认同一台手机已在原 A 槽完成 Android 开机，启动 ID 摘要发生变化。没有依据区分这是自动复位还是按键复位。没有写入分区。
- 机主没有观察到能确认真机退出 EFI、挂载根卷或执行用户程序的标记。Mac 对实际子 EFI 的回放从入口执行至 XNU 第一条指令。回放验证了正常内存交接、过期内存映射键重试和失败后停止，无法据此定位手机当时停在哪一层。

旧内核的平台专家会注册另一块开发板的显示服务。该服务可能访问没有在 PLQ110 上验证的时钟寄存器。没有证据证明本轮手机执行过该访问。旧镜像保留供离线检查，操作器不再允许提交它。新版本使用 PLQ110 设备树选择 CPU 0 平台专家，保留 XNU 原生控制台、RAM 根盘和原有签名完整性校验。

正常启动版本把 DXE 入口、驱动调度前的位置和 EFI 父驱动的阶段显示在屏幕上。EFI 08 表示子 EFI 即将取得最终内存映射。此后不再调用固件显示服务。根卷或 PID 1 的结果须由 XNU 自己显示。

第五批第三次启动使用 PLQ110 专用的单核平台配置。机主看到 `EFI 08`，确认这一轮子 EFI 已验证并复制内核、设备树和 APFS 内存盘。此标记出现在最后一次缓存清理、取得最终内存映射和调用 `ExitBootServices` 之前。它不能区分屏幕停更、固件退出失败或随后内核停住。

原厂 fastboot 于测试开始后 15.090 秒确认启动。同一台 PLQ110 于 403.705 秒后在原 Android A 槽完成新的开机，启动 ID 已核对。整轮仅提交一次 RAM 启动，未刷写、切槽或另发重启命令。宿主无法判断最终重启的触发方式。

第五批三次已结束。下一批沿用正常的固件退出、单核启动和只读根盘，只给缓存清理、取得映射、固件退出及内核原生控制台分别添加可区分的屏幕标记。任何固件标记都不能作为 PID 1 的证据。

第六批首份镜像在屏幕右上显示四个十六进制数字。前两位表示最后执行的阶段，后两位表示返回状态。该行是独立的直接像素输出，原来的 `EFI 08` 可以同时留在屏幕上。

| 显示的前两位 | 已到达的位置 |
|---|---|
| `10`、`11`、`12` | 分别为准备清理缓存、开始读取最终内存映射、映射通过后即将调用退出服务 |
| `20` 至 `26` | 正在固件的退出函数内，依次经过检查、处理定时器与内存表、退出通知和系统表清理 |
| `30` | 正常退出已经成功，控制权回到即将跳入 XNU 的子 EFI |
| `A0` 至 `A4`、`B0` 至 `B6`、`E0` 至 `EF` 中本版本有定义的代码 | 需要保留全部四位供定位。子 EFI 的末次状态可能覆盖固件内部先前显示的错误 |

在 Mac 的模拟硬件上，最终配对子 EFI 使用实际的函数指针调用了同一份 DXE 的映射和退出函数。另一次模拟从同一内核的物理入口执行到 BSD 初始化入口。这两份主机结果都没有确认真机根卷或用户态。

机主随后指定直接真机测试。后续每轮完成编译、核对镜像、分区操作范围及原机状态后，直接进行一次 RAM 启动。不要再启动模拟器或安排新的回放。保留既有离线记录供查阅。

第六批第一轮原厂 fastboot 在 14.913 秒确认启动，机主仍然只看到 `EFI 08`。没有观察到右上角的四位数字，无法判断是后续显示没有生效，还是程序停住。370.916 秒后，同一设备重新在原 Android A 槽完成开机。只提交过一次 RAM 启动，没有分区或追加重启命令。

第二份镜像沿用该轮内核和根盘。大字 `EFI 09` 出现在清理缓存之前，`EFI 0A` 出现在清理结束后。`EFI 0B` 表示通过了初次内存映射核对，且 EFI 填充和 CPU 直接画字能够在同一块内存中互相读回。此后关闭固件显示，重新取得最终内存映射并调用标准退出函数。

显示校验失败时，大字为 `ERR 61` 至 `ERR 6F`，后续仍然尝试正常启动。`ERR A0` 至 `ERR A4` 表示读到的初次映射无效。本轮右侧状态改在大字下方显示。只有该轮子 EFI 自己画出 `3000` 才能确认它已经收到固件退出成功的返回值。原生用户态证据仍须独立获取。

第六批第二轮已在真机达成这个条件。机主先报告 `3000`，随后确认 `Loading DxeCore…`、`EFI 0B` 与 `3000` 三者同屏。原厂 fastboot 在 14.976 秒确认启动。第 356.440 秒，同一台设备已在原 Android A 槽完成新的开机，期间未发额外的重启或分区命令。

这次同屏读数确认真机缓存清理和显示校验均通过，且 `ExitBootServices` 已向子 EFI 返回成功。此后子 EFI 还要写入交接信息，关闭旧的地址转换并跳入 XNU。尚未观察到本轮 XNU 的第一条指令、根挂载或首个用户态系统调用。第五批使用检查点模式取得的 XNU 读数仍独立保存。

对于下一份入口诊断镜像，子 EFI 在确认退出成功、当次像素写入成功后才通过两个寄存器传递一次性显示许可。原有四个交接字段保持独立。离开 EFI 前，从实际映射核对交接函数的首末地址，把覆盖其 100 字节的缓存行清理到一致点。已实测版本的 DXE 加载阶段只保证这段代码到统一点可见。补充清理消除了一处不确定性，尚不能反推此前的硬件停点。

新内核的第一根白条由真实物理入口画出。第二根白条表示内核已在关闭地址转换时建立并核对启动页表。后续三根绿条要等内核在自己的页表中建立显示映射后才一起可见。即使五根都出现，挂载根卷和首次用户态调用仍须独立确认。

第六批第三轮已在真机看到两根白条与三根绿条，机主原文为「2 个白的 3 个绿的」。原厂 fastboot 在 14.872 秒确认启动。272.982 秒后已核对同一部 PLQ110 在原 Android A 槽开机完成。本批三次均为一次性内存启动，未发额外重启或分区操作。现有实测无法把第五批的无输出归因于特定的缓存或显示差异。

第六批已关闭。固件退出、XNU 物理入口、启动页表及内核自身的显示映射均已有真机证据。第七批只在这条正常内核路径上继续识别中断初始化、首个调度线程、BSD、根盘与用户进程，不再进行 EFI-only 试验。下一轮应让这些真实事件在同一已核对的内核显示区域留下结果，仍不把中间阶段或缺少错误文字视为成功。

第七批首份镜像在固件实际双向像素核验的矩形内，用内核自己的映射显示两行文字。首行含本轮开始前未向机主展示的标识。第二行显示真实代码位置或错误，完整判读见[内核侧交接](../ram/HANDOFF.md)。BSD 或 exec 的成功状态不能单独确认用户态。机主实际给出的两行必须对应本轮实物，并通过原有的 PID 1、EL0、只读 APFS 和首个控制台调用判据。

第七批第一轮机主在真机读到 `IRQ RETURN`。两次抄录分别核对了本轮编号的前十五位和末位，第二次共十七个字符。原文分别存档，没有把它们补成一次完整读数。随后已只读核验同一部 PLQ110 在原 A 槽开机完成，启动 ID 已改变。本轮未观察到 GIC 就绪、BSD 挂根或 PID 1。

第二轮镜像保留原先的根卷、签名判据和中断归属检查，并给 CPU 时钟、GIC 和 Mach 启动增加路标。使用[设备操作器](os_cpu_round.py)的 `static` 检查最终容器，`check` 检查上一轮的原 A 槽恢复。每个镜像只提交一次。供用户态验收的本轮编号在机主读屏前保持未公开。

第二轮已在真机显示 `GIC OWNERS`。机主抄录的 16 位标识逐位吻合；第二行的 `OWMERS` 在镜像中只有 `OWNERS` 与之对应。此时 XNU 已经过 CPU 时钟、性能定时器和 GIC 的初步检查，即将进入首次中断归属检查。尚不能确定是否有寄存器读取未完成，或已触发某项拒绝。250.674 秒后原 A 槽完成了新的开机，未执行分区操作。

第三轮在真机显示 `SPI BANKS`。机主抄录的 16 位编号全部匹配，第二行的 `BAMKS` 对应镜像中唯一的 `BANKS`。这证明当前 XNU 对四处中断控制器地址的翻译、重分发器检查和本核 SGI/PPI 检查已通过。屏幕上的文字出现在读取第一组共享中断寄存器之前，此时还不能判定具体哪个中断处于活动状态。手机在 165.374 秒后于原 A 槽完成开机。第七批共三次 RAM 启动，未刷写分区或切换槽位。

第八批首轮使用[共享中断读数](../ram/spi_steps.py)区分寄存器种类和组号，出现非零有效位时保留真实中断编号。两次独立构建的内核摘要相同。[启动工具](os_bank_round.py)会复核上一批三份真机记录，并从最终容器读回内核和原有 APFS 内存盘。用户态仍须真机出现本轮编号和完整终态文字。

第八批首轮的原厂 boot 回执有效。机主看到的最后一行是 `done`，画面与此前停住时不同，随后手机自行重启。126.158 秒时，主机已确认同一部手机在原 Android A 槽完成开机。本轮没有抄到内核画面的编号。三个标准 Android 重启原因都只写了 `bootloader`。这些记录无法确定执行到哪个共享中断寄存器，也不能证明 VFS 挂载、PID 1、内核崩溃或看门狗复位。

竖屏 1272 × 2800 模式下，内核两行面板的左上角在 (152, 844)，位于屏幕偏左、距顶部约三成的位置。读取真正的 `PLQ110` 小字区可以区分内核和下方其他启动文字。

第八批第二格将共享中断的第二行改为大号短码，保留首行的本轮标识和原有 PID 1 终态。两位数表示即将读取的组号，四位数表示内核从寄存器读回的具体中断编号。按[屏幕表](../ram/HANDOFF.md)辨认。拿到具体编号后，[设备树查询](../../irq_source.py)可以查阅同机采集的 GIC 中断声明。设备树记录的来源不足以证明此刻谁拥有或服务该中断。

第八批第二格的机主原始照片同时记录了绿色 `APFS MD0 PID1 EL0 OPEN` 终态和普通控制台中的 `/sbin/launchd`、`stage0: cannot mount /dev/md1 on /annibale: No such file or directory`。这证实内核已挂载只读 APFS 根盘，项目 stage0 已作为 PID 1 在 EL0 运行并进入首次控制台系统调用。二盘缺失发生在该进程启动之后。首次调用的返回码、苹果原版 launchd 和桌面没有得到证明。照片中上排的十五个可辨编号字符全部吻合，第 4 位过曝。没有用镜像中的预期值补全。此前两个只读观察窗口超时后，主机在 +817.826 秒另行确认原 Android A 已完成新启动。

按机主要求，第八批第三格再做一次 RAM 复验。真实 PID 1 的终态保留原两行文字，并在相同矩形的三个空隙写入重复的颜色带。每带包含四个参考色、本轮八字节编号和 CRC-8。颜色带的解读独立于期望编号。正常代码签名、根盘检查和停机行为保持不变。

第三格已在同机实际完成。机主抄下的新编号十六位全部匹配，并报告看到了彩条，来不及拍完整照片便已重启。该镜像的三条颜色带只在真实 PID 1 的首个 EL0 控制台调用已经发表后可绘制。此次未保留第二张照片，也未从照片解算 CRC。它和上一轮真实程序输出相互印证。最后一次在 +125.525 秒确认原 Android A 槽再次开机完成。第八批共三次临时启动，未执行刷写、切槽或额外重启。可在持有原件的本机运行[只读结果核对](os_stage0_result.py)，不接 USB。

第九批第一格使用 `osaux`，最终 Android v4 RAM 镜像为 8,724,480 字节，SHA-256 为 `434016ffffe2f84394b1e89c3309d3f549c350f948fa73aaf092d723ec009583`。固件将第二个容器放在启动参数之后，内核动态页表从它的末端开始。原 stage0 仍按正常路径以只读方式把 `/dev/md1` 挂至 `/annibale` 后执行 `/annibale/sbin/init`。第二个程序能检查实际 PID、两个 APFS 的挂载标志、文件系统标识和容器 UUID，再读取独有的配置文件。它只使用项目的 RAM 配置，完成或报出第一个错误后请求正常停机。这个配置没有接入手机持久存储或 Apple 服务。

机主照片的拍摄时间为 12:49:28。普通控制台报告 `Unable to find driver for this platform`，任务为 PID 0 的 `kernel_task`。实际链接的旧平台驱动只接受 `name` 和 `RAMDisk` 两个属性，遇到第三个属性就返回失败。两轮的真实 Qualcomm 兼容列表和 md0 地址完全相同。手机在 +127.348 秒恢复原 Android A。

第二格 `osauxpe` 保留两个 APFS 的全部字节，平台驱动只接受各出现一次的 `name`、`RAMDisk`、`RAMDisk1`，并检验盘长、位置与 `topOfKernelData`。标准 IOKit 匹配和 panic 路径仍在。新镜像 SHA-256 为 `b2eeb22a8149a6bdec392d14c0b0dcdded7bb205981fab6f5d85ee94cfc61a4e`。

第二格的机主原图摄于 13:09:36。普通白字清楚显示 `=== init: process 1, started as /annibale/sbin/init ===`、`PLQ110 AUX INIT PID1 MD1 RO FILE OK`，随后提示没有配置系统镜像或服务并主动停机。程序在打印成功行前实际核对两块 APFS 的不同文件系统标识、容器 UUID、只读状态和辅助盘配置文件的完整内容。APFS 显示名 `/dev/disk1s1` 已原样保留。原 Android A 在 +126.836 秒完成新开机。本批用了两次临时启动，未刷写、未切槽。见[本机只读结果核对](os_aux_result.py)。

辨认普通控制台上的输出时，`stage0: cannot mount` 表示挂载失败，`stage0: cannot run` 表示挂载后执行失败。第二个程序自己的 `=== init: process …` 和 `PLQ110 AUX …` 可以区分执行、文件读取和检查中止。上一阶段的绿色文字、彩条、关机日志中的 `done`、原厂 USB 启动应答和 Android 恢复均不足以单独判定辅助盘结果。

第九批第三格使用 `osapfs`。同版原始 OS 卷为 9,758,048,256 字节。[读取工具](apple_source_blocks.py)用与 XNU 相同的 APFS 库读取原始路径，再把涉及的 340 个 4 KiB 块和原块号保存在一个 1,396,736 字节的只读文件。Mac 上另一次读取只打开这份文件，读出的 `/sbin/launchd` 和 `/usr/lib/dyld` 都与原件的完整 SHA-256 一致。任何不在文件中的源块都不可读。

[本轮内核](../ram/apple_block_kernel.py)在既有两块 RAM 盘上增加只读设备 `/dev/osroot0`。[项目 PID 1](apple_mount.c)以只读、禁止执行、禁设备节点和禁 setuid 标志将原 OS 卷挂到 `/annibale/ios`。它先核验卷 UUID、挂载标志和文件归属，再逐字节读取两个文件。`APPLE 23G90 APFS MOUNT RO NOEXEC OK` 仅说明挂载和卷标识通过。`APPLE 23G90 RO LAUNCHD DYLD SHA256 OK` 才说明本轮对两个文件的全部读盘和散列检查通过。项目 init 仍按原计划停机。

已在 Mac 上检查到匹配的 arm64e 共享缓存。主缓存和 83 个配套文件合计 5,225,676,800 字节。[依赖核对](apple_boot_inputs.py)和[内核能力核对](../ram/apple_boot_capabilities.py)可重新检验。当前 Ace 6 XNU 的 arm64e 用户态指针认证能力尚不满足苹果进程需要，尚未证实正常的持续只读系统盘后端、原版 Apple launchd、系统服务或 SpringBoard。第三格只验证存储路径，不执行 Apple 程序。

第三格可通过[真机结果核对](os_apfs_result.py)重读原厂应答、机主口述及原 Android A 恢复记录。四项按程序顺序对应原卷只读禁止执行挂载、原版 launchd 散列、原版 dyld 散列及总确认。机主没有逐行转录。该轮在 +127.081 秒确认原设备已重新进入原 Android A。第九批至此封存。后续存储操作单列于[分区实测](#10-从-android-用户数据盘划出-32-gib)。

## 9. 从首个用户进程到完整系统

单核配置用于分离启动问题。[K90 对照测试](../../../../docs/analysis/2026-12-01-rca-eng16-cpus-ab.md)在 XNU 26 上核验了四核与七核配置。Ace 6 的旧版移植已有[八核真机桌面与外设记录](../../../../devices/ace6/reference/smp/README.md)和 [Adreno 830 实测](../../../../devices/ace6/reference/evidence/v271-summary.json)。GPU 轮次完成 730 次提交，还出现了两次提交错误。这些记录可供 XNU 26 后续复用板级配置，当前第一个用户进程的验证无需等待多核或 3D 加速。

- 早期诊断内核的检查点 20 已在真机通过，21 位于 GIC 初始化末尾。第八批正常 OS 镜像的项目 PID 1 已在真机运行。对不含时钟诊断修复的旧内核仍只允许走到 31。
- 主机在 1 GiB 和 6 GiB 配置中分别读出 4 KiB 和 16 KiB 的 XNU 软件页大小。核验时分别追踪 EFI 持有的物理内存和引导翻译表，不跨配置套用同一页大小。
- 6 GiB 带根盘的主机运行已连续通过 17、18、19。XNU 生成并清零 192 个翻译表页，切换了 TTBR1 和 TTBR0。初始化控制台前，内核已处理位于 EFI 低内存分配内的 512 KiB 崩溃日志缓冲区。此路径没有读取 APFS 卷。
- 到 20 之前，XNU 请求映射启动画面。XBL 的 `Display_Reserved` 和 Android 设备树的 `splash_region` 都覆盖该区间。真机 GOP 报告像素缓冲区长 14,246,400 字节，XNU 将其按 16 KiB 页取整到 14,254,080 字节。第一次重放在映射请求处停止。第二次让 XNU 在自己的页表中建立并核对 3,480 个描述符，不提供任何像素页。内核没有读写像素，选中检查点 20 后进入返回函数。保留这次在函数首条指令停止的收据，供新验证对照。
- 检查点 16 之后，XNU 从设备树读取并清除 64 字节随机种子，使用早期随机数选择物理内存的虚拟映射基址。此前固件校验设备树时忽略了未被读取的种子值。6 GiB 配置的 30 位掩码经 16 KiB 页对齐后有 65,536 个可能的偏移输入。主机单独执行该内核计算映射基址和末端的 26 条指令，覆盖全部 65,536 种页对齐偏移，未越过内核检查的虚拟地址上限。截至检查点 20 的主机重放现覆盖三种不同布局。真机保留了由启动时计数器生成的种子。
- 新增两份仅在 Mac 内存中生成的随机种子，其余设备树字节、内核和 4 MiB APFS 输入都保持一致。两种布局均自检查点 17 连续经过 18、19、20，并在主机模型中返回 EFI 的 C 调用点。两次各自重放两遍，收据逐字节一致。第一种分配并清零 191 个翻译表页，第二种为 192 个。两次都核对了全部 3,480 个显示映射描述符，没有读写屏幕像素。物理页分配尚未覆盖全部 65,536 个偏移。
- 内核的地址翻译指令也会改写 `PAR_EL1`。已上机的检查点 16 返回代码没有保存这个寄存器。另编的 EFI 在主机上验证了正常返回时恢复原值，也能识别读回不符。真机已对设备树列出的八个 CPU 采样。两次调查的前后读数都只有核 0 开启。带盘启动已经核对当次 CPU 状态，异常时仍不能保证回到 EFI。进入中断阶段前还须核对中断归属和实际投递条件。
- 主机已经从检查点 20 继续执行 XNU 的正常返回函数。它安装自己的低地址返回页表，保留新内核页表，按预期跳入 EFI。独立的 CPU 地址翻译验证了 EFI 的前 11 条指令，都不需要读取原固件上下文。移除返回映射或代码页时均无法执行第一条指令。
- 随后用模拟的固件上下文、页表和栈验证完整正常返回。使用编译出的 EFI 保存和恢复函数，接收 XNU 的实际返回参数，最终执行固件 C 调用处的下一条指令。三个中断控制器寄存器和两个虚拟定时器寄存器使用主机模型。主机还验证了丢失上下文页、调用页或非零定时器比较值时会检测到失败。独立调查已经读出手机上被加载 EFI 的三个返回路径位置和调查程序自身的两个位置。第五批第一次已经在真机完成检查点 20 的正常返回。
- 单盘试验已取得项目 stage0 的真机证据。内核终态使用真实 md0 根 vnode、APFS 文件系统、只读挂载标志、执行文件身份以及 PID 1 首次 EL0 系统调用。普通控制台另行出现项目程序挂载 `/dev/md1` 失败并准备停机的输出。
- 340 块数据足以从原卷读取两个文件。下一关是让 XNU 能持续访问完整的只读卷和匹配的共享缓存，再验证 arm64e 能力与原版进程入口。系统服务和 SpringBoard 各需真机证据。
- 保留已验证的 Xcode 26.5 和 iPhoneOS 26.5 SDK 供后续内核和原生用户程序构建。操作已打包的 RAM 镜像或读取 USB 记录时可关闭 Xcode。


## 10. 从 Android 用户数据盘划出 32 GiB

机主确认没有预建苹果分区，要求从 `/data` 划出 32 GiB，并确认另有备份。项目没有访问备份位置或验证其恢复内容。本轮按 [K90 双系统部署手册](../../../../docs/plan/dual-boot-setup.md)使用原项目工具，仅划分存储。设备在原厂 Android A 槽运行，从现有加密 F2FS 减少 32 GiB。下表记录的是缩容前的状态。

| 核查项 | 实机或原件结果 |
| --- | --- |
| 苹果卷大小 | 23G90 的 OS、SystemOS 和 AppOS 是三个独立 APFS 容器，合计 15,034,482,688 字节，比 14 GiB 多 2 MiB。 |
| 磁盘边界 | 已用正规管理员接口读取使用中的 UFS 逻辑单元的两份 GPT 头和两份条目表。CRC 全部匹配，15 个分区全部与 sysfs 一致，`super` 和 `userdata` 大小也与原厂 fastboot 一致。GPT 中没有未分配的可用块。 |
| 活动 `/data` | `userdata` 位于此逻辑单元末尾，长 489,606,410,240 字节。Android 通过 `dm-42` 挂载 F2FS，实机可用约 119.48 GiB。原厂恢复配置包含文件级加密、封装密钥和依赖 `/metadata` 的元数据加密。 |
| 最后 32 GiB | 两个 F2FS 超级块的相关数值一致，物理逻辑块为 4 KiB，F2FS section 为 2 MiB。2026 年 12 月 4 日 15:01 北京时间的尾部抽样在 85 个段中观察到 43,520 个有效块，即 170 MiB。精确的末尾 32 GiB 与 F2FS section 的起点相差 271 个块。这个统计不能证明所有有效块都可以迁移。 |
| 其他系统分区 | A 槽的 19 个原厂动态卷处于 `super` 中，按清单的分区组余量约为 3.793 GiB。它不能满足从 `userdata` 划出独立分区的目标。 |
| 设备能力 | 本机运行 Android 17 和 Linux 6.6.118。正在运行的内核含 `f2fs_resize_fs`，当前 Android 的管理员环境有 F2FS 1.16.0 工具。检查只涉及版本、公开符号是否存在和文件系统计数，没有执行任何缩容接口。 |
| 恢复环境 | 已在 Mac 上按块读取原厂活动槽恢复包的全部 1,230 个文件名。包中有 `fsck.f2fs`，未发现独立 `resize.f2fs` 或 `sgdisk`，也没有找到向机主提供常规交互式非擦除维护 shell 的证据。原厂 recovery 未在手机上运行。 |

[一加 F2FS 源码](https://github.com/OnePlusOSS/android_kernel_common_oneplus_sm8750/blob/oneplus/sm8750_b_16.0.0_ace_6/fs/f2fs/gc.c#L2094-L2190)中，普通 GC 和在线缩容用不同的迁移方式。此次真机普通 GC 对首个全满段返回 `EAGAIN`，前后段统计一致。随后在原 Android 的加密挂载上使用原项目的 `f2fs-resize`，一次调用成功。操作没有关闭加密或改动 `/metadata`。

两份 F2FS 超级块确认文件系统由 119,532,815 个 4 KiB 块缩至 111,144,207 个。主区段数从 232,883 减到 216,499，内核实际报告的最后一个段是 216,498。文件系统 UUID 未变，凭据加密存储中的合成校验文件内容一致。原主备分区表已单独保存在 Mac。此阶段没有写入苹果镜像。

提交前复核发现 F2FS 的 `SBI_NEED_FSCK` 与 `CP_FSCK_FLAG` 置位（`sb_status=0x485`、`cp_status=0x56`），主备 GPT 当时保持未改，经排查确认为 Linux 6.6 上游已知缺陷 CVE-2026-100023（`f2fs: flush SIT journal during filesystem resize`）。缩容检查点时 `f2fs_flush_sit_entries` 在 `dirty_sentries == 0` 下提前返回，使 4 条旧尾部段的 SIT 日志延迟至约 46 秒后刷盘并触发 `segment.c:4722`／`4727` 告警；两份磁盘检查点已无越界段号。

经机主确认后，按已核验的四个 GPT 扇区写入新表（`userdata` 保持至新 F2FS 末尾，新增 `darwin` 16 GiB、`darwin_var` 约 15.97 GiB、`darwin_nvram` 32 MiB，均未写镜像或格式化）并正常重启回原 Android A 槽。`vold` 解锁元数据加密后，系统于开机阶段离线执行 `fsck.f2fs -a`（扫描 612,211 个 inode、耗时约 13.69 秒、未报告错误）。

重启后核验：`userdata` 与三个新分区节点及起止扇区均与候选表一致；F2FS 维持 `111,144,207` 块与 `216,499` 主段，两份超级块完全一致；`sb_status` 恢复 `0x481`、`cp_status` 为 `0xc6`（`SBI_NEED_FSCK`、`CP_FSCK_FLAG`、`CP_ERROR_FLAG` 均已清零），同步等待 15 秒后仍保持清零且 `dmesg` 中 `f2fs_flush_sit_entries` 告警数为 0；CE 合成校验文件 SHA-256 吻合，手机侧临时工具目录已清理，本机证据保存在 `out/ace6/observations/mac-darwin-32g-commit-*/post-reboot-verification.json`。

随后在同一 Android A 会话向 `darwin` 写入未裁剪的 23G90 三容器镜像（`os.dmg` 位于 4 KiB 块偏移 `0`、`systemos.dmg` 位于 `2382336`、`appos.dmg` 位于 `3666944`），全部完成块设备全量 SHA-256 回读核对，且三处偏移首块均读出 `NXSB`。

接着使用 `annfs-to-apfs.py --format` 将 `darwin_var` 格式化为空 APFS Data 容器，经 `apfsck` 检验无误，首块为 `NXSB`（4 KiB 块共 `4,186,107` 块）。写盘后复核四扇区 GPT、`dm-42` F2FS 状态（`sb_status=0x481`、`cp_status=0xc6`、0 条告警、`iotmo_cnt=0x0`）与临时文件清理，记录保存在 `out/ace6/observations/mac-darwin-32g-populate-*/darwin-populate-verification.json`。

为移植系统启动，PLQ110 的 XNU 下一关是为 `ufshc@1d84000` 接通只读 UFS 访问以挂载 `/dev/ufs_darwin`，并验证 arm64e 用户态能力与原版 `launchd`。当前成品的 UFS 初始化直接返回，已经证实的原卷文件读取来自 340 个 RAM 块。Mac 上的[原卷范围读取器](apple_volume_store.py)可以独立认证并读取两份完整大卷。[缓存依赖分析](apple_cache_closure.py)找到 124 个必需缓存库，未实测启动热页。

## 11. 第十至十二批只读 UFS 打通与 `ramoops` 自动日志闭环

第十批三次临时 RAM 启动（`osufsp`、`osufsp2`、`osufsro`）均在同一台 PLQ110 原 Android A 槽完成并恢复，无刷写、无切槽、无分区写入。每次均由原厂 Fastboot 提交一次未修饰的临时镜像并在返回后核验新的 Android 启动 ID。

| 批次与格次 | 核验内容与真机屏幕读数 | 返回原 Android A |
|---|---|---|
| 第十批第 1 格 `osufsp` | 零 MMIO 写读出 GCC：`GDSC=fa22f800`、`AHB=80000003`（`CLK_ENABLE \| HWCG`）、`AXI=00000001`；按严格只读门控跳过控制器读取 | 正常返回，核验新启动 ID |
| 第十批第 2 格 `osufsp2` | 放行硬件自动门控 HWCG 后零写入读出 UFSHCI 4.0：`CAP=d5c7031f`、`VER=00000400`、`HCE=1`、`HCS=010f`、`IS=0400`、`DBR=0`、`BA=00000000:d6527000` | 正常返回，核验新启动 ID（+127.183 秒） |
| 第十批第 3 格 `osufsro` | `UTRLBA`/`UTRLBAU` 切至 `PA=9088c0000` 并成功回读，随后 `TEST UNIT READY` 超时未清零门铃（`PLQ110 UFS TUR ST=ffffff PA=9088c0000`）；未继续读取 GPT | 正常返回，核验新启动 ID |

基于第十批第 3 格的超时定位，第十一批第 1 格 `osufsro2`（镜像 SHA-256 `1cc358c2942028500dda36534e88aaa93e598f05028f4ae84fa829cefd334e06`，内核 `dd79108fb0e999b72372426cc8ed2e316bf04b201bfaacf7044ccc6a6b60bce9`）保持严格只读策略（仅允许 `0x00` 与 `0x28`），新增 `AHIT` 与 ABL 第 0 槽位读回、非写回只读 `apps-smmu@15000000` 状态（SID `0x60`）、UniPro `DME_GET`／HIBERN8 检查唤醒、恢复缓存 `FlushPoC_DcacheRegion` 路径（避免对托管 DRAM 调用 `ml_io_map_unmappable`）、失败后 `IS`/`HCS`/`DBR`/`CNR`/`OCS`/`GFSR` 诊断及统一控制器恢复。

第 11 批第 1 格已完成静态审查、离线链校验、单次真机提交（原厂应答 163 字节、CRC32 为 `460873c9`）与原 Android A 恢复（127.851 秒），随后根据机主原图（`owner-original.jpg`）补充记录真机读数：
- `PRE`：`AHIT=00000000`、`U0=01000000/00000000/00080010/00180000`（ABL 第 0 槽位与物理 PA 区域符合，`IS=0`、`GFSR=0`）；
- `SMMU`：`CR0=00250406`、`GFSR=00000000`、`SYN=00000000`、`M=0/80000060/00000000`（实测 `SMR[0]=0x80000060` 即有效 SID `0x60` 指向 `CB0`）；
- `UIC`：`PWR=00000011`（`FAST_MODE`）、`PS=ffffffff`、`H8X=0/00000000`（UniPro 链路已在高速模式而非 Hibern8 休眠）；
- `TUR`/`FAIL`：`ST=ffffff PA=9088c0000`、`STEP=0 ERR=60 IS=00000000 HCS=0000010f DBR=00000001 CNR=00000000 OCS=0000000f GFSR=00000000`，随后打印 `PLQ110 AUX INIT PID1 MD1 RO FILE OK` 并正常停机（`done`）。实测排除了休眠链路与 ABL 残留中断聚合，定位为 SMMU 保留的 `SMR[0]=0x80000060 -> CB0` 使未映射到 `CB0` 的 UFSHCI `UTRLBA` DMA 无法完成（`OCS=0xf`）。

基于第 1 格实测定位，第 11 批第 2 格 `osufsro3`（镜像 SHA-256 `3bff4170a8849345b004d6488e86fcac77248828108d226c0189b3675812c603`，内核 `fb91b08275c81f1fbaf47918f33e6d941e4f31d2477cfca71e8909af4b008dfc`）继续保持严格只读 UFS 策略（仅允许 `0x00` 与 `0x28`）。程序在 `apps-smmu@15000000` 读出 `SMR[0]` 目标上下文槽（`CB0`）及空余 `S1BYPASS` 上下文槽后，于 UFS 命令窗口临时将 `S2CR[0]` 切换至该旁路槽并在返回前完整恢复原值，同时增加 `CBFSR`/`FAR` 失败诊断。

本轮已完成静态构建审计、离线准入（`check`）、单次真机提交（原厂应答 163 字节、CRC32 为 `254ab53d`，第 14.876 秒确认）与原 Android A 恢复（126.839 秒）。随后归档机主原图（`owner-original.jpg`），实测读数为：
- `CB0`：`IDR1=60000053 CB=0 CBAR=0001f000/00000001 SCTLR=0a9f00a0 FSR=00000400`；
- `TUR`/`FAIL`：`ST=ffffff PA=9088c4000`、`STEP=0 ERR=60 IS=00000400 DBR=00000001 OCS=0000000f CBFSR=00000400 FAR=0001fcae:affbfcf9`。实测证明 `CB0` 本身已是旁路模式且 SMMU 零故障，因此问题不在 SMMU，而在 `CT=1` 列表描述符及链路层休眠处理。

基于此定位，第十一批第 3 格 `osufsro4`（镜像 SHA-256 `ce243f7c25cb86055b24e0e91daca62a11379c85b194943117a64a0cd0bd41c0`，内核 `c80620599f2d739242f32a61c63129afb6d79f28f77b210c3db7b822cdff848d`）移除了 SMMU 切换并保持严格只读策略（仅 `0x00` 与 `0x28`），新增三项改动：
- 修正 UFSHCI 4.0 `UTRD dw0` 为 `(1u << 24) | (is_rd << 26)`（匹配 ABL，去掉非法 `CT=1`）；
- 先发 `DME_PEER_GET (0x03)` 检查对端，失败时用正确的 `UIC_CMD_DME_HIBER_EXIT (0x18)` 唤醒链路再复查；
- 在保留内存 `ramoops`（`0x880000000` 与 `0x880040000`）按 `PLQ1LOG4` 帧格式写 126 份冗余日志（带长度与 32 位 FNV-1a 校验），供回到 Android A 后通过 `adb` 多数表决直接解码。

第 11 批第 3 格已通过离线 `check` 与单次真机提交（原厂应答 163 字节、CRC32 为 `06efa72f`，第 14.984 秒确认），PLQ110 于第 127.178 秒在原 Android A 槽完成新启动且启动 ID 摘要已变更。回到 Android 后直接用 `ramoops_decode.py --pull-adb` 提取 `console-ramoops-0`，跨 106 帧纠正 21,612 个位翻转并通过 FNV-1a `4d8dfa76` 完整无损还原 291 字节日志（无需拍屏）：
- `VSC`：`CFG1=1c00052c CFG2=1b011300 SYS1=00000193 MCQ=00001f00 CCAP=80003f06`；
- `LINK`：`PG0=00a/00000002 H8X=100/00000020/0000010f PG1=100/00000011`（对端初测忙，经 `0x18` 退出 Hibern8 后链路进入 `FAST_MODE` `0x11`）；
- `TUR`/`FAIL`：`ST=000102 PA=9088b8000`、`STEP=0 ERR=5 IS=00000021 HCS=0000010f DBR=00000000 CNR=00000000 OCS=00000000`。门铃首次完全清零且 DMA `OCS=0`，仅因首条 `TUR` 触发 UFS `CHECK CONDITION / UNIT ATTENTION`（`resp=0x01`、`stat=0x02`）被既有严格判据拦下。第十一批至此封存。

第 12 批第 1 格 `osufsro5`（镜像 SHA-256 `4114e0c6166d89539ad62b69bbcf6ba6a81e0030bff71dbb01aab9d88c3c4293`，内核 `d19270fa0948eb25a9972213c051f513d09903195606dd320e76d66865e325fd`）保持严格只读（仅 `0x00` 与 `0x28`），在 `plq_ufs_exec_ro` 内新增 Response UPIU 前 12 字节及感知字节 `SK/ASC/ASCQ` 日志，并对 `TUR` 重试 3 次及继续尝试 `READ(10)`。

本轮已通过离线 `check` 与单次真机提交（原厂应答 163 字节、CRC32 为 `4347654c`，第 14.886 秒确认），PLQ110 于第 125.996 秒正常返回原 Android A 槽且启动 ID 已更新。`ramoops_decode.py` 从 106 帧纠正 32,663 个位翻转并通过 FNV-1a `4059be8c` 无损还原 476 字节日志（无需拍屏）：
- `LINK`：`PG0=00a/00000002 H8X=100/00000020/0000010f PG1=100/00000011`；
- `EIO`/`TUR`/`RD1`：连续 3 次 `TUR (0x00)` 与随后 `READ(10) (0x28)` 均完成控制器 DMA（`ST=000102`、`IS=00000021`、`DBR=0`、`CNR=0`、`OCS=0`），Response UPIU 返回 `resp=0x01`、`stat=0x02`（`R=00000021/02010000/14000000`），Data Segment 内 SCSI 感知键为 `S=020000`（`SK=0x02 NOT READY`）。

第 12 批第 2 格 `osufsro6`（镜像 SHA-256 `14eaa4d680eb8f4d37a3674e8057c9847319a59ba5ed7a577d92f17384843260`，内核 `f629413c556efabba9a83dee212aa867929a2788dbd2d4a408b8313ad5cf3505`）保持只读介质访问（零写操作码），允许向设备 W-LUN `0xD0` 发送无数据写标志的 `START STOP UNIT (0x1B)`（`Power Condition=1` `UFS_ACTIVE_PWR_MODE`）以唤醒 `UFS-Sleep` 状态并把命令等待扩至 `2s`，同时精简日志拼装使 `annibale_ufs.o` `__text` 维持在 `3,392` B。

本轮已通过离线 `check` 与单次真机提交（原厂应答 163 字节、CRC32 为 `4102c3f2`，第 14.833 秒确认），PLQ110 于第 127.267 秒在原 Android A 槽完成新启动且启动 ID 已更新。`ramoops_decode.py` 从 106 帧纠正 23,861 个位翻转并通过 FNV-1a `6e0f78cb` 无损还原 297 字节日志（无需拍屏）：
- `LINK`：`1/00000011`（`FAST_MODE`），`SSU`/`TUR`：`SSU=000000 TUR=000000/0`（成功解除 `UFS-Sleep` 并完成 `TUR`）；
- `GPT`：`SIG=5452415020494645 DARWIN=115746816+4194304 VAR=119941120+4186107 NVRAM=124127227+8192`（4 KiB 块坐标与 Android 分区表完全一致）；
- `APFS`：`OS=4253584e/2382336 SYS=4253584e/1284608 APP=4253584e/3584 VAR=4253584e/4186107`，随后打印 `PLQ110 UFS RO VERIFIED (16384 MiB)`，4 个容器超级块全部验证为 `NXSB`。下一步将暴露 `/dev/ufs_darwin*` 块设备节点并推进只读系统卷挂载与原版 iOS 用户态启动。

第 12 批第 3 格 `osufsro7`（镜像 SHA-256 `876cbe26064c6d3f8e1833a54145bf6346c86f38d4af34255f4287ef4c9cc769`，内核 `78b354bd61026fbd7b6580deb33e3682975d9f8452295dd4f579a1f5a1477fe2`）在保持零写操作码与不链接 `annibale_sparse.o` 下，把 [只读 UFS 驱动](../../../../devices/ace6/xnu26/plq110-ufs-ro.inc) 升级为真机 BSD 块设备驱动并搭配 `ace6-apple-aux.apfs`（`4c33431e`）。

本轮已通过离线 `check` 与单次真机提交（原厂应答 163 字节、CRC32 为 `a7ed71ab`），PLQ110 于第 126.001 秒正常回到原 Android A 槽（启动 ID 摘要更新为 `3597950fc5f3a4d4e1dd3682d8426d398467a5f8d6c2112407e923330ca8bbfc`）。`ramoops_decode.py` 跨 106 帧纠正 15,591 个位翻转并通过 FNV-1a `88573367` 无损还原 221 字节日志（无需拍屏）：
- `LINK`：`1/00000011`，`SSU=000000`，`TUR=000000/0`；
- `DEV`：`OS=115746816+2382336`、`VAR=119941120+4186107`，成功向内核注册主设备号 `M=2` 及 `/dev/osroot0`、`/dev/ufs_darwin`、`/dev/ufs_darwin_var`；
- `IO`：`O=1 C=1 R=79 B=306 BY=1253376 E=0 L=000000`（实机通过 79 次块请求从物理 UFS 4.0 连续无错读取 306 个 4 KiB 块共 1,253,376 字节，与原盘压缩工作集一致并干净卸载关闭；本轮 `ramoops` 未镜像用户态 `stdout`，原版 `launchd` 尚未启动）。第十二批至此用满三格封存。

### 第十三批 `oslaunchd1` 至 `oslaunchd3` 实机记录（已封存 3/3 格）

为在保持严格只读 UFS（零写操作码、`ramfs` 承载 `/private/var`、不修改 Android 分区）与零拍屏约束下启动物理 UFS 上的苹果原版 `/sbin/launchd`，本批三格已全部完成并正常返回原 Android A 槽：
- **第 1 格 `oslaunchd1`（镜像 `d2ce6f24`、子 EFI `80acd5d4`）**：经 [os_launchd_package.py](./os_launchd_package.py) 打包并通过 [os_launchd_round.py](./os_launchd_round.py) 单次提交（应答 163 B、CRC32 `7e8ffb40`），第 116.887 秒返回原 Android A 槽（启动 ID 摘要 `fef114adc86dfbf2ae62fb6850ea59c0d6fa35b976d7aace8a455ab694e65622`）。
  - 因单区 `console` 头部 `z[2]=0x3f000` 跨复位发生 3 位翻转变成 `0xb5000`（`741,376` B > `0x3fff4`），Android `dmesg` 报 `ramoops: found existing invalid buffer, size 741376, start 0`，`/sys/fs/pstore/` 为空，未取回日志。
- **第 2 格 `oslaunchd2`（镜像 `f7641826`、内核 `922a5c06`、子 EFI `a942ac89`）**：[plq110-ufs-launchd.inc](../../../../devices/ace6/xnu26/plq110-ufs-launchd.inc) 扩至 `0x240000` 写双区冗余，经 [os_launchd2_package.py](./os_launchd2_package.py) 与 [os_launchd2_round.py](./os_launchd2_round.py) 单次提交（CRC32 `eab19ded`），第 121.097 秒返回原 A 槽（启动 ID `95a96a1f118348df3e2875ddd49fc438dea4d42d913483e1e8441dadcf4b14fa`）。
  - [ramoops_decode.py](./ramoops_decode.py) 加入非对称 `1->0` 阈值扫描（`vote_ratio=0.35`），跨 26 帧纠正 `148,237` 个位翻转并通过 FNV-1a `7126a978` 无损还原 `8,176` B 日志：物理 UFS 读取 `93,401,088` B（22,803 块、1,986 次请求、`E=0`），`com.apple.xpc.launchd` 跑通 `detect-installed-roots` 至 `fips`（`all tests PASSED (202 ms)`），随后在 `keybag` 因缺少 `AppleKeyStore` 报 `MKB_INIT: Unable to load keybag with Crypto: -8` 触发复位。
- **第 3 格 `oslaunchd3`（镜像 `8adaa617`、内核 `fa59888d`、子 EFI `2f8934e6`）**：[plq110-launchd-board.inc](../../../../devices/ace6/xnu26/plq110-launchd-board.inc) 接入 `MiniAppleKeyStoreStart()` 与 `MiniIONetworkStackStart()`，并将 `console` 改为奇数 `29` 帧（`z0[2]=0x3a000`），经 [os_launchd3_package.py](./os_launchd3_package.py) 与 [os_launchd3_round.py](./os_launchd3_round.py) 单次提交（CRC32 `49bf0184`），第 121.247 秒返回原 A 槽（启动 ID `870e063baf204ca25cdd4c2661dec3cfaff7d9e0f7ad6905ad78ebc4fa585670`）。
  - `ramoops_decode.py` 以 `vote_ratio=0.35` 跨 23 帧纠正 `129,394` 个位翻转并通过 FNV-1a `c42cc508` 无损还原 `8,176` B 真实日志：
    - `PLQ110 UFS IO O=3 C=0 R=2431 B=25298 BY=103620608 E=0 L=000000 LOG=29143 W=0 R=0`（物理 UFS 4.0 只读无错读取 `103,620,608` B）；
    - 原版苹果 `/sbin/launchd` 完成 `keybag`（`DONE MKB_INIT`）、`usermanagerd`（`DONE UMD_INIT`）、`dirs_cleaner`、`auearlyboot`、`tzinit`、`launchd_cache_loader`（`Cache sent to launchd successfully`）并输出 `Early boot complete. Continuing system boot.`；
    - 苹果 `launchd` 拉起动态 LaunchDaemon `com.annibale.step2`（`=== PLQ110 LAUNCHD JOB ALIVE: pid=26 ppid=1 uid=0 ===`），核验 `PLQ110 STEP2 FILES: sv=1(572) dsc=1(622592)` 后干净执行 `=== PLQ110 STEP2 LAUNCHD VERIFIED: HALTING ===` 并卸载返回。第十三批（3/3 格）至此用满封存。

### 第十四批 `osios1` 至 `osios3` 实机记录（已封存 3/3 格）

按用户指示将桌面显示驱动、`v57` MobileGestalt 设备树（[ios_tree.py](./ios_tree.py)）与完整 `23G90` 用户态（[ios_volumes.py](./ios_volumes.py)，23 个核心任务 + 529 个按需 LaunchDaemons/LaunchAngels + `com.annibale.demo` 共 553 项）合并推进至完整 iOS 启动（保持 UFS 严格只读与 `ramfs` `/private/var`）：
- **第 1 格 `osios1`（镜像 `eb561f75`、内核 `d90ab4bc`、子 EFI `b511e82e`）**：[plq110-launchd-board.inc](../../../../devices/ace6/xnu26/plq110-launchd-board.inc) 接入显示与背光驱动并启用 `fb_dcs=0 fbscale=2 fb_threads=1`，[plq110-ufs-launchd.inc](../../../../devices/ace6/xnu26/plq110-ufs-launchd.inc) 将看门狗延至 180 秒并导出 `F=%u`。
  - 经 [os_ios1_package.py](./os_ios1_package.py) 与 [os_ios1_round.py](./os_ios1_round.py) 单次提交（CRC32 `294d683b`），第 249.001 秒返回原 Android A 槽（启动 ID `1861b4f2c77745b6ea65e3982080f5b97a5494ab6757eaa4c205100f16785897`）。
  - [ramoops_decode.py](./ramoops_decode.py) 无损还原 `8,176` B 日志（FNV-1a `e3e2089e`、`vote_ratio=0.35`、纠正 `136,932` 位）：`PLQ110 UFS IO O=3 C=0 R=31897 B=383315 BY=1570058240 E=0 L=000000 F=0 LOG=224427 W=0 R=0`；物理 UFS 读取 `1.57` GB 无错，但因 `ios_volumes.py` 使用 `umask(0o077)` 导致 `md0`/`md1` 目录权限为 `0700`，非 root 进程无法访问 `/System/Cryptexes/OS`，所有 ObjC 进程在 `dlopen(/usr/lib/libobjc-trampolines.dylib)` 失败中止（`F=0`）。
- **第 2 格 `osios2`（镜像 `8333c325`、内核 `25cccdd1`、子 EFI `25fd9a13`）**：[ios_volumes.py](./ios_volumes.py) 新增 `_chmod_tree`（目录 `0755`、可执行/动态库 `0755`、配置 `0644`）及 `_verify_apfs_modes` APFS 权限静态复核，经 [os_ios2_package.py](./os_ios2_package.py) 与 [os_ios2_round.py](./os_ios2_round.py) 单次提交（CRC32 `9e3db382`），第 249.051 秒返回原 Android A 槽（启动 ID `fa2930d35b4f931f559bba027cc360d817744f47994665dbcb6b5a9e8bf98181`）。
  - `ramoops_decode.py` 以 `vote_ratio=0.35` 跨 25 帧纠正 `133,678` 个位翻转并通过 FNV-1a `c7db38a4` 无损还原 `8,176` B 真实日志：`PLQ110 UFS IO O=3 C=0 R=55875 B=565652 BY=2316910592 E=0 L=000000 F=3426 LOG=300514 W=0 R=38370`。
  - 物理 UFS 4.0 只读无错读取 `2,316,910,592` B（2.32 GB），`backboardd[32]`、`SpringBoard`、`MobileCal[209]`（uid `501`，`statusbar26` 状态栏适配）等 217+ 进程运行，CPU 软件合成通过 `MiniIOMobileFramebuffer` 在 PLQ110 实机屏幕成功输出 **`3,426` 帧**。第十四批当前已用 `2/3` 格，尚余第 3 格。
- **第 3 格 `osios3`（镜像 `c45bfd0c`、准入 `4cd5353b`、内核 `e1f39c7b`、子 EFI `d46df1b5`）**：经 [os_ios3_package.py](./os_ios3_package.py) 打包（9,474,048 B）并通过 [os_ios3_round.py](./os_ios3_round.py) 单次提交（原厂 fastboot 应答 163 B、CRC32 `ba93557a`、第 14.879 秒确认），第 248.093 秒恢复原 Android A 槽（启动 ID 摘要 `b601581880377bc7b275d58cbfb42e587dbe5f71a0b3e455e3d46cdd6be00ce1`，`no_partition_command=true`）。
  - 源码与产物摘要：`launchd-kernel-o3vqeutz/review.json`（`kreview` `db9a50f5`、`md1_pa` `0x905d58000`）、`ios-volumes-caa5y9cr/manifest.json`（`vreview` `9b916140`、`root_sha` `2e90b56d`、`aux_sha` `95dc1c5e`、`702/1024` 块空闲、554 任务）及 `os-ios3-gv5b3le4`（`profile` `8a2ad449`、`carrier_bytes` `29122968`、`public_run_id` `97276748e0eb60aa`）。
  - `ramoops_decode.py` 以 `vote_ratio=0.35` 跨 23 帧纠正 `134,540` 个位翻转并通过 FNV-1a `a3db5837` 无损还原 `8,176` B 日志：`PLQ110 UFS IO O=3 C=0 R=56336 B=580093 BY=2376060928 E=0 L=000000 F=1078 T=0/0/0/0 B=0/0 LOG=507520 W=0 R=245376`。物理 UFS 4.0 只读无错读取 `2,376,060,928` B（2.38 GB），输出 `1,078` 帧（`MiniIOMobileFramebuffer` 约 9–12 FPS，`0 us waiting for the GPU`），但 `T=0/0/0/0`、`B=0/0`，`backboardd[32]` 报告 `lost main display digitizer`，`input26-service[232]` 连接 `/dev/annibale-touch` 后未收到硬件事件。
  - 根因与第十四批结论：经对 `mach.plq110.launchd.unstripped` 反汇编与 `xnu26` 补丁核查，当前基线内核的 `_bsd_init` 仅调用 `_annibale_ufs_init()`，未调用 `_annibale_input_init()`（导致 `_annibale_goodix_init`、S3910 触控与 SPMI 按键线程均未启动）也未调用 `_annibale_audio_init()`／`adreno8_init()`（Adreno 830 GPU 尚未接入且受 `annibale_platform_is_annibale()` 平台判断隔离）。第十四批（3/3 格）至此封存；按机主最新要求，第 15 批移除 `autounlock=1`（不作自动解锁绕过），优先接通 `_annibale_input_init()`、多核 SMP 与 Adreno 830 GPU / Metal 渲染，交付完全正常的原生系统。

### 第十五批 `osios4` 至 `osios6` 实机记录（已封存 3/3 格）

- **原厂固件提取**：从真机 `/vendor/firmware/` 只读提取 PLQ110 原厂 Adreno 830 固件至 `out/ace6/inputs/plq110-gpu-fw/`，包括 `gen80000_aqe.fw`（25,340 B）、`gen80000_gmu.bin`（88,896 B）、`gen80000_sqe.fw`（111,892 B）与 `gen80000_zap.mbn`（12,088 B，已验证 ELF32 头 `\x7fELF\x01\x01\x01`）。
- **第 1 格 `osios4`（镜像 `253c1a4417dca3801f07a3bb0a99be00e4d4c79bc2448bb697d2d9f066e3c078`、准入 `cf395263`、9,764,864 B）**：
  - 内核 `e2fbde3e7d29b8841c831c770a4a22e0a8a9d9516c25ac00db49d2e67abee18f`（`mac-build/launchd-kernel-idzvjtfa`）：[irq-handoff-reset-launchd.c](../../../../devices/ace6/xnu26/irq-handoff-reset-launchd.c) 改为 SMP 安全的原子状态复位；[plq110-launchd-board.inc](../../../../devices/ace6/xnu26/plq110-launchd-board.inc) 移除 `autounlock=1` 并切换至 `cpus=8 bootcpu=0 small_cores_after=0`（缓存 `plq110_board_profile()` 避免多线程并发调用 `SecureDT`）、`adreno8=23 ... adreno8_keep=1 adreno8_return=0 adreno8_speed=3 adreno8_secure_preflight=4 gpu_coherent=1 metal=1`；[plq110-ufs-launchd.inc](../../../../devices/ace6/xnu26/plq110-ufs-launchd.inc) 调用 `annibale_input_init()` 与 `adreno8_init()` 并导出 `CPU=`/`GPU=` 统计；[launchd_kernel.py](../ram/launchd_kernel.py) 编译完整上游 `gic_v3_irq.c`、上游 `GenericARMCPU` 与放行 PLQ110 的 `annibale_gpu_dispatch.c`／`AnnibaleGPU.cpp`。
  - 卷与树：`mac-build/ios-volumes-1cdui49a`（`aux_sha` `1b45c450`，598/1024 块空闲，含 `--plain fw` 存放 `gen80000_*`、`AnnibaleMetal.bundle` 与 `libannibale-sbmetal-experiment.dylib`）、[ios_tree.py](./ios_tree.py) 导出 8 核 `/cpus`（MPIDR `0..0x500, 0x10000, 0x10100`，`cpu0..cpu5` 标 `small-core=1`）及 `os-ios4-_sfrtjdr`（`efi_sha` `681251f7`）。
  - 上机与恢复：经 [os_ios4_package.py](./os_ios4_package.py) 与 [os_ios4_round.py](./os_ios4_round.py) 单次提交至 `observations/mac-os-stage0-ios4-253c1a4417dc`，原厂 Fastboot 于第 15.203 秒确认（163 B、CRC32 `022a525e`），第 251.382 秒正常恢复原 Android A 槽（新启动 ID `119f2a0747e675c42012c38a90b17cfa68f1de97c9c0ae32985025c78fdcf767`，`no_partition_command=true`）；真机未进入锁屏（屏幕出现 `swap` 相关日志后卡死，推测触发硬件冷复位而非温复位），恢复后 `/sys/fs/pstore/` 为空。
- **第 2 格 `osios5`（镜像 `e2e835eb3b823aa151c98c1afa7a88604e748f8f5f82df1d1497cb5566c85c0e`、准入 `41b850ea`、9,768,960 B）**：
  - 修复与追踪：内核 `10f41507991d5ff1e0ea571c9e25192614b99072cdd16ecb4582d00c82af0ce2`（`mac-build/launchd-kernel-3yz0c_ek`）将 [plq110-ufs-launchd.inc](../../../../devices/ace6/xnu26/plq110-ufs-launchd.inc) 中的 `annibale_gpu_ready()` 替换为无锁 `annibale_gpu_accepting()` 并新增 `plq110_ramoops_early_init()`／`plq110_ramoops_mark(stage)` 与 `STG=%u` 阶段标识；[plq110-launchd-board.inc](../../../../devices/ace6/xnu26/plq110-launchd-board.inc) 在 `GenericARMPE::probe`/`start` 及每个核 `run()` 前后刷写 `ramoops`；[launchd_kernel.py](../ram/launchd_kernel.py) 让 `GenericARMPE::haltRestart` 的 `kPEPanicBegin`..`kPEPanicEnd` 刷写 `ramoops` 并触发 5 秒 PSCI `SYSTEM_RESET`。打包经 `os-ios5-sfj62zho`（`efi_sha` `d0454c17`）、[os_ios5_package.py](./os_ios5_package.py) 与 [os_ios5_round.py](./os_ios5_round.py)。
  - 上机与恢复：单次提交至 `observations/mac-os-stage0-ios5-e2e835eb3b82`，原厂 Fastboot 于第 14.974 秒确认（163 B、CRC32 `f69085ab`），第 253.184 秒恢复原 Android A 槽（新启动 ID `291f75a1e12a9e217a5975d14e9072a634885ddde1a0e1616ef9a728de0033ed`，`no_partition_command=true`）；恢复后 `/sys/fs/pstore/` 仍为空（`total 0`），`dmesg` 仅见 `[    1.920048] ramoops: using 0x240000@0x880000000, ecc: 0` 且无 `found existing invalid buffer`（`init` 复制 `console-ramoops-0` 报 `No such file or directory`）。随后机主实拍屏幕日志确认 `8` 核 SMP、`Adreno 830` 与 `AnnibaleMetal.bundle` 均已于 5.1s 启动至 `backboardd[32]`，卡点为缺失 `libannibaleair.dylib`（`AnnibaleMetal[backboardd 32]: a drawable's texture needs the compiler library`）。
- **第 3 格 `osios6`（镜像 `9d17c3bc31a2e5a4de64da2ff138bc143e7971768adc9b79b1ecf594d24fdff8`、准入 `cbb26e38`、12,627,968 B）**：
  - 扩卷与编译：为装入压缩前 14.4 MB 的 `arm64e` `libannibaleair.dylib` 与 `libannibalemetal.dylib`，[ios_volumes.py](./ios_volumes.py)、[launchd_kernel.py](../ram/launchd_kernel.py)、[plq110-launchd-board.inc](../../../../devices/ace6/xnu26/plq110-launchd-board.inc)、[os_launchd_loader.py](./os_launchd_loader.py) 与 [os_launchd_package.py](./os_launchd_package.py) 将 `md1` 扩至 8 MiB（2048 块，空闲 916 块），[irq-handoff-reset-launchd.c](../../../../devices/ace6/xnu26/irq-handoff-reset-launchd.c) 增加 `adreno8_return_quiesce()` 调用；内核 `4c5300f8ee00a6749dca3d72b9a7bc8fbdbe5fb155180700ef4344ed02bdb6c7`（`mac-build/launchd-kernel-37si0ykc`）、卷 `mac-build/ios-volumes-dl4_386d`（`md1_sha256` `b416c18c`）、装载器 `os-ios6-uk1jphcm`（`efi_sha` `02e8fa03`），经 [os_ios6_package.py](./os_ios6_package.py) 与 [os_ios6_round.py](./os_ios6_round.py) 验证打包。
  - 上机与定位：单次提交至 `observations/mac-os-stage0-ios6-9d17c3bc31a2`，原厂 Fastboot 于第 14.995 秒确认（163 B、CRC32 `fc25f532`），第 253.657 秒正常恢复原 Android A 槽（新启动 ID `0adfae0ed4d008c7f58b4c81f26be50079f4d5f801189acd162541d902b9e569`，`no_partition_command=true`，`/sys/fs/pstore/` 为空）。机主屏幕实拍证明 `libannibaleair.dylib` 已在 `backboardd[32]` 生效，报错收敛为 `MiniIOSurface: backboardd[32] created surface 1: 750x1624 '&BGA', 3072 bytes per row, 1 planes, 5128192 bytes` 及 `annibalemetal(backboardd 32): surface plane 0: surface FourCC 0x26424741 does not match Metal format 80 (expected 0x42475241; ...)`，根因为 [ios_volumes.py](./ios_volumes.py) 漏配 `backboardd` 与 `iconservicesagent` 的 `ANNIBALE_SB_METAL=1`，导致 `libannibale-sbmetal-experiment.dylib` 未写入 `CAEnableIOSurfaceCompression=false`。第十五批（3/3 格）至此用满封存。

### 第十六批 `osios7` 至 `osios9` 实机记录（已封存 3/3 格）

- **第 1 格 `osios7`（镜像 `f637358c00bc81634eb3512b953c379b294a278a9cae8081acf243a64c11adc2`、准入 `032e8704`、12,627,968 B）**：
  - 卷与装载配置：复用已验证内核 `4c5300f8ee00a6749dca3d72b9a7bc8fbdbe5fb155180700ef4344ed02bdb6c7`（`mac-build/launchd-kernel-37si0ykc`）；[ios_volumes.py](./ios_volumes.py) 为 `com.apple.backboardd` 与 `com.apple.iconservices.iconservicesagent` 注入 `ANNIBALE_SB_METAL=1`、按 K90 规范调整 `com.apple.PosterBoard`（移除 `_AdditionalProperties`、设 `RunAtLoad=True`/`ThrottleInterval=10` 并在 `xpc/launchd.plist` 中置入 `/System/Library/LaunchDaemons/`，其余天使任务保留 `/System/Library/LaunchAngels/` 前缀）并加入压缩后 APFS 复核 `_verify_metal_job_configs`；产出卷 `mac-build/ios-volumes-2_k9zdvo`（`md1_sha256` `28b4c256`、`vreview` `f7a8ea9b`、916/2048 块空闲）与装载器 `os-ios7-d966dbs0`（`efi_sha` `9faf35a8`），经 [os_ios7_package.py](./os_ios7_package.py)、[os_ios7_round.py](./os_ios7_round.py) 与 [os_round.py](./os_round.py) 完成静态准入，命令行保持无 `autounlock=1`。
  - 上机与恢复：通过离线 `verify`/`prior`/`static`/`check` 与 `device.py probe` 后单次提交至 `observations/mac-os-stage0-ios7-f637358c00bc`，原厂 Fastboot 于第 15.225 秒确认（163 B、CRC32 `0bbc865e`），第 266.447 秒正常恢复原 Android A 槽（新启动 ID `237fe01642f0e967d11e2e91cf154760ceb5f19f1a72b33d848c6298c4befd70`，`no_partition_command=true`，`/sys/fs/pstore/` 为空）。机主实测已成功渲染原生锁屏并手动滑屏解锁进入桌面、触控正常，同时反馈左右滑动撕裂、低分辨率与低刷新率、状态栏显示 `rdar:45025538`（均为 `fbscale=2`、`fb_hz=60`、未开 `fb_flip=2` 与 `adreno8_speed=3` 所致）以及希望确认 Wi-Fi/蓝牙状态。
- **第 2 格 `osios8`（镜像 `f2a4560b3e64dd0efef5157c81d26f33ec931dc9549f6e267cda1926424365ad`、准入 `c4295191`、12,627,968 B）**：
  - 内核与参数：[plq110-launchd-board.inc](../../../../devices/ace6/xnu26/plq110-launchd-board.inc) 去掉 `fbscale=2` 并切换为 `adreno8_speed=14`、`fb_flip=2`（SM8750 DPU 双缓冲防撕裂，已实机核对 `splash_region` `0xfc800000` 大小 `43 MiB`）、`fb_beat=0 fb_threads=3 fb_hz=120 fb_ca_hz=120 dl_max=1`、`fbwidth=1206 fbheight=2622 fbpitch=460`（匹配 `v57` `iPhone18,3` 原生 `3x` 分辨率以消除 `rdar:45025538`）；[plq110-input.c](../../../../devices/ace6/xnu26/plq110-input.c) 将 `S3910` 轮询间隔由 `20 ms`（50 Hz）缩至 `4 ms`（250 Hz，五指退出计数调至 `325`）。经 `launchd_kernel.py --md1-size 0x800000` 编译内核 `22886246abedff790ac095268dd8c61877261c3d794af6625dbf531204e8a452`（`mac-build/launchd-kernel-mvwblc6b`、`kreview` `daf90281`），复用卷 `mac-build/ios-volumes-2_k9zdvo`，生成装载器 `os-ios8-xivnfgax`（`efi_sha` `447eee2d`），经 [os_ios8_package.py](./os_ios8_package.py)、[os_ios8_round.py](./os_ios8_round.py) 与 [os_round.py](./os_round.py) 完成静态准入。
  - 上机与恢复：通过离线 `verify`/`prior`/`static`/`check` 与 `device.py probe` 后单次提交至 `observations/mac-os-stage0-ios8-f2a4560b3e64`，原厂 Fastboot 于第 15.067 秒确认（163 B、CRC32 `e78b1074`），第 254.123 秒正常恢复原 Android A 槽（新启动 ID `9dc5c0490ac62fced94f2160a30caa3ae849e3726e1e145a674574cb34889941`，`no_partition_command=true`，`/sys/fs/pstore/` 为空）。屏幕视觉清晰度、状态栏及 120 Hz 流畅度待机主反馈。
- **第 3 格 `osios9`（镜像 `8494e812339171d044c43ef907e2cd860ddd3fc2b0ac03d06b2d5566264894f1`、准入 `3c9f14ff`、12,918,784 B）**：
  - 固件、内核与卷：从真机只读提取 WCN7850 原厂蓝牙固件 `hmt*` 至 `out/ace6/inputs/plq110-bt-fw/`；[ios_volumes.py](./ios_volumes.py) 打包 `hmt*` 与 `bin/bluetool`，移除蓝牙黑名单并应用 `com.apple.BlueTool` / `com.apple.bluetoothd` 覆写，产出 `mac-build/ios-volumes-ijkyl26w`（`md1_sha256` `3680748ebc8a6c97330d09d95c7fdca78a91f2cc8a221561039a79c32f7fa04d`、`vreview` `fc48296e`）；[plq110-ufs-launchd.inc](../../../../devices/ace6/xnu26/plq110-ufs-launchd.inc)、[plq110-launchd-board.inc](../../../../devices/ace6/xnu26/plq110-launchd-board.inc) 与 [launchd_kernel.py](../ram/launchd_kernel.py) 接入 `cpufreq=1`、`battery=1`（GPIO 66/67）与蓝牙 `pcie=3 ... bt=4`（加 `fb_filter=2`），编译内核 `fcd82cdf60b828a97271662fd59e46715630feee00e5e28c1af15f92f681626e`（`mac-build/launchd-kernel-ms1hfvrh`、`kreview` `ff8d9d11`），装载器 `os-ios9-57rm6v_g` 经 [os_ios9_package.py](./os_ios9_package.py) 与 [os_ios9_round.py](./os_ios9_round.py) 完成静态准入。
  - 上机与定位：单次提交至 `observations/mac-os-stage0-ios9-8494e8123391`，原厂 Fastboot 于第 15.053 秒确认（163 B、CRC32 `43bed14a`），第 253.134 秒正常恢复原 Android A 槽（新启动 ID `0ce872cb8751fb34adb98be9c13ab26f4e72749b9743a04b5da33a5c2037f7e6`，`no_partition_command=true`，`/sys/fs/pstore/` 为空）。机主实测确认 `osios8` 已消除低分辨率/撕裂/`rdar:45025538`，且 `osios9` **蓝牙首次成功工作**（验证 WCN7850 供电与 PCIe RC0）；仍存在画面掉帧、电池电量不准（实查 Android `sn28z729`/`bq28z610` 为双电芯 2S 串联，寄存器 `0x08` 返回约 `8.7 V` 整包电压而被单芯 `> 5000 mV` 校验丢弃），以及 `fb_filter=2` 导致桌面左右滑动图标上边缘出现 1 像素水平残影。第十六批（3/3 格）至此封存。

### 第十七批 `osios10` 至 `osios12` 实机记录（已封存 3/3 格）

- **第 1 格 `osios10`（镜像 `0f689be2fbd1a9d05c21300fc6ff3bbeaf4dcf2d36147d1db494c1c94e300a09`、准入 `34932b0b`、16,740,352 B）**：
  - 固件、内核与卷：从真机 `/vendor/firmware_mnt/image/kiwi/` 与 `/odm/etc/wifi/kiwi/` 只读提取 `amss20.bin`、`phy_ucode20.elf`、`bdwlang.elf` 与 `regdb.bin` 至 `out/ace6/inputs/plq110-wifi-fw/`；在独立工作区 `out/ace6/mac-build/ath12k-work/` 编译 Linux `7.0.14` + FreeBSD `15.1` 的 `ath12k.o`（587,606 B，导出 `_lx_prepare`/`_lx_start`/`_lx_stop`/`_lx_transmit`）；[ios_volumes.py](./ios_volumes.py) 扩容 `md1` 至 `15 MiB`（`ios-volumes-xk3a4ikb`、`vreview` `25f2a8dc`、`741/3840` 块空闲）并接入 `wifid`/`com.annibale.wifi`；[launchd_kernel.py](../ram/launchd_kernel.py) 加入 2S `sn28z729` 电池电压适配（`2500..9600 mV` 并按 `cell_mv = values[1] / 2` 上报）并链接 `ath12k.o` 产出内核 `e81278dc8a6e8e450f5b17735f88267409007095f8c2a40276d51c2e6c3357c3`（`launchd-kernel-dsprahbs`、`kreview` `210ee437`），经装载器 `os-ios10-p9c2duuz` 与 [os_ios10_package.py](./os_ios10_package.py) / [os_ios10_round.py](./os_ios10_round.py) 完成静态准入。
  - 上机与定位：单次提交至 `observations/mac-os-stage0-ios10-0f689be2fbd1`，原厂 Fastboot 于第 15.328 秒确认（163 B、CRC32 `c7434250`），第 60.176 秒即安全退回原 Android A 槽（新启动 ID `b5b9c855cfa63e04d5ffe7bad567384597d22cb3a49e23d01fbfbe4fe8b79cf4`）。从 `/sys/fs/pstore/console-ramoops-0` 经 `ramoops_decode.py`（纠错 132,712 位，FNV-1a `283fa9f6`）清晰还原 `PLQ110 UFS IO STG=1` 及 `panic: Unable to find driver for this platform: "V57AP". @IOPlatformExpert.cpp:2376`，定位为 [plq110-launchd-board.inc](../../../../devices/ace6/xnu26/plq110-launchd-board.inc) 第 135 行 `args[]` 仍保留上一轮 `osios9` 字符串，导致 `plq110_board_profile()` 拒绝新命令行并立即复位。
- **第 2 格 `osios11`（镜像 `f6074cadc9c130f2d7c5e5ed0250ee18ef8fa70d51ccfcec6eedd4c3f184bc26`、准入 `f415615e`、16,740,352 B）**：
  - 内核与装载：同步 [plq110-launchd-board.inc](../../../../devices/ace6/xnu26/plq110-launchd-board.inc) 第 135 行 `args[]`，重新链接 `ath12k.o` 生成内核 `c7ff778c2bf7b422fa4900837c27762f63e01f6e79db516684924864f55f1630`（`launchd-kernel-e2l9pue3`、`kreview` `de85449f`），验证 596 B 命令行完整嵌入；复用卷 `mac-build/ios-volumes-xk3a4ikb`（`md1_sha256` `5178cf40`），生成装载器 `os-ios11-60l7bmpe`（`efi_sha` `28a457b8`），经 [os_ios11_package.py](./os_ios11_package.py) 与 [os_ios11_round.py](./os_ios11_round.py) 完成静态准入。
  - 上机与恢复：单次提交至 `observations/mac-os-stage0-ios11-f6074cadc9c1`，原厂 Fastboot 于第 15.130 秒确认（163 B、CRC32 `b5d52c11`），第 254.313 秒完整运行并安全恢复原 Android A 槽（新启动 ID `359470af5527f083529fa81c26d3b65254219f1049f262005a48b06149e95ea6`，`no_partition_command=true`，`/sys/fs/pstore/` 为空）。机主实测确认图标顶边残影彻底消失、蓝牙正常、电池百分比已准确；仍存在：插入充电时未显示充电图标（无 Xiaomi MCA 下 `sample()` 未直读 `PMIH010X@7` `CHGR_STATUS_1` `0x2606`）、滑动流畅度有改善但仍明显掉帧（`1206x2622 -> 1272x2800` CPU 逐帧双线性缩放未走 `job.unscaled` 1:1 零缩放快路径且 GPU 下限为 160 MHz），以及 Wi-Fi 仍缺失（缺少 `lowdma=0xa8000000 lowdma_mb=128`、`wifi_mac=` 与内核侧 `annibale_lx_net_early()` 调用）。
- **第 3 格 `osios12`（镜像 `78fc1bdaca9ef7b8fbd4853395a891a85c9dc38c638ad126b0e935380ff27c25`、准入 `e9a1e455`、16,740,352 B）**：
  - 内核与装载：[plq110-ufs-launchd.inc](../../../../devices/ace6/xnu26/plq110-ufs-launchd.inc) 在 `annibale_input_init()` 之后、`mhi_pcie_init()` 之前调用 `annibale_lx_net_early()` 提前挂载 `en0` 与 `AnnibaleWLAN`；[launchd_kernel.py](../ram/launchd_kernel.py) 为 `annibale_battery.c` 添加 PLQ110 直读 `PMIH010X@7` `CHGR_STATUS_1`（`0x2606`）充电/在线状态逻辑；[plq110-launchd-board.inc](../../../../devices/ace6/xnu26/plq110-launchd-board.inc) 将命令行切换至 `fbwidth=1272 fbheight=2800 fbpitch=455`（1:1 零缩放快路径）、`adreno8_floor=4`（最低 389 MHz）、`gpu_log=0 touch_lat=0` 与 `lowdma=0xa8000000 lowdma_mb=128 ... wifi_mac=02:41:4e:4e:00:01`，重新链接 `ath12k.o` 生成内核 `18af8fa32830c6eb69a3a7a4a238dd2f5265beb8a83ecdb9735be0ba99897930`（`launchd-kernel-zoie1q04`、`kreview` `742dd2b9`）；复用卷 `ios-volumes-xk3a4ikb`，生成装载器 `os-ios12-ert8l0zv`（`efi_sha` `d1f59a47`），经 [os_ios12_package.py](./os_ios12_package.py)、[os_ios12_round.py](./os_ios12_round.py) 与 [os_round.py](./os_round.py) 完成静态准入。
  - 上机与恢复：单次提交至 `observations/mac-os-stage0-ios12-78fc1bdaca9e`，原厂 Fastboot 于第 15.031 秒确认（163 B、CRC32 `8c7299dd`），第 255.753 秒完整运行并安全恢复原 Android A 槽（新启动 ID `4b1463219cde7e5f0e089c4fc9054593ab876fdf153b63d1d6d2eff2a9edc47e`，`no_partition_command=true`，`/sys/fs/pstore/` 为空）。1:1 零缩放流畅度、充电状态显示与 WCN7850 Wi-Fi 实机效果待机主反馈。第十七批（3/3 格）至此用满封存。


### 第十八批 `osios13` 至 `osios15` 实机记录（已用 3/3 格，已封存）

- **第 1 格 `osios13`（镜像 `21e499cf759f5db0266ccb20ec6b78a1953e53724002a8710be5378b658ad441`，核验 `c624f5e1be4f2c1988c9d2f094fa63eb6e5d524938ae9998e1b75615d755c90b`）**：
  - 内核与装载：`launchd-kernel-lfus3g0v`（`1d8b62f62108c01ab3b1f9798d08e4893211cee3f8b154025d1ad2c26f0c9b57`，`review.json` `29f5cef2`）与 `os-ios13-eq9r2g60`（`efi` `c9dfcdb6`，`carrier` `e3f95777`，`41,242,584` B）；`irq-handoff-reset-launchd.c` 移除 `msr DAIFSet, #3` 后的 `adreno8_return_quiesce()` 并在多处刷新 `plq110_ramoops_flush_console()`；`plq110-ufs-launchd.inc` 将只读 `PLQ_UFS_MAX_BLKS` 从 `4u` 提至 `32u`（128 KiB multi-PRD）并在 `IOSleep(1)` 前加入 64 次 `__builtin_arm_yield()` 自旋，保持 `PLQ1LOG5`（8192 B、31/255 副本）新增 `WI=%u/%u` 与 `plq_diag_collect()`；`plq110-launchd-board.inc` `args[]` 去掉 `fb_pri=92` 恢复 `fb_threads=2`，并新增 `wifi_hostcap=1`。
  - 上机与恢复：`out/ace6/observations/mac-os-stage0-ios13-21e499cf759f` 实机运行，第 `14.232` 秒提交、第 `15.096` 秒确认（`raw_bytes: 163`, `raw_crc32: d20863db`），第 `255.047` 秒安全回到原 Android A 槽（`boot_id` `750954a4cacfd25839744622d99e7722890e45b76b04263edcb924f46b052267`）；回退后 `ls -la /sys/fs/pstore/` 仍为空（`total 0`，`ro.boot.bootreason=bootloader`，`dmesg` 中 `init.oplus.debug.rc` 报 `/sys/fs/pstore/console-ramoops-0` `No such file or directory`），待结合机主对桌面平均帧率、冷启动动画及 Wi-Fi 开关的实机反馈规划第 2 格。
- **第 2 格 `osios14`（镜像 `90e5ca8e7b71dea859318a6e1c5e1d04e35a3eb3c1183092ce4d22e5da77b674`，核验 `d1aa672271701215288bb4e637bee10d91c553adb7599eb6f578af55a5a245b8`，16,744,448 B）**：
  - 内核与装载：`launchd-kernel-bdg2fzii`（`a82c4b02da5b2712b39a462003d64bf338aa0cbf33e72a9936a7acc5140759bd`，`review.json` `0b5d9768`）、新卷 `ios-volumes-er8bbecc`（`vreview` `1864adaf`、`md1` `e981c8f5`、740/3840 块空闲）与装载器 `os-ios14-sauffzyl`（`efi` `efb20ba7`，`carrier` `1fe2cd5b`，`41,242,648` B）；[irq-handoff-reset-launchd.c](../../../../devices/ace6/xnu26/irq-handoff-reset-launchd.c) 增加 `PSCI_SYSTEM_RESET2`（`0x84000012`）探测；[plq110-ufs-launchd.inc](../../../../devices/ace6/xnu26/plq110-ufs-launchd.inc) 新增复位前约 10 秒全屏诊断页 `plq110_diag_screen_show()`（2x `iso_font` 同时刷写 A/B 双缓冲，打印 GPU/CPU/UFS/WI 实时计数器及 `adreno8:`/`Annibale`/`flip:`/`pcie:`/`ath12k`/`cpufreq:` 等内核诊断日志）；[plq110-launchd-board.inc](../../../../devices/ace6/xnu26/plq110-launchd-board.inc) 去掉 `adreno8_floor=4` 与非 K90 `wifi=1` 对齐 K90 `v0.2.6`；[ios_volumes.py](./ios_volumes.py) 新增 `/fw/com.apple.InterfaceNamer.control.plist`（`ConfigureNewInterfaces=true`）并映入 `/private/var/preferences/SystemConfiguration`。经 [os_ios14_package.py](./os_ios14_package.py)、[os_ios14_round.py](./os_ios14_round.py) 与 [os_round.py](./os_round.py) 完成静态准入。
  - 上机与恢复：通过离线校验与 `device.py probe` 后单次提交至 `out/ace6/observations/mac-os-stage0-ios14-90e5ca8e7b71`，原厂 Fastboot 于第 `14.358` 秒提交、第 `15.226` 秒确认（`raw_bytes: 163`, `raw_crc32: 2c018b50`），第 `261.497` 秒安全回到原 Android A 槽（`boot_id` `662e68d6621acf745ba8dd09f0f44a158e2f6a7ec80c612a026ddd125bbf6245`，`no_partition_command=true`）；回到 Android 后 `/sys/fs/pstore/` 仍为空（`total 0`，`bootreason=bootloader`），等待机主提供 10 秒全屏诊断页照片以及本轮桌面帧率/Wi-Fi 实机表现反馈，再针对性定案第 3 格（`osios15`）。
- **第 3 格 `osios15`（镜像 `56128c602b637efbaa8574607544e34f71150a649ca43421dded9c102e1f9c73`，准入 `b4e3a0d3b92f65586ef377e2c04f9a5a9f1819d8aa6f2dafba1138f61ee977cd`、`16,744,448` B）**：
  - 内核与装载：`launchd-kernel-0bt6pl91`（`4280f7fd179eb6c3ac465f7a7de02e9bf5a9f26f729ead38c49e2856c3da5a0f`，`review.json` `b46e57c1`）、复用卷 `ios-volumes-er8bbecc`（`vreview` `1864adaf`）与装载器 `os-ios15-e34uhoem`（`efi` `bc873dce`，`carrier` `cd3ee5c5`，`41,242,744` B）；[irq-handoff-reset-launchd.c](../../../../devices/ace6/xnu26/irq-handoff-reset-launchd.c) 回退 `PSCI_SYSTEM_RESET2` 探测；[plq110-ufs-launchd.inc](../../../../devices/ace6/xnu26/plq110-ufs-launchd.inc) 移除 10 秒诊断页，改用 `plq_spmi_wr1()` 与 `plq110_set_pmic_warm_reset()` 配置 `PMK8550 pon_hlos`（`ppid 0x013` 寄存器 `0x53=0x00`、`0x52=0x01`、`0x53=0x80`）启用 `WARM_RESET` 并配置 120 秒看门狗自动复位。经 [os_ios15_package.py](./os_ios15_package.py)、[os_ios15_round.py](./os_ios15_round.py) 与 [os_round.py](./os_round.py) 完成静态准入。
  - 上机与恢复：单次提交至 `out/ace6/observations/mac-os-stage0-ios15-56128c602b63`，原厂 Fastboot 于第 `14.198` 秒提交、第 `15.068` 秒确认（`raw_bytes: 163`, `raw_crc32: ac30842f`），于 `STG=41` 触发内核 panic 后第 `65.014` 秒安全回到原 Android A 槽（`boot_id` `f88c4bcf8fe5ffe34144010c4891516b20e4ffd8d8e1c8d7e46125bd11e98758`，`no_partition_command=true`）；回退后成功自动提取并解码 `/sys/fs/pstore/console-ramoops-0`（`196,608` B 至 `ramoops-decoded.txt`），实证 `PMK8550 PON_HLOS WARM_RESET` 生效且确认 `MiniIOMobileFramebuffer` `fb_flip=2`（`0xfc800000`/`0xfd600000`、`1272x2800`、`IOMFBDisplayRefresh: 120 Hz`），并依据未剥离内核符号准确定位 panic（CPU 0/2 等待 `_spmi_hv_lock` 超时，CPU 3 `ab_thread` 在关中断持有自旋锁期间调用 `delay_for_interval()` 执行 `wfe` 导致死锁）。第十八批（`3/3` 格）至此用满封存。


### 第十九批 `osios16` 至 `osios18` 实机记录（已用 3/3 格）

- **第 1 格 `osios16`（镜像 `f71adf78c3d7a5dc421fa2e4a669a9bd6bde955c8277340848ef0e3369b13fc5`，准入 `44a6420c0fbf36935bc57b58d092a8c77bc409e7ab47bf3dbae8db11b82cf613`、`16,744,448` B）**：
  - 内核与装载：`launchd-kernel-d5lm03ac`（`a49d62391e04be982e2193d23b7cb549fa8d866c6bfcae75be2ad778e0c656d9`，`review.json` `fbee76c8`）、复用卷 `ios-volumes-er8bbecc`（`vreview` `1864adaf`）与装载器 `os-ios16-9p_57iv8`（`efi` `efcc070b`，`carrier` `47fff6a0`，`41,242,696` B）；[plq110-ufs-launchd.inc](../../../../devices/ace6/xnu26/plq110-ufs-launchd.inc) 将 `plq_spmi_wr1()` 改为 `mach_absolute_time()` + `__builtin_arm_yield()` 忙等轮询并优先选取 EE 0 归属 `0x013` 通道、将 `plq110_set_pmic_warm_reset()` 移至 `annibale_input_init()` 之前、并将 `plq_diag_collect()` 行缓扩至 256 字节（`diag_budget=6400`、`plq_diag_tail=3200`、新增 `PLQ110 ` 前缀）；[plq110-input.c](../../../../devices/ace6/xnu26/plq110-input.c) 将 `ace6_touch_spmi()` 与 `ace6_buttons_read()` 持锁轮询同步改为 `mach_absolute_time()` + `__builtin_arm_yield()`。经 [os_ios16_package.py](./os_ios16_package.py)、[os_ios16_round.py](./os_ios16_round.py) 与 [os_round.py](./os_round.py) 完成静态准入。
  - 上机与恢复：单次提交至 `out/ace6/observations/mac-os-stage0-ios16-f71adf78c3d7`，原厂 Fastboot 于第 `14.465` 秒提交、第 `15.332` 秒确认（`raw_bytes: 163`, `raw_crc32: ff465ec2`），完整运行约 120 秒看门狗周期后于第 `192.672` 秒安全回到原 Android A 槽（`boot_id` `5829fa552f56c8c11f3ac311a01d1a54ba23ed78bd3c08e94f49d723be560468`，`no_partition_command=true`）；机主实机反馈进入系统后"触控又没了"，且回退后 `/sys/fs/pstore/` 为空（`total 0`，`/proc/last_boot_reason` 为 `hard_reset;Boot bootloader`）。

### 第十九批第 2 格 `osios17` 实时 USB 日志实测

- **驻留方式**：PLQ110 的 DWC3 USB2 在 `ExitBootServices` 前完成初始化和 DMA 分配，CPU 0 在退出后负责轮询。XNU 由物理 CPU 7 启动，设备树按 7 个内核可用核心生成，物理 CPU 0 留给 USB。引导与日志快照分别见 [os-live-handoff.h](../../../../devices/ace6/os-live-handoff.h) 和 [LiveLogUsb.c](../../../../devices/ace6/log/LiveLogUsb.c)。
- **日志与恢复**：Fastboot 枚举目标为 `PLQ110LIVE`，产品名为 `plq110-live`。`oem log` 和 `get_staged` 导出 XNU 的启动前缀及最新环形缓冲，最多 1.25 MiB。运行器定期保存快照并确认原 Android A 槽恢复。候选复用 `osios16` 的两卷 APFS、UFS 只读代码和 120 秒内核看门狗。
- **产物**：镜像位于 `out/ace6/os-image-osios17/ace6-os-stage0.img`，16,752,640 B，SHA-256 为 `9d4fca8367493e4ca5494e4079a27e3e66ea3c4fb437724e626e584b324746ff`。构建入口是 [os_live_usb.py](./os_live_usb.py)，静态复核和真机采集入口是 [os_live_usb_round.py](./os_live_usb_round.py)。
- **真机结果**：第 15.128 秒收到原厂 Fastboot 确认，第 30.887 秒通过驻留 USB 取回 28,328 B 内核日志，第 60.456 秒确认同一台手机完成原 Android A 槽的新启动。证据目录为 `out/ace6/observations/mac-os-stage0-ios17-9d4fca836749/`。
- **重启原因**：日志确认 XNU 的六颗次级核心全部上线，随后出现 `PLQ110 start reject count=7 master=1` 并触发 V57AP 平台驱动 panic。[板级驱动](../../../../devices/ace6/xnu26/plq110-launchd-board.inc)的注册计数此前固定要求八核，现由设备树校验和 CPU 注册共用的亲和性表提供。


### 第十九批第 3 格 `osios18` 七核启动修复实测

- **修复**：设备树校验、XNU 核数校验和平台驱动注册都从同一份 CPU 亲和性表取得预期核数。真机日志记录了 `PLQ110 platform: 7 of 7 processors running`、`BSD root: md0` 和 SpringBoard 连入 backboardd，已越过 `osios17` 的平台驱动 panic。
- **持续取证**：第 31.077 至第 162.827 秒取得 24 份不同的 USB 日志快照。达到 1.25 MiB 后仍保留启动日志前缀，最后一份包含 `PLQ110 WATCHDOG 120S RESET`。证据目录为 `out/ace6/observations/mac-os-stage0-ios18-2b4b386584bb/`。
- **手机恢复**：第 14.395 秒提交一次 RAM 镜像，第 15.245 秒收到原厂 Fastboot 确认，第 191.260 秒验证原 Android A 槽完成新启动，未执行分区命令。镜像 SHA-256 为 `2b4b386584bbc2cd7333aff8fff22e9a889a7f893164293012452ba824ce17a1`。第十九批三格用满。


### 第二十批 `osios19` 至 `osios21` 触控传输复测

- **基线**：`osios18` 的 S3910 每份触摸报告含 50 B 正文，GPIO 软件 SPI 的每半周期延时 10 µs。启动、触控握手与后续上报的设备协议见 [PLQ110 输入驱动](../../../../devices/ace6/xnu26/plq110-input.c)。真机测试里报告的移动样本间隔均超过 13 ms。
- **第 1 格 `osios19`**：GENI FIFO 初始化失败，回退到原软件 SPI 后正常识别 S3910。整轮保存 26 份快照，计数器未记录触摸报告。第 192.440 秒验证原 Android A 槽恢复。证据位于 `out/ace6/observations/mac-os-stage0-ios19-0fde3e9ef155/`。
- **第 2 格 `osios20`**：镜像 `62b2c3cee966`（内核 `ca9e6935`、16,756,736 B）第 14.262 秒单次提交、15.121 秒确认（CRC32 `3781e2a2`），保存 24 份 USB 快照（至 1.25 MiB）并于第 190.116 秒恢复原 Android A 槽（启动 ID `bae8fa41138436f82448597cf25ac3b519dd17ea6f89a86d0d0df77040a8bfe2`）；日志确认 `GENI probe source=19200000 fw=102 if=1 hw=201029e4 status=0 tx=0 rx=0 reg=0`，回退 `software-SPI gpio_half_us=1` 后无错读回 887 帧（`down=81 move=613 up=81 bad=0`），但因 `ace6_delay()` 走 `delay_for_interval()` 每微秒实际开销约 17 µs，单次读报告耗时 `mean_us=16368 max_us=23527`（`456/456` 次移动间隔超 13 ms、最大 25 ms）。证据位于 `out/ace6/observations/mac-os-stage0-ios20-62b2c3cee966/`。
- **第 3 格 `osios21`**：[plq110-s3910-geni.h](../../../../devices/ace6/xnu26/plq110-s3910-geni.h) 与 [plq110-s3910-runtime.inc](../../../../devices/ace6/xnu26/plq110-s3910-runtime.inc) 放行 `if=1` 并设为 4.8 MHz、`ace6_delay()` 对 `≤250 µs` 改为 `mach_absolute_time()` 忙等、引入 `2 ms`/`8 ms` 双档轮询及 `gpio_half_us=0` 无延时快路径；镜像 `235a74f0c02e`（内核 `ce41ad7e`、16,756,736 B）第 14.328 秒提交、15.190 秒确认（CRC32 `8754af36`），保存 27 份快照并于第 191.563 秒恢复原 Android A 槽（启动 ID `399eb11d287792c133950552810f95da7963044205deb2badcb8bbd051ce0c0e`）；日志证实 GENI `if=1` 仍无法完成 TouchComm 读回（`irq=0 sent=3 rx=0`），但回退 `software-SPI gpio_half_us=0` 后 `report reads=716 mean_us=1610 max_us=2509`、`bad=0`、`down=42 move=498 up=42`，`443/443` 次移动间隔全部 ≤ 10 ms（`0 of them over 13 ms apart`、平均首移 26 ms、平均抬手 14 ms）。证据位于 `out/ace6/observations/mac-os-stage0-ios21-235a74f0c02e/`，第二十批（3/3 格）至此封存。


### 第二十一批 `osios22` K90 上游 GPU／Display／Metal／AIR 对齐实测

- **第 1 格 `osios22`**：对齐 K90 远程库（内核 `432c7a2`、用户态 `15a40ad`）的 26 个 [k90-gpu](../../../../devices/ace6/xnu26/k90-gpu) 覆盖文件（Adreno 830 闲置降频/HFI/BO/RPMh、CPUfreq TSENS 窗口、Display/IOSurface/M2Scaler），并在 [plq110-input.c](../../../../devices/ace6/xnu26/plq110-input.c) 增加 `annibale_touch_display_power` 空桩（因 PLQ110 仍用 `fb_dcs=0`、未启用需 `DCS_READY` 的 `fb_idle_probe=3`）；基于 Mesa 26.2.5 + K90 补丁重编并签名 `arm64e` 版 `libannibaleair.dylib`（导出 `rwa_texture_rotate` 等 70 个符号）、`libannibalemetal.dylib` 与 `AnnibaleMetal.bundle` 注入 `md1`（[ios_volumes.py](./ios_volumes.py)），同时在 [launchd_kernel.py](../../ram/launchd_kernel.py) 与 [os_live_usb.py](./os_live_usb.py) 接入覆盖编译及动态卷清单；镜像 `c8e8b635d82a854caed625070dd8976ad6552f446062d2afafcd7206ba0549b6`（16,637,952 B，内核 `4da0689406a81c9e02f1e5e044da7cc38e61f278ca9aa5774a57f232018be675`，`md0` `2e90b56dee55`、`md1` `43e72bb06eb2`）第 14.470 秒提交、15.380 秒确认（163 B、CRC32 `7642ba7f`），保存 23 份快照并在看门狗后于第 191.282 秒恢复原 Android A 槽（启动 ID `592cdb37f544bb4ffcdfcc3f3ee618f4a34b9a555f1589dd1a491ba27d3392f5`）；日志确认 `adreno8: idle GPU speed 1100 -> 160 MHz` 且无 `no-range`/`fault`，`annibalemetal` 新版状态映射（`committed 2, scheduled 3, completed 4, error 5`）下 `backboardd` 累计提交 9472 个 CB（连同 `SpringBoard`/`Photos`/`Maps`/`WidgetRenderer_Default`）零错误，`cpufreq` 4 个 TSENS 窗口均 `expired=0 unseen=0`，保留的 S3910 触控录得 `frames=1435 bad=0 down=98 move=735 up=98`、`mean_us=1625 max_us=2870` 及 `663/663` 次移动间隔 ≤ 10 ms（0 次超 13 ms）。证据位于 `out/ace6/observations/mac-os-stage0-ios22-c8e8b635d82a/`，第二十一批已用 `1/3` 格。
