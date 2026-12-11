# 一加 Ace 6 从检查点 5 继续到用户态

## 1. Mac Codex 接手目标

在上次已经成功编译 XNU 的 macOS 环境里，复用原来的 `ace6-work` 和 Xcode，为 PLQ110 编译一份单核、只用 RAM 的新内核。本文适用于单独交付内核的增量包。要留在 Mac 上完成后续的入口审查、真机测试和用户态调试，请使用[全程 macOS 交接](../local/HANDOFF.md)。单独编译内核无需接手机或下载 IPSW。

Windows 已用上一份 Mac 候选在同一台 PLQ110 验证检查点 1、2、5。检查点 5 的固件 USB 日志确认页表参数匹配，开启 MMU 后返回 EFI，随后 Android 在原 A 槽开机。到此尚未启动用户态。

## 2. 为什么必须重新编译

- 原候选的 BSD 初始化会启动 K90 的输入、音频和存储入口。电池路径按 SoC 与 GIC 判定后调用 IPA 和调制解调器初始化。Ace 6 与 K90 共享这些地址。
- 原候选的关机与 panic 路径会调用保存数据卷、持久化内核日志或看门狗服务。RAM 诊断不拥有这些设备，也不应对 Android 所在的 UFS 发出请求。
- 本包只在专用的单核诊断构建中移除这些入口。保留 XNU 的 devfs、内存盘、内核日志和 EFI 返回。条件限定在四个编译单元。更晚的设备初始化、完整系统盘和实际用户进程仍要分别核验。

## 3. 在原来的构建目录上运行

先解压增量包。将终端切换到含 `run.py` 的目录。若把解压后的文件夹放在 `ace6-work` 旁边，可直接执行下列命令。其他位置请把 `../ace6-work` 改为实际路径。Mac Codex 可根据上次构建记录查找目录，无需重新运行旧交接包的 `prepare`。

```sh
python3 run.py --workspace ../ace6-work --check
python3 run.py --workspace ../ace6-work
```

- 要求 Python 3.9 或更高版本、原先能工作的 Xcode、iPhoneOS SDK、GNU make 和原先的依赖目录。如果上次显式设置了 `DEVELOPER_DIR`，继续使用同一份 Xcode。
- 若 Mac 上的内核工作树或 Apple 源码不在原脚本默认位置，用 `--kernel-worktree` 和 `--xnu-src` 指向上次实际构建的目录。不要重新克隆覆盖原目录。
- `--check` 在临时目录核验全部原文件和补丁结果，不修改构建树。正式构建还核对 Git 版本、以前的板型补丁、未链接 K90 Wi-Fi 及上轮内核摘要。检测到不认识的文件就停止，不强行套补丁。
- 请勿同时在同一构建树运行其他编译。脚本先备份四份源文件及旧内核，再应用已核验补丁，将编译输出写进本轮的 `build.log`。正常结束或构建失败都会还原源文件；中间对象继续保存在原构建树，恢复后的源文件会触发下次增量编译。
- 若 Mac 在编译中断电，可运行 `python3 run.py --workspace ../ace6-work --restore 本轮输出目录` 恢复源文件。无法确认归属的修改会保留，旧内核备份在本轮的 `previous-kernel.bin`。

## 4. 构建结果与主机核验

脚本打印的 `ace6-PLQ110-ram-kernel-*.zip` 是返回包，包含新内核、SHA-256、源文件摘要、补丁和二进制审查结果。完整构建日志留在 Mac 的本轮输出目录。验证失败时保留实际报错，切勿修改摘要以通过检查。

在后续调试使用的主机上验证 Mach-O、早期返回路径、新地址对应的页表、异常及停机出口，再决定哪些 RAM 测试可以进行。已有授权只适用于同一台 PLQ110 的临时 RAM 启动，不包括刷写、切槽、解锁或改分区。

## 5. 用户态验收

Windows 已制好 4 MiB 的只读 APFS。卷内的 `/sbin/launchd` 是这个移植项目原有的第一进程 `stage0`，其工作是挂载 `/dev/md1` 并执行辅助盘上的 init。这份小卷不含苹果原版 launchd。

先用真机日志证明第一进程实际执行，并检查是否成功挂载辅助盘。苹果 launchd 的验收还需要与 iOS 26.6.2 系统卷中的原版可执行文件对应的 exec 和进程或服务证据。内核检查点、磁盘挂载和单独的屏幕 PASS 均不足以证明用户态启动。

## 6. 正常内核的早期屏幕标记

[`entry_kernel.py`](entry_kernel.py) 可在保留旧内核的前提下，构建一个带入口标记的单核 PLQ110 XNU。它沿用 6 GiB RAM 和 4 MiB 只读 APFS。每个候选都要通过 `--run-file` 读取私有的八字节挑战。子 EFI、设备树和内核必须配对，每个授权只用于一次实际启动。

| 当次实际看见的图案 | 可确认的阶段 |
|---|---|
| `3000` | 子 EFI 报告退出 Boot Services 成功。仅凭它还无法确认 XNU 接到控制权。 |
| `3000` 下半处出现一根白条 | XNU 已走到物理冷启动入口，核对了本轮授权、四词交接记录及 boot_args 中的显示几何。 |
| 同一位置出现两根白条 | XNU 已建立启动页表并读回正确的 TTBR0 和 TTBR1，此时 MMU 仍关闭。 |
| 同一位置出现两白、三绿条 | `arm_init` 已验证 bootstrap 下的 Normal-WB 全局数据，VM 已切换并读回两张正式页表。XNU 自己的显存映射也已通过逐行读写地址翻译核对。 |

这 192×20 个像素位于当次 GOP 双向读回过的小块内。启动页表不映射低地址显存。从开 MMU 到原生显存映射建立，这段进度只留在内核 RAM。缺条或画面来不及刷新，都不能据此断言某条指令失败。未获授权会跳过早期绘制，正常启动继续。

`BSD`、`MD0`、`APFS` 和真正的 PID 1 首次 EL0 系统调用各有独立见证。入口图案不包含这些证据。静态审计见 [`entry_static.py`](entry_static.py) 和[专用回归](../../test_entry_kernel.py)，它们不执行 ARM64 客体代码。

## 7. 追踪正常内核到首次用户系统调用

前一候选在 PLQ110 真机显示过两白三绿，确认内核已经切换正式页表并获得原生显存映射。后续 [`bsd_panel.py`](bsd_panel.py) 单独构建带文字面板的候选。构建与[静态审计](bsd_panel_static.py)本身无法确认新候选在手机上进入 BSD 或用户态。

该候选的独立授权涵盖本轮子 EFI 实际互读过的 256×80 像素。XNU 后期只使用其中的 240×64 像素，每个字形最多 9×25 像素。面板第一行是 `PLQ110` 和本轮 16 位十六进制挑战。请按本轮清单核对，保留大小写和前导零。

| 第二行 | 可确认的正常 OS 事件 |
|---|---|
| `IRQ INIT` 或 `IRQ RETURN` | 进入或已返回 `pe_arm_init_interrupts`。这个返回点没有 GIC 就绪的含义。 |
| `GIC READY` 或 `GIC STOP Rnn` | 收到本板 GIC 原有 phase 3 就绪通知，或收到原有所有权检查的真实停止原因。`R01` 到 `R20` 保持原编号。 |
| `CPU DEBUG`、`CPU TOPOLOGY`、`CPU MAP`、`CPU TIMEBASE`、`CPU KPERF` 或 `CPU IRQ SETUP` | 真机出现该词时，CPU 已到达相应调用之前。下一行未出现时，不能仅凭画面断定调用失败。 |
| `GIC TREE`、`GIC DIST MAP`、`GIC REDIST MAP`、`GIC READBACK`、`GIC OWNERS`、`GIC TIMER`、`GIC WAKE` 或 `GIC HANDLER` | 本板 GIC 初始化已到达该处。映射、寄存器读取、中断归属核对、定时器配置和安装处理器各有独立位置。 |
| `OWN MAP CHECK`、`OWN MAP FAILED`、`RD CTLR` 或 `RD TYPER` | 第七批最后一轮对四个已声明的设备地址做只读地址翻译。通过后才执行原有 redistributor 控制和类型寄存器读取。映射不符时保持独立的失败提示。 |
| `LOCAL GROUP`、`LOCAL MODIFIER`、`LOCAL ENABLE`、`LOCAL ACTIVE`、`SPI BANKS`、`ESPI BANKS` 或 `OWNERS OK` | 各组名称显示在原有状态读取之前。`OWNERS OK` 表示此次调用的所有原有归属检查均已返回。它仍早于用户态。 |
| `SPI EN BANK nn`、`SPI ACT BANK nn`、`ESPI EN BANK nn` 或 `ESPI ACT BANK nn` | 即将读取该组的使能或活动位。两位十进制数是组号。停在这一行不能证明读到了非零值，也不能单凭这一行认定总线故障。 |
| `R07 SPI EN ID nnnn`、`R07 SPI ACT ID nnnn`、`R08 ESPI EN ID nnnn` 或 `R08 ESPI ACT ID nnnn` | 当前有效位确实非零，四位十进制数是这次读数中编号最低的中断。内核保留该行并按原归属规则停止，没有改变其他中断的状态。 |
| `E nn`、`A nn`、`XE nn` 或 `XA nn` | 第八批第二格的放大字。两位十进制数为即将读取的组号。E 和 A 分别表示使能或活动，X 表示扩展共享中断。 |
| `E nnnn` 或 `A nnnn` | 四位十进制数来自本次真实读取返回的第一个有效中断位。编号 32 至 1019 为常规 SPI，4096 至 5119 为 ESPI。内核保持原来的停止规则。 |
| `Rnn` | 其他已记录的 GIC 停止原因。只有实际写入失败原因的路径才会再次绘制面板，并将原有重启前的读屏时间从 75 秒延长至 120 秒。 |
| `CPU FIQ`、`MACH START`、`VM BOOTSTRAP`、`VM READY` 或 `MACH INIT` | 后续 CPU 和 Mach 初始化路标。`VM READY` 表示 `vm_mem_bootstrap` 已返回。 |
| `BOOT THREAD` 或 `BSD INIT` | 启动内核线程已走过空闲线程创建，或 `bsd_init` 已经进入。 |
| `FIND ROOT`、`FIND KR hhhhhhhh` 或 `MD0 SELECTED` | 开始查找根盘、取得 `IOFindBSDRoot` 的原始内核返回值，或核对所选设备名与 `mdevlookup(0)` 的设备号。 |
| `MOUNT ROOT`、`MOUNT ERR hhhhhhhh` 或 `VFS RETURNED OK` | 调用正常 `vfs_mountroot`、取得它的非零 errno，或它已经返回成功。 |
| `VNODE ERR hhhhhhhh` 或 `APFS MD0 READ ONLY` | 取得查找根 vnode 的真实错误，或用已装上的根 vnode、设备号、文件系统类型和挂载标志确认只读 APFS。 |
| `LAUNCH SBIN LAUNCHD`、`EXEC ERR hhhhhhhh` 或 `EXEC ACCEPTED` | PID 1 正尝试正常执行 `/sbin/launchd`、取得该次 exec 的真实 errno，或内核已接受这次 exec。 |
| `APFS MD0 PID1 EL0 OPEN` | 在本轮已匹配的挑战下，原有见证确实捕获了指定 stage0 来自 EL0 的首次 `open(/dev/console)` 入口。它不说明 `open` 的返回值，也不代表苹果原版 launchd。 |

第八批末轮在真正 PID 1 的终态使用暗青色编号。三条颜色带位于原 240 × 64 矩形的空白行，每条四十格。起始四色按红、绿、蓝、黄校准。接下来的三十二格依次编码八个字节，每字节从高位起取两位。末四格为 CRC-8，生成多项式 0x07、初值和末异或均为零。拍照时将整个面板收入画面即可。[照片解读器](../local/os_photo_code.py)先用照片色块和 CRC 独立解出编号，之后再单独对照本轮镜像。普通进度或 IRQ 拒绝不能生成终态颜色带。

面板先验证完整区域，再在每行写入前复核当时的 VA、精确物理页、读写权限、内存属性及映射是否已更换。每行只短暂屏蔽本核 I/F，并恢复该行开始前两位各自的状态。正常 VC 撤除旧映射时，面板也撤销授权；此后若无法证明新映射，进度可留在 RAM，旧地址不会被继续使用。

构建使用同一次新挑战的 `--entry-dir` 和 `--run-file`。原有四词交接记录、内核签名策略和 PID 1 首次系统调用判据都保留。[专用回归](../../test_bsd_panel.py) 只解析固定源码与链接后的指令，不执行客体。
