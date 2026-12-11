# PLQ110 常驻启动菜单（独立 EFI 组件）

## 1. 当前能做什么

这是独立的 ARM64 EFI 应用，不含 iOS 内核，也不使用 RAM 候选内的 Android 菜单分支。它面向**具备标准 UEFI 启动管理器及持久变量服务**的固件。只有当前 B 菜单和所选 Android A 或 XNU 入口均与设备专用、已核实的固件记录逐字节匹配时，菜单才写入且读回一次性 `BootNext`，再请求冷重启；不改 `BootOrder`、GPT、AVB、UFS Boot LUN 或 Android 槽位。固件按既有策略装载目标，下次没有 `BootNext` 时仍以原来的菜单入口为第一顺位。菜单不会自行注册或接管本机启动链。

菜单识别描述分别为 `PLQ110 Android A` 和 `PLQ110 XNU` 的有效、唯一的固件启动项；描述本身不是身份证明。平台集成者必须先确认启动项的真正路径、来源、系统归属和授权签名。当前 Ace 6 上未发现可宣称满足此契约的注册记录。只有菜单本身是固件当前及默认项、标准 Secure Boot 打开且不在 Setup Mode 时才接受选择。无倒计时；上下/1/2 选择、连续两次 Enter 确认，Esc 交回上级。已有 `BootNext` 不覆盖，失败不盲目重启。物理键需要固件通过标准控制台呈现，自制精简固件里的直接 SPMI 读键验证不等同于该入口验证。

## 2. 构建与离线验证

在 `ace6-native` 运行 `out/ace6/mac-venv/bin/python -B devices/ace6/bootmenu/build.py`。先在 Mac 直接调用真实 `efi_main`（模拟固件服务）测试选择、取消、已有一次性选择、重复/损坏选项、不可用服务、写入与读回失败等 21 种情形，再编译并检查 ARM64 PE/EFI 子系统。输出是新的 `out/ace6/mac-build/resident-menu-*/plq110-menu.efi` 及校验清单。它是**未签名的 EFI 应用，不是 Android 启动分区镜像**；不要将它当作 `boot_b.img`。

## 3. Ace 6 的真机接入边界

2026-12-09 在已启动 Android 17 的 PLQ110 上只读核对：当前槽 A，Android 未导出 `/sys/firmware/efi/efivars`；这不能证明启动前固件一定没有该服务。现有移植的精简固件之前记录过未包含 RuntimeDxe。离线检查该机留存的 B 槽 vbmeta：其 boot 链描述符要求匹配指定的 RSA4096 公钥；原厂 boot_b 使用匹配签名，旧 96 MiB 本地预览的 AVB 算法为 NONE。解锁状态下原厂引导器的实际策略须另外验证，不能把有页脚等同于可启动或已被信任。12 月 8 日已有采样记录 B 槽固件版本较旧且标为不可启动；本轮未重新从原厂 Fastboot 查询 B 标志。

因此，未将这个组件安装到 B 槽，也未验证冷启动显示、实体键、Android/XNU 往返或恢复。下一步需要**在 PLQ110 原厂可支持的固件入口上建立真实启动管理契约**：确认控制台、持久变量服务、两条合法启动项以及菜单注册位置；如果使用原生 Android A/B 而非 UEFI 变量，则须实现并单独验收 OEM 支持的 A 槽交接与返回菜单路径，不能用重启当前 B 槽或只设置 Boot LUN 冒充。任何分区安装前需核对目标和原厂恢复资料；不以修改签名策略代替接入。

## 4. 上机前的原厂链与恢复证据预检

`preflight.py --candidate <本地 boot 镜像> [--probe-android]` 不安装或切换任何系统。默认离线；加 `--probe-android` 才在原先绑定的 PLQ110 上查询 Android 启动完成状态、当前槽位、B 槽 bootctl 只读结果及 EFI 变量目录是否可见。普通 shell 无权访问 HAL 或没有 bootctl 时报告未知，不把失败解释为槽位状态。对 bootctl 精确结果按 [AOSP 的只读实现](https://android.googlesource.com/platform/system/extras/+/refs/heads/main/bootctl/bootctl.cpp)解释。

离线检查验证原采集清单、其中 24 个文件的完整性、LUN 4 主备 GPT 及分区范围、原厂 B 槽 vbmeta 签名、其对 boot 子镜像的绑定公钥、原厂 boot_b 实际载荷与已签摘要，并将候选与同一条链比较。原厂 boot_b 是阳性对照而非菜单。存档不能证明现机各分区内容未变，公钥链匹配不能替代真实断电启动/返回测试，未签名预览也不能证明解锁设备最终执行哪条 OEM 策略。当前预检固定以退出码 2 标记尚无已通过真机验证的菜单部署路径；并非一个可解锁执行写操作的安装器。

在本机跑 `out/ace6/mac-venv/bin/python -B devices/ace6/bootmenu/test_preflight.py` 可复核所有正反例。2026-12-09 实测：原厂对照通过；96 MiB 预览未签名；Android A 开机完成、B 槽实时健康状态不能确认，存档 GPT 将 B 标为不可启动。尚需取得能走原厂可支持入口的 PLQ110 菜单引导链及回退证据，或者提供支持持久 UEFI 变量和两个真实系统入口的固件。这个项目的 EFI 原型不是免电脑启动已完成的证据。

## 5. 在真实 PLQ110 上运行 K90 风格菜单，不依赖 BootNext

`smoke.py build` 与前面的标准 EFI 应用是两个入口。它从 K90 源码抽取原版卡片绘制、图标、字形与抗锯齿；独立 DXE 入口直接使用本机 GOP 和只读实体键驱动。三个卡片依次为 iOS 预览、Android、USB 报告。初始选择 Android，音量键切换，短按电源确认。三项在本测试中都只导出一次结果并返回 Android；没有 OS 载荷、存储驱动、分区操作或变量写入。不接电脑或不按键时也有限时返回机制。产物含本机私有设备树，勿对外分发。

在仓库根目录用 `out/ace6/mac-venv/bin/python -B devices/ace6/bootmenu/smoke.py build`。构建器以单独目录输出 `menu.img` 和报告，验证原先经实机返回的引导外壳、6 个可执行模块的清单、仅一个诊断驱动有变及空 ramdisk。使用同一脚本的 `verify <目录>` 可复核；`ram-test <目录> --sha256 <刚核实的完整哈希>` 只对原先绑定、原厂已解锁并已从 A 完成 Android 启动的 PLQ110 发出一次 RAM boot。Mac 用 `test_smoke.py` 运行渲染和 USB 证据边界的 5 项测试。

2026-12-09：原厂 fastboot 接受镜像，独立 USB 记录 `gop=1 pixels=1 keys=1 polls=789 edges=3 moves=1 choice=0 confirm=1`，CRC32 `f573cd81`。这是实际从 Android 卡片切到 iOS 预览、按键确认及卡片像素读回；不是 OS 启动或离线模拟。实测文件 SHA256：`c44c0fbc3114fa1f1e84986cbd10fd8618ea3dbefe3d80d90a12d3d9e1d2804b`。日志在私有 observations 的 `menu-usb-71ra6m07/round`。本轮验收的是菜单交互，不是断电后免电脑常驻。

同轮第 64.081 秒核实原手机 Android A 已完整启动，boot ID 已变化；无需手动恢复。

## 6. 原厂 Fastboot 槽位实测及 K90 接入差异

12 月 9 日单独返回原厂 Fastboot 只读查询，未加载镜像或切槽。原机当前 A、原厂 Fastboot（非 fastbootd），两个 boot 分区都是 96 MiB。原始返回：

| 槽 | successful | unbootable | retry-count |
|---|---|---|---|
| A | yes | no | 6 |
| B | yes | **yes** | 7 |

B 的成功历史和剩余次数不能抵消同时存在的禁启动标志。这不是“Android 查不到所以推测 B 坏了”，也没有实际启动 B 来判断故障原因。已确认查询结束后原设备重新从 Android A 完成启动。报告：`out/ace6/observations/oem-slots-kpy9vghd/report.json`。

[上游 K90 的部署说明 §5](../../../docs/plan/dual-boot-setup.md)把引导器放在空闲槽，不是向标准 UEFI BootOrder 注册。进入 Android 前，K90 改活动槽并同步相应的 UFS Boot LUN；进入 Android 之后，普通重启仍进 Android，需另选引导器槽才会回到菜单。因此这也不是“任何冷启动都必经菜单”。原 K90 [槽位识别代码](../../../hackios-xnu-kernel/xnuloader/slot_choice.h)把 v1+gzip 视为 loader。用真实函数读 Ace 6 原厂 A、B 启动图像及通过 RAM 实测的 v4 菜单，三者均返回 0；v1 测试对照返回 1。不能只把版本判断从 1 改为 4：这会与本机原厂图像冲突。该试验只编译两个纯识别函数，不运行 K90 loader 或任何系统载荷。

系统卷与用户卷已按机主说明写入闪存，应原样保留。剩余工作在启动入口，不在重新部署这两个卷。目前 B 已由原厂明确标记不可启动；普通重启当前 B 不等于返回 A。若走双槽，先需通过厂家支持的方式证明 B 的整条启动链可正常使用，并建立实际可返回 A 的交接；若走单槽常驻，则需可从该入口加载 Android/A 的独立平台路径。未在本轮修复、激活 B 或修改分区；并无证据手机不可能支持其他路径。

单独运行 `oem_slots.py` 会执行上述临时重启、有限清单的只读查询及 Android A 回机验证；无镜像加载、刷写或切槽逻辑。`preflight.py --candidate <镜像> --oem-slot-report <报告>` 不会发起重启；只接受本机本项目来源、一小时内且已确认完整回机的采样。过期数据仍可阅读，但不提升为实时状态。`test_oem_slots.py` 验证矛盾标志、未知结果、报告时效和实际 K90 判别器。


## 7. 当前布局：Android 留 A，B 用作菜单

B 上原厂 Android 启动失败，不代表它不能容纳另一个启动器，也不要求为此先修复 B 的 Android。在本轮之前的一次原厂试启中，B 未进入 Android、返回 Fastboot；切回 A 后已经完整启动。此处不推断 B 失败原因。

不能把 B 上的普通复位当作进入 A。第 5 节的诊断镜像仅用于从 A 临时 RAM 启动：它复位回当时活动的 A，不是从 B 返回 A 的证据，且没有 XNU。该实测文件本次未改。

常驻 EFI 入口从现在起不接受仅凭描述命名的 Boot####。它要求当前「PLQ110 Menu B」与目标「PLQ110 Android A」（或独立验证的 XNU 入口）的完整 EFI_LOAD_OPTION 与平台确认值逐字节匹配，包括设备路径和可选启动参数；同一设备路径不允许充当返回 A 的交接。支持 Android A 不必以支持 XNU 为先决条件。出厂运行版本没有可从当前 PLQ110 核实的这些路由，故明确拒绝选择，不写 BootNext、不复位。测试替身的路径和 GUID 不进入 ARM64 EFI 文件。它仍不是可刷入 boot_b 的 Android 镜像。

21 组主机测试直接调用 EFI 入口。新增情形包括没有已验证交接、起始路径不是 B、目的地错槽但描述正确、可选参数变更、目标与当前路径相同、XNU 未验证，以及仅 Android A 已验证。正例只验证在模拟固件中写入/读回一次性选择并复位；不声称 Ace 6 原厂固件提供这条交接。本轮未操作手机、未改 Android 或已有的 iOS 卷。

## 8. B 布局独立板级镜像（离线候选，不是完整 XNU）

不依赖原厂固件提供 Boot#### 或 BootNext。在根目录运行 `out/ace6/mac-venv/bin/python -B devices/ace6/bootmenu/board_b.py build`，在输出目录生成 `plq110-b-menu-only.img` 和 `review.json`；使用同一入口 `verify <目录>` 逐层解包复核。此脚本无上机、刷写或切槽命令。镜像带本机设备树，保留在本机。

与暂时 RAM 测试的关键差异：板级菜单显示预期布局而非臆测当前槽。其 iOS/XNU 和 Android A 两项明示当前没有可用的启动途径；按键只更新屏幕，保持在菜单，不定时重启，不写槽、不修改变量，也不装载外部系统。固件并未因按键请求重启；这不保证平台自己的外部看门狗不会复位。当前产物未做 AVB 签名，未从 B 冷启动实测，不能作能启动 iOS 的镜像，也不能证明从 B 返回 A。第 7 节的 UEFI BootNext 原型与本板级镜像采用不同固件接口，不强行混用。

本轮产物 SHA-256 为 `f75ff77e863f7f7d9213d150a13d801726671f6cc9b7b683af24e3866d16647a`，1,540,096 字节。只读检查为 Android boot v4、空 ramdisk、固定引导外壳中六个执行模块，仅板级诊断/菜单驱动改动。用 `test_board_b.py` 在主机调用实际 DXE 入口，以私有模拟帧缓冲和按键验证 11 个场景：包括按 Android/XNU 不复位、反馈实际渲染、错几何及按键故障。未验证本次新二进制的真机启动。
