# PLQ110 与 K90 启动器移植

## 1. 当前范围

目标是在 PLQ110 上复用 K90 的驻留 `xnuloader`、系统选择菜单、APFS Data 卷和 NVRAM bank。RAM 候选已在实机启动 iOS，NVRAM 跨重启读取已验证。旧辅助卷实际将 `/private/var` 挂载为 ramfs；启用 APFS 的新辅助卷需要实机验证。`boot_b` 刷写与 A/B 切槽不属于这一阶段。

PLQ110 精简 UEFI 没有存储 Block I/O，也没有 K90 loader 所用的高通 USB Device 协议。移植为两者提供适配，并保留 PLQ110 的 CPU、显示、输入和内存布局。

## 2. 已实现的部件

- `devices/ace6/loader-k90-ufs-hc-ro.h`、`loader-k90-ufs-hc-write.h` 和 `loader-k90-ufs-uefi.h` 提供 UFSHCI 板级轮询、缓存、DMA 地址校验和链路唤醒；超时后控制器对象不可复用。
- `devices/ace6/xnu26/plq110-ufs-gpt.h` 校验 LUN 0 主备 GPT、CRC、范围和目标分区；`loader-k90-ufs-bridge.h` 和相关 Block I/O 适配器提供 K90 共享页。固件写入仅允许 `darwin_var` 和 `darwin_nvram`，写命令使用 FUA 并提供同步。
- `devices/ace6/k90-usb-bridge.c` 将精简固件的 USB Function I/O 接到 K90 USB Device 协议。实机已识别菜单按键和 USB，并通过正常退出路径归还 UFS。RAM 候选的 Android 项重启回当前 A 槽；它尚不具备刷入 B 槽后的切槽功能。
- `tools/ace6/mac/ram/k90_resident_kernel.py` 和 `k90_board_kernel.py` 将 K90 UFS/NVRAM 实现与 PLQ110 板级驱动链接，并适配驻留启动器的设备树、CPU 和内存交接。
- `tools/ace6/mac/local/k90_loader_candidate.py` 和 `k90_ram_package.py` 构建 EFI 候选及临时 Android RAM 启动镜像；产物与哈希记录在忽略的构建目录中。固件的 Boot LUN 设置和无关分区写入被禁用。`k90_ios_volumes.py` 为辅助卷加入 K90 命令服务。`k90_boot_candidate.py` 只生成供检查的 96 MiB、无 OEM 签名的镜像预览，尚未证明能通过原厂链式校验。

## 3. 验证与待完成

宿主测试覆盖 GPT、K90 共享页和真实命令格式、模拟 UFS 控制器的读取、范围限制、FUA、同步、读回与超时。ARM64 EFI、内核和固件包装已编译并完成离线封装校验。实机已从 UFS 系统卷进入 iOS 桌面，NVRAM 测试键在正常退出和完整重启后读回。旧辅助卷的通用挂载成功日志实际表示 ramfs，不能证明 Data 卷持久化。

旧辅助卷中的临时和非临时文件重启后均消失；源码确认它强制使用 ramfs。启用真实 APFS 后，非临时目录文件的跨重启复验、实体按键手动选择以及免电脑启动仍需完成。刷写 `boot_b` 和操作 A/B 槽位需另行明确授权，并需先实现和验证 Ace 6 的槽位切换与 AVB 链。

宿主测试命令：`PYTHONPATH=tools/ace6:tools/ace6/mac/local python3 -m unittest tools/ace6/test_k90_ufs_write.py tools/ace6/test_k90_ufs_pipeline.py tools/ace6/test_k90_ufs_hc_ro.py tools/ace6/test_k90_ufs_bridge.py tools/ace6/test_k90_block_abi.py tools/ace6/test_k90_loader_study.py tools/ace6/test_ufs_gpt.py tools/ace6/test_ufs_write_guard.py tools/ace6/test_gpt_inspect.py`。
