# 双系统分区与持久化部署手册

本文记录一加 Ace 6（`PLQ110`）在 UFS LUN 0（`/dev/block/sda`）上划分 iOS 26 专用分区、写入系统盘、建立 APFS 数据卷与刷入 B 槽驻留 `xnuloader` 的完整步骤。开始前请先按[分区备份与恢复](../backup/README.md)完成原厂分区备份。

## 1. 分区规划

UFS LUN 0（`/dev/block/sda`）逻辑块大小为 4096 字节，原厂分区表末尾的 `userdata` 一直延伸到磁盘末尾。双系统部署从 `userdata` 尾部无损缩容出一块空间，新增三个分区（`darwin` 与 `darwin_var` 的类型 GUID 为 APFS Container `7C3457EF-0000-11AA-AA11-00306543ECAC`）：

- `darwin`（默认 `16 GiB`，XNU 侧 `/dev/ufs_darwin`）：存放原版未裁剪的三个 iOS 26 APFS 容器镜像（`os.dmg` + `systemos.dmg` + `appos.dmg`，共 15.03 GB），挂载为只读系统盘。
- `darwin_var`（自定义大小，XNU 侧 `/dev/ufs_darwin_var`）：挂载为 `/private/var` 可写 APFS 数据盘，用于持久化设置、照片与已安装应用。
- `darwin_nvram`（`32 MiB`，位于划分区域末尾，XNU 侧 `/dev/ufs_darwin_nvram`）：保存持久化 NVRAM 变量与 panic 日志。

不同存储容量（256 GB / 512 GB / 1 TB）可通过 `userdata-dual-carve.py --var-gib` 按需调整数据盘容量，所有块数与 LBA 偏移以本机脚本输出为准。

## 2. 在线缩容与写入 GPT 分区表

Android 每次开机时，`fs_mgr` 会调用 `resize.f2fs` 将 `/data` 文件系统扩回 `userdata` 分区的大小，因此在线缩小 `/data` 与写回新 GPT 分区表必须在同一个 Android root 会话内连续完成，中途不要重启。

操作前确认 `/data` 剩余可用空间充足（`adb shell df -h /data`），并查询本机 `userdata` 与 `/data` 的 `dm` 设备节点：

```sh
adb shell su -c "ls -l /dev/block/by-name/userdata"
adb shell su -c "grep ' /data ' /proc/mounts"
```

在同一个会话中推送 `f2fs-resize`、读取 LUN 0 主备 GPT 与 `/data` 超级块，生成新分区表并按脚本打印的 `Execution Sequence` 写回：

```sh
# 1. 推送在线缩容工具（源码构建时先运行 bash hackios-xnu-kernel/tools/android/build.sh）
adb push hackios-xnu-kernel/tools/android/f2fs-resize /data/local/tmp/f2fs-resize
adb shell su -c "chmod 755 /data/local/tmp/f2fs-resize"

# 2. 读取主备 GPT 与 /data dm 超级块（请将 <DM_DEV> 替换为上一步查到的 dm 节点）
mkdir -p out/gpt-carve
BLOCKS=$(($(adb shell su -c "blockdev --getsize64 /dev/block/sda" | tr -d '\r') / 4096))
adb exec-out su -c "dd if=/dev/block/sda bs=4096 count=8 2>/dev/null" > out/gpt-carve/gpt-head.bin
adb exec-out su -c "dd if=/dev/block/sda bs=4096 skip=$((BLOCKS - 8)) count=8 2>/dev/null" > out/gpt-carve/gpt-tail.bin
adb exec-out su -c "dd if=/dev/block/<DM_DEV> bs=4096 count=1 2>/dev/null" > out/gpt-carve/userdata-meta-before.bin

# 3. 计算新主备 GPT（--var-gib 按本机容量与需求调整，如 64 / 104 / 128）
python3 hackios-xnu-kernel/tools/userdata-dual-carve.py out/gpt-carve --root-gib 16 --var-gib 64
```

核对脚本输出的 `Execution Sequence` 后，依次执行 `f2fs-resize` 与三条 `dd` 命令将 `gpt-head.new` 和 `gpt-tail.new` 写回 `/dev/block/sda`。

## 3. 写入 iOS 系统盘

将 `assemble.py ipsw` 解密得到的三个原版镜像按 4096 字节块边界顺序写入 `darwin` 分区（将 `<DARWIN_LBA>` 替换为第 2 节脚本打印的 `darwin` 起始 LBA）：

```sh
adb push ipsw/os.dmg /data/local/tmp/os.dmg
adb shell su -c "dd if=/data/local/tmp/os.dmg of=/dev/block/sda bs=4096 seek=<DARWIN_LBA> conv=notrunc,fsync && rm -f /data/local/tmp/os.dmg"

adb push ipsw/systemos.dmg /data/local/tmp/systemos.dmg
adb shell su -c "dd if=/data/local/tmp/systemos.dmg of=/dev/block/sda bs=4096 seek=$((<DARWIN_LBA> + 2382336)) conv=notrunc,fsync && rm -f /data/local/tmp/systemos.dmg"

adb push ipsw/appos.dmg /data/local/tmp/appos.dmg
adb shell su -c "dd if=/data/local/tmp/appos.dmg of=/dev/block/sda bs=4096 seek=$((<DARWIN_LBA> + 3666944)) conv=notrunc,fsync && rm -f /data/local/tmp/appos.dmg"
```

## 4. 建立 APFS 数据卷

写完系统盘后重启一次 Android，确认 `/dev/block/by-name/darwin_var` 与 `/dev/block/by-name/darwin_nvram` 节点出现，再在 `darwin_var` 上建立空的 APFS 数据卷：

```sh
python3 hackios-xnu-userland/tools/apfs/annfs-to-apfs.py --serial "$ANDROID_SERIAL" --format
```

脚本会先备份 `darwin_var` 前 512 MiB，再写入新的 APFS 容器头并做 SHA-256 回读校验。

## 5. 刷入 B 槽引导镜像与双系统切换

一加 Ace 6 采用 **A 槽原厂 Android + B 槽驻留 iOS（Mu-Silicium UEFI + `xnuloader`）** 方案。使用 `assemble.py flash` 完成刷前校验与刷入：

```sh
python3 tools/release/assemble.py flash preflight --image out/boot-ios.img --backup-dir ace6-backup
python3 tools/release/assemble.py flash flash-activate \
  --boot-image out/boot-ios.img --sha256 "$BOOT_SHA" \
  --backup-dir ace6-backup --confirm-flash-boot-b
```

- **日常开机进 iOS 26**：开机显示启动菜单并倒计时 5 秒，默认进入 B 槽 iOS 26。
- **切回 Android**：在 5 秒倒计时内按音量键选择 Android 项并按电源键确认；或在 `xnuloader` 在线时执行 `python3 tools/release/assemble.py flash rollback`。
- **从 Android 切回 iOS 26**：在 root 终端执行 `su -c 'bootctl set-active-boot-slot 1 && reboot'`，或在 Fastboot 模式下执行 `fastboot set_active b && fastboot reboot`。

## 6. 恢复原厂分区表

如需移除 `darwin`、`darwin_var` 与 `darwin_nvram` 并把空间归还给 Android `userdata`，在 Android root shell 下将第 2 节备份的 `out/gpt-carve/gpt-head.bin` 与 `out/gpt-carve/gpt-tail.bin` 按原偏移写回 `/dev/block/sda`，随后重启 Android，`resize.f2fs` 会自动将 `/data` 扩回完整分区大小。
