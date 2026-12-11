# 体验说明

当前项目状态见[仓库 README](../README.md)，剩余待办见[待办目录](backlog/README.md)。

本文面向想在自己的 **一加 Ace 6（`PLQ110`）** 上体验 iOS 26 的用户：在 **Windows、macOS 或 Linux** 上使用预构建 Release 包、本机读取的设备树与硬件固件以及原版 IPSW，离线合成专属于你这台手机的 `boot-ios.img`，再完成预检与刷入。全程不需要 Xcode、Clang 或 Docker。

项目仍在实验阶段，目前仅在一台 PLQ110 真机上验证过。写分区和刷机存在风险，开始前请务必备份个人数据与原厂分区。

## 1. 交给 AI Agent

把下面这段话交给 AI Agent，它会按本文与备份手册逐步完成检查和准备，并在每次写分区或刷机前等你确认：

```text
请协助我为一加 Ace 6（PLQ110）部署 hackios-oneplus-ace6-plq110。按仓库里的 docs/user-guide.md 与 docs/backup/README.md 操作。先问清我的电脑系统（Windows/macOS/Linux）、手机存储容量和想给 iOS 数据盘分多少空间；只读核对机型（PLQ110）、bootloader 解锁状态、root、当前 Android 槽位和 UFS LUN 0/4 分区表，并提醒我完成 boot_a/boot_b/vbmeta_b 和个人数据备份。下载或准备 23G90 IPSW、提取本机 runtime.dtb、Wi-Fi MAC 与硬件固件后，调用 tools/release/assemble.py 合成 boot-ios.img，刷写 boot_b 之前先做 preflight 与临时 RAM 验证。每次写分区、写系统盘、刷引导镜像或切换槽位前，列出设备序列号、目标分区、文件 SHA-256 和回滚方法，等我确认。不要锁定 bootloader。
```

## 2. 准备条件

手机：

- 一加 Ace 6（型号 `PLQ110`，支持 256 GB / 512 GB / 1 TB 全容量版本），bootloader 已解锁，Android 已通过 Magisk / KernelSU 获取 root。
- `/data` 具备足够空闲空间以划出 iOS 分区：系统盘（`darwin`，16 GiB）、数据盘（`darwin_var`，大小自选）及末尾 32 MiB 的 NVRAM 分区（`darwin_nvram`）。

电脑（**Windows 10/11、macOS 或 Linux**）：

- **Python 3.10 或更新版本**：安装依赖 `pip install cryptography`；**Windows 额外安装** `pip install pyliblzfse`（用于解密 Apple AEA 镜像）。
- **7-Zip 23+**：Windows 用 `winget install 7zip.7zip`（或官方安装包），macOS 用 `brew install sevenzip`，Ubuntu/Debian 用 `apt install 7zip`。
- **Linux 额外依赖**：`apt install liblzfse1`（LZFSE 解密库）。
- **Android SDK Platform-Tools**（`adb` 与 `fastboot` 加入 `PATH`），以及约 30 GB 空闲磁盘空间。

开始前请先按[分区备份与恢复](backup/README.md)备份两个槽位的 `boot`、`vbmeta_b` 与 LUN 0/4 GPT 到 `ace6-backup/` 目录。下文命令在 Windows PowerShell 或 macOS/Linux 终端中均可运行（Windows 上可将 `python3` 替换为 `python` 或 `py -3`）。

## 3. 准备 iOS 系统镜像（23G90）

在解包后的 Release 目录或工作区根目录运行 `assemble.py ipsw`，自动从 Apple 服务器下载并解密 iPhone 17 的 iOS 26.6.2（`23G90`）三个磁盘镜像（约下载 10.4 GB，解密后约占 15 GB）：

```sh
python3 tools/release/assemble.py ipsw ipsw
```

完成后 `ipsw/` 目录包含 `os.dmg`、`systemos.dmg` 与 `appos.dmg`。下载中断可重复执行同一命令续传。

> 说明：整机身份采用 `V54AP`（iPhone 17 Pro Max）以匹配 Ace 6 的大屏比例（`1320×2868` 纯缩小），根文件系统复用 `23G90.V57OS`，相机配置通过 `CMCaptureResources/V57` 与 `libannibale-camv57.dylib` 定向映射。

## 4. 读取一加 Ace 6 本机设备树、Wi-Fi 地址与固件

Android 开机并连接电脑后，提取你这台手机专属的 `runtime.dtb`、出厂 Wi-Fi MAC 与硬件固件（仅保留在本地，切勿上传或分享）：

```sh
# 1. 采集本机 runtime.dtb（适配所有同机型 PLQ110，不依赖固定单机哈希）
python3 tools/ace6/capture.py --out fw/private

# 2. 导出本机 wlan0 永久 MAC 地址
python3 tools/release/assemble.py wifi-mac -o fw/wifi-mac.txt

# 3. 提取 GPU、视频与相机传感器模块
mkdir -p fw/camera
adb pull /odm/firmware/gen80000_zap.mbn fw/
adb pull /odm/lib64/camera/com.qti.sensormodule.ktmFront.bin fw/camera/
adb pull /odm/lib64/camera/com.qti.sensormodule.ktmMain.bin fw/camera/

# 4. 提取 Wi-Fi / 蓝牙 / VPU 固件（需 root）
adb shell su -c "dd if=/dev/block/by-name/modem_a bs=4096 2>/dev/null" | gzip -1 > fw/modem_a.img.gz
adb shell su -c "dd if=/dev/block/by-name/bluetooth_a bs=4096 2>/dev/null" | gzip -1 > fw/bluetooth_a.img.gz
adb shell 'find /odm/firmware /vendor/firmware -name vpu35_4v.mbn 2>/dev/null'
```

将最后一条命令查到的 `vpu35_4v.mbn` 拉取到 `fw/vpu35_4v.mbn`（若电脑有多台 Android 设备，所有命令加上 `-s "$ANDROID_SERIAL"` 或提前设置 `ANDROID_SERIAL` 环境变量）。

## 5. 合成你这台手机的引导镜像

执行纯 Python 跨平台合成命令（Windows 下自动通过 `mkapfs.py` manifest 注入权限与符号链接，无需管理员权限或开发者模式）：

```sh
python3 tools/release/assemble.py build \
  --ipsw ipsw \
  --dtb fw/private/runtime.dtb \
  --modem fw/modem_a.img.gz \
  --bluetooth fw/bluetooth_a.img.gz \
  --zap fw/gen80000_zap.mbn \
  --iris fw/vpu35_4v.mbn \
  --camera fw/camera \
  --wifi-mac-file fw/wifi-mac.txt \
  --display 1320x2868 \
  -o out
```

合成完成后 `out/` 目录下会生成三个文件：

- `out/root.apfs`：合并了本机固件与过滤后相机资源的 `md1` 辅助卷。
- `out/ram-verify.img`：用于内存临时启动验证的镜像（不写入分区）。
- `out/boot-ios.img`：96 MiB 带 AVB hash footer 的 `boot_b` 引导镜像，包含你这台手机的 `runtime.dtb` 与出厂 Wi-Fi MAC。

## 6. 刷前预检与临时验证

写入 `boot_b` 前，先校验镜像完整性与 `ace6-backup/` 回滚备份目录，可选执行内存临时启动（不写入任何分区）：

```sh
python3 tools/release/assemble.py flash preflight --image out/boot-ios.img --backup-dir ace6-backup
# 可选：先在内存里临时启动验证显示与菜单，不刷写 boot_b
python3 tools/release/assemble.py flash ram-verify --ram-image out/ram-verify.img --sha256 "$RAM_SHA"
```

## 7. 刷入 `boot_b` 并启动双系统

确认 `preflight` 通过且系统盘已写入 `darwin` 分区后，刷入 B 槽并激活（Windows / macOS / Linux 通用，`--backup-dir` 默认读取 `ACE6_BACKUP_DIR` 或 `./ace6-backup`，单台设备连接时 `--serial` 可省略）：

```sh
python3 tools/release/assemble.py flash flash-activate \
  --boot-image out/boot-ios.img --sha256 "$BOOT_SHA" \
  --backup-dir ace6-backup --confirm-flash-boot-b
```

- 开机后屏幕显示启动菜单与 5 秒倒计时：默认进入 B 槽 iOS 26；按音量键选择 Android 项可切回原 A 槽 Android。
- 在 B 槽 `xnuloader` 在线时，如需一键切回 Android 或还原原厂 `boot_b`，可执行：

```sh
# 仅切回 Android A 槽（保留 boot_b）
python3 tools/release/assemble.py flash rollback
# 切回 Android A 槽并恢复原厂 boot_b.img
python3 tools/release/assemble.py flash rollback --restore-stock-boot-b --backup-dir ace6-backup
```
