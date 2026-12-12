# 体验说明

当前项目状态见[仓库 README](../README.md)，剩余待办见[待办目录](backlog/README.md)。

本文面向想在自己的 **一加 Ace 6（`PLQ110`）** 上体验 iOS 26 的用户：在 **macOS 或 Linux** 上使用预构建 Release 包、本机读取的设备树与硬件固件以及原版 IPSW，离线合成专属于你这台手机的 `boot-ios.img`，再完成预检与刷入。全程不需要 Xcode、Clang 或 Docker。

项目仍在实验阶段，目前仅在一台 PLQ110 真机上验证过。写分区和刷机存在风险，开始前请务必备份个人数据与原厂分区。

## 1. 交给 AI Agent

把下面这段话交给 AI Agent，它会按本文与备份手册逐步完成检查和准备，并在每次写分区或刷机前等你确认：

```text
请协助我为一加 Ace 6（PLQ110）部署 hackios-oneplus-ace6-plq110。按仓库里的 docs/user-guide.md 与 docs/backup/README.md 操作。先问清我的电脑系统、手机存储容量和想给 iOS 数据盘分多少空间；只读核对机型（PLQ110）、bootloader 解锁状态、root、当前 Android 槽位和 UFS LUN 0/4 分区表，并提醒我完成 boot_a/boot_b/vbmeta_b 和个人数据备份。下载或准备 23G90 IPSW、提取本机 runtime.dtb、Wi-Fi MAC 与硬件固件后，调用 tools/release/assemble.py 合成 boot-ios.img，刷写 boot_b 之前先做 preflight 与临时 RAM 验证。每次写分区、写系统盘、刷引导镜像或切换槽位前，列出设备序列号、目标分区、文件 SHA-256 和回滚方法，等我确认。不要锁定 bootloader。
```

## 2. 准备条件

手机：

- 一加 Ace 6（型号 `PLQ110`，支持 256 GB / 512 GB / 1 TB 全容量版本），bootloader 已解锁，Android 已通过 Magisk / KernelSU 获取 root。
- `/data` 具备足够空闲空间以划出 iOS 分区：系统盘（`darwin`，16 GiB）、数据盘（`darwin_var`，大小自选）及末尾 32 MiB 的 NVRAM 分区（`darwin_nvram`）。

电脑（macOS 或 Linux；Windows 请用 WSL，未验证）：

- **Python 3.10 或更新版本**：安装依赖 `pip install cryptography`（Ubuntu 也可用 `apt install python3-cryptography`）。
- **7-Zip 23+**：macOS 用 `brew install sevenzip`，Ubuntu 24.04 / Debian 12 用 `apt install 7zip`。
- **Linux 额外依赖**：`apt install liblzfse1`（LZFSE 解密库）。
- **Android SDK Platform-Tools**（`adb` 与 `fastboot` 加入 `PATH`），以及约 30 GB 空闲磁盘空间。

开始前请先按[分区备份与恢复](backup/README.md)备份两个槽位的 `boot`、`vbmeta_b` 与 LUN 0/4 GPT 到 `ace6-backup/` 目录。

## 3. 下载 Release

从项目 Releases 下载 `hackios-ace6-vX.Y.Z.tar.gz` 与同名 `.sha256` 文件，核对校验和后解包：

```sh
shasum -a 256 -c hackios-ace6-vX.Y.Z.tar.gz.sha256    # Linux 可用 sha256sum -c
tar xzf hackios-ace6-vX.Y.Z.tar.gz
cd hackios-ace6-vX.Y.Z
```

- 包内包含预编译内核、Mu-Silicium UEFI 模板、`boot-shim.bin`、启动卷与合成脚本，**不含** Apple iOS 系统文件与一加原厂固件。下文命令均在解包后的根目录执行。

## 4. 准备 iOS 系统镜像（23G90）

运行 `assemble.py ipsw`，自动从 Apple 服务器下载并解密 iPhone 17 的 iOS 26.6.2（`23G90`）三个磁盘镜像（约下载 10.4 GB，解密后约占 15 GB）：

```sh
python3 tools/release/assemble.py ipsw ipsw
```

完成后 `ipsw/` 目录包含 `os.dmg`、`systemos.dmg` 与 `appos.dmg`。下载中断可重复执行同一命令续传。

> 说明：整机身份采用 `V54AP`（iPhone 17 Pro Max）以匹配 Ace 6 的大屏比例（`1320×2868` 纯缩小），根文件系统复用 `23G90.V57OS`，相机配置通过 `CMCaptureResources/V57` 与 `libannibale-camv57.dylib` 定向映射。

## 5. 备份原厂分区并读取本机固件

Android 开机并连接电脑后，使用 `assemble.py` 完成原厂分区备份与硬件固件提取（提取文件仅保留在本地，切勿上传或分享）：

```sh
# 1. 备份原厂 boot/vbmeta/GPT 分区（生成 ace6-backup/manifest.json 与 SHA256SUMS）
python3 tools/release/assemble.py backup --full -o ace6-backup

# 2. 一键提取 runtime.dtb、原厂 UEFI、出厂 Wi-Fi MAC、GPU/VPU/相机模块与 modem_a/bluetooth_a 固件
python3 tools/release/assemble.py pull-fw -o fw
```

若电脑连接了多台 Android 设备，为命令加上 `--serial "$ANDROID_SERIAL"` 或提前设置 `ANDROID_SERIAL` 环境变量。

相机配方从 `fw/camera/` 的 `ktmFront`、`ktmMain`、`ktmWideF` 传感器模组文件及 `ktmFront`、`ktmMain`、`ktmWide` 调校文件生成，原始文件与生成的固件都只保留在本机。

## 6. 合成你这台手机的引导镜像

执行合成命令，从 IPSW 与本机固件离线生成 `md1` 辅助卷与引导镜像：

```sh
python3 tools/release/assemble.py build \
  --ipsw ipsw \
  --dtb fw/private/runtime.dtb \
  --uefi fw/private/uefi.img \
  --modem fw/modem_a.img.gz \
  --bluetooth fw/bluetooth_a.img.gz \
  --zap fw/gen80000_zap.mbn \
  --gpu fw/gpu \
  --iris fw/vpu35_4v.mbn \
  --camera fw/camera \
  --wifi-mac-file fw/wifi-mac.txt \
  --display 1320x2868 \
  -o out
```

合成时会从本机 UEFI 镜像提取原厂 DXE 和配置，并逐项核对是否与发布配方匹配；如果手机固件版本不匹配，脚本会停止并指出对应文件。

合成完成后 `out/` 目录下会生成三个文件：

- `out/root.apfs`：合并了本机固件与过滤后相机资源的 `md1` 辅助卷。
- `out/ram-verify.img`：用于内存临时启动验证的镜像（不写入分区）。
- `out/boot-ios.img`：96 MiB 带 AVB hash footer 的 `boot_b` 引导镜像，包含你这台手机的 `runtime.dtb` 与出厂 Wi-Fi MAC。

## 7. 刷前预检与临时验证

划分分区和写入 `boot_b` 前，先校验镜像完整性与 `ace6-backup/` 回滚备份目录，可选执行内存临时启动（不写入任何分区）：

```sh
python3 tools/release/assemble.py flash preflight --image out/boot-ios.img --backup-dir ace6-backup
# 可选：先在内存里临时启动验证显示与菜单，不刷写 boot_b
python3 tools/release/assemble.py flash ram-verify --ram-image out/ram-verify.img --sha256 "$RAM_SHA"
```

## 8. 划分分区、写入系统盘与建立数据卷

首次安装需按[双系统分区与持久化部署手册](plan/dual-boot-setup.md)从 UFS LUN 0 末尾的 `userdata` 无损划出 `darwin`（16 GiB）、`darwin_var`（自定义大小）与 `darwin_nvram`（32 MiB），依次写入 `ipsw/` 下的三个原版镜像并格式化 APFS 数据卷。升级已有安装时可跳过本节，直接执行第 9 节刷入新 `boot-ios.img`。

## 9. 刷入 `boot_b` 与日常切换

确认 `preflight` 通过且系统盘已写入 `darwin` 分区后，刷入 B 槽并激活（`--backup-dir` 默认读取 `ACE6_BACKUP_DIR` 或 `./ace6-backup`，单台设备连接时 `--serial` 可省略）：

```sh
python3 tools/release/assemble.py flash flash-activate \
  --boot-image out/boot-ios.img --sha256 "$BOOT_SHA" \
  --backup-dir ace6-backup --confirm-flash-boot-b
```

- **开机进 iOS 26**：开机后屏幕显示启动菜单与 5 秒倒计时，默认进入 B 槽 iOS 26。
- **切回 Android**：在 5 秒倒计时内按音量键选择 Android 项并按电源键确认，自动切回原 A 槽 Android；或在 B 槽 `xnuloader` 在线时执行 `python3 tools/release/assemble.py flash rollback`（加 `--restore-stock-boot-b` 可同时还原原厂 `boot_b.img`）。
- **从 Android 切回 iOS**：在 Android root 终端执行 `su -c 'bootctl set-active-boot-slot 1 && reboot'`，或在 Fastboot 下执行 `fastboot set_active b && fastboot reboot`。
- **安装应用**：Safari 下载解密 `.ipa` / `.tipa` 后通过主屏预装的 TrollStore 安装，已安装应用与设置跨重启保留。
