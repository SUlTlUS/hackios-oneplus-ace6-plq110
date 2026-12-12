# 开发指南

本文说明如何从源码构建 **一加 Ace 6（`PLQ110`）** 的 XNU 26 板级内核、`md1` 辅助卷、Mu-Silicium UEFI 引导镜像，以及如何安全刷入 `boot_b` 并在活机上调试。只想体验请阅读[体验说明](user-guide.md)；硬件差异对照见[架构总览](plan/architecture.md)。

## 1. 开发环境

| 产物 | 依赖 | 说明 |
|---|---|---|
| XNU 12377 内核与 Ace 6 板级覆盖 | macOS + Xcode（iPhoneOS SDK 26.x） | `tools/ace6/mac/ram/k90_board_kernel.py` 基于基线编译数据库增量重编并链接 |
| 用户态工具、注入库（arm64e）与 APFS 辅助卷 | macOS + Xcode (`clang` / `codesign`) | `tools/ace6/mac/local/patch_md1_align.py` 编译注入库并调用 `mkapfs.py` |
| Mu-Silicium UEFI (`plq110Pkg`) 与 `boot.img` | LLVM (`clang` / `lld-link` / `llvm-objcopy`)、GNU make、EDK2 BaseTools、Python 3 | `tools/ace6/mac/local/k90_mu_package.py` 打包原厂高通 USB DXE 栈、UEFI FD、XNUP 载荷与 AVB 页脚 |
| Android 辅助工具 | 支持 AArch64 Linux 目标的 Clang 与 `ld.lld` | 将 LLVM 的 `bin` 目录加入 `PATH` 后运行 `tools/release/build-all.sh android` |
| Mesa / AIR 或 Linux 工具（可选） | Docker（见 [docker/README.md](../docker/README.md)） | 与 K90 上游共享容器环境 |

同时需要安装 `adb`、`fastboot` 与 Git。

本指南需要 Python 3.10 或更新版本，以及支持 APFS 的 7-Zip 23 或更新版本。准备好 iPhone 17 的 iOS 26.6.2（23G90）解密镜像 `os.dmg`、`systemos.dmg`、`appos.dmg`，并使用 `ACE6_IPSW_DIR` 指向它们所在的目录。

```sh
export ACE6_IPSW_DIR="$PWD/out/ace6/inputs/ios26-23G90"
```

## 2. 源码与目录分工

- `devices/ace6/`：Ace 6 专属板级代码：
  - `identity_v54.h`：iPhone 17 Pro Max（`V54AP`）设备树身份表。
  - `loader-k90-ufs-*.h`、`k90-usb-bridge.c`：PLQ110 UFS 主控轮询/写保护与 USB 桥接。
  - `xnu26/`：板级平台覆盖（`plq110-launchd-board.inc`、`plq110-k90-services.inc`、`plq110-input.c`、`plq110-s3910-*`、`plq110-ufs-*`、`k90-gpu/`）。
- `tools/ace6/mac/ram/k90_board_kernel.py`：基于 K90 驻留内核基线，应用 Ace 6 专属内核补丁（双 TFA9865 功放、PMIH010X 触觉、LUN 0/4 只读 GPT、ADSP 内存窗口、前后摄 IMX471 / IMX906 驱动、SSC 传感器订阅等）并链接输出 `mach.k90-board.bin`。
- `tools/ace6/mac/local/patch_md1_align.py`：克隆并修补 `ace6-ios-md1.apfs`，禁用 `fskitd` 崩溃循环、合入 K90 测试工具、经 `mkcameraresources.py` 过滤打包 `CMCaptureResources/V57`、写入后摄 `camera-ovx8000-wide-mode24.tab` 并编译注入 `libannibale-camv57.dylib`。
- `tools/ace6/mac/local/k90_mu_package.py`：调用 `ace6_mkpayload.py` 组装 XNUP 载荷（`kernel` + `md0` + `md1` + `v54` 身份 + `1320x2868` 显示参数），编译 Mu-Silicium `SILICIUM_UEFI.fd`，生成 `ram-verify.img` 与带 AVB 页脚的 96 MiB `boot.img`。
- `tools/ace6/mac/local/k90_flash_slot_b.py`：刷前校验（`preflight`）、内存验证（`ram-verify`）、`boot_b` 刷写激活（`flash-activate`）与安全回滚（`rollback`）。

## 3. 首次初始化源码树与 UEFI 前置

仓库不包含苹果 XNU 源码与 Mu-Silicium UEFI 源码（与 K90 上游一致）。首次从零搭建开发环境时，按以下两步初始化：

### 3.1 初始化 XNU 源码树

拉取苹果官方 `xnu-12377.121.6` 源码树并编译基线对象（生成 `compile_commands.json` 与 `BUILD/obj/DEVELOPMENT_ARM64_BCM2837/`）：

```sh
export XNU26_SRC="$PWD/out/ace6/kernel-src/xnu-src/xnu-12377.121.6"
export XNU26_DEPS="$PWD/out/ace6/kernel-src/xnu-deps/26"
export MACHINE=BCM2837 KERNEL_CONFIG=DEVELOPMENT

bash hackios-xnu-kernel/xnu26/apply.sh "$XNU26_SRC"
(cd hackios-xnu-kernel && bash xnu26/deps-macos.sh --stage1)
(cd hackios-xnu-kernel && bash xnu26/build-macos.sh exporthdrs installhdrs)
(cd hackios-xnu-kernel && bash xnu26/deps-macos.sh --stage2)
(cd hackios-xnu-kernel && bash xnu26/build-macos.sh)
```

若本机已有先前构建好的 `xnu-12377.121.6` 源码树，可通过环境变量 `ACE6_KERNEL_SRC=/path/to/xnu-12377.121.6` 直接复用，无需重复下载与编译。

### 3.2 初始化 Mu-Silicium UEFI、原厂 DXE 与驻留 Loader

从已解锁并 root 的 PLQ110 采集设备树、原厂 UEFI 和硬件固件，再生成本机固件输入。下面的文件均只保存在 `out/`，不得提交或分享。

```sh
python3 tools/release/assemble.py pull-fw -o out/ace6/device-fw
python3 tools/ace6/mac/local/prepare_firmware.py --firmware out/ace6/device-fw
python3 tools/ace6/mac/local/setup_mu.py
python3 tools/ace6/mac/local/k90_loader_candidate.py
```

再下载固定版本的 K90 预构建用户态归档并验证摘要；它是当前辅助卷的输入，并非旧构建缓存。

```sh
mkdir -p out/ace6/inputs
curl -fL -o out/ace6/inputs/hackios-k90-v0.2.8.tar.gz https://github.com/iola1999/hackios-redmi-k90-annibale/releases/download/v0.2.8/hackios-k90-v0.2.8.tar.gz
printf '%s  %s\n' 6d2ff0a79496c416f20988cc7bc3f4724e2dfc869ff1c42d6b18ab03a0a26b9f out/ace6/inputs/hackios-k90-v0.2.8.tar.gz | shasum -a 256 -c
```

构建辅助卷和发布包时使用只读挂载直接读取 iOS 文件，不需要复制完整系统。`with-ios-mounts.sh` 会生成本地文件清单，并在命令结束后卸载镜像。

```sh
tools/release/with-ios-mounts.sh env RELEASE_VERSION=v0.1.0 bash tools/release/build-all.sh
```

> **独立构建与增量构建**：完成上述初始化后，直接运行 `python3 tools/ace6/mac/ram/k90_board_kernel.py`（或显式加 `--standalone`）即可基于 `devices/ace6/xnu26/plq110-base.patch` 与 `devices/ace6/xnu26/k90-gpu/` 从零构建全部 44 个 Ace 6 目标文件并链接出 `mach.k90-board.bin`（可选 `--ath12k /path/to/ath12k.o` 链接 Wi-Fi 驱动，耗时约 20 秒）；`k90_mu_package.py` 直接读取仓库内的 `devices/ace6/mu/` 与 `out/ace6/mu/`，不再依赖历史构建缓存。普通体验用户无需源码编译，直接使用 Releases 预构建包即可。

## 4. 增量构建流水线

在工作区根目录依次执行三步：

### 4.1 构建 `md1` 辅助卷

首次构建需先运行 `python3 tools/ace6/mac/local/k90_ios_volumes.py` 生成基线卷，随后在只读挂载环境中执行：

```sh
tools/release/with-ios-mounts.sh python3 tools/ace6/mac/local/patch_md1_align.py
```

输出新的 `out/ace6/mac-build/ios-volumes-align-*/ace6-ios-md1.apfs` 与对应的 `root/`（自动发现最新基线卷，也可通过 `--src-dir` / `--md0` 显式指定）。`root/` 包含本机固件和 iOS 文件，仅用于本地构建，不得提交或直接分发。`tools/release/build-all.sh` 的完整流程会先构建新的基线卷。

### 4.2 构建 Ace 6 板级内核

```sh
python3 tools/ace6/mac/ram/k90_board_kernel.py
```

输出新的 `out/ace6/mac-build/k90-board-kernel-*/mach.k90-board.bin` 与 `review.json`（自动迭代收敛内核与 `md1` 物理布局）。

### 4.3 封装 Mu-Silicium `boot.img`

`k90_mu_package.py` 默认自动发现最新构建的 `loader-candidate.efi`、`mach.k90-board.bin` 与 `ios-volumes-align-*` 目录，也支持通过 `--loader`、`--kernel`、`--volumes`、`--dtb`、`--wifi-mac-file` 显式指定本机输入（不硬编码任何单机哈希或 MAC）：

```sh
python3 tools/ace6/mac/local/k90_mu_package.py \
  --tag osmuv54u \
  --identity v54 \
  --display 1320x2868 \
  --dtb out/ace6/private/runtime.dtb \
  --wifi-mac-file out/ace6/inputs/wifi-mac.txt
```

产物位于 `out/ace6/mac-build/ace6-k90-mu-*/`：

- `boot.img`：96 MiB Android boot v4 镜像（含 AVB hash footer，可直接刷入 `boot_b`）。
- `ram-verify.img`：用于 `fastboot boot` 内存验证的镜像。
- `manifest.json`：记录所有组件 SHA-256、`ios_cmdline` 与内置原厂高通驱动列表。

## 5. 刷入 `boot_b` 与活机调试

### 5.1 校验与刷入

```sh
IMG=out/ace6/mac-build/ace6-k90-mu-<id>/boot.img
SHA=$(shasum -a 256 "$IMG" | awk '{print $1}')

python3 tools/ace6/mac/local/k90_flash_slot_b.py preflight --image "$IMG"
python3 tools/ace6/mac/local/k90_flash_slot_b.py flash-activate \
  --boot-image "$IMG" --sha256 "$SHA" --confirm-flash-boot-b
```

刷入完成后手机会停在 B 槽 `xnuloader` 恢复态，执行 `fastboot -s xnuloader reboot` 即可冷启进入 iOS 26 桌面。

### 5.2 活机日志与 `rsh.py` 调试

B 槽 iOS 26 运行时，`xnuloader` USB 保持在线，可通过以下方式拉取内核/系统日志或在手机上执行命令：

```sh
# 拉取完整启动与运行日志
fastboot -s xnuloader oem log
fastboot -s xnuloader get_staged out/ace6/observations/boot.log

# 在活机 iOS 上执行单条命令
python3 tools/k90auto/rsh.py - /annibale/bin/camera_avtest
python3 tools/k90auto/rsh.py - /annibale/bin/camera_test native-back

# 推送临时诊断二进制到手机运行（注意顺序：先 oem push 再 stage）
fastboot -s xnuloader oem push
fastboot -s xnuloader stage /tmp/diag_bin
python3 tools/k90auto/rsh.py - pull /private/var/tmp/diag_bin
python3 tools/k90auto/rsh.py - chmod 755 /private/var/tmp/diag_bin
python3 tools/k90auto/rsh.py - /private/var/tmp/diag_bin
```

## 6. 宿主单元测试

无需连接手机即可验证 UFS GPT、写保护、loader 桥接与打包契约：

```sh
PYTHONPATH=tools/ace6:tools/ace6/mac/local python3 -m unittest \
  tools/ace6/test_k90_ufs_write.py \
  tools/ace6/test_k90_ufs_pipeline.py \
  tools/ace6/test_k90_ufs_hc_ro.py \
  tools/ace6/test_k90_ufs_bridge.py \
  tools/ace6/test_k90_block_abi.py \
  tools/ace6/test_k90_loader_study.py \
  tools/ace6/test_ufs_gpt.py \
  tools/ace6/test_ufs_write_guard.py \
  tools/ace6/test_gpt_inspect.py
```

## 7. 生成 Release 包

完成内核、辅助卷与 Mu-Silicium UEFI 构建并验收后，可在 macOS 上调用 `tools/release/build-release.py` 生成面向 macOS 与 Linux 用户的 Release 包。发布包不得包含 Apple IPSW 或一加专有固件；脚本将原厂高通 DXE 和配置从 Mu 固件模板中移除，并记录供用户本机重建的配方。

```sh
tools/release/with-ios-mounts.sh python3 tools/release/build-release.py v0.1.0 \
  --mu-dir out/ace6/mac-build/ace6-k90-mu-<id> \
  --root-dir out/ace6/mac-build/ios-volumes-align-<id>/root \
  --ipsw-dir out/ace6/inputs/ios26-23G90 \
  --uefi-img out/ace6/private/uefi.img \
  -o out/release
```

产物为 `out/release/hackios-ace6-v0.1.0.tar.gz` 与同名 `.sha256`。打包前脚本会自动校验 `boot-shim.bin` 的纯 Python 修补往返一致性，并扫描禁止包含本机家目录路径或 SSH 密钥。用户解包后可按[体验说明](user-guide.md)在 macOS 或 Linux 上使用 `tools/release/assemble.py` 完成本机固件合成与刷机。

打包需要 `os.dmg`、`systemos.dmg`、`appos.dmg` 的只读挂载及系统文件清单，由 `with-ios-mounts.sh` 提供。`--root-dir` 必须与 Mu 清单中的辅助卷来自同一次构建；脚本按该卷记录的块数、时间与文件名重新打包并校验字节一致，旧版未记录这些参数的卷需要重新构建。

构建时提供的原厂 `uefi.img` 必须与 Mu 构建所用的 DXE 一致。发布脚本检查每个 DXE、依赖表达式和原厂配置并验证重建；用户合成时也要提供包含相同文件的本机 UEFI 镜像，不匹配时会停止。相机传感器表与调校使用配方，由用户从手机读取模组和调校文件后在本机生成。
