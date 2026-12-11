# 在 Intel Mac 上继续一加 Ace 6 移植

## 1. 选择 Xcode

Mac 负责交叉编译 ARM64 内核，手机可以留在原 Android。先在 macOS 终端运行 `sw_vers -productVersion` 和 `sysctl -n hw.model`。两条命令只输出系统版本和型号标识。如果是双系统，先把整个 ZIP 带到 macOS，再查看版本。

下表是 Apple 官方 Intel Mac 的支持范围。如果 macOS 装在其他 x86_64 电脑上，Apple 的机型兼容表无法保证 Xcode 可用。请以现有系统和 `doctor` 的实际编译结果为准。

| 这台 Intel Mac 的系统 | 可选版本 |
|---|---|
| macOS Tahoe 26.2 或更高的 26.x | 优先选 Xcode 26.5 的 Universal 版本，内含 iOS 26.5 SDK，与项目的固定依赖版本接近。 |
| macOS Sequoia 15.6 或更高的 15.x，或 Tahoe 26.0～26.1 | 可选 Xcode 26.3 Universal，内含 iOS 26.2 SDK。此组合编译全部 XNU 尚待验证。 |
| macOS 15.5 或更早 | 先核对机型是否支持官方升级到 15.6。此版本范围不能直接安装上面两版 Xcode。 |

Apple 说明 Intel 主机可使用 [Xcode 26 系列](https://developer.apple.com/documentation/apple-silicon/porting-your-macos-apps-to-apple-silicon)。具体下限见 [Xcode 系统要求](https://developer.apple.com/xcode/system-requirements)。从 [Apple Developer 的旧版本下载入口](https://developer.apple.com/download/all/)选择完整的 Xcode。将解压得到的应用放入「应用程序」，首次打开并完成许可及组件安装。保留 iOS 真机平台，编译内核无需安装模拟器。单独的 Command Line Tools 缺少本项目要用的 iPhoneOS SDK。

## 2. 从 Windows 转到 macOS

把 `ace6-mac.zip` 放在可从两套系统读取的介质，例如 exFAT U 盘。重启后将 ZIP 复制到 Mac 的「下载」目录并解压。在 Mac 的本地磁盘上工作，避免在共享盘上编译。无需迁移整个 Windows 工作区。

```sh
cd ~/Downloads/ace6-mac
bash start.sh doctor
bash start.sh prepare
bash start.sh build
```

- `doctor` 会显示 macOS、机型、磁盘可用空间、Xcode 与 iPhoneOS SDK 版本，并实际编译一份 ARM64 目标文件。已装 Xcode 但找不到 SDK 时，可在当前终端执行 `export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer` 后重试。GNU make 的命令为 `gmake`，已装 Homebrew 时可用 `brew install make` 安装。
- `prepare` 会先校验传输文件，再离线还原顶层、内核和 Ace 6 参考仓库的固定提交，在独立工作树中应用板型隔离补丁。已存在的 `ace6-work` 会原样保留。包只含这三个仓库的当前源码快照，没有 Windows 路径、手机采集、固件日志、Apple SDK 或 iOS 镜像。其余子模块未初始化。
- `build` 需要网络获取固定的 Apple 开源代码及编译依赖。脚本执行上游的源码准备、依赖、头文件、内核链接步骤。按早期诊断范围，暂不链接 K90 的 Wi-Fi 驱动。
- 每次构建各自保留日志。成功时，`ace6-work/out/ace6/mac-build/run-*/` 中会有 `ace6-xnu26-candidate.bin` 和 `SHA256SUMS`。双系统可通过同一介质把这两份文件带回 Windows。候选内核必须重新检查入口及板级驱动，构建脚本不连接手机。

## 3. 用 Mac 上的 Codex 接手

在 Codex 中打开解压后含 `start.sh` 的目录，告诉它「请先读 `HANDOFF.md`，从 Mac 自检开始，继续构建 Ace 6 候选内核」。[交接文档](HANDOFF.md)记录了真机验证边界、本轮要交回的文件和设备操作授权。
