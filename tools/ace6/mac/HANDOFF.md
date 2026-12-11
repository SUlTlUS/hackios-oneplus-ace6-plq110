# 一加 Ace 6 候选内核的 Mac Codex 交接文档

## 1. 本次接手目标

在现有 x86_64 双系统的 macOS 一侧，为一加 Ace 6（PLQ110）编译带板型隔离补丁的 ARM64 XNU 12377.121.6。交付可带回 Windows 审查的内核、SHA-256 和构建日志。此阶段无需连接手机，也无需 iOS 系统镜像。

请在含 `start.sh` 的解压目录打开 Codex。这里的 [Mac 构建手册](README.md)给出 Xcode 选择、依赖和脚本用法。下文提到的仓库文件均以还原后的 `ace6-work/` 为根。若已在该仓库中打开 Codex，则从它的上一级运行 `start.sh`。

## 2. 从哪里继续

- **真机已到 MMU 开启。** 2026-12-03，PLQ110 用同一份发布内核通过单核入口、异常向量设置和开启 MMU 后的检查点 1、2、5。三次均收到对应的 USB 返回记录。最后一轮约 72 秒后在原 Android A 槽完成开机。时钟、中断、触控和 iOS 用户态均未在本移植中验收。
- **需要新内核的原因。** PLQ110 和 K90 的 GIC 布局相同，旧发布内核据此会把两块板归为同一型号。`devices/ace6/xnu26/board-id.patch` 给 K90 公共探测补上了设备树的板型判断。还要逐项审查未使用公共探测的驱动入口。
- **两端的证据。** 电脑端已验证接续包可离线还原，并能在独立工作树应用补丁。Windows 上的 `out/ace6/observations/checkpoint5-mmu/usb-capture/firmware.log` 和同轮 `run.jsonl` 分别记录内核返回和 Android 恢复。原始日志、私有 DTB 和启动镜像未打包。实测结论与参考项目的版本差异见仓库内的 `tools/ace6/README.md`。
- **Mac 端尚未验证。** 用户说明尚未安装 Xcode。上次未取得 macOS 版本。Windows 一侧识别到 AMD x86_64，因此 Apple 官方 Intel Mac 的兼容表只能用来筛选版本，最终以本机 ARM64 编译自检和完整构建为准。

## 3. Mac Codex 的第一轮

1. 在包目录运行 `bash start.sh doctor`。若缺 Xcode、iPhoneOS SDK 或 GNU make，先报告实际的 macOS 版本、缺项和下一步。Apple 登录及许可由用户处理，不索取密码。工具链齐备后重跑，确认生成的目标文件为 `arm64`。
2. 首次还原时运行 `bash start.sh prepare`。已有 `ace6-work/` 时先将其 `git rev-parse HEAD` 与包里的 `project.rev` 对照，保留现有修改；若目录只还原了一半，先查明哪一步失败。包里是浅快照，普通远端克隆可能缺少本地移植提交。
3. 读 `ace6-work/AGENTS.md`。核对 `out/ace6/kernel-src/` 是独立内核工作树，已应用板型补丁。返回包目录运行 `bash start.sh build`。默认不链接 K90 Wi-Fi 驱动。脚本逐阶段将输出落盘；失败时从本次运行目录的对应日志定位首个错误，避免递归搜索 `out/`。
4. 成功时，在脚本打印的本轮目录中运行 `shasum -a 256 -c SHA256SUMS` 和 `xcrun lipo -archs ace6-xnu26-candidate.bin`。交回候选文件、校验文件及本次日志，注明 macOS、Xcode、SDK 版本和板型补丁状态。若构建未完成，交回失败阶段、错误行及已验证的步骤。

## 4. 设备与授权

本轮在 Mac 上只构建和审查。新候选的二进制入口、异常返回路径和驱动探测均须重新核验，保留 `tools/ace6/checkpoint.py` 对已审查发布内核的限制。旧内核的 PASS 不能替新候选验收。

后续回到设备测试时，用户已允许对这台 PLQ110 直接执行经过核验的 RAM 临时启动，无需逐次询问。每轮先重新核对设备身份和原槽位，保留固件日志和恢复记录。此授权不包括刷写、切槽、改分区、清数据或安装系统。不要对 Ace 6 运行 K90 的刷写与自动恢复脚本。

## 5. 建议技能

- 构建和普通源码排查直接使用仓库脚本及 CodeGraph。取得新 Mach-O 后，如需核对实际指令、异常向量和返回路径，可用 `reverse-engineer-anything`，将静态结论与真机记录分开。
- 若需换回 Windows 会话，可用 `handoff` 记录本次候选的哈希、日志位置、已做的检查和仍未验证的项目。
