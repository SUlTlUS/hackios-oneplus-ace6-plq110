# 已迁移到 Mac 的 23G90 系统卷校验更新

## 1. 适用范围

本页适用于已经带走第一版全程 macOS 包的用户。内核、固件和手机工具可照常使用，仅系统卷下载校验需要更新。新版完整包已包含该修正。

## 2. 保留已有工作区和下载

将小更新包解压到任意本地目录。无需覆盖仓库文件。打开上次恢复的 `ace6-native` 工作区，把下面的 `UPDATE` 设置为小更新包的解压目录。脚本自动保留完整和部分下载。

```sh
python3 "$UPDATE/firmware.py" status --inputs out/ace6/inputs/ios26-23G90
python3 "$UPDATE/firmware.py" fetch --inputs out/ace6/inputs/ios26-23G90
python3 "$UPDATE/firmware.py" verify --inputs out/ace6/inputs/ios26-23G90
```

若 Windows 缓存在 Mac 上可读，第一次执行 `fetch` 时可附加 `--cache` 与该目录路径。若已有完整原版 IPSW，传入 `--ipsw` 与文件路径即可离线核验和提取。

## 3. Mac 已启动且拿不到更新包时

在 Mac 上从[苹果原始 IPSW](https://updates.cdn-apple.com/2026SummerFCS/c2f9fa07-0acc-4038-99f4-d7a4b1ac9c06/iPhone18,3_26.6.2_23G90_Restore.ipsw)取得 `iPhone18,3` 的 26.6.2（23G90）恢复归档，用 `shasum -a 256` 校验整包。独立发布的[整包 SHA-256](https://ipsw.me/download/iPhone18%2C3/23G90/) 为 `df5557bbfb2461e77b85dc7bef660af40e431d27e9750087850852d6890e8a3a`。校验通过后，Mac Codex 可以按包内 BuildManifest 的成员路径提取系统卷，继续正常的 AEA 内容认证，无需再启动 Windows。

官方 ZIP 目录给出的 OS 成员 CRC32 是 `0ef92c78`。实测完整密文与该 CRC32 匹配，其整文件 SHA-384 与 BuildManifest 的 OS 字段不相等。修订版把两个存储成员和 ZIP 剩余字节按原顺序验证整包，同时保留原清单识别目标系统。整包校验和用户态已经启动是两项独立结果。
