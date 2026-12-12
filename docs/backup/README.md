# 分区备份与恢复

刷入 `boot_b` 或修改分区表前，必须备份一加 Ace 6（`PLQ110`）的原厂关键分区。备份文件含设备唯一标识与校准数据，请保存在 Git 忽略的目录（如 `ace6-backup/` 或 `out/ace6/observations/`），切勿提交到仓库或公开分享。

## 1. 备份

需要 Android 已获取 root（Magisk / KernelSU）。推荐直接使用项目脚本完成备份（通过 `adb exec-out` 拉取并自动生成 `manifest.json` 与 `SHA256SUMS`）：

```sh
# 备份必选分区（boot_a/b、vbmeta_a/b、init_boot_a/b、vendor_boot_a/b、dtbo_a/b 及 LUN 0/4 GPT 头）
python3 tools/release/assemble.py backup -o ace6-backup

# 如需同时备份基带与校准分区（modem_a、bluetooth_a、modemst1、modemst2、fsg、persist，gzip 压缩）
python3 tools/release/assemble.py backup --full -o ace6-backup
```

- 也可手动使用 `adb -s "$ANDROID_SERIAL" exec-out su -c "dd if=/dev/block/by-name/<part> bs=4096 2>/dev/null" > ace6-backup/<part>.img` 逐个拉取。
- `k90_flash_slot_b.py` 刷机脚本在执行 `preflight` 和 `flash-activate` 前会自动校验回滚备份目录中的 `boot_a.img`、`boot_b.img`、`vbmeta_b.img`、`lun0-gpt-head.bin` 与 `lun4-gpt-head.bin`。

## 2. 恢复与回滚

### 2.1 使用项目脚本一键回滚

```sh
# 仅切回原 Android A 槽（保留 B 槽 iOS）
python3 tools/ace6/mac/local/k90_flash_slot_b.py rollback

# 切回原 Android A 槽并恢复原厂 boot_b.img
python3 tools/ace6/mac/local/k90_flash_slot_b.py rollback --restore-stock-boot-b
```

### 2.2 原厂 Fastboot 手动恢复

若设备停留在原厂 Fastboot 模式，可手动恢复 `boot_b` 并切回 A 槽：

```sh
fastboot -s "$ANDROID_SERIAL" flash boot_b "$BACKUP_DIR/boot_b.img"
fastboot -s "$ANDROID_SERIAL" set_active a
fastboot -s "$ANDROID_SERIAL" reboot
```

- 恢复 `modemst1`、`modemst2`、`fsg` 或 `persist` 后，请完整关机再重新开机，确保基带与传感校准重新加载。
