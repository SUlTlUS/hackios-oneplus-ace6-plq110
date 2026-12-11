# 分区备份与恢复

刷入 `boot_b` 或修改分区表前，必须备份一加 Ace 6（`PLQ110`）的原厂关键分区。备份文件含设备唯一标识与校准数据，请保存在 Git 忽略的目录（如 `ace6-backup/` 或 `out/ace6/observations/`），切勿提交到仓库或公开分享。

## 1. 备份

需要 Android 已获取 root（Magisk / KernelSU）。在电脑上逐个拉取关键分区并记录 SHA-256：

```sh
BACKUP_DIR=ace6-backup
mkdir -p "$BACKUP_DIR"

for part in boot_a boot_b vbmeta_a vbmeta_b init_boot_a init_boot_b vendor_boot_a vendor_boot_b dtbo_a dtbo_b; do
  adb -s "$ANDROID_SERIAL" shell su -c "dd if=/dev/block/by-name/$part bs=4096 2>/dev/null" > "$BACKUP_DIR/$part.img"
done

# 备份 UFS LUN 0 与 LUN 4 的 GPT 头尾
adb -s "$ANDROID_SERIAL" shell su -c "dd if=/dev/block/sda bs=4096 count=34 2>/dev/null" > "$BACKUP_DIR/lun0-gpt-head.bin"
adb -s "$ANDROID_SERIAL" shell su -c "dd if=/dev/block/sde bs=4096 count=34 2>/dev/null" > "$BACKUP_DIR/lun4-gpt-head.bin"

# 建议同时备份基带与校准分区（压缩保存）
for part in modem_a bluetooth_a modemst1 modemst2 fsg persist; do
  adb -s "$ANDROID_SERIAL" shell su -c "dd if=/dev/block/by-name/$part bs=4096 2>/dev/null" | gzip -1 > "$BACKUP_DIR/$part.img.gz"
done

shasum -a 256 "$BACKUP_DIR"/* > "$BACKUP_DIR/SHA256SUMS"
```

- `k90_flash_slot_b.py` 刷机脚本在执行 `preflight` 和 `flash-activate` 前会自动校验回滚备份目录中的 `boot_a.img`、`boot_b.img`、`vbmeta_b.img`、`lun0-gpt-head.bin`、`lun4-gpt-head.bin` 与 `lun4-gpt-tail.bin`。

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
