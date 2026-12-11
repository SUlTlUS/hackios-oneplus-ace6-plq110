# Source layout and provenance

The base is [HakiOS at `63fc2b4633bac3af8e57dadab9f5a8d4cb940438`](https://github.com/oosexgang/hakios-xnu-kernel/tree/63fc2b4633bac3af8e57dadab9f5a8d4cb940438), using open-source XNU `8796.121.2`. The base repository is referenced by commit rather than duplicated here.

| Path | Contents |
| --- | --- |
| [`device.conf`](../device.conf), [`configs/`](../configs/), [`soc/`](../soc/) | HakiOS device registration and status, defconfig, board options and the SM8750 layer. |
| [`drivers/`](../drivers/), [`gpu/`](../gpu/), [`uefi/`](../uefi/) | Board drivers and host fixtures, including the V271 desktop driver; the Mu-Silicium UEFI port and its source. |
| [`patches/kernel-common.patch`](../patches/kernel-common.patch), [`patches/kernel-files/`](../patches/kernel-files/) | Changes and files for the pinned common tree, including the loader and XNU adaptation. |
| [`metal-frontend/`](../metal-frontend/) | AdrenoMetal source snapshot with the V270 frontend used in the V271 run. The accompanying MIT notice applies. |
| [`research-tools/`](../research-tools/) | Selected source transforms and the V271 log analysis utility. The historical tool inputs are not included. |
| [`evidence/`](../evidence/) | Aggregate hardware results, with no raw logs or device identifiers. |
| [`SOURCE-SHA256.json`](../SOURCE-SHA256.json) | SHA-256 hashes of the project files and evidence. |

Start with a clean checkout of the pinned HakiOS commit. From its root, use:

```sh
git clone https://github.com/iidamie/hakios-device-ace6.git devices/ace6
bash devices/ace6/apply-kernel-patches.sh
python3 tools/hakios-device.py check ace6
```

For manifest-based sync, the [manifest example](manifest.conf.example) goes in the common tree's `devices/manifest.conf`; replace the revision placeholder with the desired commit from this repository. The Ace 6 port is not listed in the upstream manifest. [GPU dependency pins](../gpu/source-pins.json) describe the AdrenoMetal, metal2vulkan, Turnip and supporting kit inputs. Upstream notices are retained under [`docs/`](.).

`bash devices/ace6/pull-firmware.sh` reads the GPU and ADSP firmware from the owner's rooted PLQ110 while it is in Android. Its output stays in the ignored `firmware/` directory. The [UEFI notes](../uefi/README.md) identify the source and inputs that are not bundled.

The build requires local firmware and Apple SDK/userland inputs. This repository provides source and integration instructions; it does not include the original intermediate build trees or RAM-boot images. Some older bring-up notes refer to local evidence and scripts. See the root README and `device.conf` for current hardware status.

The desktop VM, IOKit client, CPU cache and memory code, framebuffer and IOSurface sources reflect the V271 kernel build. The standalone runtime planner header matches the host-tested input used by that kernel. See the [bring-up history](../bring-up-history.md) for earlier checkpoints.
