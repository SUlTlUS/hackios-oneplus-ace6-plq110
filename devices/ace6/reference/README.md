# HakiOS on OnePlus Ace 6

HakiOS/XNU device port for the **OnePlus Ace 6 (PLQ110)** with Qualcomm SM8750 and Adreno 830. It supports experimental RAM boot with a desktop, touch input and battery reporting.

[中文项目说明](docs/zh-CN.md) · [Build and integrate](docs/source-layout.md) · [Device status](device.conf) · [V271 hardware evidence](evidence/v271-summary.json)

This is a standalone HakiOS device repository, laid out like [hakios-sm7325](https://github.com/oosexgang/hakios-sm7325) and intended to sit at `devices/ace6/` in the common tree. It keeps the Ace 6 configuration, drivers, SM8750 layer and UEFI source at the top level. Changes to the common tree are separate under `patches/`.

The project brought up a desktop in RAM with touch and battery reporting, then implemented an Adreno 830 path through Turnip, metal2vulkan and a Metal frontend. Earlier checkpoints verified offscreen rendering, IOSurface sharing, and four full-resolution test frames on the phone. V271 recorded GPU-accelerated desktop interaction and returned cleanly to the RAM loader. After restarting Android, boot completion, root access, original slot `a`, ADSP startup and PMIC driver binding were verified. The test did not flash partitions or change slots.

Desktop acceleration remains experimental. V271 completed 730 GPU submissions, recorded two submission errors and two compositor crashes, and observed `DeviceLost`. The 256 MiB client GPU address window reported 27 allocation pressure warnings. Opening Settings was not confirmed in V271.

| V271 timing | Result |
| --- | ---: |
| Command buffer creation to framebuffer write completion, median | 71.06 ms |
| Same interval, P95 | 115.22 ms |
| Samples below the 16.6 ms budget for that interval | 41 / 362 |
| Metal commit to buffer ready, median | 53.59 ms |

The measured interval excludes earlier composition work and physical panel presentation. It does not establish 60 FPS or a full frame time below 16.6 ms.

This repository contains the device sources, patches for the common tree, and hardware validation results. Build inputs such as device firmware, Apple userland and SDK files must be obtained separately. See [LICENSE](LICENSE), [LICENSE.APSL](LICENSE.APSL) and [third-party licensing notes](docs/upstream-THIRD_PARTY_LICENSES.md).

Thanks to the [HakiOS](https://github.com/oosexgang/hakios-xnu-kernel), [Mu-Silicium](https://github.com/Project-Silicium/Mu-Silicium), [AdrenoMetal](https://github.com/UniXNU/AdrenoMetal), [metal2vulkan](https://github.com/steelbrain/metal2vulkan) and [Mesa](https://gitlab.freedesktop.org/mesa/mesa) contributors.
