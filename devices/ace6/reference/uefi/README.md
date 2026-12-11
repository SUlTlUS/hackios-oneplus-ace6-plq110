# Ace 6 UEFI

The UEFI port is based on [Mu-Silicium](https://github.com/Project-Silicium/Mu-Silicium) at `8471e47f5248ebbffc2e6196b683204163efe155`. The board packages are in [`files/`](files/) and include the diagnostic and USB RAM loader sources. [`stage-uefi.py`](../stage-uefi.py) documents the diagnostic staging process and requires the device's measured memory layout. The V271 full desktop test used a separately staged RAM loader. The extracted UEFI modules, live DTB, boot image and build-stage payloads are local build inputs and outputs.
