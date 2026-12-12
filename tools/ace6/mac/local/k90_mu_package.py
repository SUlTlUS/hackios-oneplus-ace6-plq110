#!/usr/bin/env python3
"""Build a K90-aligned Mu-Silicium UEFI (plq110Pkg) with Ace 6 stock QCOM USB DXEs."""
from __future__ import annotations
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

import host
import k90_loader_study as study
import os_package as pkg
from hardware import check_dtb, read_bounded
from layout import require

ROOT = study.ROOT
AVB = ROOT / 'hackios-xnu-kernel/prebuilt/avb/avbtool.py'
PARTITION_BYTES = 96 << 20
LOADER_CMDLINE = b'plq110.xnuloader=1'
MAC_RE = re.compile(r'^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$')

DISPLAY_PROFILES = {
    '1320x2868': 'fbwidth=1320 fbheight=2868 fbpitch=460',
    '1272x2800': 'fbwidth=1272 fbheight=2800 fbpitch=455',
}

CMD = ('rootdev=md0 root_apfs=ufs_darwin launchd_unsecure_cache=1 cpus=7 bootcpu=7 '
       'small_cores_after=0 ufs=2 ufs_native=1 ufs_write=1 adreno8=23 adreno8_pause=0 adreno8_fine=0 '
       'adreno8_watch=0 adreno8_keep=1 adreno8_return=0 adreno8_speed=14 adreno8_secure_preflight=4 adreno8_inflight=8 '
       'gpu_coherent=1 gpu_log=0 metal=1 cpufreq=1 battery=1 outbox_mb=4 fb_dcs=4 fb_flip=2 fb_rows=0 fb_beat=0 '
       'fb_threads=2 fb_hz=120 fb_ca_hz=120 dl_max=1 fbwidth=1320 fbheight=2868 fbpitch=460 '
       'touchscreen=1 touch_lat=0 ace6_buttons=1 lowdma=0xa8000000 lowdma_mb=128 pcie=10 '
       'pcie_power=1 pcie_sleep_clock=board pcie_smps_hpm=1 pcie_bt_en=1 pcie_aop_pdc=1 '
       'pcie_rddm=1 pcie_bdf=bdwlang.elf wifi=1 wifi_mlo=1 wifi_station=1 '
       'bt=4 torch=1 hv_haptic=4 cam=5 cam_hw=1 -v')


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def one(text: str, old: str, new: str) -> str:
    require(text.count(old) == 1, f'launcher anchor changed: {old[:60]!r}')
    return text.replace(old, new, 1)


def resolve_wifi_mac(wifi_mac: str = '', wifi_mac_file: Path | None = None) -> str:
    if wifi_mac and wifi_mac_file:
        raise ValueError('pass either --wifi-mac or --wifi-mac-file, not both')
    raw = wifi_mac.strip()
    if wifi_mac_file is not None:
        raw = wifi_mac_file.read_text(encoding='utf-8').strip()
    if not raw:
        return ''
    require(MAC_RE.fullmatch(raw) is not None, f'invalid Wi-Fi MAC address: {raw!r}')
    return raw.lower()


def cmdline_for_display(display: str = '1320x2868', extra_cmdline: str = '', wifi_mac: str = '') -> str:
    require(display in DISPLAY_PROFILES, f'unsupported display profile: {display}')
    base = CMD.replace(DISPLAY_PROFILES['1320x2868'], DISPLAY_PROFILES[display], 1)
    if display == '1272x2800':
        base = base.replace(' fb_dpu_scale=1', '', 1)
    parts = [base]
    if wifi_mac:
        parts.append(f'wifi_mac={wifi_mac}')
    if extra_cmdline.strip():
        parts.append(extra_cmdline.strip())
    return ' '.join(parts)


def latest_loader() -> Path:
    candidates = sorted(study.BUILD.glob('ace6-k90-loader-candidate-*/loader-candidate.efi'),
                        key=lambda p: p.stat().st_mtime, reverse=True)
    require(candidates, 'missing compiled loader-candidate.efi (pass --loader)')
    return candidates[0]


def latest_kernel() -> Path:
    candidates = sorted(study.BUILD.glob('k90-board-kernel-*/mach.k90-board.bin'),
                        key=lambda p: p.stat().st_mtime, reverse=True)
    require(candidates, 'missing compiled mach.k90-board.bin (pass --kernel)')
    return candidates[0]


def latest_volumes() -> Path:
    candidates = sorted(
        (p for p in study.BUILD.glob('ios-volumes-align-*') if (p / 'ace6-ios-md1.apfs').is_file()),
        key=lambda p: p.stat().st_mtime, reverse=True,
    )
    require(candidates, 'missing ios-volumes-align-* directory (pass --volumes)')
    return candidates[0]


def assemble_slotb(body: bytes, dtb: bytes) -> bytes:
    kernel = gzip.compress(body, compresslevel=9, mtime=0) + dtb
    hdr = bytearray(pkg.cp.package.PAGE)
    hdr[:8] = b'ANDROID!'
    struct.pack_into('<4I', hdr, 8, len(kernel), 0, 0, 1584)
    struct.pack_into('<I', hdr, 40, 4)
    hdr[44:44 + len(LOADER_CMDLINE) + 1] = LOADER_CMDLINE + b'\0'
    return bytes(hdr) + kernel + bytes(-len(kernel) % pkg.cp.package.PAGE)


def add_avb_footer(src_img: Path, dst_img: Path, source_sha256: str) -> str:
    require(src_img.stat().st_size < PARTITION_BYTES - (1 << 20), 'source boot image too large for 96 MiB partition')
    shutil.copyfile(src_img, dst_img)
    cmd = [sys.executable, '-I', str(AVB), 'add_hash_footer', '--image', str(dst_img),
           '--partition_size', str(PARTITION_BYTES), '--partition_name', 'boot',
           '--hash_algorithm', 'sha256', '--salt', source_sha256[:32], '--algorithm', 'NONE',
           '--rollback_index', '0', '--rollback_index_location', '0']
    subprocess.run(cmd, check=True, capture_output=True)
    verification = subprocess.run([sys.executable, '-I', str(AVB), 'verify_image', '--image', str(dst_img)],
                                  check=True, capture_output=True, text=True)
    info = subprocess.run([sys.executable, '-I', str(AVB), 'info_image', '--image', str(dst_img)],
                          check=True, capture_output=True, text=True).stdout
    require(dst_img.stat().st_size == PARTITION_BYTES and 'Algorithm:                NONE' in info,
            'unexpected boot_b.img geometry or AVB algorithm')
    with dst_img.open('rb') as f:
        f.seek(-64, os.SEEK_END)
        require(f.read(4) == b'AVBf', 'AVBf footer missing')
    return info + verification.stdout + verification.stderr
MU = ROOT / 'out/ace6/mu'
MU_CORE = MU / 'Mu_Basecore'
BIN_ACE6 = MU / 'Binaries/ace6'
MANIFEST_PATH = BIN_ACE6 / 'manifest.json'
PLQ110_PKG = MU / 'Platforms/OnePlus/plq110Pkg'
DODGE_PKG = MU / 'Platforms/OnePlus/dodgePkg'
ACE6_CORE_PKG = ROOT / 'devices/ace6/mu'
HEADS_DIR = ROOT / 'devices/ace6/mu'
MU_FD_BASE = 0xA7100000
MU_FD_SIZE = 0x300000
MU_FD_BLOCKS = 0x300
MU_MAILBOX = MU_FD_SIZE - 4096

STOCK_QCOM_DRIVERS = (
    'EnvDxeEnhanced',
    'ShmBridgeDxeLA',
    'ScmDxeCompat',
    'TzDxeLA',
    'ChipInfo',
    'PlatformInfoDxeDriver',
    'DALSys',
    'HALIOMMU',
    'HWIODxeDriver',
    'I2C',
    'DALTLMM',
    'Qup',
    'CmdDbDxe',
    'PwrUtilsDxe',
    'RpmhDxe',
    'NpaDxe',
    'ULogDxe',
    'MailboxDxe',
    'QcomScmiDxe',
    'VcsDxe',
    'ClockDxe',
    'SPMI',
    'ICBDxe',
    'SmemDxe',
    'RscDxe',
    'IPCCDxe',
    'TsensDxe',
    'DDRInfoDxe',
    'RngDxe',
    'UCDxe',
    'UsbfnDwc3Dxe',
    'UsbDeviceDxe',
    'UsbConfigDxe',
    'UsbInitDxe',
)

PLQ110_BDS_C = """/* SPDX-License-Identifier: MIT
 * PLQ110 BDS Arch Protocol driver for Mu-Silicium + stock QCOM DXEs.
 * Installs gEfiBdsArchProtocolGuid during DXE dispatch so UsbfnDwc3Dxe DEPEX
 * is satisfied, then hands off to loader-candidate.efi once dispatch completes.
 */
#include <Uefi.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/DxeServicesLib.h>
#include <Library/DxeServicesTableLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/Bds.h>
#include <Protocol/Cpu.h>
#include <Protocol/GraphicsOutput.h>
#include <Protocol/LoadedImage.h>
#include <Protocol/UsbFunctionIo.h>
#define HAKIOS_ACE6_HIGH_RAM 1
#define HAKIOS_ACE6_EXPANDED_RAM 1
#define HAKIOS_ACE6_RAM_ROOT 1
#define ACE6_UEFI_TYPES 1
#include "early-loader-contract.h"
#include "OsTarget.h"

STATIC CONST volatile UINT64 OsSelector[3] = {
  0x314c534f36514c50ULL,
  ACE6_LAUNCH_MAGIC,
  PLQ110_OS_REQUEST
};
STATIC UINT64 MapBuffer[8192];
STATIC volatile UINT64 LastStage, LastStatus;
STATIC EFI_HANDLE mImageHandle;
STATIC EFI_SYSTEM_TABLE *mSystemTable;

STATIC __attribute__((noreturn, noinline)) VOID OsNormalReset (UINT64 Stage, EFI_STATUS Status)
{
  LastStage = Stage;
  LastStatus = Status;
  DEBUG ((EFI_D_ERROR, "PLQ110Bds: OsNormalReset stage=%llu status=%r\\n", Stage, Status));
  register UINT64 Fid __asm__ ("x0") = 0x84000009;
  __asm__ volatile ("dsb sy\\n smc #0" : "+r"(Fid) : : "x1", "x2", "x3", "memory");
  for (;;) {
    __asm__ volatile ("wfe");
  }
}

STATIC BOOLEAN OsMatch (VOID)
{
  EFI_GRAPHICS_OUTPUT_PROTOCOL *G = NULL;
  UINT64 Midr, Mpidr, El;
  __asm__ volatile ("mrs %0, midr_el1" : "=r"(Midr));
  __asm__ volatile ("mrs %0, mpidr_el1" : "=r"(Mpidr));
  __asm__ volatile ("mrs %0, CurrentEL" : "=r"(El));
  if ((Midr & 0xff00fff0ULL) != 0x51000010 || (Mpidr & 0xff00ffffffULL) || El != 4 ||
      EFI_ERROR (gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&G))) {
    return FALSE;
  }
  return G && G->Mode && G->Mode->Info && G->Mode->FrameBufferBase == 0xfc800000ULL &&
         G->Mode->FrameBufferSize >= 5088ULL * 2800 && G->Mode->Info->HorizontalResolution == 1272 &&
         G->Mode->Info->VerticalResolution == 2800 && G->Mode->Info->PixelsPerScanLine == 1272;
}

STATIC EFI_STATUS OsGetCarrier (VOID **Out)
{
  CONST volatile UINT64 *Box = (CONST volatile UINT64 *)(UINTN)0xa73ff000;
  UINT64 Base = Box[1], Len = Box[2];
  if (Box[0] != 0x314c494154364341ULL || Base < 0xa8000000 || Base >= 0xb8000000 ||
      (Base & 15) || Len != PLQ110_ROOT_XNUP_BYTES || Len > 0xb8000000 - Base ||
      Len > ACE6_PAYLOAD_RESERVATION - 0x100000) {
    return EFI_INVALID_PARAMETER;
  }
  UINTN N = sizeof (MapBuffer), K = 0, S = 0;
  UINT32 V = 0;
  EFI_STATUS St = gBS->GetMemoryMap (&N, (VOID *)MapBuffer, &K, &S, &V);
  if (EFI_ERROR (St) || N > sizeof (MapBuffer) || S < sizeof (EFI_MEMORY_DESCRIPTOR) ||
      N % S || V != EFI_MEMORY_DESCRIPTOR_VERSION) {
    return EFI_DEVICE_ERROR;
  }
  for (UINTN At = 0; At < N; At += S) {
    CONST EFI_MEMORY_DESCRIPTOR *D = (CONST VOID *)((CONST UINT8 *)MapBuffer + At);
    if (D->Type == EfiReservedMemoryType && D->PhysicalStart <= Base &&
        D->NumberOfPages <= (MAX_UINT64 - D->PhysicalStart) / 4096 &&
        Base + Len <= D->PhysicalStart + D->NumberOfPages * 4096) {
      *Out = (VOID *)(UINTN)Base;
      return EFI_SUCCESS;
    }
  }
  return EFI_NOT_FOUND;
}

STATIC EFI_STATUS OsHighWindow (VOID)
{
  EFI_GCD_MEMORY_SPACE_DESCRIPTOR D;
  EFI_PHYSICAL_ADDRESS A = ACE6_KERNEL_BASE;
  UINT64 N = ACE6_KERNEL_END - ACE6_KERNEL_BASE;
  EFI_STATUS St = gDS->GetMemorySpaceDescriptor (A, &D);
  if (EFI_ERROR (St) || D.BaseAddress > A || D.Length < N || A - D.BaseAddress > D.Length - N) {
    return EFI_UNSUPPORTED;
  }
  if (D.GcdMemoryType == EfiGcdMemoryTypeNonExistent) {
    St = gDS->AddMemorySpace (EfiGcdMemoryTypeSystemMemory, A, N,
                              EFI_MEMORY_UC | EFI_MEMORY_WC | EFI_MEMORY_WT | EFI_MEMORY_WB);
    if (EFI_ERROR (St)) {
      return St;
    }
  } else if (D.GcdMemoryType != EfiGcdMemoryTypeSystemMemory) {
    return EFI_UNSUPPORTED;
  }
  St = gBS->AllocatePages (AllocateAddress, EfiLoaderData, EFI_SIZE_TO_PAGES (N), &A);
  if (EFI_ERROR (St)) {
    return St;
  }
  return A == ACE6_KERNEL_BASE ? EFI_SUCCESS : EFI_DEVICE_ERROR;
}

STATIC EFI_STATUS OsMapUfs (VOID)
{
  EFI_GCD_MEMORY_SPACE_DESCRIPTOR D;
  EFI_STATUS S = gDS->GetMemorySpaceDescriptor (0x01d84000ULL, &D);
  if (!EFI_ERROR (S) && D.GcdMemoryType == EfiGcdMemoryTypeMemoryMappedIo) {
    return EFI_SUCCESS;
  }
  if (EFI_ERROR (S) || D.GcdMemoryType != EfiGcdMemoryTypeNonExistent ||
      D.BaseAddress > 0x01d84000ULL || D.Length < 0x3000ULL ||
      0x01d84000ULL - D.BaseAddress > D.Length - 0x3000ULL) {
    return EFI_UNSUPPORTED;
  }
  S = gDS->AddMemorySpace (EfiGcdMemoryTypeMemoryMappedIo, 0x01d84000ULL, 0x3000ULL,
                           EFI_MEMORY_UC | EFI_MEMORY_XP);
  if (EFI_ERROR (S)) {
    return S;
  }
  return gDS->SetMemorySpaceAttributes (0x01d84000ULL, 0x3000ULL, EFI_MEMORY_UC | EFI_MEMORY_XP);
}

#ifdef PLQ110_NO_CHILD_EXC_HOOK
STATIC EFI_STATUS EFIAPI Plq110DenyRegisterInterruptHandler (
  IN EFI_CPU_ARCH_PROTOCOL      *This,
  IN EFI_EXCEPTION_TYPE         InterruptType,
  IN EFI_CPU_INTERRUPT_HANDLER  InterruptHandler
  )
{
  (VOID)This;
  (VOID)InterruptType;
  (VOID)InterruptHandler;
  return EFI_UNSUPPORTED;
}
#endif

typedef EFI_STATUS (EFIAPI *PLQ110_USB_HANDLE_EVENT)(UINT32 *Event, UINT64 *Size, VOID *Data);
typedef EFI_STATUS (EFIAPI *PLQ110_USB_START_EX)(VOID *Set);
typedef struct {
  UINT64                   Revision;
  VOID                     *Start;
  VOID                     *Send;
  PLQ110_USB_HANDLE_EVENT  HandleEvent;
  VOID                     *AllocateTransferBuffer;
  VOID                     *FreeTransferBuffer;
  VOID                     *Stop;
  VOID                     *AbortXfer;
  VOID                     *SetEndpointStallState;
  PLQ110_USB_START_EX      StartEx;
} PLQ110_USB_DEVICE_PROTOCOL;

STATIC PLQ110_USB_START_EX             mOrigStartEx;

STATIC BOOLEAN Plq110BankIsS1Bypass (
  UINT32  Bank,
  UINT32  Banks,
  UINT32  S2Banks,
  UINT32  PgShift,
  UINT64  GlobalBytes,
  UINT64  Gr1,
  UINT64  *OutCb
  )
{
  if (Bank >= Banks || Bank < S2Banks || GlobalBytes > 0x80000ULL ||
      GlobalBytes + ((UINT64)(Bank + 1U) << PgShift) > 0x100000ULL) {
    return FALSE;
  }
  UINT32 Cbar = *(volatile UINT32 *)(UINTN)(Gr1 + 4ULL * Bank);
  UINT64 Cb = 0x15000000ULL + GlobalBytes + ((UINT64)Bank << PgShift);
  UINT32 Sctlr = *(volatile UINT32 *)(UINTN)Cb;
  if (((Cbar >> 16) & 3U) == 1U && (Sctlr & 1U) == 0U) {
    if (OutCb) {
      *OutCb = Cb;
    }
    return TRUE;
  }
  return FALSE;
}

STATIC VOID Plq110UsbSmmuFixup (VOID)
{
  UINT32 Cr0 = *(volatile UINT32 *)(UINTN)0x15000000ULL;
  UINT32 Id0 = *(volatile UINT32 *)(UINTN)0x15000020ULL;
  UINT32 Id1 = *(volatile UINT32 *)(UINTN)0x15000024ULL;
  UINT32 Gfsr = *(volatile UINT32 *)(UINTN)0x15000048ULL;
  if (Id0 == 0xFFFFFFFFU || Id1 == 0xFFFFFFFFU || Cr0 == 0xFFFFFFFFU || (Cr0 & 1U) != 0) {
    return;
  }
  UINT32 Count = Id0 & 0xFFU;
  BOOLEAN Ext = ((Id0 & (1U << 8)) != 0) && ((Cr0 & (1U << 3)) != 0);
  UINT32 PgShift = (Id1 & (1U << 31)) ? 16U : 12U;
  UINT32 Banks = Id1 & 0xFFU;
  UINT32 S2Banks = (Id1 >> 16) & 0xFFU;
  UINT64 GlobalBytes = 1ULL << (PgShift + ((Id1 >> 28) & 7U) + 1U);
  UINT64 Gr1 = 0x15000000ULL + (1ULL << PgShift);

  UINT32 KeepIdx = MAX_UINT32;
  UINT32 LastAny = MAX_UINT32;
  UINT32 PrefBank = MAX_UINT32;
  for (UINT32 I = 0; I < Count; I++) {
    UINT32 S = *(volatile UINT32 *)(UINTN)(0x15000800ULL + 4ULL * I);
    UINT32 C = Ext ? *(volatile UINT32 *)(UINTN)(0x15000C00ULL + 4ULL * I) : 0;
    if (Ext ? ((C & (1U << 10)) == 0) : ((S & 0x80000000U) == 0)) {
      continue;
    }
    UINT32 Mask = (S >> 16) & (Ext ? 0xFFFFU : 0x7FFFU);
    if ((0x40U & ~Mask) != ((S & 0xFFFFU) & ~Mask)) {
      continue;
    }
    if (!Ext) {
      C = *(volatile UINT32 *)(UINTN)(0x15000C00ULL + 4ULL * I);
    }
    DEBUG ((EFI_D_ERROR, "PLQ110Bds: SMMU40 idx=%u smr=%08x s2cr=%08x\\n", I, S, C));
    LastAny = I;
    if (Mask == 0 && (S & 0xFFFFU) == 0x40U) {
      KeepIdx = I;
    }
    if (((C >> 16) & 3U) == 0U) {
      PrefBank = C & 0xFFU;
    }
  }
  if (KeepIdx == MAX_UINT32) {
    KeepIdx = LastAny;
  }

  UINT32 BypassBank = MAX_UINT32;
  UINT64 BypassCb = 0;
  if (PrefBank != MAX_UINT32 &&
      Plq110BankIsS1Bypass (PrefBank, Banks, S2Banks, PgShift, GlobalBytes, Gr1, &BypassCb)) {
    BypassBank = PrefBank;
  } else {
    for (UINT32 B = S2Banks; B < Banks; B++) {
      if (Plq110BankIsS1Bypass (B, Banks, S2Banks, PgShift, GlobalBytes, Gr1, &BypassCb)) {
        BypassBank = B;
        break;
      }
    }
  }

  if (KeepIdx != MAX_UINT32) {
    for (UINT32 I = 0; I < Count; I++) {
      if (I == KeepIdx) {
        continue;
      }
      UINT32 S = *(volatile UINT32 *)(UINTN)(0x15000800ULL + 4ULL * I);
      UINT32 C = Ext ? *(volatile UINT32 *)(UINTN)(0x15000C00ULL + 4ULL * I) : 0;
      if (Ext ? ((C & (1U << 10)) == 0) : ((S & 0x80000000U) == 0)) {
        continue;
      }
      UINT32 Mask = (S >> 16) & (Ext ? 0xFFFFU : 0x7FFFU);
      if (Mask == 0 && (S & 0xFFFFU) == 0x40U) {
        *(volatile UINT32 *)(UINTN)(0x15000800ULL + 4ULL * I) = 0;
        *(volatile UINT32 *)(UINTN)(0x15000C00ULL + 4ULL * I) = 0;
      }
    }
    if (BypassBank != MAX_UINT32) {
      *(volatile UINT32 *)(UINTN)(0x15000C00ULL + 4ULL * KeepIdx) =
        (Ext ? (1U << 10) : 0U) | (BypassBank & 0xFFU);
      UINT32 Fsr = *(volatile UINT32 *)(UINTN)(BypassCb + 0x58ULL);
      if (Fsr != 0) {
        *(volatile UINT32 *)(UINTN)(BypassCb + 0x58ULL) = Fsr;
      }
    }
  }
  if (Gfsr != 0) {
    *(volatile UINT32 *)(UINTN)0x15000048ULL = Gfsr;
  }
  __asm__ volatile ("dsb sy\\n isb" ::: "memory");
  if (KeepIdx != MAX_UINT32) {
    UINT32 SmrAfter = *(volatile UINT32 *)(UINTN)(0x15000800ULL + 4ULL * KeepIdx);
    UINT32 S2crAfter = *(volatile UINT32 *)(UINTN)(0x15000C00ULL + 4ULL * KeepIdx);
    DEBUG ((EFI_D_ERROR, "PLQ110Bds: SMMU40 fixed keep=%u bank=%u smr=%08x s2cr=%08x\\n",
            KeepIdx, BypassBank, SmrAfter, S2crAfter));
  }
}

STATIC VOID Plq110CleanRscDrv2 (BOOLEAN ClearLatchedTrigger)
{
  UINT64 Base = 0x16520000ULL;
  UINT64 Tbase = Base + 0xD00ULL;
  UINT32 RscId = *(volatile UINT32 *)(UINTN)Base;
  UINT32 Major = (RscId >> 16) & 0xFFU;
  if (Major != 3U && Major != 4U) {
    return;
  }
  for (UINT32 Slot = 0; Slot < 3U; Slot++) {
    UINT64 A = Tbase + 0x2A0ULL * Slot;
    UINT32 St = *(volatile UINT32 *)(UINTN)(A + 0x28ULL);
    UINT32 Ctl = *(volatile UINT32 *)(UINTN)(A + 0x24ULL);
    if (St != 0xFFFFFFFFU && St != 0U && Ctl != 0xFFFFFFFFU &&
        (ClearLatchedTrigger || (Ctl & 0x1000000U) == 0U)) {
      *(volatile UINT32 *)(UINTN)(A + 0x24ULL) = Ctl & ~0x1000000U;
      __asm__ volatile ("dsb sy" ::: "memory");
      *(volatile UINT32 *)(UINTN)(A + 0x24ULL) = 0U;
      *(volatile UINT32 *)(UINTN)(A + 0x2CULL) = 0U;
      *(volatile UINT32 *)(UINTN)(A + 0x20ULL) = 0U;
      *(volatile UINT32 *)(UINTN)(Tbase + 0x8ULL) = (1U << Slot);
    }
  }
  __asm__ volatile ("dsb sy\\n isb" ::: "memory");
}

STATIC UINT32 Plq110CmdDbLookup (UINT32 Lo, UINT32 Hi)
{
  UINT64 Base = 0x81C60000ULL;
  if (*(volatile UINT32 *)(UINTN)(Base + 4ULL) != 0x0C0330DBU) {
    return 0;
  }
  for (UINT32 S = 0; S < 8U; S++) {
    UINT32 H = *(volatile UINT32 *)(UINTN)(Base + 8ULL + 16ULL * S);
    UINT32 C = *(volatile UINT32 *)(UINTN)(Base + 12ULL + 16ULL * S);
    UINT32 Id = H & 0xFFFFU;
    UINT32 Off = H >> 16;
    UINT32 Cnt = C >> 16;
    if (Id == 0U) {
      break;
    }
    if (H == 0xFFFFFFFFU || C == 0xFFFFFFFFU || Off > 0x20000U - 144U ||
        Cnt > (0x20000U - 144U - Off) / 24U) {
      return 0;
    }
    for (UINT32 I = 0; I < Cnt; I++) {
      UINT64 E = Base + 144ULL + Off + 24ULL * I;
      if (*(volatile UINT32 *)(UINTN)E == Lo &&
          *(volatile UINT32 *)(UINTN)(E + 4ULL) == Hi) {
        return *(volatile UINT32 *)(UINTN)(E + 16ULL);
      }
    }
  }
  return 0;
}

STATIC BOOLEAN Plq110VoteRpmhLdo (UINT32 ResAddr, UINT32 Mv)
{
  if (ResAddr == 0U) {
    return FALSE;
  }
  Plq110CleanRscDrv2 (FALSE);
  UINT64 Base = 0x16520000ULL;
  UINT64 Tbase = Base + 0xD00ULL;
  UINT32 RscId = *(volatile UINT32 *)(UINTN)Base;
  UINT32 Major = (RscId >> 16) & 0xFFU;
  if (Major != 3U && Major != 4U) {
    return FALSE;
  }
  UINT64 A = 0;
  UINT32 Slot = 0;
  for (Slot = 0; Slot < 3U; Slot++) {
    UINT64 Cand = Tbase + 0x2A0ULL * Slot;
    UINT32 St = *(volatile UINT32 *)(UINTN)(Cand + 0x28ULL);
    UINT32 Ctl = *(volatile UINT32 *)(UINTN)(Cand + 0x24ULL);
    if (St != 0xFFFFFFFFU && St != 0U && Ctl != 0xFFFFFFFFU && (Ctl & 0x1010000U) == 0U &&
        *(volatile UINT32 *)(UINTN)(Cand + 0x2CULL) == 0U &&
        *(volatile UINT32 *)(UINTN)(Cand + 0x20ULL) == 0U &&
        (*(volatile UINT32 *)(UINTN)(Tbase + 4ULL) & (1U << Slot)) == 0U) {
      A = Cand;
      break;
    }
  }
  if (A == 0) {
    return FALSE;
  }
  UINT32 Mask = 1U << Slot;
  UINT32 Irq = *(volatile UINT32 *)(UINTN)Tbase;
  *(volatile UINT32 *)(UINTN)(A + 0x24ULL) = 0U;
  *(volatile UINT32 *)(UINTN)(A + 0x34ULL) = 0x10108U;
  *(volatile UINT32 *)(UINTN)(A + 0x38ULL) = ResAddr;
  *(volatile UINT32 *)(UINTN)(A + 0x3CULL) = Mv;
  *(volatile UINT32 *)(UINTN)(A + 0x4CULL) = 0x10108U;
  *(volatile UINT32 *)(UINTN)(A + 0x50ULL) = ResAddr + 4U;
  *(volatile UINT32 *)(UINTN)(A + 0x54ULL) = 1U;
  *(volatile UINT32 *)(UINTN)(A + 0x20ULL) = 3U;
  *(volatile UINT32 *)(UINTN)(A + 0x2CULL) = 3U;
  *(volatile UINT32 *)(UINTN)Tbase = Irq | Mask;
  *(volatile UINT32 *)(UINTN)(A + 0x24ULL) = 0x10000U;
  __asm__ volatile ("dsb sy" ::: "memory");
  *(volatile UINT32 *)(UINTN)(A + 0x24ULL) = 0x1010000U;
  BOOLEAN Done = FALSE;
  for (UINT32 I = 0; I < 20000U; I++) {
    UINT32 V = *(volatile UINT32 *)(UINTN)(Tbase + 4ULL);
    if (V != 0xFFFFFFFFU && (V & Mask) != 0U) {
      Done = TRUE;
      break;
    }
    gBS->Stall (1);
  }
  *(volatile UINT32 *)(UINTN)(A + 0x24ULL) = 0x10000U;
  __asm__ volatile ("dsb sy" ::: "memory");
  *(volatile UINT32 *)(UINTN)(A + 0x24ULL) = 0U;
  *(volatile UINT32 *)(UINTN)(A + 0x2CULL) = 0U;
  *(volatile UINT32 *)(UINTN)(A + 0x20ULL) = 0U;
  *(volatile UINT32 *)(UINTN)(Tbase + 8ULL) = Mask;
  *(volatile UINT32 *)(UINTN)Tbase = Irq;
  __asm__ volatile ("dsb sy\\n isb" ::: "memory");
  return Done;
}

STATIC VOID Plq110VoteUsbLdos (VOID)
{
  STATIC CONST struct {
    UINT32  Lo;
    UINT32  Hi;
    UINT32  Mv;
  } Ldos[] = {
    {0x646F646CU, 0x00000032U,  880U}, /* ldod2 */
    {0x676F646CU, 0x00000033U, 1200U}, /* ldog3 */
    {0x666F646CU, 0x00000031U,  880U}, /* ldof1 */
    {0x626F646CU, 0x00003531U, 1800U}, /* ldob15 */
    {0x626F646CU, 0x00000035U, 3100U}, /* ldob5 */
  };
  UINT32 Voted = 0;
  for (UINT32 I = 0; I < ARRAY_SIZE (Ldos); I++) {
    UINT32 Addr = Plq110CmdDbLookup (Ldos[I].Lo, Ldos[I].Hi);
    if (Plq110VoteRpmhLdo (Addr, Ldos[I].Mv)) {
      Voted++;
    }
  }
  DEBUG ((EFI_D_ERROR, "PLQ110Bds: UsbLdos voted=%u/5\\n", Voted));
}

STATIC EFI_STATUS EFIAPI Plq110WrappedStartEx (VOID *Set)
{
  EFI_STATUS St;
#ifdef PLQ110_TRACE_USB
  DEBUG ((EFI_D_ERROR, "PLQ110Bds: StartEx ENTER\\n"));
#endif
  St = mOrigStartEx (Set);
  if (!EFI_ERROR (St)) {
    Plq110UsbSmmuFixup ();
    Plq110CleanRscDrv2 (TRUE);
  }
#ifdef PLQ110_TRACE_USB
  DEBUG ((EFI_D_ERROR, "PLQ110Bds: StartEx EXIT st=%r\\n", St));
#endif
  return St;
}

#ifdef PLQ110_TRACE_USB
STATIC PLQ110_USB_HANDLE_EVENT         mOrigHandleEvent;
STATIC EFI_USBFN_IO_EVENTHANDLER       mOrigUsbfnEventHandler;
STATIC EFI_SET_MEMORY_SPACE_ATTRIBUTES mOrigSetMemAttr;
STATIC EFI_GET_VARIABLE                mOrigGetVariable;
STATIC EFI_STALL                       mOrigStall;
typedef VOID (EFIAPI *PLQ110_USBFN_QUEUE_SETUP)(VOID *Sm, UINT32 State);
STATIC PLQ110_USBFN_QUEUE_SETUP        mOrigQueueSetup;
STATIC UINT32                          mHandleEventCalls;
STATIC UINT32                          mHandleEventLogs;
STATIC UINT32                          mUsbfnEventCalls;
STATIC UINT32                          mSetMemAttrCalls;
STATIC UINT32                          mGetVarCalls;
STATIC UINT32                          mStallCalls;
STATIC BOOLEAN                         mInUsbfnEvent;

STATIC EFI_STATUS EFIAPI Plq110TracedStall (IN UINTN Microseconds)
{
  if (mInUsbfnEvent) {
    UINT32 Id = ++mStallCalls;
    if (Id <= 5 || Id == 50 || Id == 500 || Id == 5000) {
      DEBUG ((EFI_D_ERROR, "PLQ110Bds: Stall #%u us=%llu lr=%p\\n",
              Id, (UINT64)Microseconds, __builtin_return_address (0)));
    }
  }
  return mOrigStall (Microseconds);
}

STATIC UINT32                          mQueueSetupCalls;

STATIC VOID EFIAPI Plq110TracedQueueSetup (VOID *Sm, UINT32 State)
{
  UINT32 Id = ++mQueueSetupCalls;
  UINT64 Daif = 0;
  __asm__ volatile ("mrs %0, daif" : "=r"(Daif));
  DEBUG ((EFI_D_ERROR, "PLQ110Bds: QueueSetup ENTER #%u state=%u daif=0x%llx\\n", Id, State, Daif));
  if (Id > 1 || !Sm || !mOrigUsbfnEventHandler) {
    mOrigQueueSetup (Sm, State);
    return;
  }
  UINTN Base = (UINTN)mOrigUsbfnEventHandler - 0x2ec4ULL;
  UINT8 *Usbfn = *(UINT8 **)((UINT8 *)Sm + 0x248);
  if (!Usbfn) {
    DEBUG ((EFI_D_ERROR, "PLQ110Bds: QS0 usbfn=NULL\\n"));
    mOrigQueueSetup (Sm, State);
    return;
  }
  UINT64 *L7 = (UINT64 *)(Usbfn + 0x7b8);
  UINT64 *L9 = (UINT64 *)(Usbfn + 0x9b8);
  DEBUG ((EFI_D_ERROR, "PLQ110Bds: QS0 usbfn=%p L7=(%llx,%llx) L9=(%llx,%llx) sb=%llx\\n",
          Usbfn, L7[0], L7[1], L9[0], L9[1], *(UINT64 *)(Usbfn + 0xdd0)));

  VOID *Urb = NULL;
  ((VOID (EFIAPI *)(VOID *, VOID **))(Base + 0x5444ULL)) (Usbfn, &Urb);
  UINT64 *SgList = Urb ? *(UINT64 **)((UINT8 *)Urb + 0x450) : NULL;
  DEBUG ((EFI_D_ERROR, "PLQ110Bds: QS1 urb=%p sg=%p\\n", Urb, SgList));
  if (!Urb || !SgList) {
    return;
  }
  *(UINT32 *)((UINT8 *)Urb + 0x448) = 8;
  SgList[0] = 1;
  SgList[2] = *(UINT64 *)(Usbfn + 0xdd0);
  SgList[3] = 8;

  DEBUG ((EFI_D_ERROR, "PLQ110Bds: QS2 DwcUrbInit...\\n"));
  UINT32 R2 = ((UINT32 (EFIAPI *)(VOID *, VOID *, UINT32, UINT32, UINT32, UINT32, UINT32, UINT32))(Base + 0x942cULL)) (
                Usbfn + 0x1f0, (UINT8 *)Urb + 0x10, 0, 0, 2, 0, 8, 0);
  DEBUG ((EFI_D_ERROR, "PLQ110Bds: QS2 R2=0x%x\\n", R2));
  if ((INT32)R2 < 0) {
    return;
  }

  DEBUG ((EFI_D_ERROR, "PLQ110Bds: QS3 DwcUrbPrepare...\\n"));
  UINT32 R3 = ((UINT32 (EFIAPI *)(VOID *, VOID *, VOID *))(Base + 0x9588ULL)) (
                Usbfn + 0x1f0, (UINT8 *)Urb + 0x10, SgList);
  DEBUG ((EFI_D_ERROR, "PLQ110Bds: QS3 R3=0x%x\\n", R3));
  if ((INT32)R3 < 0) {
    return;
  }

  {
    UINT32 Dsts = *(volatile UINT32 *)(UINTN)0x0A60C70CULL;
    UINT32 Depcmd = *(volatile UINT32 *)(UINTN)0x0A60C80CULL;
    UINT32 Phy2 = *(volatile UINT32 *)(UINTN)0x0A60C200ULL;
    UINT32 *Trb = *(UINT32 **)(Usbfn + 0x638);
    DEBUG ((EFI_D_ERROR, "PLQ110Bds: DWC dsts=%08x depcmd=%08x phy2=%08x trb=%p\\n",
            Dsts, Depcmd, Phy2, Trb));
    if (Trb) {
      DEBUG ((EFI_D_ERROR, "PLQ110Bds: TRB0=%08x %08x %08x %08x\\n",
              Trb[0], Trb[1], Trb[2], Trb[3]));
    }
    Plq110UsbSmmuFixup ();
  }

  DEBUG ((EFI_D_ERROR, "PLQ110Bds: QS4 DwcStartTransfer...\\n"));
  UINT32 R4 = ((UINT32 (EFIAPI *)(VOID *, VOID *))(Base + 0x9cacULL)) (
                Usbfn + 0x1f0, (UINT8 *)Urb + 0x10);
  DEBUG ((EFI_D_ERROR, "PLQ110Bds: QS4 R4=0x%x\\n", R4));
  if ((INT32)R4 < 0) {
    return;
  }

  UINT32 DwcBase = *(UINT32 *)(Usbfn + 0x1e0);
  DEBUG ((EFI_D_ERROR, "PLQ110Bds: QS5 DwcPollReg base=0x%x...\\n", DwcBase));
  UINT32 R5 = ((UINT32 (EFIAPI *)(UINT32, UINT32, UINT32, UINT32))(Base + 0xa928ULL)) (
                DwcBase + 0xc80cU, 0x400U, 0U, 500000U);
  DEBUG ((EFI_D_ERROR, "PLQ110Bds: QS5 R5=0x%x\\n", R5));

  DEBUG ((EFI_D_ERROR, "PLQ110Bds: QS6 InsertTailList...\\n"));
  ((VOID (EFIAPI *)(VOID *, VOID *))(Base + 0xc748ULL)) (Usbfn + 0x7b8, Urb);
  UINT32 Dctl = *(volatile UINT32 *)(UINTN)0x0A60C704ULL;
  UINT32 Dalepena = *(volatile UINT32 *)(UINTN)0x0A60C720ULL;
  DEBUG ((EFI_D_ERROR, "PLQ110Bds: QueueSetup EXIT dctl=0x%08x dalepena=0x%08x\\n", Dctl, Dalepena));
}

STATIC EFI_STATUS EFIAPI Plq110TracedSetMemAttr (
  IN EFI_PHYSICAL_ADDRESS  BaseAddress,
  IN UINT64                Length,
  IN UINT64                Attributes
  )
{
  UINT32 Id = 0;
  EFI_STATUS St;
  if (mInUsbfnEvent && mSetMemAttrCalls < 8) {
    Id = ++mSetMemAttrCalls;
    DEBUG ((EFI_D_ERROR, "PLQ110Bds: SetMemAttr ENTER #%u base=0x%llx len=0x%llx attr=0x%llx\\n",
            Id, (UINT64)BaseAddress, Length, Attributes));
  }
  St = mOrigSetMemAttr (BaseAddress, Length, Attributes);
  if (Id != 0) {
    DEBUG ((EFI_D_ERROR, "PLQ110Bds: SetMemAttr EXIT #%u st=%r\\n", Id, St));
  }
  return St;
}

STATIC EFI_STATUS EFIAPI Plq110TracedGetVariable (
  IN     CHAR16    *VariableName,
  IN     EFI_GUID  *VendorGuid,
  OUT    UINT32    *Attributes OPTIONAL,
  IN OUT UINTN     *DataSize,
  OUT    VOID      *Data OPTIONAL
  )
{
  UINT32 Id = 0;
  EFI_STATUS St;
  if (mInUsbfnEvent && mGetVarCalls < 8) {
    Id = ++mGetVarCalls;
    DEBUG ((EFI_D_ERROR, "PLQ110Bds: GetVar ENTER #%u name=%s\\n",
            Id, VariableName ? VariableName : L"(null)"));
  }
  St = mOrigGetVariable (VariableName, VendorGuid, Attributes, DataSize, Data);
  if (Id != 0) {
    DEBUG ((EFI_D_ERROR, "PLQ110Bds: GetVar EXIT #%u st=%r\\n", Id, St));
  }
  return St;
}

STATIC EFI_STATUS EFIAPI Plq110TracedUsbfnEventHandler (
  EFI_USBFN_IO_PROTOCOL *This, EFI_USBFN_MESSAGE *Message, UINTN *PayloadSize,
  EFI_USBFN_MESSAGE_PAYLOAD *Payload)
{
  UINT32 Id = ++mUsbfnEventCalls;
  EFI_STATUS St;
  if (Id <= 5) {
    DEBUG ((EFI_D_ERROR, "PLQ110Bds: UsbfnEvent ENTER #%u fn=%p base=%p\\n",
            Id, (VOID *)(UINTN)mOrigUsbfnEventHandler,
            (VOID *)((UINTN)mOrigUsbfnEventHandler - 0x2ec4ULL)));
  }
  mInUsbfnEvent = TRUE;
  St = mOrigUsbfnEventHandler (This, Message, PayloadSize, Payload);
  mInUsbfnEvent = FALSE;
  if (Id <= 5) {
    DEBUG ((EFI_D_ERROR, "PLQ110Bds: UsbfnEvent EXIT #%u st=%r msg=%u\\n",
            Id, St, Message ? *Message : 0));
  }
  return St;
}

STATIC EFI_STATUS EFIAPI Plq110TracedHandleEvent (UINT32 *Event, UINT64 *Size, VOID *Data)
{
  UINT32 Id = ++mHandleEventCalls;
  EFI_STATUS St;
  if (Id <= 5) {
    DEBUG ((EFI_D_ERROR, "PLQ110Bds: HandleEvent ENTER #%u\\n", Id));
  }
  if (Id == 1) {
    if (!mOrigUsbfnEventHandler) {
      EFI_USBFN_IO_PROTOCOL *Usbfn = NULL;
      EFI_STATUS USt = gBS->LocateProtocol (&gEfiUsbFunctionIoProtocolGuid, NULL, (VOID **)&Usbfn);
      DEBUG ((EFI_D_ERROR, "PLQ110Bds: Usbfn(lazy) st=%r dev=%p\\n", USt, Usbfn));
      if (!EFI_ERROR (USt) && Usbfn && Usbfn->EventHandler) {
        mOrigUsbfnEventHandler = Usbfn->EventHandler;
        Usbfn->EventHandler = Plq110TracedUsbfnEventHandler;
      }
    }
    if (!mOrigQueueSetup && mOrigUsbfnEventHandler) {
      UINTN Base = (UINTN)mOrigUsbfnEventHandler - 0x2ec4ULL;
      PLQ110_USBFN_QUEUE_SETUP *Slot = (PLQ110_USBFN_QUEUE_SETUP *)(Base + 0x161b0ULL);
      DEBUG ((EFI_D_ERROR, "PLQ110Bds: QueueSetup slot=%p val=%p\\n", Slot, *Slot));
      if (*Slot) {
        mOrigQueueSetup = *Slot;
        *Slot = Plq110TracedQueueSetup;
      }
    }
    if (!mOrigStall && gBS && gBS->Stall) {
      mOrigStall = gBS->Stall;
      gBS->Stall = Plq110TracedStall;
    }
  }
  St = mOrigHandleEvent (Event, Size, Data);
  if (Id <= 5 || (mHandleEventLogs < 12 && (EFI_ERROR (St) || (Event && *Event != 0)))) {
    mHandleEventLogs++;
    DEBUG ((
      EFI_D_ERROR,
      "PLQ110Bds: HandleEvent EXIT #%u st=%r msg=%u sz=%llu\\n",
      Id,
      St,
      Event ? *Event : 0,
      Size ? *Size : 0
      ));
  }
  return St;
}
#endif

STATIC VOID EFIAPI Plq110BdsEntry (IN EFI_BDS_ARCH_PROTOCOL *This)
{
  STATIC EFI_GUID Guid = {0x6761479b, 0x9b11, 0x4a3c, {0xbc, 0x80, 0xaf, 0xc5, 0x5f, 0xc2, 0xe6, 0x32}};
  EFI_LOADED_IMAGE_PROTOCOL *L = NULL;
  EFI_HANDLE Child = NULL;
  VOID *Pe = NULL, *Carrier = NULL;
  UINTN PeBytes = 0;
  EFI_PHYSICAL_ADDRESS A = ACE6_PAYLOAD_BASE;
  EFI_STATUS St;

  (VOID)This;
  DEBUG ((EFI_D_ERROR, "PLQ110Bds: Entry\\n"));
  if (!mImageHandle || !gBS || !gDS || !OsMatch ()) {
    OsNormalReset (12, EFI_UNSUPPORTED);
  }
  if (OsSelector[1] != ACE6_LAUNCH_MAGIC || OsSelector[2] != PLQ110_OS_REQUEST) {
    OsNormalReset (1, EFI_UNSUPPORTED);
  }
  St = GetSectionFromAnyFv (&Guid, EFI_SECTION_RAW, 0, &Pe, &PeBytes);
  if (EFI_ERROR (St) || !Pe || PeBytes != PLQ110_OS_CHILD_BYTES ||
      !plq110_sha256_matches (Pe, PeBytes, OsChildSha)) {
    OsNormalReset (2, EFI_COMPROMISED_DATA);
  }
  St = OsGetCarrier (&Carrier);
  if (EFI_ERROR (St) || !Carrier ||
      !plq110_sha256_matches (Carrier, PLQ110_ROOT_XNUP_BYTES, OsCarrierSha)) {
    OsNormalReset (3, EFI_COMPROMISED_DATA);
  }
  St = gBS->AllocatePages (AllocateAddress, EfiLoaderData,
                           EFI_SIZE_TO_PAGES (ACE6_PAYLOAD_RESERVATION), &A);
  if (EFI_ERROR (St) || A != ACE6_PAYLOAD_BASE) {
    OsNormalReset (4, St);
  }
  CopyMem ((VOID *)(UINTN)A, Carrier, PLQ110_ROOT_XNUP_BYTES);
  if (!plq110_sha256_matches ((VOID *)(UINTN)A, PLQ110_ROOT_XNUP_BYTES, OsCarrierSha)) {
    OsNormalReset (5, EFI_CRC_ERROR);
  }
  St = gBS->LoadImage (FALSE, mImageHandle, NULL, Pe, PeBytes, &Child);
  if (EFI_ERROR (St) || !Child) {
    OsNormalReset (6, St);
  }
  St = gBS->HandleProtocol (Child, &gEfiLoadedImageProtocolGuid, (VOID **)&L);
  if (EFI_ERROR (St) || !L) {
    OsNormalReset (7, St);
  }
  St = gBS->FreePool (Pe);
  if (EFI_ERROR (St)) {
    OsNormalReset (9, St);
  }
  St = OsHighWindow ();
  if (EFI_ERROR (St)) {
    OsNormalReset (10, St);
  }
  St = OsMapUfs ();
  if (EFI_ERROR (St)) {
    OsNormalReset (13, St);
  }
  /* Nothing below StartImage may use Boot Services or claim an OS milestone. */
#ifdef PLQ110_NO_CHILD_EXC_HOOK
  {
    EFI_CPU_ARCH_PROTOCOL *Cpu = NULL;
    if (!EFI_ERROR (gBS->LocateProtocol (&gEfiCpuArchProtocolGuid, NULL, (VOID **)&Cpu)) && Cpu) {
      Cpu->RegisterInterruptHandler = Plq110DenyRegisterInterruptHandler;
      DEBUG ((EFI_D_ERROR, "PLQ110Bds: blocked child exception hook\\n"));
    }
  }
#endif
  {
    STATIC EFI_GUID UsbGuid = {0xd9d9ce48, 0x44b8, 0x4f49, {0x8e, 0x3e, 0x2a, 0x3b, 0x92, 0x7d, 0xc6, 0xc1}};
    PLQ110_USB_DEVICE_PROTOCOL *Dev = NULL;
    EFI_STATUS USt = gBS->LocateProtocol (&UsbGuid, NULL, (VOID **)&Dev);
    DEBUG ((EFI_D_ERROR, "PLQ110Bds: UsbDevice locate st=%r dev=%p\\n", USt, Dev));
    if (!EFI_ERROR (USt) && Dev) {
      if (Dev->StartEx) {
        mOrigStartEx = Dev->StartEx;
        Dev->StartEx = Plq110WrappedStartEx;
      }
#ifdef PLQ110_TRACE_USB
      mOrigHandleEvent = Dev->HandleEvent;
      Dev->HandleEvent = Plq110TracedHandleEvent;
#endif
    }
  }
#ifdef PLQ110_TRACE_USB
  {
    EFI_USBFN_IO_PROTOCOL *Usbfn = NULL;
    EFI_STATUS USt = gBS->LocateProtocol (&gEfiUsbFunctionIoProtocolGuid, NULL, (VOID **)&Usbfn);
    DEBUG ((EFI_D_ERROR, "PLQ110Bds: Usbfn locate st=%r dev=%p\\n", USt, Usbfn));
    if (!EFI_ERROR (USt) && Usbfn && Usbfn->EventHandler) {
      mOrigUsbfnEventHandler = Usbfn->EventHandler;
      Usbfn->EventHandler = Plq110TracedUsbfnEventHandler;
      DEBUG ((EFI_D_ERROR, "PLQ110Bds: UsbfnDwc3 base=%p\\n",
              (VOID *)((UINTN)mOrigUsbfnEventHandler - 0x2ec4ULL)));
    }
  }
  if (gDS && gDS->SetMemorySpaceAttributes) {
    mOrigSetMemAttr = gDS->SetMemorySpaceAttributes;
    gDS->SetMemorySpaceAttributes = Plq110TracedSetMemAttr;
  }
  if (mSystemTable && mSystemTable->RuntimeServices && mSystemTable->RuntimeServices->GetVariable) {
    mOrigGetVariable = mSystemTable->RuntimeServices->GetVariable;
    mSystemTable->RuntimeServices->GetVariable = Plq110TracedGetVariable;
  }
#endif
  Plq110VoteUsbLdos ();
  DEBUG ((EFI_D_ERROR, "PLQ110Bds: StartImage\\n"));
  St = gBS->StartImage (Child, NULL, NULL);
  OsNormalReset (11, St);
}

STATIC EFI_BDS_ARCH_PROTOCOL mBds = {
  Plq110BdsEntry
};

EFI_STATUS EFIAPI Plq110BdsDriverEntry (IN EFI_HANDLE ImageHandle, IN EFI_SYSTEM_TABLE *SystemTable)
{
  EFI_HANDLE Handle = NULL;
  mImageHandle = ImageHandle;
  mSystemTable = SystemTable;
  DEBUG ((EFI_D_ERROR, "PLQ110Bds: DriverEntry\\n"));
  return gBS->InstallMultipleProtocolInterfaces (
                &Handle,
                &gEfiBdsArchProtocolGuid,
                &mBds,
                NULL
                );
}
"""

PLQ110_BDS_INF = """# SPDX-License-Identifier: MIT
[Defines]
  INF_VERSION                    = 0x00010005
  BASE_NAME                      = Plq110Bds
  FILE_GUID                      = F7864209-E461-4F5F-9D57-A917237C3CB7
  MODULE_TYPE                    = DXE_DRIVER
  VERSION_STRING                 = 1.0
  ENTRY_POINT                    = Plq110BdsDriverEntry

[Sources]
  Plq110Bds.c

[Packages]
  MdePkg/MdePkg.dec

[LibraryClasses]
  BaseLib
  BaseMemoryLib
  DebugLib
  DxeServicesLib
  DxeServicesTableLib
  UefiBootServicesTableLib
  UefiDriverEntryPoint

[Protocols]
  gEfiBdsArchProtocolGuid
  gEfiCpuArchProtocolGuid
  gEfiGraphicsOutputProtocolGuid
  gEfiLoadedImageProtocolGuid
  gEfiUsbFunctionIoProtocolGuid

[Depex]
  TRUE
"""


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding='utf-8')


def write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def verify_stock_binaries() -> dict:
    if not MANIFEST_PATH.is_file() and (ROOT / 'out/ace6/private/uefi.img').is_file():
        import extract_stock_dxes
        extract_stock_dxes.main()
    require(MANIFEST_PATH.is_file(),
            f'missing {MANIFEST_PATH}: run `python3 tools/ace6/mac/local/setup_mu.py` first')
    manifest = json.loads(read_bounded(MANIFEST_PATH, 4 << 20).decode())
    for drv in STOCK_QCOM_DRIVERS:
        require(drv in manifest['drivers'], f'missing stock driver in manifest: {drv}')
        inf_path = BIN_ACE6 / 'Drivers' / drv / f'{drv}.inf'
        require(inf_path.is_file(), f'missing stock INF: {inf_path}')
        pe_path = BIN_ACE6 / 'Drivers' / drv / f'{drv}.efi'
        require(pe_path.is_file() and hashlib.sha256(pe_path.read_bytes()).hexdigest() == manifest['drivers'][drv]['pe_sha256'],
                f'stock driver differs from extraction manifest: {drv}')
    for raw_name in ('SecParti.cfg', 'uefipil.cfg'):
        require(raw_name in manifest['raw_files'], f'missing stock raw file in manifest: {raw_name}')
        raw_path = BIN_ACE6 / 'RawFiles' / raw_name
        require(raw_path.is_file(), f'missing stock raw file: {raw_path}')
        require(hashlib.sha256(raw_path.read_bytes()).hexdigest() == manifest['raw_files'][raw_name]['sha256'],
                f'stock raw file differs from extraction manifest: {raw_name}')
    return manifest


def apriori_and_dxe_lines() -> tuple[list[str], list[str]]:
    common_entries = [
        'MdeModulePkg/Core/Dxe/DxeMain.inf',
        'MdeModulePkg/Universal/PCD/Dxe/Pcd.inf',
        'Binaries/ace6/Drivers/EnvDxeEnhanced/EnvDxeEnhanced.inf',
        'MdeModulePkg/Universal/ReportStatusCodeRouter/RuntimeDxe/ReportStatusCodeRouterRuntimeDxe.inf',
        'MdeModulePkg/Universal/StatusCodeHandler/RuntimeDxe/StatusCodeHandlerRuntimeDxe.inf',
        'MdeModulePkg/Core/RuntimeDxe/RuntimeDxe.inf',
        'ArmPkg/Drivers/CpuDxe/CpuDxe.inf',
        'ArmPkg/Drivers/ArmGicDxe/ArmGicDxe.inf',
        'EmbeddedPkg/MetronomeDxe/MetronomeDxe.inf',
        'ArmPkg/Drivers/TimerDxe/TimerDxe.inf',
        'Binaries/ace6/Drivers/SmemDxe/SmemDxe.inf',
        'Binaries/ace6/Drivers/DALSys/DALSys.inf',
        'Binaries/ace6/Drivers/HWIODxeDriver/HWIODxeDriver.inf',
        'Binaries/ace6/Drivers/ChipInfo/ChipInfo.inf',
        'Binaries/ace6/Drivers/PlatformInfoDxeDriver/PlatformInfoDxeDriver.inf',
        'Binaries/ace6/Drivers/HALIOMMU/HALIOMMU.inf',
        'Binaries/ace6/Drivers/ULogDxe/ULogDxe.inf',
        'Binaries/ace6/Drivers/IPCCDxe/IPCCDxe.inf',
        'Binaries/ace6/Drivers/CmdDbDxe/CmdDbDxe.inf',
        'Binaries/ace6/Drivers/PwrUtilsDxe/PwrUtilsDxe.inf',
        'Binaries/ace6/Drivers/NpaDxe/NpaDxe.inf',
        'Binaries/ace6/Drivers/RpmhDxe/RpmhDxe.inf',
        'Binaries/ace6/Drivers/MailboxDxe/MailboxDxe.inf',
        'Binaries/ace6/Drivers/QcomScmiDxe/QcomScmiDxe.inf',
        'Binaries/ace6/Drivers/VcsDxe/VcsDxe.inf',
        'Binaries/ace6/Drivers/ClockDxe/ClockDxe.inf',
        'Binaries/ace6/Drivers/ICBDxe/ICBDxe.inf',
        'Binaries/ace6/Drivers/ShmBridgeDxeLA/ShmBridgeDxeLA.inf',
        'Binaries/ace6/Drivers/ScmDxeCompat/ScmDxeCompat.inf',
        'Binaries/ace6/Drivers/DALTLMM/DALTLMM.inf',
        'Binaries/ace6/Drivers/Qup/Qup.inf',
        'Binaries/ace6/Drivers/I2C/I2C.inf',
        'Binaries/ace6/Drivers/SPMI/SPMI.inf',
        'MdeModulePkg/Universal/ResetSystemRuntimeDxe/ResetSystemRuntimeDxe.inf',
        'Binaries/ace6/Drivers/TzDxeLA/TzDxeLA.inf',
        'MdeModulePkg/Universal/Variable/RuntimeDxe/VariableRuntimeDxe.inf',
        'Binaries/ace6/Drivers/DDRInfoDxe/DDRInfoDxe.inf',
        'MdeModulePkg/Universal/WatchdogTimerDxe/WatchdogTimer.inf',
        'MdeModulePkg/Universal/SecurityStubDxe/SecurityStubDxe.inf',
        'EmbeddedPkg/EmbeddedMonotonicCounter/EmbeddedMonotonicCounter.inf',
        'EmbeddedPkg/RealTimeClockRuntimeDxe/RealTimeClockRuntimeDxe.inf',
        'MdeModulePkg/Universal/PrintDxe/PrintDxe.inf',
        'MdeModulePkg/Universal/DevicePathDxe/DevicePathDxe.inf',
        'MdeModulePkg/Universal/CapsuleRuntimeDxe/CapsuleRuntimeDxe.inf',
        'MdeModulePkg/Universal/HiiDatabaseDxe/HiiDatabaseDxe.inf',
        'plq110Pkg/Plq110Bds/Plq110Bds.inf',
        'Binaries/ace6/Drivers/UsbfnDwc3Dxe/UsbfnDwc3Dxe.inf',
        'Binaries/ace6/Drivers/UsbDeviceDxe/UsbDeviceDxe.inf',
        'Binaries/ace6/Drivers/UsbConfigDxe/UsbConfigDxe.inf',
        'Binaries/ace6/Drivers/TsensDxe/TsensDxe.inf',
        'SiliciumPkg/Drivers/SimpleFbDxe/SimpleFbDxe.inf',
        'Binaries/ace6/Drivers/UCDxe/UCDxe.inf',
        'Binaries/ace6/Drivers/RngDxe/RngDxe.inf',
        'EmbeddedPkg/SimpleTextInOutSerial/SimpleTextInOutSerial.inf',
        'MdeModulePkg/Universal/Console/ConPlatformDxe/ConPlatformDxe.inf',
        'MdeModulePkg/Universal/Console/ConSplitterDxe/ConSplitterDxe.inf',
        'MdeModulePkg/Universal/Console/GraphicsConsoleDxe/GraphicsConsoleDxe.inf',
        'Binaries/ace6/Drivers/RscDxe/RscDxe.inf',
    ]
    dxe_entries = list(common_entries)
    idx = dxe_entries.index('Binaries/ace6/Drivers/UsbConfigDxe/UsbConfigDxe.inf')
    dxe_entries.insert(idx + 1, 'Binaries/ace6/Drivers/UsbInitDxe/UsbInitDxe.inf')
    return common_entries, dxe_entries


def stage_plq110_pkg(manifest: dict, tag: str, child: bytes, early_h: bytes, root_h: str,
                     no_child_exc_hook: bool = False, trace_usb: bool = False) -> None:
    if PLQ110_PKG.exists():
        shutil.rmtree(PLQ110_PKG)
    PLQ110_PKG.mkdir(parents=True, mode=0o700)

    write_text(PLQ110_PKG / 'plq110.dec', '')

    mmap_c = read_bounded(ACE6_CORE_PKG / 'Library/MemoryMapLib/MemoryMapLib.c', 64 << 10).decode()
    mmap_c = one(
        mmap_c,
        '  {"USB_clock_139000", 0x139000ULL, 0x1000ULL, AddDev, 0x1, 0x400ULL, 0xB, NS_DEVICE},\n',
        '',
    )
    mmap_c = one(
        mmap_c,
        '  {"USB_clock_150000", 0x150000ULL, 0x1000ULL, AddDev, 0x1, 0x400ULL, 0xB, NS_DEVICE},\n',
        '',
    )
    mmap_c = one(
        mmap_c,
        '  {"UEFI_FD", 0xA7000000ULL, 0x400000ULL, AddMem, 0x0, 0x703C07ULL, 0x4, WRITE_BACK},',
        '  {"FD_Reserved", 0xA7000000ULL, 0x100000ULL, AddMem, 0x0, 0x703C07ULL, 0x4, WRITE_BACK},\n'
        '  {"UEFI_FD", 0xA7100000ULL, 0x300000ULL, AddMem, 0x0, 0x703C07ULL, 0x4, WRITE_BACK},',
    )
    mmap_c = one(
        mmap_c,
        '  {"APSS_HM", 0x16000000ULL, 0x6000000ULL, AddDev, 0x1, 0x400ULL, 0xB, NS_DEVICE},',
        '  {"APSS_HM", 0x16000000ULL, 0x6000000ULL, AddDev, 0x1, 0x400ULL, 0xB, NS_DEVICE},\n'
        '  {"QFPROM_221C8000", 0x221C8000ULL, 0x1000ULL, AddDev, 0x1, 0x400ULL, 0xB, NS_DEVICE},',
    )
    write_text(PLQ110_PKG / 'Library/MemoryMapLib/MemoryMapLib.c', mmap_c)
    write_bytes(
        PLQ110_PKG / 'Library/MemoryMapLib/MemoryMapLib.inf',
        read_bounded(ACE6_CORE_PKG / 'Library/MemoryMapLib/MemoryMapLib.inf', 64 << 10),
    )
    for fname in ('ConfigurationMapLib.c', 'ConfigurationMapLib.inf'):
        write_bytes(
            PLQ110_PKG / 'Library/ConfigurationMapLib' / fname,
            read_bounded(DODGE_PKG / 'Library/ConfigurationMapLib' / fname, 64 << 10),
        )
    for fname in ('PlatformEntry.S', 'PlatformSecLib.c', 'PlatformSecLib.inf'):
        write_bytes(
            PLQ110_PKG / 'Library/PlatformSecLib' / fname,
            read_bounded(ACE6_CORE_PKG / 'Library/PlatformSecLib' / fname, 64 << 10),
        )

    bds_dir = PLQ110_PKG / 'Plq110Bds'
    write_bytes(bds_dir / 'early-loader-contract.h', early_h)
    write_text(bds_dir / 'ram-root-profile.h', root_h)
    write_bytes(bds_dir / 'OsTarget.h', pkg.target_header(child))
    bds_c = (
        ('#define PLQ110_NO_CHILD_EXC_HOOK 1\n' if no_child_exc_hook else '')
        + ('#define PLQ110_TRACE_USB 1\n' if trace_usb else '')
        + PLQ110_BDS_C
    )
    write_text(bds_dir / 'Plq110Bds.c', bds_c)
    write_text(bds_dir / 'Plq110Bds.inf', PLQ110_BDS_INF)
    write_bytes(bds_dir / 'loader-candidate.efi', child)

    apriori_list, dxe_list = apriori_and_dxe_lines()
    apriori_text = 'APRIORI DXE {\n' + ''.join(f'  INF {item}\n' for item in apriori_list) + '}\n'
    dxe_text = ''.join(f'  INF {item}\n' for item in dxe_list)
    sec_guid = manifest['raw_files']['SecParti.cfg']['guid']
    pil_guid = manifest['raw_files']['uefipil.cfg']['guid']
    raw_text = (
        f'  FILE FREEFORM = {sec_guid} {{\n'
        f'    SECTION UI = "SecParti.cfg"\n'
        f'    SECTION RAW = Binaries/ace6/RawFiles/SecParti.cfg\n'
        f'  }}\n\n'
        f'  FILE FREEFORM = {pil_guid} {{\n'
        f'    SECTION UI = "uefipil.cfg"\n'
        f'    SECTION RAW = Binaries/ace6/RawFiles/uefipil.cfg\n'
        f'  }}\n'
    )
    write_text(PLQ110_PKG / 'Include/APRIORI.inc', apriori_text)
    write_text(PLQ110_PKG / 'Include/DXE.inc', dxe_text)
    write_text(PLQ110_PKG / 'Include/RAW.inc', raw_text)

    silicium_inc = read_bounded(MU / 'Silicon/Silicium/SiliciumPkg/SiliciumPkg.dsc.inc', 128 << 10).decode()
    comp_idx = silicium_inc.index('\n[Components]')
    silicium_inc = silicium_inc[:comp_idx].replace(
        '[PcdsDynamicExDefault]\r\n  gMsGraphicsPkgTokenSpaceGuid.PcdPostBackgroundColoringSkipCount|0\r\n', ''
    ).replace(
        '[PcdsDynamicExDefault]\n  gMsGraphicsPkgTokenSpaceGuid.PcdPostBackgroundColoringSkipCount|0\n', ''
    )
    write_text(PLQ110_PKG / 'Include/Silicium-plq110.dsc.inc', silicium_inc + '\n')

    dsc_text = f"""# SPDX-License-Identifier: BSD-2-Clause-Patent
[Defines]
  PLATFORM_NAME                              = plq110
  PLATFORM_GUID                              = 9C1C3E67-4D88-4A56-B822-2B0A91E7C110
  PLATFORM_VERSION                           = 0.1
  DSC_SPECIFICATION                          = 0x00010005
  OUTPUT_DIRECTORY                           = Build/plq110Pkg_{tag}
  SUPPORTED_ARCHITECTURES                    = AARCH64
  BUILD_TARGETS                              = RELEASE|DEBUG
  SKUID_IDENTIFIER                           = DEFAULT
  FLASH_DEFINITION                           = plq110Pkg/plq110.fdf
  USE_CUSTOM_DISPLAY_DRIVER                  = 0
  SOC_TYPE                                   = 0
  USE_PHYSICAL_TIMER                         = 0
  HAS_ACTLR_EL1_UNIMPLEMENTED_ERRATA         = 0
  HAS_AMCNTENSET0_EL0_UNIMPLEMENTED_ERRATA   = 0
  HAS_GIC_V3_WITHOUT_IRM_FLAG_SUPPORT_ERRATA = 0
  HAS_PSCI_MEMPROTECT_FAILING_ERRATA         = 0

!include plq110Pkg/Include/Silicium-plq110.dsc.inc

[BuildOptions]
  *_CLANGPDB_AARCH64_CC_FLAGS = -march=armv8-a+crypto+rcpc -DSOC_TYPE=$(SOC_TYPE) -D HAS_ACTLR_EL1_UNIMPLEMENTED_ERRATA=$(HAS_ACTLR_EL1_UNIMPLEMENTED_ERRATA) -D HAS_AMCNTENSET0_EL0_UNIMPLEMENTED_ERRATA=$(HAS_AMCNTENSET0_EL0_UNIMPLEMENTED_ERRATA) -D HAS_GIC_V3_WITHOUT_IRM_FLAG_SUPPORT_ERRATA=$(HAS_GIC_V3_WITHOUT_IRM_FLAG_SUPPORT_ERRATA) -D HAS_PSCI_MEMPROTECT_FAILING_ERRATA=$(HAS_PSCI_MEMPROTECT_FAILING_ERRATA)

[PcdsFixedAtBuild]
  gArmTokenSpaceGuid.PcdSystemMemoryBase|0x80000000
  gArmPlatformTokenSpaceGuid.PcdCPUCoresStackBase|0xA760D000
  gArmPlatformTokenSpaceGuid.PcdCPUCorePrimaryStackSize|0x40000
  gArmPlatformTokenSpaceGuid.PcdCoreCount|8
  gArmPlatformTokenSpaceGuid.PcdClusterCount|2
  gArmTokenSpaceGuid.PcdGicDistributorBase|0x16000000
  gArmTokenSpaceGuid.PcdGicRedistributorsBase|0x16080000

  gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiDefaultOemId|"QCOM  "
  gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiDefaultOemTableId|0x2020414C414B4150
  gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiDefaultOemRevision|0x8750

  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemManufacturer|"OnePlus"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemModel|"Ace 6"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemRetailModel|"PLQ110"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemRetailSku|"PLQ110"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemBoardModel|"PLQ110"

  gSiliciumPkgTokenSpaceGuid.PcdFrameBufferWidth|1272
  gSiliciumPkgTokenSpaceGuid.PcdFrameBufferHeight|2800
  gSiliciumPkgTokenSpaceGuid.PcdFrameBufferColorDepth|32

  gQcomPkgTokenSpaceGuid.PcdPlatformType|"LA"

[LibraryClasses]
  PlatformPeiLib|QcomPkg/Library/PlatformPeiLib/PlatformPeiLib.inf
  ConfigurationMapHelperLib|QcomPkg/Library/ConfigurationMapHelperLib/ConfigurationMapHelperLib.inf
  MemoryMapLib|plq110Pkg/Library/MemoryMapLib/MemoryMapLib.inf
  ConfigurationMapLib|plq110Pkg/Library/ConfigurationMapLib/ConfigurationMapLib.inf
  PlatformSecLib|plq110Pkg/Library/PlatformSecLib/PlatformSecLib.inf

[Components]
  SiliciumPkg/Sec/Sec.inf {{
    <LibraryClasses>
      NULL|MdeModulePkg/Library/LzmaCustomDecompressLib/LzmaCustomDecompressLib.inf
  }}
  MdeModulePkg/Core/Dxe/DxeMain.inf
  MdeModulePkg/Universal/PCD/Dxe/Pcd.inf
  MdeModulePkg/Universal/ReportStatusCodeRouter/RuntimeDxe/ReportStatusCodeRouterRuntimeDxe.inf {{
    <PcdsFixedAtBuild>
      gEfiMdePkgTokenSpaceGuid.PcdDebugPropertyMask|0x00
  }}
  MdeModulePkg/Universal/StatusCodeHandler/RuntimeDxe/StatusCodeHandlerRuntimeDxe.inf
  MdeModulePkg/Core/RuntimeDxe/RuntimeDxe.inf
  ArmPkg/Drivers/CpuDxe/CpuDxe.inf
  ArmPkg/Drivers/ArmGicDxe/ArmGicDxe.inf
  EmbeddedPkg/MetronomeDxe/MetronomeDxe.inf
  ArmPkg/Drivers/TimerDxe/TimerDxe.inf
  MdeModulePkg/Universal/ResetSystemRuntimeDxe/ResetSystemRuntimeDxe.inf
  MdeModulePkg/Universal/Variable/RuntimeDxe/VariableRuntimeDxe.inf
  MdeModulePkg/Universal/WatchdogTimerDxe/WatchdogTimer.inf
  MdeModulePkg/Universal/SecurityStubDxe/SecurityStubDxe.inf
  EmbeddedPkg/EmbeddedMonotonicCounter/EmbeddedMonotonicCounter.inf
  EmbeddedPkg/RealTimeClockRuntimeDxe/RealTimeClockRuntimeDxe.inf
  MdeModulePkg/Universal/PrintDxe/PrintDxe.inf
  MdeModulePkg/Universal/DevicePathDxe/DevicePathDxe.inf
  MdeModulePkg/Universal/CapsuleRuntimeDxe/CapsuleRuntimeDxe.inf
  MdeModulePkg/Universal/HiiDatabaseDxe/HiiDatabaseDxe.inf
  plq110Pkg/Plq110Bds/Plq110Bds.inf
  SiliciumPkg/Drivers/SimpleFbDxe/SimpleFbDxe.inf
  EmbeddedPkg/SimpleTextInOutSerial/SimpleTextInOutSerial.inf
  MdeModulePkg/Universal/Console/ConPlatformDxe/ConPlatformDxe.inf
  MdeModulePkg/Universal/Console/ConSplitterDxe/ConSplitterDxe.inf
  MdeModulePkg/Universal/Console/GraphicsConsoleDxe/GraphicsConsoleDxe.inf
"""
    write_text(PLQ110_PKG / 'plq110.dsc', dsc_text)

    fdf_text = """# SPDX-License-Identifier: BSD-2-Clause-Patent
[FD.SILICIUM_UEFI]
BaseAddress   = $(FD_BASE)|gArmTokenSpaceGuid.PcdFdBaseAddress
Size          = $(FD_SIZE)|gArmTokenSpaceGuid.PcdFdSize
ErasePolarity = 1
BlockSize     = 0x1000
NumBlocks     = $(FD_BLOCKS)

0x00000000|0x002FF000
gArmTokenSpaceGuid.PcdFvBaseAddress|gArmTokenSpaceGuid.PcdFvSize
FV = FVMAIN_COMPACT

0x002FF000|0x00001000
DATA = {
  0x41, 0x43, 0x36, 0x54, 0x41, 0x49, 0x4C, 0x31
}

[FV.FvMain]
FvNameGuid         = CD8D4C84-20AD-4073-8A28-3400FAE05941
BlockSize          = 0x1000
NumBlocks          = 0
FvAlignment        = 8
ERASE_POLARITY     = 1
MEMORY_MAPPED      = TRUE
STICKY_WRITE       = TRUE
LOCK_CAP           = TRUE
LOCK_STATUS        = TRUE
WRITE_DISABLED_CAP = TRUE
WRITE_ENABLED_CAP  = TRUE
WRITE_STATUS       = TRUE
WRITE_LOCK_CAP     = TRUE
WRITE_LOCK_STATUS  = TRUE
READ_DISABLED_CAP  = TRUE
READ_ENABLED_CAP   = TRUE
READ_STATUS        = TRUE
READ_LOCK_CAP      = TRUE
READ_LOCK_STATUS   = TRUE

  !include Include/APRIORI.inc
  !include Include/DXE.inc
  !include Include/RAW.inc

  FILE FREEFORM = 6761479B-9B11-4A3C-BC80-AFC55FC2E632 {
    SECTION RAW = plq110Pkg/Plq110Bds/loader-candidate.efi
  }

[FV.FVMAIN_COMPACT]
FvAlignment        = 8
ERASE_POLARITY     = 1
MEMORY_MAPPED      = TRUE
STICKY_WRITE       = TRUE
LOCK_CAP           = TRUE
LOCK_STATUS        = TRUE
WRITE_DISABLED_CAP = TRUE
WRITE_ENABLED_CAP  = TRUE
WRITE_STATUS       = TRUE
WRITE_LOCK_CAP     = TRUE
WRITE_LOCK_STATUS  = TRUE
READ_DISABLED_CAP  = TRUE
READ_ENABLED_CAP   = TRUE
READ_STATUS        = TRUE
READ_LOCK_CAP      = TRUE
READ_LOCK_STATUS   = TRUE

  INF SiliciumPkg/Sec/Sec.inf

  FILE FV_IMAGE = 9E21FD93-9C72-4c15-8C4B-E77F1DB2D792 {
    SECTION GUIDED EE4E5898-3914-4259-9D6E-DC7BD79403CF PROCESSING_REQUIRED = TRUE {
      SECTION FV_IMAGE = FvMain
    }
  }

  !include SiliciumPkg/Common.fdf.inc

[Rule.Common.DXE_RUNTIME_DRIVER.BINARY]
  FILE DRIVER = $(NAMED_GUID) {
    DXE_DEPEX    DXE_DEPEX Optional      |.depex
    PE32         PE32                    |.efi
    UI           STRING="$(MODULE_NAME)" Optional
  }
"""
    write_text(PLQ110_PKG / 'plq110.fdf', fdf_text)


def compile_mu_fd(tag: str, log_path: Path, build_type: str = 'RELEASE') -> Path:
    bt = MU_CORE / 'BaseTools'
    conf = MU / 'Conf'
    conf.mkdir(exist_ok=True)
    for name in ('target', 'tools_def', 'build_rule'):
        dst = conf / f'{name}.txt'
        if not dst.exists():
            shutil.copyfile(bt / 'Conf' / f'{name}.template', dst)
    with host.firmware_tools() as (wrappers, _):
        env = dict(
            os.environ,
            WORKSPACE=str(MU),
            EDK_TOOLS_PATH=str(bt),
            BASE_TOOLS_PATH=str(bt),
            EDK_TOOLS_BIN=str(host.SOURCE / 'bin'),
            PYTHON_COMMAND=sys.executable,
            PYTHONPATH=str(bt / 'Source/Python'),
            CLANG_BIN=str(wrappers) + '/',
            CLANG_HOST_BIN=str(wrappers) + '/',
        )
        env['PACKAGES_PATH'] = os.pathsep.join([
            str(MU_CORE),
            str(MU / 'Common/Mu'),
            str(MU / 'Common/Mu_OEM_Sample'),
            str(MU / 'Silicon/Qualcomm'),
            str(MU / 'Silicon/Silicium'),
            str(MU / 'Platforms/OnePlus'),
            str(MU),
        ])
        env['PATH'] = os.pathsep.join([
            str(host.SOURCE / 'bin'),
            str(bt / 'BinWrappers/PosixLike'),
            str(wrappers),
            env['PATH'],
        ])
        args = [
            sys.executable,
            str(bt / 'Source/Python/build/build.py'),
            '-p', 'plq110Pkg/plq110.dsc',
            '-a', 'AARCH64',
            '-b', build_type,
            '-t', 'CLANGPDB',
            '-D', f'FD_BASE=0x{MU_FD_BASE:X}',
            '-D', f'FD_SIZE=0x{MU_FD_SIZE:X}',
            '-D', f'FD_BLOCKS=0x{MU_FD_BLOCKS:X}',
            '-D', 'ENABLE_SECUREBOOT=0',
            '-n', '4',
        ]
        with log_path.open('wb') as f:
            proc = subprocess.run(args, cwd=MU, env=env, stdout=f, stderr=subprocess.STDOUT)
        if proc.returncode != 0:
            tail = log_path.read_text(errors='replace').splitlines()[-60:]
            raise RuntimeError(f'EDK2 build failed (rc={proc.returncode}), log={log_path}\n' + '\n'.join(tail))
    fd_path = MU / f'Build/plq110Pkg_{tag}/{build_type}_CLANGPDB/FV/SILICIUM_UEFI.fd'
    require(fd_path.is_file(), f'missing built FD: {fd_path}')
    return fd_path


def build_mu_shim(xnup_bytes: int) -> bytes:
    src = read_bounded(ROOT / 'devices/ace6/boot-tail.S', 16384).decode()
    src = one(src, '.quad   0xa7000000', f'.quad   0x{MU_FD_BASE:x}')
    src = one(src, '.quad   assets - head + 0x400000 + XNUP_BYTES',
                    f'.quad   assets - head + 0x{MU_FD_SIZE:x} + XNUP_BYTES')
    src = one(src, 'add     x11, x4, #0x400, lsl #12',
                    f'add     x11, x4, #0x{MU_FD_BLOCKS:x}, lsl #12')
    require(src.count('mov     x5, #0xa7000000') == 2, 'boot-tail.S FD base anchor changed')
    src = src.replace('mov     x5, #0xa7000000', f'mov     x5, #0x{MU_FD_BASE:x}')
    src = one(src, 'mov     x6, #0x400000', f'mov     x6, #0x{MU_FD_SIZE:x}')
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        asm, obj, raw = tmp_dir / 'boot-tail.S', tmp_dir / 'shim.o', tmp_dir / 'shim.bin'
        asm.write_text(src, encoding='ascii')
        subprocess.run([pkg.cp.package.tool('clang'), '--target=aarch64-linux-gnu', '-c',
                        f'-DXNUP_BYTES={xnup_bytes}', str(asm), '-o', str(obj)], check=True)
        subprocess.run([pkg.cp.package.tool('llvm-objcopy'), '-j', '.text', '-O', 'binary',
                        str(obj), str(raw)], check=True)
        return raw.read_bytes()


def verify_mu_image(image: bytes, shim: bytes, fd: bytes, xnup: bytes, dtb: bytes) -> None:
    page = pkg.cp.package.PAGE
    require(page < len(image) <= pkg.cp.package.MAX_IMAGE and image[:8] == b'ANDROID!',
            'invalid Android boot image')
    size, rd, osver, header = struct.unpack_from('<4I', image, 8)
    hdr = bytearray(page)
    hdr[:8] = b'ANDROID!'
    struct.pack_into('<4I', hdr, 8, size, 0, 0, 1584)
    struct.pack_into('<I', hdr, 40, 4)
    hdr[44:44 + len(LOADER_CMDLINE) + 1] = LOADER_CMDLINE + b'\0'
    require((rd, osver, header) == (0, 0, 1584) and image[:page] == hdr,
            'unexpected Android v4 slot-B header')
    require(len(image) == page + size + (-size % page) and not any(image[page + size:]),
            'invalid v4 padding')
    total = len(shim) + len(fd) + len(xnup)
    require(8 < len(xnup) <= (49 << 20) and xnup[:4] == b'XNUP' and
            struct.unpack_from('<I', xnup, 4)[0] + 8 == len(xnup), 'invalid XNUP length')
    require(64 <= len(shim) <= page and len(shim) % 16 == 0 and shim[56:60] == b'ARM\x64' and
            struct.unpack_from('<QQ', shim, 8) == (MU_FD_BASE, total), 'invalid arm64 Image header')
    require(len(fd) == MU_FD_SIZE and total < pkg.cp.package.MAX_IMAGE,
            'unexpected kernel carrier size')
    require(fd[MU_MAILBOX:MU_MAILBOX + 8] == b'AC6TAIL1' and
            fd[MU_MAILBOX + 8:] == b'\xff' * (page - 8),
            'AC6TAIL1 mailbox page invalid or overwritten')
    dec = zlib.decompressobj(31)
    body = dec.decompress(image[page:page + size], total + 1)
    require(dec.eof and dec.unused_data == dtb and len(body) == total,
            'invalid gzip member or appended DTB')
    view = memoryview(body)
    require(view[:len(shim)] == shim and view[len(shim):len(shim) + MU_FD_SIZE] == fd and
            view[len(shim) + MU_FD_SIZE:] == xnup, 'decompressed Image mismatch')
    check_dtb(dtb)


def build_package(loader_path: Path, kernel_path: Path, tag: str, volumes_dir: Path,
                  dtb_path: Path | None = None, identity: str = 'v54',
                  extra_cmdline: str = '', build_type: str = 'RELEASE',
                  no_child_exc_hook: bool = False, trace_usb: bool = False,
                  display: str = '1320x2868', wifi_mac: str = '') -> None:
    if os.name != 'nt':
        os.umask(0o077)
    mac_tools_bin = pkg.D / 'mac-tools/bin'
    if mac_tools_bin.is_dir():
        os.environ['PATH'] = str(mac_tools_bin) + os.pathsep + os.environ.get('PATH', '')
    manifest = verify_stock_binaries()
    loader_path = loader_path.resolve(strict=True)
    kernel_path = kernel_path.resolve(strict=True)
    volumes_dir = volumes_dir.resolve(strict=True)
    dtb_file = (dtb_path or (pkg.D / 'private/runtime.dtb')).resolve(strict=True)
    require(kernel_path.is_file() and (volumes_dir / 'ace6-ios-md0.apfs').is_file() and
            (volumes_dir / 'ace6-ios-md1.apfs').is_file(), 'missing kernel or APFS volume inputs')

    out = Path(tempfile.mkdtemp(prefix='ace6-k90-mu-', dir=study.BUILD))
    carrier_path = out / 'carrier.xnup'
    full_cmd = cmdline_for_display(display, extra_cmdline, wifi_mac=wifi_mac)
    mkpayload = Path(__file__).with_name('ace6_mkpayload.py')
    subprocess.run(
        [sys.executable, str(mkpayload), '-o', str(carrier_path), '--identity', identity,
         '--cmdline', full_cmd, 'kernel=' + str(kernel_path),
         'ramdisk=' + str(volumes_dir / 'ace6-ios-md1.apfs'),
         'rdimage=' + str(volumes_dir / 'ace6-ios-md0.apfs')],
        check=True,
    )
    carrier = read_bounded(carrier_path, 55 << 20)
    child = read_bounded(loader_path, 2 << 20)
    pkg.N = len(carrier)
    pkg.CHILD = pkg.cp.digest(child)
    pkg.CARRIER = pkg.cp.digest(carrier)

    early_h = read_bounded(HEADS_DIR / 'early-loader-contract.h', 16384)
    root_h = read_bounded(HEADS_DIR / 'ram-root-profile.h', 16384).decode()
    root_h = one(root_h, '#define PLQ110_ROOT_XNUP_BYTES 24909456ULL',
                       f'#define PLQ110_ROOT_XNUP_BYTES {pkg.N}ULL')

    stage_plq110_pkg(manifest, tag, child, early_h, root_h,
                     no_child_exc_hook=no_child_exc_hook, trace_usb=trace_usb)
    fd_built = compile_mu_fd(tag, out / 'edk2-build.log', build_type=build_type)
    fd = read_bounded(fd_built, MU_FD_SIZE + 1)
    require(len(fd) == MU_FD_SIZE, f'unexpected FD size: {len(fd)}')
    require(fd[MU_MAILBOX:MU_MAILBOX + 8] == b'AC6TAIL1' and fd[MU_MAILBOX + 8:] == b'\xff' * 4088,
            'AC6TAIL1 mailbox page invalid or overwritten')
    fd_out = out / 'SILICIUM_UEFI.fd'
    fd_out.write_bytes(fd)

    dtb = read_bounded(dtb_file, 2 << 20)
    check_dtb(dtb)
    shim = build_mu_shim(pkg.N)
    image = assemble_slotb(shim + fd + carrier, dtb)
    verify_mu_image(image, shim, fd, carrier, dtb)

    ram_path = out / 'ram-verify.img'
    ram_path.write_bytes(image)
    ram_sha = pkg.cp.digest(image)
    boot_b_path = out / 'boot.img'
    avb_info = add_avb_footer(ram_path, boot_b_path, ram_sha)
    (out / 'avb-info.txt').write_text(avb_info)
    boot_b_sha = sha256_file(boot_b_path)

    report = {
        'tag': tag,
        'build_type': build_type,
        'fd_path': str(fd_out),
        'fd_sha256': pkg.cp.digest(fd),
        'fd_bytes': len(fd),
        'ram_image': str(ram_path),
        'ram_image_sha256': ram_sha,
        'ram_image_bytes': len(image),
        'boot_b_image': str(boot_b_path),
        'boot_b_sha256': boot_b_sha,
        'boot_b_bytes': boot_b_path.stat().st_size,
        'cmdline': LOADER_CMDLINE.decode('ascii'),
        'identity': identity,
        'display': display,
        'wifi_mac_configured': bool(wifi_mac),
        'ios_cmdline': full_cmd,
        'dtb_path': str(dtb_file),
        'dtb_sha256': hashlib.sha256(dtb).hexdigest(),
        'carrier_sha256': pkg.CARRIER,
        'carrier_bytes': pkg.N,
        'loader_path': str(loader_path),
        'loader_sha256': pkg.CHILD,
        'kernel_path': str(kernel_path),
        'kernel_sha256': hashlib.sha256(kernel_path.read_bytes()).hexdigest(),
        'volumes_dir': str(volumes_dir),
        'md0_sha256': hashlib.sha256((volumes_dir / 'ace6-ios-md0.apfs').read_bytes()).hexdigest(),
        'md1_sha256': hashlib.sha256((volumes_dir / 'ace6-ios-md1.apfs').read_bytes()).hexdigest(),
        'stock_qcom_drivers': list(STOCK_QCOM_DRIVERS),
        'avb_hash_verified': True,
        'signature': 'NONE',
        'no_child_exc_hook': no_child_exc_hook,
        'trace_usb': trace_usb,
        'device_tested': False,
        'purpose': 'PLQ110 Mu-Silicium UEFI with Ace 6 stock Qualcomm USB DXE stack',
    }
    (out / 'manifest.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'output': str(out), **report}, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--loader', type=Path, default=None, help='Path to loader-candidate.efi (default: latest build)')
    parser.add_argument('--kernel', type=Path, default=None, help='Path to mach.k90-board.bin (default: latest build)')
    parser.add_argument('--volumes', type=Path, default=None, help='Path to ios-volumes directory (default: latest build)')
    parser.add_argument('--dtb', type=Path, default=None, help='Path to PLQ110 runtime.dtb (default: out/ace6/private/runtime.dtb)')
    parser.add_argument('--wifi-mac', default='', help='Device permanent Wi-Fi MAC (xx:xx:xx:xx:xx:xx)')
    parser.add_argument('--wifi-mac-file', type=Path, default=None, help='File containing device permanent Wi-Fi MAC')
    parser.add_argument('--tag', default='osmuusb1', help='Build tag')
    parser.add_argument('--identity', default='v54', choices=('v54', 'v57', 'd22'),
                        help='iPhone identity embedded in payload (default: v54)')
    parser.add_argument('--extra-cmdline', default='', help='Extra kernel boot-args appended to CMD')
    parser.add_argument('--build-type', default='RELEASE', choices=('RELEASE', 'DEBUG'),
                        help='EDK2 build target (default: RELEASE)')
    parser.add_argument('--no-child-exc-hook', action='store_true',
                        help='Diagnostic: block child RegisterInterruptHandler so ArmCpuDxe prints faults')
    parser.add_argument('--trace-usb', action='store_true',
                        help='Diagnostic: trace QCOM UsbDevice StartEx and HandleEvent calls on screen')
    parser.add_argument('--display', default='1320x2868', choices=tuple(DISPLAY_PROFILES),
                        help='Logical iOS display canvas profile (default: 1320x2868)')
    args = parser.parse_args()
    wifi_mac = resolve_wifi_mac(args.wifi_mac, args.wifi_mac_file)
    build_package(args.loader or latest_loader(), args.kernel or latest_kernel(), args.tag,
                  args.volumes or latest_volumes(), dtb_path=args.dtb,
                  identity=args.identity, extra_cmdline=args.extra_cmdline,
                  build_type=args.build_type, no_child_exc_hook=args.no_child_exc_hook,
                  trace_usb=args.trace_usb, display=args.display, wifi_mac=wifi_mac)


if __name__ == '__main__':
    main()
