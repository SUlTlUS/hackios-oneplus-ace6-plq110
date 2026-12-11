/* SPDX-License-Identifier: MIT */
#ifndef PLQ110_LOG_USB_H
#define PLQ110_LOG_USB_H
#include <Uefi.h>
#include "trace.h"
VOID LogUsbRemember(CONST UINT8 *Text, UINTN Bytes);
VOID LogUsbServe(EFI_HANDLE Image, EFI_SYSTEM_TABLE *St, BOOLEAN Passed);
#endif
