/* SPDX-License-Identifier: MIT
 * CPU 0 owns a polled USB2 controller during the temporary XNU boot.
 * Prepare uses Boot Services. Serve and its USB protocol methods do not.
 */
#include <Uefi.h>
#include <IndustryStandard/Usb.h>
#include <Protocol/UsbFunctionIo.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/PrintLib.h>
#include <Library/TimerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include "LiveLogSnapshot.h"
#include "UsbReport.h"

#define PLQ110_LOG_SERIAL "PLQ110LIVE"
#define LIVE_CHUNK (16u * 1024u)
#define LIVE_SECONDS 150u

EFI_STATUS EFIAPI InitUsbfnDwc3Driver(EFI_HANDLE, EFI_SYSTEM_TABLE *);
EFI_STATUS Plq110InstallLiveLog(EFI_HANDLE, EFI_SYSTEM_TABLE *);

STATIC EFI_HANDLE Image;
STATIC EFI_SYSTEM_TABLE *SystemTable;
STATIC EFI_USBFN_IO_PROTOCOL *Usb;
STATIC struct plq110_live_source Source;
STATIC UINT8 *Rx, *Tx, *Ctrl, *Snapshot;
STATIC BOOLEAN Configured, RxPending, TxPending;
STATIC UINTN TxBytes, At, End, Staged;
STATIC EFI_USB_BUS_SPEED Speed = UsbBusSpeedHigh;

STATIC VOID Receive(VOID)
{
  UINTN Bytes = 64;
  if (Configured && !RxPending && !TxPending &&
      !EFI_ERROR(Usb->Transfer(Usb, 1, EfiUsbEndpointDirectionDeviceRx, &Bytes, Rx))) {
    RxPending = TRUE;
  }
}

#include "LogDescriptors.inc"

STATIC BOOLEAN Send(CONST VOID *Buffer, UINTN Bytes)
{
  if (TxPending || Bytes == 0 || Bytes > LIVE_CHUNK) {
    return FALSE;
  }
  CopyMem(Tx, Buffer, Bytes);
  TxBytes = Bytes;
  TxPending = !EFI_ERROR(Usb->Transfer(Usb, 1, EfiUsbEndpointDirectionDeviceTx, &Bytes, Tx));
  return TxPending;
}

STATIC VOID Status(CONST CHAR8 *Text)
{
  if (!Send(Text, AsciiStrLen(Text))) {
    Receive();
  }
}

STATIC VOID SendNext(VOID)
{
  if (At == End) {
    At = End = 0;
    Status("OKAY");
    return;
  }
  UINTN Bytes = MIN(End - At, LIVE_CHUNK);
  if (Send(Snapshot + At, Bytes)) {
    At += Bytes;
  } else {
    At = End = 0;
    Status("FAILlog transfer");
  }
}

STATIC BOOLEAN Match(CONST CHAR8 *Text, UINTN Bytes)
{
  return Bytes == AsciiStrLen(Text) && CompareMem(Rx, Text, Bytes) == 0;
}

STATIC VOID Command(UINTN Bytes)
{
  if (Match("getvar:product", Bytes)) {
    Status("OKAYplq110-live");
  } else if (Match("oem log", Bytes)) {
    Staged = plq110_live_snapshot(&Source, Snapshot);
    Status(Staged ? "OKAY" : "FAILlog not ready, retry");
  } else if (Match("upload", Bytes) && Staged != 0) {
    CHAR8 Reply[13];
    AsciiSPrint(Reply, sizeof(Reply), "DATA%08x", (UINT32)Staged);
    At = 0;
    End = Staged;
    Staged = 0;
    if (!Send(Reply, sizeof(Reply) - 1)) {
      End = 0;
      Receive();
    }
  } else {
    Status("FAILread-only live log");
  }
}

STATIC VOID ResetSession(VOID)
{
  Configured = RxPending = TxPending = FALSE;
  At = End = Staged = 0;
}

STATIC VOID Serve(VOID)
{
  UINT64 Start = GetPerformanceCounter();
  UINT64 Hz = GetPerformanceCounterProperties(NULL, NULL);
  while (GetPerformanceCounter() - Start < LIVE_SECONDS * Hz) {
    EFI_USBFN_MESSAGE Message = EfiUsbMsgNone;
    EFI_USBFN_MESSAGE_PAYLOAD Payload;
    UINTN Size = sizeof(Payload);
    if (EFI_ERROR(Usb->EventHandler(Usb, &Message, &Size, &Payload))) {
      break;
    }
    if (Message == EfiUsbMsgSetupPacket) {
      Setup(&Payload.udr);
    } else if (Message == EfiUsbMsgBusEventSpeed) {
      Speed = Payload.ubs;
    } else if (Message == EfiUsbMsgBusEventReset || Message == EfiUsbMsgBusEventDetach) {
      ResetSession();
    } else if (Message == EfiUsbMsgEndpointStatusChangedRx && Payload.utr.EndpointIndex == 1) {
      RxPending = FALSE;
      if (Configured && Payload.utr.TransferStatus == UsbTransferStatusComplete &&
          Payload.utr.Buffer == Rx && Payload.utr.BytesTransferred <= 64) {
        Command(Payload.utr.BytesTransferred);
      } else {
        Receive();
      }
    } else if (Message == EfiUsbMsgEndpointStatusChangedTx && Payload.utr.EndpointIndex == 1) {
      TxPending = FALSE;
      if (Payload.utr.TransferStatus != UsbTransferStatusComplete ||
          Payload.utr.Buffer != Tx || Payload.utr.BytesTransferred != TxBytes) {
        At = End = Staged = 0;
        Receive();
      } else if (End != 0) {
        SendNext();
      } else {
        Receive();
      }
    } else if (Message == EfiUsbMsgNone) {
      MicroSecondDelay(100);
    }
  }
  Usb->StopController(Usb);
}

STATIC unsigned long long Prepare(CONST struct plq110_live_source *Input)
{
  STATIC EFI_PHYSICAL_ADDRESS Storage;
  ACE6_USB_REPORT *Report = NULL;
  UINT64 Hz = GetPerformanceCounterProperties(NULL, NULL);
  if (!Input || Usb || !Hz || Hz > 1000000000ULL) {
    return EFI_INVALID_PARAMETER;
  }
  Source = *Input;
  if (EFI_ERROR(gBS->AllocatePages(AllocateAnyPages, EfiLoaderData,
                                  EFI_SIZE_TO_PAGES(PLQ110_LIVE_CAPACITY), &Storage)) ||
      Storage < 0xbe360000ULL || Storage > 0xc8400000ULL - PLQ110_LIVE_CAPACITY ||
      EFI_ERROR(InitUsbfnDwc3Driver(Image, SystemTable)) ||
      EFI_ERROR(gBS->LocateProtocol(&gAce6UsbReportProtocolGuid, NULL, (VOID **)&Report)) ||
      !Report || Report->Magic != ACE6_USB_REPORT_MAGIC || EFI_ERROR(Report->Status) ||
      Report->Gate.code != UsbGateReady ||
      EFI_ERROR(gBS->LocateProtocol(&gEfiUsbFunctionIoProtocolGuid, NULL, (VOID **)&Usb)) ||
      EFI_ERROR(Usb->AllocateTransferBuffer(Usb, 512, (VOID **)&Ctrl)) ||
      EFI_ERROR(Usb->AllocateTransferBuffer(Usb, 512, (VOID **)&Rx)) ||
      EFI_ERROR(Usb->AllocateTransferBuffer(Usb, LIVE_CHUNK, (VOID **)&Tx)) ||
      EFI_ERROR(Usb->StartController(Usb))) {
    return EFI_DEVICE_ERROR;
  }
  Snapshot = (VOID *)(UINTN)Storage;
  return Usb->ConfigureEnableEndpoints(Usb, &Device);
}

EFI_STATUS Plq110InstallLiveLog(EFI_HANDLE Parent, EFI_SYSTEM_TABLE *St)
{
  STATIC EFI_GUID Guid = PLQ110_LIVE_LOG_GUID;
  STATIC struct plq110_live_usb Protocol = { PLQ110_LIVE_LOG_ABI, Prepare, Serve };
  EFI_HANDLE Handle = NULL;
  Image = Parent;
  SystemTable = St;
  return gBS->InstallMultipleProtocolInterfaces(&Handle, &Guid, &Protocol, NULL);
}
