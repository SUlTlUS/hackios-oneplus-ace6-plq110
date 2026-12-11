/* SPDX-License-Identifier: MIT
 * PLQ110 USB Function I/O adapter for the resident loader's Qualcomm ABI.
 * This driver and the controller stay resident on CPU0 while XNU runs.
 */
#include <Uefi.h>
#include <IndustryStandard/Usb.h>
#include <Protocol/UsbFunctionIo.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/UefiBootServicesTableLib.h>

#define PLQ110_LOG_SERIAL "xnuloader"
#define LIVE_CHUNK (1024u * 1024u)
EFI_STATUS EFIAPI InitUsbfnDwc3Driver(EFI_HANDLE, EFI_SYSTEM_TABLE *);
VOID UsbfnPlatformDriverStatus(EFI_STATUS Status);

STATIC EFI_USBFN_IO_PROTOCOL *Usb;
STATIC UINT8 *Ctrl;
STATIC BOOLEAN Configured, ConnectionPending;
STATIC EFI_USB_BUS_SPEED Speed = UsbBusSpeedHigh;
STATIC VOID Receive(VOID) { if (Configured) ConnectionPending = TRUE; }
#include "LogDescriptors.inc"

typedef union {
  UINT32 State;
  struct { UINT32 Status; UINT8 Endpoint; UINT64 Bytes; VOID *Buffer; } Transfer;
  UINT64 Raw[8];
} PLQ_USB_EVENT;

typedef struct {
  UINT64 Revision;
  VOID *Start;
  EFI_STATUS (EFIAPI *Send)(UINT8, UINT64, VOID *);
  EFI_STATUS (EFIAPI *HandleEvent)(UINT32 *, UINT64 *, PLQ_USB_EVENT *);
  EFI_STATUS (EFIAPI *Allocate)(UINT64, VOID **);
  EFI_STATUS (EFIAPI *Free)(VOID *);
  EFI_STATUS (EFIAPI *Stop)(VOID);
  EFI_STATUS (EFIAPI *Abort)(UINT8);
  EFI_STATUS (EFIAPI *Stall)(UINT8, UINT8);
  EFI_STATUS (EFIAPI *StartEx)(VOID *);
} PLQ_USB_PROTOCOL;

STATIC EFI_STATUS EFIAPI BridgeSend(UINT8 Ep, UINT64 Size, VOID *Buffer)
{
  UINTN Bytes = (UINTN)Size;
  if (!Usb || !Configured || (Ep != 1 && Ep != 0x81) || Size > LIVE_CHUNK) return EFI_INVALID_PARAMETER;
  return Usb->Transfer(Usb, 1, Ep & 0x80 ? EfiUsbEndpointDirectionDeviceTx : EfiUsbEndpointDirectionDeviceRx,
                       &Bytes, Buffer);
}

STATIC EFI_STATUS EFIAPI BridgeEvent(UINT32 *Event, UINT64 *Size, PLQ_USB_EVENT *Data)
{
  EFI_USBFN_MESSAGE Message = EfiUsbMsgNone;
  EFI_USBFN_MESSAGE_PAYLOAD Payload;
  UINTN Bytes = sizeof(Payload);
  if (!Usb || !Event || !Size || !Data) return EFI_INVALID_PARAMETER;
  ZeroMem(Data, sizeof(*Data));
  *Event = 0;
  *Size = sizeof(*Data);
  if (ConnectionPending) {
    ConnectionPending = FALSE;
    *Event = 1; Data->State = 0;
    return EFI_SUCCESS;
  }
  EFI_STATUS Status = Usb->EventHandler(Usb, &Message, &Bytes, &Payload);
  if (EFI_ERROR(Status)) return Status;
  if (Message == EfiUsbMsgSetupPacket) {
    Setup(&Payload.udr);
  } else if (Message == EfiUsbMsgBusEventSpeed) {
    Speed = Payload.ubs;
  } else if (Message == EfiUsbMsgBusEventReset || Message == EfiUsbMsgBusEventDetach) {
    Configured = ConnectionPending = FALSE;
    *Event = 1; Data->State = 1;
  } else if ((Message == EfiUsbMsgEndpointStatusChangedRx || Message == EfiUsbMsgEndpointStatusChangedTx) &&
             Payload.utr.EndpointIndex == 1) {
    *Event = 2;
    Data->Transfer.Status = Payload.utr.TransferStatus == UsbTransferStatusComplete ? 1 :
                            Payload.utr.TransferStatus == UsbTransferStatusAborted ? 2 :
                            Payload.utr.TransferStatus == UsbTransferStatusActive ? 0 : 3;
    Data->Transfer.Endpoint = Message == EfiUsbMsgEndpointStatusChangedTx ? 0x81 : 1;
    Data->Transfer.Bytes = Payload.utr.BytesTransferred;
    Data->Transfer.Buffer = Payload.utr.Buffer;
  }
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI BridgeAlloc(UINT64 Bytes, VOID **Buffer)
{
  if (!Usb || Bytes > LIVE_CHUNK || !Buffer) return EFI_INVALID_PARAMETER;
  return Usb->AllocateTransferBuffer(Usb, (UINTN)Bytes, Buffer);
}
STATIC EFI_STATUS EFIAPI BridgeFree(VOID *Buffer) { return Usb->FreeTransferBuffer(Usb, Buffer); }
STATIC EFI_STATUS EFIAPI BridgeStop(VOID) { return Usb->StopController(Usb); }
STATIC EFI_STATUS EFIAPI BridgeAbort(UINT8 Ep)
{
  if (Ep != 1 && Ep != 0x81) return EFI_INVALID_PARAMETER;
  return Usb->AbortTransfer(Usb, 1, Ep & 0x80 ? EfiUsbEndpointDirectionDeviceTx : EfiUsbEndpointDirectionDeviceRx);
}
STATIC EFI_STATUS EFIAPI BridgeStall(UINT8 Ep, UINT8 State)
{
  BOOLEAN Value = State != 0;
  if (Ep != 1 && Ep != 0x81) return EFI_INVALID_PARAMETER;
  return Usb->SetEndpointStallState(Usb, 1, Ep & 0x80 ? EfiUsbEndpointDirectionDeviceTx : EfiUsbEndpointDirectionDeviceRx, &Value);
}
STATIC EFI_STATUS EFIAPI BridgeStart(VOID *Descriptors)
{
  if (!Usb || !Descriptors) return EFI_INVALID_PARAMETER;
  EFI_STATUS Status = Usb->AllocateTransferBuffer(Usb, 512, (VOID **)&Ctrl);
  if (EFI_ERROR(Status)) { UsbfnPlatformDriverStatus(1); return Status; }
  Status = Usb->StartController(Usb);
  /* Preserve the reset-stage report written by the controller on failure. */
  if (EFI_ERROR(Status)) return Status;
  Status = Usb->ConfigureEnableEndpoints(Usb, &Device);
  if (EFI_ERROR(Status)) UsbfnPlatformDriverStatus(3);
  return Status;
}

EFI_STATUS Plq110InstallK90Usb(EFI_HANDLE Parent, EFI_SYSTEM_TABLE *SystemTable)
{
  STATIC EFI_GUID Guid = {0xd9d9ce48,0x44b8,0x4f49,{0x8e,0x3e,0x2a,0x3b,0x92,0x7d,0xc6,0xc1}};
  STATIC PLQ_USB_PROTOCOL Protocol = {1, NULL, BridgeSend, BridgeEvent, BridgeAlloc, BridgeFree,
                                      BridgeStop, BridgeAbort, BridgeStall, BridgeStart};
  EFI_HANDLE Handle = NULL;
  EFI_STATUS Status = InitUsbfnDwc3Driver(Parent, SystemTable);
  if (EFI_ERROR(Status)) return Status;
  Status = gBS->LocateProtocol(&gEfiUsbFunctionIoProtocolGuid, NULL, (VOID **)&Usb);
  if (EFI_ERROR(Status) || !Usb) return EFI_NOT_FOUND;
  return gBS->InstallMultipleProtocolInterfaces(&Handle, &Guid, &Protocol, NULL);
}
