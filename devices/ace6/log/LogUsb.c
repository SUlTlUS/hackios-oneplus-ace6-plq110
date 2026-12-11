/* SPDX-License-Identifier: MIT
 * Post-checkpoint log export over the proven PLQ110 USB2 fastboot interface.
 * There is no boot, flash, upload, download or address-taking command.
 */
#include "LogUsb.h"
#include "LogId.h"
#include <IndustryStandard/Usb.h>
#include <Protocol/UsbFunctionIo.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/PrintLib.h>
#include <Library/TimerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include "UsbReport.h"

EFI_STATUS EFIAPI InitUsbfnDwc3Driver(EFI_HANDLE, EFI_SYSTEM_TABLE *);
STATIC PLQ110_TRACE Trace;
STATIC EFI_USBFN_IO_PROTOCOL *Usb;
STATIC UINT8 *Rx, *Tx, *Ctrl;
STATIC BOOLEAN Configured, RxPending, TxPending, Streaming, Sealed, Result, Done, FinalTx;
STATIC UINTN TxBytes;
STATIC UINT32 At, Crc;
STATIC EFI_USB_BUS_SPEED Speed=UsbBusSpeedHigh;

VOID LogUsbRemember(CONST UINT8 *Text, UINTN Bytes) {
  if (!Sealed) for (UINTN I=0; I<Bytes; I++) TraceByte(&Trace,Text[I]);
}
STATIC VOID Receive(VOID) {
  if (!Configured || RxPending || Streaming || TxPending) return;
  UINTN N=64;
  if (!EFI_ERROR(Usb->Transfer(Usb,1,EfiUsbEndpointDirectionDeviceRx,&N,Rx))) RxPending=TRUE;
}
STATIC EFI_STATUS TransferText(CONST CHAR8 *Text) {
  UINTN N=AsciiStrLen(Text);
  if (!N || N>64 || TxPending) return EFI_INVALID_PARAMETER;
  CopyMem(Tx,Text,N); TxBytes=N;
  EFI_STATUS S=Usb->Transfer(Usb,1,EfiUsbEndpointDirectionDeviceTx,&N,Tx);
  if (!EFI_ERROR(S)) TxPending=TRUE;
  return S;
}
/* Descriptor and control-request handlers are composed from the pinned
 * upstream USB profile. They only enumerate/configure the selected interface. */
#include "LogDescriptors.inc"

STATIC VOID Next(VOID) {
  CHAR8 Packet[65], Data[49];
  if (At < Trace.Used) {
    UINTN N=TraceChunk(&Trace,At,Data);
    AsciiSPrint(Packet,sizeof(Packet),"INFOL%04x %a",At,Data);
    if (!EFI_ERROR(TransferText(Packet))) At+=(UINT32)N;
  } else {
    if (!EFI_ERROR(TransferText("OKAYAC6END"))) { Streaming=FALSE; FinalTx=TRUE; }
  }
}
STATIC VOID Command(UINTN N) {
  CHAR8 P[65];
  if (N==sizeof("getvar:ace6-log")-1 && CompareMem(Rx,"getvar:ace6-log",N)==0) {
    At=0; Streaming=TRUE; FinalTx=FALSE;
    AsciiSPrint(P,sizeof(P),"INFOAC6LOG1 %a %04x %08x %08x %a",PLQ110_LOG_ID,
                Trace.Used,Crc,Trace.Dropped,Result?"PASS":"STOP");
    TransferText(P);
  } else if (N==sizeof("getvar:product")-1 && CompareMem(Rx,"getvar:product",N)==0) {
    TransferText("OKAYplq110-log");
  } else {
    TransferText("FAILread-only diagnostic");
  }
}
VOID LogUsbServe(EFI_HANDLE Image, EFI_SYSTEM_TABLE *St, BOOLEAN Passed) {
  ACE6_USB_REPORT *Report=NULL;
  EFI_STATUS S;
  UINT64 Start=GetPerformanceCounter(), Hz=GetPerformanceCounterProperties(NULL,NULL);
  if (Hz==0 || Hz>1000000000ULL) return;
  Result=Passed; Crc=TraceCrc(&Trace); Sealed=TRUE;
  S=InitUsbfnDwc3Driver(Image,St);
  if (EFI_ERROR(S) || EFI_ERROR(gBS->LocateProtocol(&gAce6UsbReportProtocolGuid,NULL,(VOID **)&Report))
      || !Report || Report->Magic!=ACE6_USB_REPORT_MAGIC || EFI_ERROR(Report->Status)
      || Report->Gate.code!=UsbGateReady
      || EFI_ERROR(gBS->LocateProtocol(&gEfiUsbFunctionIoProtocolGuid,NULL,(VOID **)&Usb))) return;
  if (EFI_ERROR(Usb->AllocateTransferBuffer(Usb,512,(VOID **)&Ctrl))
      || EFI_ERROR(Usb->AllocateTransferBuffer(Usb,512,(VOID **)&Rx))
      || EFI_ERROR(Usb->AllocateTransferBuffer(Usb,512,(VOID **)&Tx))) return;
  if (EFI_ERROR(Usb->StartController(Usb))) return;
  S=Usb->ConfigureEnableEndpoints(Usb,&Device);
  while (!EFI_ERROR(S) && !Done && GetPerformanceCounter()-Start < 40*Hz) {
    EFI_USBFN_MESSAGE M=EfiUsbMsgNone; EFI_USBFN_MESSAGE_PAYLOAD P; UINTN Size=sizeof(P);
    S=Usb->EventHandler(Usb,&M,&Size,&P);
    if (EFI_ERROR(S)) break;
    if (M==EfiUsbMsgSetupPacket) Setup(&P.udr);
    else if (M==EfiUsbMsgBusEventSpeed) Speed=P.ubs;
    else if (M==EfiUsbMsgBusEventReset || M==EfiUsbMsgBusEventDetach) {
      Configured=RxPending=TxPending=Streaming=FinalTx=FALSE; At=0;
    } else if (M==EfiUsbMsgEndpointStatusChangedRx && P.utr.EndpointIndex==1) {
      RxPending=FALSE;
      if (Configured && P.utr.TransferStatus==UsbTransferStatusComplete &&
          P.utr.Buffer==Rx && P.utr.BytesTransferred<=64) Command(P.utr.BytesTransferred);
      else Receive();
    } else if (M==EfiUsbMsgEndpointStatusChangedTx && P.utr.EndpointIndex==1) {
      TxPending=FALSE;
      if (P.utr.TransferStatus!=UsbTransferStatusComplete || P.utr.Buffer!=Tx ||
          P.utr.BytesTransferred!=TxBytes) { Streaming=FinalTx=FALSE; Receive(); }
      else if (FinalTx) Done=TRUE;
      else if (Streaming) Next();
      else Receive();
    } else if (M==EfiUsbMsgNone) MicroSecondDelay(100);
  }
  /* Leave all DMA buffers owned until PSCI reset, even if detach fails. */
  Usb->StopController(Usb);
}
