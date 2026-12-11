/* SPDX-License-Identifier: MIT */
#ifndef PLQ110_TRACE_H
#define PLQ110_TRACE_H
#define TRACE_HEAD 4096U
#define TRACE_TAIL 12288U
typedef struct {
  unsigned char Text[TRACE_HEAD + TRACE_TAIL];
  unsigned Used, Oldest, Dropped;
} PLQ110_TRACE;

static inline void TraceByte(PLQ110_TRACE *T, unsigned char C) {
  if ((C < 32 && C != '\r' && C != '\n' && C != '\t') || C > 126) C = '.';
  if (T->Used < sizeof(T->Text)) { T->Text[T->Used++] = C; return; }
  T->Text[TRACE_HEAD + T->Oldest] = C;
  T->Oldest = (T->Oldest + 1) % TRACE_TAIL;
  if (T->Dropped != 0xffffffffU) T->Dropped++;
}
static inline unsigned char TraceAt(const PLQ110_TRACE *T, unsigned I) {
  return T->Text[I < TRACE_HEAD ? I : TRACE_HEAD + (I-TRACE_HEAD + T->Oldest) % TRACE_TAIL];
}
static inline unsigned TraceCrc(const PLQ110_TRACE *T) {
  unsigned C = 0xffffffffU;
  for (unsigned I=0; I<T->Used; I++) {
    C ^= TraceAt(T,I);
    for (unsigned J=0; J<8; J++) C = (C>>1) ^ ((0U-(C&1)) & 0xedb88320U);
  }
  return ~C;
}
/* 24 data bytes leave room for the INFO prefix and the sequence offset. */
static inline unsigned TraceChunk(const PLQ110_TRACE *T, unsigned At, char *Out) {
  static const char Hex[] = "0123456789ABCDEF";
  if (At >= T->Used) return 0;
  unsigned N = T->Used-At > 24 ? 24 : T->Used-At;
  for (unsigned I=0; I<N; I++) {
    unsigned char C=TraceAt(T,At+I);
    Out[2*I]=Hex[C>>4]; Out[2*I+1]=Hex[C&15];
  }
  Out[2*N]=0;
  return N;
}
#endif
