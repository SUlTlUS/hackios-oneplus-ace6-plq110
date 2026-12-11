/* SPDX-License-Identifier: MIT */
#ifndef PLQ110_LIVE_LOG_ABI_H
#define PLQ110_LIVE_LOG_ABI_H

#define PLQ110_LIVE_LOG_GUID {0xb024b400, 0x3e83, 0x4278, {0xa6,0x9f,0x41,0x79,0xac,0x20,0x27,0x0b}}
#define PLQ110_LIVE_LOG_ABI 1u
#define PLQ110_LIVE_HEAD (256u * 1024u)
#define PLQ110_LIVE_RING (1024u * 1024u)
#define PLQ110_LIVE_CAPACITY (PLQ110_LIVE_HEAD + PLQ110_LIVE_RING)

struct plq110_live_source {
    const volatile unsigned char *log;
    const volatile unsigned int *length;
    const volatile unsigned int *ring_at;
    const volatile unsigned char *wrapped;
};

struct plq110_live_usb {
    unsigned long long version;
    unsigned long long (*prepare)(const struct plq110_live_source *);
    void (*serve)(void);
};

#endif
