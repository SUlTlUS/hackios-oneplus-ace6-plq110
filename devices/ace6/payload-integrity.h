/* SPDX-License-Identifier: MIT
 * IEEE CRC-32 for an EFI-owned XNUP. This early firmware has no RuntimeDxe
 * to install the optional CalculateCrc32 boot-service implementation.
 */
#ifndef PLQ110_PAYLOAD_INTEGRITY_H
#define PLQ110_PAYLOAD_INTEGRITY_H

static uint32_t
plq110_payload_crc32(const uint8_t *bytes, uint64_t size)
{
	uint32_t table[256], crc = 0xffffffffu;
	for (unsigned i = 0; i < 256; ++i) {
		uint32_t value = i;
		for (unsigned bit = 0; bit < 8; ++bit)
			value = (value >> 1) ^ ((0u - (value & 1u)) & 0xedb88320u);
		table[i] = value;
	}
	for (uint64_t i = 0; i < size; ++i)
		crc = table[(crc ^ bytes[i]) & 0xffu] ^ (crc >> 8);
	return ~crc;
}
#endif
