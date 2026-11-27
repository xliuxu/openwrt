#include <string.h>
#include <stdlib.h>
/* SPDX-License-Identifier: GPL-2.0-only */
#include "pond.h"
#include <errno.h>
#include <fcntl.h>
#include <mbedtls/cipher.h>
#include <mbedtls/cmac.h>
#include <unistd.h>
static const uint8_t enhanced_psk[16] = {1, 2,	3,  4,	5,  6,	7,  8,
					 9, 10, 11, 12, 13, 14, 15, 0};
static const uint8_t msk_name_identity[16] = {
    0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93,
    0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93};
int pond_cmac(const uint8_t key[16], const uint8_t *msg, size_t len,
	      uint8_t out[16])
{
	static const uint8_t empty = 0;
	const mbedtls_cipher_info_t *info =
	    mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB);
	if (!info)
		return -1;
	return mbedtls_cipher_cmac(info, key, 128, msg ? msg : &empty, len,
				   out);
}
int pond_random(uint8_t *out, size_t n)
{
	int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	size_t off = 0;
	while (off < n) {
		ssize_t r = read(fd, out + off, n - off);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0) {
			int e = r < 0 ? errno : EIO;
			close(fd);
			errno = e;
			return -1;
		}
		off += (size_t)r;
	}
	close(fd);
	return 0;
}
static void calculate(const uint8_t *olt, const uint8_t *onu, size_t count,
		      const uint8_t *identity, size_t idlen, bool oltfirst,
		      uint8_t out[16])
{
	size_t n = 1 + count * 32 + idlen, off = 0;
	uint8_t *buf = malloc(n);
	if (!buf) {
		memset(out, 0, 16);
		return;
	}
	buf[off++] = 1;
	const uint8_t *first = oltfirst ? olt : onu,
		      *second = oltfirst ? onu : olt;
	memcpy(buf + off, first, count * 16);
	off += count * 16;
	memcpy(buf + off, second, count * 16);
	off += count * 16;
	if (idlen)
		memcpy(buf + off, identity, idlen);
	pond_cmac(enhanced_psk, buf, n, out);
	free(buf);
}
void pond_omci_auth_result(const uint8_t *olt, const uint8_t *onu, size_t count,
			   const uint8_t identity[8], bool oltfirst,
			   uint8_t out[16])
{
	calculate(olt, onu, count, identity, 8, oltfirst, out);
}
void pond_omci_msk(const uint8_t *olt, const uint8_t *onu, size_t count,
		   const uint8_t *identity, size_t idlen, uint8_t out[16])
{
	size_t n = count * 32 + idlen, off = 0;
	uint8_t *buf = malloc(n ? n : 1);
	if (!buf) {
		memset(out, 0, 16);
		return;
	}
	memcpy(buf + off, olt, count * 16);
	off += count * 16;
	memcpy(buf + off, onu, count * 16);
	off += count * 16;
	if (idlen)
		memcpy(buf + off, identity, idlen);
	pond_cmac(enhanced_psk, buf, n, out);
	free(buf);
}
void pond_omci_msk_name(const uint8_t *olt, const uint8_t *onu, size_t count,
			uint8_t out[16])
{
	pond_omci_msk(olt, onu, count, msk_name_identity,
		      sizeof(msk_name_identity), out);
}
