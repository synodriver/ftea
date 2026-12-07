# cython: language_level=3
cimport cython
from cpython.bytes cimport PyBytes_AS_STRING, PyBytes_FromStringAndSize
from libc.limits cimport INT_MAX
from libc.stdint cimport uint8_t
from libc.string cimport memcpy

from ftea.xtea cimport (xtea_declen, xtea_decodecbc, xtea_enclen, xtea_encode,
                        xtea_setkey, xtea_t)


cpdef inline int enclen(Py_ssize_t l) except -1:
    if l < 0:
        raise ValueError("length must be non-negative")
    if l > INT_MAX - 8:
        raise OverflowError("padded length exceeds the XTEA C int limit")
    return xtea_enclen(<int>l)

cpdef inline int declen(Py_ssize_t l) except -1:
    if l < 0:
        raise ValueError("length must be non-negative")
    if l > INT_MAX:
        raise OverflowError("ciphertext length exceeds the XTEA C int limit")
    return xtea_declen(<int>l)


cdef inline void check_iv(uint8_t[::1] iv) except *:
    if iv.shape[0] != 8:
        raise ValueError("iv must be exactly 8 bytes")


@cython.freelist(8)
@cython.no_gc
@cython.final
cdef class XTEA:
    cdef xtea_t _tea
    def __cinit__(self, const uint8_t[::1] key):
        if key.shape[0] != 16:
            raise ValueError("key must be exactly 16 bytes")
        xtea_setkey(&self._tea, <const unsigned char*>&key[0])

    cdef int _encode(self, const uint8_t[::1] data, uint8_t *outbuf,
                     uint8_t[::1] iv, int expected) except -1:
        cdef const uint8_t *src = <const uint8_t *>b""
        cdef int written
        if data.shape[0]:
            src = &data[0]
        with nogil:
            written = xtea_encode(&self._tea, outbuf, src, <int>data.shape[0], &iv[0])
        if written != expected:
            raise ValueError("XTEA encryption failed")
        return written

    cpdef bytes encode(self, const uint8_t[::1] data, uint8_t[::1] iv):
        check_iv(iv)
        cdef int size = enclen(data.shape[0])
        cdef bytes result = PyBytes_FromStringAndSize(NULL, size)
        self._encode(data, <uint8_t *>PyBytes_AS_STRING(result), iv, size)
        return result

    cpdef inline int encode_into(self, const uint8_t[::1] data, uint8_t[::1] outbuf, uint8_t[::1] iv):
        check_iv(iv)
        cdef int size = enclen(data.shape[0])
        if outbuf.shape[0] < size:
            raise ValueError("output buffer is too small")
        return self._encode(data, &outbuf[0], iv, size)

    cdef int _decode_tail(self, const uint8_t[::1] data, uint8_t[::1] iv,
                          uint8_t tail[8], uint8_t final_iv[8]) except -1:
        check_iv(iv)
        if data.shape[0] > INT_MAX:
            raise OverflowError("ciphertext length exceeds the XTEA C int limit")
        if data.shape[0] < 8 or data.shape[0] % 8:
            raise ValueError("ciphertext length must be a positive multiple of 8")

        # Decrypt the last CBC block first so padding and output capacity can
        # be checked before writing to the caller's output buffer or IV.
        cdef int prefix = <int>data.shape[0] - 8
        if prefix:
            memcpy(final_iv, &data[prefix - 8], 8)
        else:
            memcpy(final_iv, &iv[0], 8)
        if xtea_decodecbc(&self._tea, tail, &data[prefix], 8, final_iv) != 0:
            raise ValueError("XTEA decryption failed")
        cdef int padding = tail[7]
        cdef int i
        if not 1 <= padding <= 8:
            raise ValueError("invalid PKCS#7 padding")
        for i in range(8 - padding, 7):
            if tail[i] != padding:
                raise ValueError("invalid PKCS#7 padding")
        return <int>data.shape[0] - padding

    cdef void _finish_decode(self, const uint8_t[::1] data, uint8_t[::1] iv,
                             uint8_t *outbuf, int size, uint8_t tail[8],
                             uint8_t final_iv[8]) except *:
        cdef int prefix = <int>data.shape[0] - 8
        cdef int status
        if prefix:
            with nogil:
                status = xtea_decodecbc(&self._tea, outbuf, &data[0], prefix, &iv[0])
            if status != 0:
                raise ValueError("XTEA decryption failed")
        if size > prefix:
            memcpy(outbuf + prefix, tail, size - prefix)
        memcpy(&iv[0], final_iv, 8)

    cpdef bytes decode(self, const uint8_t[::1] data, uint8_t[::1] iv):
        cdef uint8_t tail[8]
        cdef uint8_t final_iv[8]
        cdef int size = self._decode_tail(data, iv, tail, final_iv)
        cdef bytes result = PyBytes_FromStringAndSize(NULL, size)
        self._finish_decode(data, iv, <uint8_t *>PyBytes_AS_STRING(result),
                            size, tail, final_iv)
        return result

    cpdef inline int decode_into(self, const uint8_t[::1] data, uint8_t[::1] outbuf, uint8_t[::1] iv):
        cdef uint8_t tail[8]
        cdef uint8_t final_iv[8]
        cdef int size = self._decode_tail(data, iv, tail, final_iv)
        cdef uint8_t *dst = NULL
        if outbuf.shape[0] < size:
            raise ValueError("output buffer is too small")
        if size:
            dst = &outbuf[0]
        self._finish_decode(data, iv, dst, size, tail, final_iv)
        return size
