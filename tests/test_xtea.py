import unittest
from ctypes import c_int, sizeof

from ftea import XTEA, declen, enclen


class TestXTEA(unittest.TestCase):
    def test_cbc_vector_and_iv_update(self):
        cipher = XTEA(bytes(range(16)))
        message = b"Hello World!"
        initial_iv = bytes(range(8))
        expected = bytes.fromhex("50f834715cb722f4 e440b46888897e7a")

        iv = bytearray(initial_iv)
        encoded = cipher.encode(message, iv)
        self.assertIsInstance(encoded, bytes)
        self.assertEqual(encoded, expected)
        self.assertEqual(iv, expected[-8:])

        iv = bytearray(initial_iv)
        decoded = cipher.decode(expected, iv)
        self.assertIsInstance(decoded, bytes)
        self.assertEqual(decoded, message)
        self.assertEqual(iv, expected[-8:])

        iv = bytearray(initial_iv)
        ciphertext = bytearray(len(expected))
        self.assertEqual(cipher.encode_into(message, ciphertext, iv), len(expected))
        self.assertEqual(ciphertext, expected)
        self.assertEqual(iv, expected[-8:])

        iv = bytearray(initial_iv)
        plaintext = bytearray(len(expected))
        size = cipher.decode_into(expected, plaintext, iv)
        self.assertEqual(size, len(message))
        self.assertEqual(plaintext[:size], message)
        self.assertEqual(iv, expected[-8:])

    def test_lengths_and_padding(self):
        cipher = XTEA(bytes(range(16)))
        for size in range(18):
            with self.subTest(size=size):
                message = bytes(range(size))
                padded_size = size + (8 - size % 8)
                self.assertEqual(enclen(size), padded_size)
                self.assertEqual(declen(padded_size), padded_size)

                ciphertext = bytearray(padded_size)
                written = cipher.encode_into(message, ciphertext, bytearray(8))
                self.assertEqual(written, padded_size)

                self.assertEqual(cipher.encode(message, bytearray(8)), ciphertext)
                self.assertEqual(cipher.decode(bytes(ciphertext), bytearray(8)), message)
                plaintext = bytearray(size)
                decoded = cipher.decode_into(bytes(ciphertext), plaintext, bytearray(8))
                self.assertEqual(decoded, size)
                self.assertEqual(plaintext[:decoded], message)

    def test_key_and_iv_lengths(self):
        for length in (0, 15, 17):
            with self.subTest(key_length=length), self.assertRaises(ValueError):
                XTEA(bytes(length))

        cipher = XTEA(bytes(16))
        ciphertext = cipher.encode(b"test", bytearray(8))
        for length in (0, 7, 9):
            iv = bytearray(length)
            out = bytearray(b"sentinel")
            for method, args in (
                (cipher.encode, (b"test", iv)),
                (cipher.encode_into, (b"test", out, iv)),
                (cipher.decode, (ciphertext, iv)),
                (cipher.decode_into, (ciphertext, out, iv)),
            ):
                with self.subTest(method=method.__name__, iv_length=length):
                    with self.assertRaises(ValueError):
                        method(*args)
                    self.assertEqual(iv, bytes(length))
                    self.assertEqual(out, b"sentinel")

    def test_invalid_ciphertext_lengths(self):
        cipher = XTEA(bytes(16))
        for length in (0, 1, 7, 9, 15, 17):
            with self.subTest(length=length):
                iv = bytearray(8)
                out = bytearray(b"unchanged output")
                with self.assertRaises(ValueError):
                    cipher.decode(bytes(length), iv)
                with self.assertRaises(ValueError):
                    cipher.decode_into(bytes(length), out, iv)
                self.assertEqual(iv, bytes(8))
                self.assertEqual(out, b"unchanged output")

    def test_invalid_padding(self):
        cipher = XTEA(bytes(16))
        ciphertext = cipher.encode(b"1234567890", bytearray(8))
        # The last block has six padding bytes. Alter the preceding CBC block
        # to exercise a zero count, an oversized count, and inconsistent bytes.
        for index, mask in ((7, 6), (7, 15), (2, 1)):
            with self.subTest(index=index, mask=mask):
                data = bytearray(ciphertext)
                data[index] ^= mask
                iv = bytearray(8)
                out = bytearray(b"unchanged output")
                with self.assertRaises(ValueError):
                    cipher.decode(data, iv)
                with self.assertRaises(ValueError):
                    cipher.decode_into(data, out, iv)
                self.assertEqual(iv, bytes(8))
                self.assertEqual(out, b"unchanged output")

    def test_output_capacity(self):
        cipher = XTEA(bytes(16))
        message = b"123456789"
        ciphertext = cipher.encode(message, bytearray(8))
        for method, source, size in (
            (cipher.encode_into, message, len(ciphertext) - 1),
            (cipher.decode_into, ciphertext, len(message) - 1),
        ):
            with self.subTest(method=method.__name__):
                out = bytearray(b"!" * size)
                iv = bytearray(8)
                with self.assertRaises(ValueError):
                    method(source, out, iv)
                self.assertEqual(out, b"!" * size)
                self.assertEqual(iv, bytes(8))

    def test_c_int_length_limits(self):
        int_max = (1 << (sizeof(c_int) * 8 - 1)) - 1
        self.assertEqual(enclen(int_max - 8), int_max - 7)
        self.assertEqual(declen(int_max), int_max)
        with self.assertRaises(OverflowError):
            enclen(int_max - 7)
        with self.assertRaises(OverflowError):
            declen(int_max + 1)
        for length_func in (enclen, declen):
            with self.assertRaises(ValueError):
                length_func(-1)


if __name__ == "__main__":
    unittest.main()
