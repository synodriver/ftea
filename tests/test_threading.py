import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Lock

from ftea import TEA, encrypt_len


class TestTEAThreading(unittest.TestCase):
    def test_one_instance_per_thread(self):
        workers = 4
        start = Barrier(workers, timeout=10)

        def round_trip(worker):
            tea = TEA(bytes([worker]) * 16)
            out = bytearray(encrypt_len(1024))
            start.wait()
            for sequence in range(32):
                message = bytes([worker, sequence]) * 512
                size = tea.encrypt_qq_into(message, out)
                self.assertEqual(size, len(out))
                self.assertEqual(tea.decrypt_qq(out), message)

        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(round_trip, range(workers)))

    def test_shared_instance_with_caller_lock(self):
        workers = 4
        start = Barrier(workers, timeout=10)
        shared = TEA(bytes(16))
        lock = Lock()

        def round_trip(worker):
            key = bytes([worker + 1]) * 16
            reference = TEA(key)
            start.wait()
            for sequence in range(32):
                message = bytes([worker, sequence]) * 512
                ciphertext = reference.encrypt_qq(message)
                with lock:
                    shared.key = key
                    self.assertEqual(shared.key, key)
                    self.assertEqual(shared.decrypt_qq(ciphertext), message)
                    encrypted = shared.encrypt_qq(message)
                self.assertEqual(reference.decrypt_qq(encrypted), message)

        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(round_trip, range(workers)))


if __name__ == "__main__":
    unittest.main()
