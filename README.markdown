<h1 align="center"><i>✨ ftea ✨ </i></h1>

<h3 align="center">The python binding for <a href="https://github.com/synodriver/simple-crypto">simple-crypto</a> </h3>



[![pypi](https://img.shields.io/pypi/v/ftea.svg)](https://pypi.org/project/ftea/)
![python](https://img.shields.io/pypi/pyversions/ftea)
![implementation](https://img.shields.io/pypi/implementation/ftea)
![wheel](https://img.shields.io/pypi/wheel/ftea)
![license](https://img.shields.io/github/license/synodriver/ftea.svg)
![action](https://img.shields.io/github/workflow/status/synodriver/ftea/build%20wheel)


### 使用

- 加密解密
```python
from ftea import TEA

tea = TEA(bytes(16))

encoded = tea.encrypt_qq(b"haha")
print(tea.decrypt_qq(encoded))

```

### 多线程使用

每个线程可以持有独立的 `TEA` 实例，并行加解密。这种用法无需给实例加锁。

如果多个线程共享一个 `TEA` 实例，请为该实例创建一把 `threading.Lock`，所有线程都用这把锁保护对 `key` 的读写和所有加解密调用。如果某次操作需要先换密钥再加密，这两步应放在同一个 `with` 块中。常规 CPython 和自由线程 CPython 都适用这一约定，因为加解密调用会释放 GIL。

```python
from threading import Lock

from ftea import TEA

shared_tea = TEA(bytes(16))
tea_lock = Lock()

def encrypt_with_key(key, data):
    with tea_lock:
        shared_tea.key = key
        return shared_tea.encrypt_qq(data)
```

并行调用 `*_into` 时，各线程应使用各自的输出缓冲区。输入数据和 `sumtable` 可以共享，但在调用期间必须保持只读。`XTEA.encode_into` 和 `XTEA.decode_into` 会原地更新 `iv`，并行调用时也应使用各自的 `iv`。

### 公开函数
```python
class TEA:
    key: bytes = ...
    @classmethod
    def __init__(self, key: bytes) -> None: ...
    def decrypt(self, text: bytes, sumtable: bytes) -> bytes: ...
    def decrypt_into(self, text: bytes, sumtable: bytes, out: bytearray) -> int: ...
    def decrypt_native_endian(self, text: bytes, sumtable: bytes) -> bytes: ...
    def decrypt_native_endian_into(self,text: bytes, sumtable: bytes, out: bytearray) -> int: ...
    def decrypt_qq(self, text: bytes) -> bytes: ...
    def decrypt_qq_into(self, text: bytes, out: bytearray) -> int: ...
    def encrypt(self, text: bytes, sumtable: bytes) -> bytes: ...
    def encrypt_into(self, text: bytes, sumtable: bytes, out: bytearray) -> int: ...
    def encrypt_native_endian(self, text: bytes, sumtable: bytes) -> bytes: ...
    def encrypt_native_endian_into(self, text: bytes, sumtable: bytes, out: bytearray) -> int: ...
    def encrypt_qq(self,  text: bytes) -> bytes: ...
    def encrypt_qq_into(self, text: bytes, out: bytearray) -> int: ...

def encrypt_len(src: int) -> int: ...
```
