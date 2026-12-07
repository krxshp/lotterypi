"""ctypes bindings for the public libsha256d ABI."""

import ctypes as ct
import os
from functools import lru_cache
from pathlib import Path

from lottery_miner.bitcoin import hash_meets_target

MAX_NONCE = (1 << 32) - 1
IMPL_SCALAR = 0
IMPL_NEON = 1
IMPL_ARMV8_CRYPTO = 2
_LIB_NAME = "libsha256d.so"
_MIDSTATE = ct.c_uint32 * 8
_BYTES_OUT = ct.POINTER(ct.c_uint8)


class NativeHashUnavailable(RuntimeError):
    """The native hasher could not be loaded."""


class NativeHasher:
    def __init__(self, library: ct.CDLL) -> None:
        self._library = library
        library.sha256d_best_impl.argtypes = []
        library.sha256d_best_impl.restype = ct.c_int
        library.sha256d_impl_name.argtypes = [ct.c_int]
        library.sha256d_impl_name.restype = ct.c_char_p
        library.sha256d_hash.argtypes = [ct.c_char_p, ct.c_size_t, _BYTES_OUT]
        library.sha256d_hash.restype = None
        if hasattr(library, "sha256d_hash_impl"):
            library.sha256d_hash_impl.argtypes = [ct.c_int, ct.c_char_p, ct.c_size_t, _BYTES_OUT]
            library.sha256d_hash_impl.restype = None
        library.sha256d_midstate_from_header.argtypes = [ct.c_char_p, _MIDSTATE, _BYTES_OUT]
        library.sha256d_midstate_from_header.restype = None
        library.sha256d_scan.argtypes = [
            _MIDSTATE, ct.c_char_p, ct.c_uint32, ct.c_uint32, ct.c_uint32,
            ct.c_char_p, ct.c_int, ct.POINTER(ct.c_uint32), _BYTES_OUT,
        ]
        library.sha256d_scan.restype = ct.c_uint64
        if hasattr(library, "sha256d_scan_threaded"):
            library.sha256d_scan_threaded.argtypes = [
                _MIDSTATE, ct.c_char_p, ct.c_uint32, ct.c_uint32,
                ct.c_char_p, ct.c_int, ct.c_int, ct.POINTER(ct.c_uint32), _BYTES_OUT,
            ]
            library.sha256d_scan_threaded.restype = ct.c_uint64
        self._impl = library.sha256d_best_impl()
        name = library.sha256d_impl_name(self._impl)
        if not name:
            raise NativeHashUnavailable(f"unknown SHA-256d implementation {self._impl}")
        self.best_impl = self._impl
        self.best_impl_name = name.decode("ascii")

    def impl_name(self, impl: int) -> str:
        name = self._library.sha256d_impl_name(impl)
        return name.decode("ascii") if name else f"impl-{impl}"

    def available_impls(self) -> list[int]:
        """Return runtime-available implementation IDs (e.g. [0], [0, 1], or [0, 1, 2])."""
        return list(range(IMPL_SCALAR, self._impl + 1))

    def sha256d_hash(self, data: bytes, impl: int | None = None) -> bytes:
        digest = (ct.c_uint8 * 32)()
        if impl is None:
            self._library.sha256d_hash(data, len(data), digest)
        else:
            self._library.sha256d_hash_impl(impl, data, len(data), digest)
        return bytes(digest)

    def midstate_from_header(self, header: bytes) -> tuple[ct.Array, bytes]:
        if len(header) != 80:
            raise ValueError("a Bitcoin block header must contain 80 bytes")
        midstate = _MIDSTATE()
        tail = (ct.c_uint8 * 16)()
        self._library.sha256d_midstate_from_header(header, midstate, tail)
        return midstate, bytes(tail)

    def scan(
        self, midstate: ct.Array, tail: bytes, nonce_start: int, count: int,
        stride: int, target_be: bytes, impl: int | None = None,
    ) -> tuple[int, int | None, bytes | None]:
        """Return hashes performed, an optional hit nonce, and its raw digest."""
        if len(tail) != 16 or len(target_be) != 32:
            raise ValueError("scan requires a 16-byte tail and 32-byte target")
        if not (0 <= nonce_start <= MAX_NONCE and 0 <= count <= MAX_NONCE
                and 1 <= stride <= MAX_NONCE):
            raise ValueError("scan start, count, and positive stride must fit in uint32")
        if count == 0:
            return 0, None, None
        last_nonce = nonce_start + (count - 1) * stride
        if last_nonce > MAX_NONCE:
            raise ValueError("scan range crosses the uint32 nonce boundary")

        found_nonce = ct.c_uint32(MAX_NONCE)
        found_hash = (ct.c_uint8 * 32)()
        if last_nonce == MAX_NONCE:
            # The final nonce and the no-hit sentinel share the same value.
            # Seed the buffer above the target so an unwritten digest is a miss.
            found_hash[:] = b"\xff" * 32
        selected = self._impl if impl is None else impl
        hashed = self._library.sha256d_scan(
            midstate, tail, nonce_start, count, stride, target_be, selected,
            ct.byref(found_nonce), found_hash,
        )
        if found_nonce.value != MAX_NONCE:
            return hashed, found_nonce.value, bytes(found_hash)
        if last_nonce == MAX_NONCE:
            digest = bytes(found_hash)
            if hashed == count and hash_meets_target(digest, target_be):
                return hashed, MAX_NONCE, digest
        return hashed, None, None

    def scan_threaded(
        self, midstate: ct.Array, tail: bytes, nonce_start: int, count: int,
        target_be: bytes, nthreads: int = 4, impl: int | None = None,
    ) -> tuple[int, int | None, bytes | None]:
        """Threaded midstate scan across nthreads cores (stride=1 total nonce space)."""
        if len(tail) != 16 or len(target_be) != 32:
            raise ValueError("scan_threaded requires a 16-byte tail and 32-byte target")
        if not (0 <= nonce_start <= MAX_NONCE and 0 <= count <= MAX_NONCE):
            raise ValueError("scan_threaded start and count must fit in uint32")
        if count == 0:
            return 0, None, None

        found_nonce = ct.c_uint32(MAX_NONCE)
        found_hash = (ct.c_uint8 * 32)()
        last_nonce = nonce_start + count - 1
        covers_max = last_nonce >= MAX_NONCE
        if covers_max:
            found_hash[:] = b"\xff" * 32
        selected = self._impl if impl is None else impl
        hashed = self._library.sha256d_scan_threaded(
            midstate, tail, nonce_start, count, target_be, selected, nthreads,
            ct.byref(found_nonce), found_hash,
        )
        if found_nonce.value != MAX_NONCE:
            return hashed, found_nonce.value, bytes(found_hash)
        if covers_max:
            digest = bytes(found_hash)
            if hash_meets_target(digest, target_be):
                return hashed, MAX_NONCE, digest
        return hashed, None, None


@lru_cache(maxsize=1)
def load_native_hasher() -> NativeHasher:
    package = Path(__file__).resolve().parent
    directories = [package, package.parent / "native"]
    search_path = os.environ.get("LD_LIBRARY_PATH")
    if search_path:
        directories.extend(Path(entry) for entry in search_path.split(os.pathsep))
    candidates = [str((directory / _LIB_NAME).resolve()) for directory in directories]
    errors = []
    for candidate in dict.fromkeys([*candidates, _LIB_NAME]):
        if candidate != _LIB_NAME and not Path(candidate).is_file():
            continue
        try:
            return NativeHasher(ct.CDLL(candidate))
        except (OSError, AttributeError, NativeHashUnavailable) as exc:
            errors.append(f"{candidate}: {exc}")
    raise NativeHashUnavailable(
        f"Could not load {_LIB_NAME}. Build it in native/ or add its directory "
        f"to LD_LIBRARY_PATH. {' | '.join(errors)}"
    )


def best_impl_name() -> str:
    return load_native_hasher().best_impl_name


def sha256d_hash(data: bytes) -> bytes:
    return load_native_hasher().sha256d_hash(data)


def midstate_from_header(header: bytes) -> tuple[ct.Array, bytes]:
    return load_native_hasher().midstate_from_header(header)


def scan(
    midstate: ct.Array, tail: bytes, nonce_start: int, count: int,
    stride: int, target_be: bytes,
) -> tuple[int, int | None, bytes | None]:
    return load_native_hasher().scan(midstate, tail, nonce_start, count, stride, target_be)
