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
IMPL_NEON_HYBRID = 3
ALL_IMPLS = (IMPL_SCALAR, IMPL_NEON, IMPL_ARMV8_CRYPTO, IMPL_NEON_HYBRID)
_BACKEND_ALIASES = {
    "scalar": IMPL_SCALAR,
    "neon": IMPL_NEON,
    "crypto": IMPL_ARMV8_CRYPTO,
    "armv8-crypto": IMPL_ARMV8_CRYPTO,
    "neon+scalar": IMPL_NEON_HYBRID,
    "neon-hybrid": IMPL_NEON_HYBRID,
    "hybrid": IMPL_NEON_HYBRID,
}
_LIB_NAME = "libsha256d.so"
_MIDSTATE = ct.c_uint32 * 8
_BYTES_OUT = ct.POINTER(ct.c_uint8)


class _Sha256dHit(ct.Structure):
    _fields_ = [
        ("nonce", ct.c_uint32),
        ("hash", ct.c_uint8 * 32),
    ]


class NativeHashUnavailable(RuntimeError):
    """The native hasher could not be loaded."""


class NativeHasher:
    def __init__(self, library: ct.CDLL) -> None:
        self._library = library
        library.sha256d_best_impl.argtypes = []
        library.sha256d_best_impl.restype = ct.c_int
        if hasattr(library, "sha256d_impl_available"):
            library.sha256d_impl_available.argtypes = [ct.c_int]
            library.sha256d_impl_available.restype = ct.c_int
        library.sha256d_impl_name.argtypes = [ct.c_int]
        library.sha256d_impl_name.restype = ct.c_char_p
        if hasattr(library, "sha256d_crypto_variant_name"):
            library.sha256d_crypto_variant_name.argtypes = []
            library.sha256d_crypto_variant_name.restype = ct.c_char_p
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
        self.supports_multi_scan = hasattr(library, "sha256d_scan_threaded_multi")
        if self.supports_multi_scan:
            library.sha256d_scan_threaded_multi.argtypes = [
                _MIDSTATE, ct.c_char_p, ct.c_uint32, ct.c_uint32,
                ct.c_char_p, ct.c_int, ct.c_int, ct.POINTER(ct.c_int),
                ct.POINTER(_Sha256dHit), ct.c_uint32, ct.POINTER(ct.c_uint32),
            ]
            library.sha256d_scan_threaded_multi.restype = ct.c_uint64
        self._impl = library.sha256d_best_impl()
        name = library.sha256d_impl_name(self._impl)
        if not name:
            raise NativeHashUnavailable(f"unknown SHA-256d implementation {self._impl}")
        self.best_impl = self._impl
        self.best_impl_name = name.decode("ascii")

    def impl_name(self, impl: int) -> str:
        name = self._library.sha256d_impl_name(impl)
        return name.decode("ascii") if name else f"impl-{impl}"

    def crypto_variant_name(self) -> str | None:
        """Return the active ARMv8 SHA2 crypto variant name, or None if unavailable."""
        if not hasattr(self._library, "sha256d_crypto_variant_name"):
            return None
        name = self._library.sha256d_crypto_variant_name()
        return name.decode("ascii") if name else None

    def available_impls(self) -> list[int]:
        """Return runtime-available implementation IDs (e.g. [0], [0, 1, 3], or [0, 1, 2, 3])."""
        if hasattr(self._library, "sha256d_impl_available"):
            return [impl for impl in ALL_IMPLS if self._library.sha256d_impl_available(impl)]
        return list(range(IMPL_SCALAR, self._impl + 1))

    def resolve_impl(self, backend: str | int | None = None) -> int:
        """Resolve a backend name or ID to an available impl, or raise ValueError."""
        if backend is None:
            return self._impl
        if isinstance(backend, int):
            target = backend
        else:
            key = str(backend).strip().lower()
            if not key or key == "auto":
                return self._impl
            if key not in _BACKEND_ALIASES:
                raise ValueError(f"unknown SHA-256d backend {backend!r}")
            target = _BACKEND_ALIASES[key]
        if target not in self.available_impls():
            raise ValueError(f"SHA-256d backend {self.impl_name(target)!r} is unavailable")
        return target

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

    def scan_threaded_multi(
        self,
        midstate: ct.Array,
        tail: bytes,
        nonce_start: int,
        count: int,
        target_be: bytes,
        nthreads: int = 4,
        impl: int | None = None,
        abort_flag: ct.c_int | None = None,
        max_hits: int = 256,
    ) -> tuple[int, list[tuple[int, bytes]]]:
        """Multi-hit, abortable threaded midstate scan across nthreads cores."""
        if len(tail) != 16 or len(target_be) != 32:
            raise ValueError("scan_threaded_multi requires a 16-byte tail and 32-byte target")
        if not (0 <= nonce_start <= MAX_NONCE and 0 <= count <= MAX_NONCE):
            raise ValueError("scan_threaded_multi start and count must fit in uint32")
        if count == 0:
            return 0, []
        if max_hits < 1:
            raise ValueError("max_hits must be positive")
        if abort_flag is not None and abort_flag.value:
            return 0, []

        selected = self._impl if impl is None else impl
        if self.supports_multi_scan:
            hit_buf = (_Sha256dHit * max_hits)()
            hit_count = ct.c_uint32(0)
            abort_ptr = ct.byref(abort_flag) if abort_flag is not None else None
            hashed = int(
                self._library.sha256d_scan_threaded_multi(
                    midstate, tail, nonce_start, count, target_be, selected,
                    nthreads, abort_ptr, hit_buf, max_hits, ct.byref(hit_count),
                )
            )
            hits = [
                (int(hit_buf[i].nonce), bytes(hit_buf[i].hash))
                for i in range(int(hit_count.value))
            ]
            return hashed, hits

        # Fallback for an older libsha256d.so that lacks sha256d_scan_threaded_multi.
        total_hashed = 0
        hits: list[tuple[int, bytes]] = []
        cur = nonce_start
        remaining = count
        while remaining > 0:
            if abort_flag is not None and abort_flag.value:
                break
            hashed, hit_nonce, hit_digest = self.scan_threaded(
                midstate, tail, cur, remaining, target_be, nthreads=nthreads, impl=selected,
            )
            total_hashed += int(hashed)
            if hit_nonce is None:
                break
            hits.append((hit_nonce, hit_digest))
            if len(hits) >= max_hits:
                break
            advanced = (hit_nonce - cur) + 1
            if advanced >= remaining:
                break
            cur = (hit_nonce + 1) & MAX_NONCE
            remaining -= advanced
        return total_hashed, hits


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
