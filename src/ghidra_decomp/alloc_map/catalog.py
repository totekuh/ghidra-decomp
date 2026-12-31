"""Allocator catalogue and config loader."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

ALLOC_MAP_SCHEMA_VERSION = 2

# ── allocator catalogue ──────────────────────────────────────────────────
#
# Each value is a size-argument spec:
#   {"index": N}          — single argument at position N is the byte count
#   {"product": [A, B]}   — two arguments whose product is the byte count
#   None                  — size is implicit or unknown (strdup, cache allocs)
#
# A spec may also carry "out_param": N for allocators that return the buffer
# through a pointer-to-pointer argument (``os_alloc_mem(ctx, &ptr, size)``,
# ``posix_memalign(&ptr, align, size)``) rather than as the return value. N is
# the argument index of the ``&ptr`` parameter; the written pointer is traced
# forward for stores and forwarding the same way a normal return value is.

DEFAULT_ALLOCATORS: dict[str, dict[str, Any] | None] = {
    # ── Standard libc ───────────────────────────────────────────────────
    "malloc": {"index": 0},
    "calloc": {"product": [0, 1]},
    "realloc": {"index": 1},
    "reallocarray": {"product": [1, 2]},
    "aligned_alloc": {"index": 1},
    "posix_memalign": {"index": 2, "out_param": 0},
    "memalign": {"index": 1},
    "pvalloc": {"index": 0},
    "valloc": {"index": 0},
    "strdup": None,
    "strndup": {"index": 1},
    # ── glibc internals (visible in static binaries) ────────────────────
    "__libc_malloc": {"index": 0},
    "__libc_calloc": {"product": [0, 1]},
    "__libc_memalign": {"index": 1},
    # ── Linux kernel — core slab ────────────────────────────────────────
    "kmalloc": {"index": 0},
    "kzalloc": {"index": 0},
    "kcalloc": {"product": [0, 1]},
    "krealloc": {"index": 1},
    "kvmalloc": {"index": 0},
    "kvzalloc": {"index": 0},
    "kvcalloc": {"product": [0, 1]},
    "vmalloc": {"index": 0},
    "vzalloc": {"index": 0},
    "kmalloc_array": {"product": [0, 1]},
    "devm_kmalloc": {"index": 1},
    "devm_kzalloc": {"index": 1},
    "devm_kcalloc": {"product": [1, 2]},
    "kmem_cache_alloc": None,
    "kmem_cache_alloc_trace": {"index": 2},
    "kmem_cache_zalloc": None,
    "__kmalloc": {"index": 0},
    "kmalloc_node": {"index": 0},
    "kzalloc_node": {"index": 0},
    "kmemdup": {"index": 1},
    "kvmalloc_node": {"index": 0},
    "__alloc_percpu": {"index": 0},
    "__alloc_percpu_gfp": {"index": 0},
    "alloc_pages_exact": {"index": 0},
    # ── Linux kernel — network ──────────────────────────────────────────
    "alloc_skb": {"index": 0},
    "__alloc_skb": {"index": 0},
    "netdev_alloc_skb": {"index": 1},
    "__netdev_alloc_skb": {"index": 1},
    "dev_alloc_skb": {"index": 0},
    "napi_alloc_skb": {"index": 1},
    "__napi_alloc_skb": {"index": 1},
    "netdev_alloc_frag": {"index": 0},
    "napi_alloc_frag": {"index": 0},
    "alloc_etherdev_mqs": {"index": 0},
    "sock_kmalloc": {"index": 1},
    "sock_wmalloc": {"index": 1},
    "sock_alloc_send_skb": {"index": 1},
    "skb_copy": None,
    "skb_clone": None,
    # ── Linux kernel — DMA ──────────────────────────────────────────────
    "dma_alloc_attrs": {"index": 1},
    "dma_alloc_coherent": {"index": 1},
    "dmam_alloc_coherent": {"index": 1},
    "dma_alloc_wc": {"index": 1},
    "dma_alloc_noncoherent": {"index": 1},
    "usb_alloc_coherent": {"index": 1},
    # ── MediaTek / Ralink ───────────────────────────────────────────────
    "os_alloc_mem": {"index": 2, "out_param": 1},
    "os_alloc_mem_suspend": {"index": 2, "out_param": 1},
    "RtmpOsVmalloc": {"index": 0},
    "AdapterBlockAllocateMemory": {"index": 2},
    "RTMP_AllocateFragPacketBuffer": {"index": 1},
    "RTMP_AllocateTxPacketBuffer": {"index": 1},
    "RtmpOSNetPktAlloc": {"index": 1},
    "RTMP_OS_Alloc_RscOnly": {"index": 1},
    "RTMP_OS_Alloc_Rsc": {"index": 2},
    # ── Qualcomm QCA / qcacld ───────────────────────────────────────────
    "qdf_mem_malloc": {"index": 0},
    "qdf_mem_malloc_fl": {"index": 0},
    "qdf_mem_malloc_debug": {"index": 0},
    "qdf_mem_malloc_atomic": {"index": 0},
    "qdf_mem_alloc_consistent": {"index": 2},
    "qdf_nbuf_alloc": {"index": 1},
    "adf_os_mem_alloc": {"index": 1},
    "adf_os_mem_alloc_consistent": {"index": 1},
    "vos_mem_malloc": {"index": 0},
    "A_MALLOC": {"index": 0},
    "A_MALLOC_NOWAIT": {"index": 0},
    # ── Broadcom ────────────────────────────────────────────────────────
    "osl_malloc": {"index": 1},
    "osl_debug_malloc": {"index": 1},
    "brcmu_pkt_buf_get_skb": {"index": 0},
    # ── Intel WiFi ──────────────────────────────────────────────────────
    "iwl_pcie_alloc_dma_ptr": {"index": 2},
    # ── Realtek (out-of-tree drivers) ───────────────────────────────────
    "_rtw_malloc": {"index": 0},
    "_rtw_zmalloc": {"index": 0},
    "_rtw_vmalloc": {"index": 0},
    "rtw_malloc2d": {"index": 2},
    # ── FreeRTOS ────────────────────────────────────────────────────────
    "pvPortMalloc": {"index": 0},
    "pvPortCalloc": {"product": [0, 1]},
    # ── Zephyr ──────────────────────────────────────────────────────────
    "k_malloc": {"index": 0},
    "k_calloc": {"product": [0, 1]},
    "k_aligned_alloc": {"index": 1},
    "k_heap_alloc": {"index": 1},
    "k_heap_aligned_alloc": {"index": 2},
    # ── ESP-IDF ─────────────────────────────────────────────────────────
    "heap_caps_malloc": {"index": 0},
    "heap_caps_calloc": {"product": [0, 1]},
    "heap_caps_realloc": {"index": 1},
    "heap_caps_aligned_alloc": {"index": 1},
    "multi_heap_malloc": {"index": 1},
    # ── LiteOS ──────────────────────────────────────────────────────────
    "LOS_MemAlloc": {"index": 1},
    "LOS_MemAllocAlign": {"index": 1},
    "LOS_MemRealloc": {"index": 2},
    # ── ThreadX / Azure RTOS ────────────────────────────────────────────
    "tx_byte_allocate": {"index": 2},
    "_tx_byte_allocate": {"index": 2},
    "_txe_byte_allocate": {"index": 2},
    # ── VxWorks ─────────────────────────────────────────────────────────
    "cacheDmaMalloc": {"index": 0},
    "memPartAlloc": {"index": 1},
    "memPartAlignedAlloc": {"index": 1},
    # ── NuttX (real functions, not macros) ──────────────────────────────
    "kmm_malloc": {"index": 0},
    "kmm_zalloc": {"index": 0},
    "kmm_calloc": {"product": [0, 1]},
    "mm_malloc": {"index": 1},
    "mm_calloc": {"product": [1, 2]},
    # ── glib ────────────────────────────────────────────────────────────
    "g_malloc": {"index": 0},
    "g_malloc0": {"index": 0},
    "g_try_malloc": {"index": 0},
    "g_try_malloc0": {"index": 0},
    "g_malloc_n": {"product": [0, 1]},
    "g_malloc0_n": {"product": [0, 1]},
    "g_realloc": {"index": 1},
    "g_slice_alloc": {"index": 0},
    "g_slice_alloc0": {"index": 0},
    "g_memdup2": {"index": 1},
    # ── jemalloc ────────────────────────────────────────────────────────
    "je_malloc": {"index": 0},
    "je_calloc": {"product": [0, 1]},
    "je_aligned_alloc": {"index": 1},
    "mallocx": {"index": 0},
    "rallocx": {"index": 1},
    # ── tcmalloc (gperftools) ───────────────────────────────────────────
    "tc_malloc": {"index": 0},
    "tc_calloc": {"product": [0, 1]},
    "tc_memalign": {"index": 1},
    # ── Windows user mode ───────────────────────────────────────────────
    "HeapAlloc": {"index": 2},
    "RtlAllocateHeap": {"index": 2},
    "VirtualAlloc": {"index": 1},
    "VirtualAllocEx": {"index": 2},
    "LocalAlloc": {"index": 1},
    "GlobalAlloc": {"index": 1},
    "CoTaskMemAlloc": {"index": 0},
    "_aligned_malloc": {"index": 0},
    # ── Windows kernel ──────────────────────────────────────────────────
    "ExAllocatePoolWithTag": {"index": 1},
    "ExAllocatePool2": {"index": 1},
    "ExAllocatePool3": {"index": 1},
    "MmAllocateContiguousMemory": {"index": 0},
    "IoAllocateMdl": {"index": 1},
    # ── Apple / macOS / XNU ─────────────────────────────────────────────
    "vm_allocate": {"index": 2},
    "mach_vm_allocate": {"index": 2},
    "CFAllocatorAllocate": {"index": 1},
    "malloc_zone_malloc": {"index": 1},
    "malloc_zone_calloc": {"product": [1, 2]},
    "IOMalloc": {"index": 0},
    "IOMallocAligned": {"index": 0},
    # ── C++ mangled names (Itanium ABI) ─────────────────────────────────
    "_Znwm": {"index": 0},
    "_Znam": {"index": 0},
    "_Znwj": {"index": 0},
    "_Znaj": {"index": 0},
    # ── Rust ────────────────────────────────────────────────────────────
    "__rust_alloc": {"index": 0},
    "__rust_alloc_zeroed": {"index": 0},
    # ── curl memdebug (lib/memdebug.c; CURLDEBUG builds) ────────────────
    # Debug allocators with a stable public signature. The real allocation is
    # an indirect call through the Curl_cmalloc/Curl_ccalloc function pointers
    # and the pointer carries a 16-byte header, so wrapper detection cannot
    # resolve them; they are catalogued directly. The size the caller asks for
    # is the wantedsize argument.
    "curl_dbg_malloc": {"index": 0},
    "curl_dbg_calloc": {"product": [0, 1]},
    "curl_dbg_realloc": {"index": 1},
    "curl_dbg_strdup": None,
    "curl_dbg_strndup": {"index": 1},
    # ── OpenSSL ─────────────────────────────────────────────────────────
    "CRYPTO_malloc": {"index": 0},
    "CRYPTO_zalloc": {"index": 0},
    # ── SQLite ──────────────────────────────────────────────────────────
    "sqlite3_malloc": {"index": 0},
    "sqlite3_malloc64": {"index": 0},
}


def _validate_allocator_entry(name: str, spec: Any, path: Path) -> None:
    """Raise ValueError if *spec* is not a valid size-argument descriptor."""
    if spec is None:
        return
    if not isinstance(spec, dict):
        raise TypeError(
            f"{path}: allocator {name!r}: expected null or object, got {type(spec).__name__}"
        )
    keys = set(spec)
    if "out_param" in keys:
        out_param = spec["out_param"]
        if not isinstance(out_param, int) or isinstance(out_param, bool):
            raise ValueError(
                f"{path}: allocator {name!r}: 'out_param' must be an int, "
                f"got {type(out_param).__name__}"
            )
        if out_param < 0:
            raise ValueError(
                f"{path}: allocator {name!r}: 'out_param' must be non-negative, "
                f"got {out_param}"
            )
        keys = keys - {"out_param"}
    if keys == {"index"}:
        if not isinstance(spec["index"], int) or isinstance(spec["index"], bool):
            raise ValueError(
                f"{path}: allocator {name!r}: 'index' must be an int, "
                f"got {type(spec['index']).__name__}"
            )
        if spec["index"] < 0:
            raise ValueError(
                f"{path}: allocator {name!r}: 'index' must be non-negative, "
                f"got {spec['index']}"
            )
    elif keys == {"product"}:
        prod = spec["product"]
        if (
            not isinstance(prod, list)
            or len(prod) != 2
            or not all(isinstance(v, int) and not isinstance(v, bool) for v in prod)
        ):
            raise ValueError(
                f"{path}: allocator {name!r}: 'product' must be a list of two ints"
            )
        if any(v < 0 for v in prod):
            raise ValueError(
                f"{path}: allocator {name!r}: 'product' values must be non-negative"
            )
    else:
        raise ValueError(
            f"{path}: allocator {name!r}: unknown keys {keys}; expected "
            "{{'index': N}} or {{'product': [A, B]}} (optionally with "
            "'out_param': N) or null"
        )


def load_allocators(
    config_path: Path | None = None,
) -> dict[str, dict[str, Any] | None]:
    """Return the allocator catalogue, optionally extended by a JSON config."""
    allocators = dict(DEFAULT_ALLOCATORS)
    if config_path is not None:
        with open(config_path, encoding="utf-8") as fh:
            user = json.load(fh)
        if not isinstance(user, dict):
            raise ValueError(
                f"{config_path}: expected a JSON object at top level, "
                f"got {type(user).__name__}"
            )
        for name, spec in user.items():
            _validate_allocator_entry(name, spec, config_path)
        allocators.update(user)
    return allocators
