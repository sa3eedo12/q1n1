#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Launch a Surface Pro 11 stick bundle (SNAPMON.BIN + SNAPREP.BIN + GUEST.DAT +
PIN.DAT + REPORT.DAT) over the SP11 EL2 USB-C CDC-ACM proxy (Q1N1-CDC.EFI).

Host-only launcher: connects to SP11-Q1N1-EL2, validates the UEFI memory map and
PIN.DAT constraints fail-closed, uploads the bundle into verified stage/heap/
EfiConventionalMemory regions, invokes SNAPMON.BIN and SNAPREP.BIN via
Q1N1-CDC's ABI v1 payload launch service, and reads back the RAM console log and
full REPORT.DAT over USB-C.

Examples:
  python3 tools/sp11-usb-launch.py /path/to/bundle/SP11 --dry-run
  python3 tools/sp11-usb-launch.py /path/to/bundle/SP11 --save-report build/report.bin
"""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import struct
import sys
import time
from typing import Dict, List, Optional, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import q1n1proxy as qp  # noqa: E402

PAGE_SIZE = 4096
GUEST_ALIGN = 2 << 20
IPA_LIMIT = 1 << 36
EFI_CONVENTIONAL_MEMORY = 7
EFI_MEMORY_WB = 0x8

# platform/uefi/sp11-cdc-proxy.h
LAUNCH_EXT_MAGIC = 0x3148434C31315053    # "SP11LCH1"
LAUNCH_STATE_MAGIC = 0x3154534C31315053  # "SP11LST1"
LAUNCH_VERSION = 1
LAUNCH_FLAG_QUIET_FB = 1
LAUNCH_FLAG_APPEND_LOG = 2
BOOTINFO_BASE_BYTES = 68 * 8
LAUNCH_EXT_BYTES = 4 * 8
LAUNCH_STATE_FIELDS = (
    'magic version size log_base log_size log_len '
    'lines dropped loads faults refused '
    'stack_ok last_entry last_return calls '
    'ops_puts ops_hex ops_load32 ops_counter'
).split()
LAUNCH_STATE_BYTES = len(LAUNCH_STATE_FIELDS) * 8

# platform/uefi/preload.h
CACHE_MAGIC = 0x31484343314E3151  # "Q1N1CCH1"
PRELOAD_MAX = 16
CACHED_FILE_BYTES = 312
PRELOAD_CACHE_BYTES = 32 + PRELOAD_MAX * CACHED_FILE_BYTES  # 5024

# platform/uefi/sp11-payload-abi.h
PAYLOAD_ABI_MAGIC = 0x31594150314E3151  # "Q1N1PAY1"
PAYLOAD_ABI_VERSION = 1
PAYLOAD_ARGS_BYTES = 192
PAYLOAD_STACK_BYTES = 64 * 1024

# Snapintosh probes/sp11-stick-bundle.h
PIN_MAGIC = b'SNAPBPIN'
PIN_BYTES = 1024
GUEST_MAGIC = b'SNAPBGST'
GUEST_HEAD_BYTES = 128
REPORT_MAGIC = b'SNAPBRPT'
REPORT_HEAD_BYTES = 296
REPORT_BYTES = 0x81000  # 528384
BUNDLE_FILES = (
    ('SNAPMON.BIN', '\\SP11\\SNAPMON.BIN'),
    ('SNAPREP.BIN', '\\SP11\\SNAPREP.BIN'),
    ('GUEST.DAT', '\\SP11\\GUEST.DAT'),
    ('PIN.DAT', '\\SP11\\PIN.DAT'),
    ('REPORT.DAT', '\\SP11\\REPORT.DAT'),
)

STAGE_NAMES = {
    0: 'NONE', 1: 'ENTERED', 2: 'ARGS_OK', 3: 'FILES_OK', 4: 'PIN_OK',
    5: 'OBSERVED_OK', 6: 'PLACED_OK', 7: 'GUEST_OK', 8: 'COPYING',
    9: 'COPIED', 10: 'PREPARED', 11: 'MONITOR_ENTERED', 12: 'MONITOR_RETURNED',
    13: 'DONE',
}

ERROR_NAMES = {
    0: 'OK', 1: 'ARGS_BAD', 2: 'FILE_COUNT', 3: 'FILE_ROLE', 4: 'FILE_BASE', 5: 'FILE_SIZE',
    10: 'PIN_TRUNCATED', 11: 'PIN_MAGIC', 12: 'PIN_VERSION', 13: 'PIN_SIZE', 14: 'PIN_DIGEST',
    15: 'PIN_FLAGS', 16: 'PIN_STRING', 17: 'PIN_COUNT', 18: 'PIN_RESERVED', 19: 'PIN_ORDER',
    20: 'PIN_VALUE', 21: 'NO_AUTHORISATION', 22: 'STORE_NOT_AUTH',
    24: 'PLACE_ALIGN', 25: 'PLACE_LAYOUT', 26: 'PLACE_LIMIT',
    30: 'NOT_EL2', 31: 'E2H_SET', 32: 'EL2_REGIME', 33: 'MIDR_MISMATCH', 34: 'MPIDR_MISMATCH',
    35: 'CNTFRQ_MISMATCH', 36: 'GIC_MISMATCH', 37: 'GOP_MISMATCH',
    40: 'MAP_BAD', 41: 'PLACE_NOT_CONV', 42: 'PLACE_ATTR', 43: 'PLACE_DECLARED', 44: 'PLACE_FB',
    45: 'PLACE_AVOID',
    50: 'GUEST_TRUNCATED', 51: 'GUEST_MAGIC', 52: 'GUEST_VERSION', 53: 'GUEST_FLAGS',
    54: 'GUEST_SIZE', 55: 'GUEST_RESERVED', 56: 'GUEST_COUNT', 57: 'GUEST_LOAD', 58: 'GUEST_PIN',
    72: 'HASH_POLICY', 73: 'INDEX_DIGEST', 74: 'CHUNK_DIGEST', 75: 'FILE_DIGEST',
    80: 'PLACE_UNREADABLE', 81: 'COPY_VERIFY', 82: 'GIC_NOT_READY',
    90: 'REPORT_SIZE', 91: 'REPORT_MAGIC', 92: 'REPORT_VERSION', 93: 'REPORT_RESERVED', 94: 'REPORT_VALUE',
}


def page_up(n: int) -> int:
    return (n + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def ranges_overlap(a0: int, a1: int, b0: int, b1: int) -> bool:
    return a0 < b1 and b0 < a1


def parse_pin(raw: bytes) -> dict:
    if len(raw) != PIN_BYTES:
        raise ValueError(f'PIN.DAT size {len(raw)} != {PIN_BYTES}')
    magic, version, size, flags, auth_stores = struct.unpack_from('<8sIIII', raw, 0)
    if magic != PIN_MAGIC or version != 1 or size != PIN_BYTES:
        raise ValueError(f'bad PIN.DAT header: magic={magic!r} version={version} size={size}')
    if flags != 0:
        raise ValueError(f'unexpected PIN.DAT flags {flags:#x}')
    want_sha = raw[PIN_BYTES - 32:]
    got_sha = hashlib.sha256(raw[:PIN_BYTES - 32]).digest()
    if got_sha != want_sha:
        raise ValueError(f'PIN.DAT SHA-256 mismatch: got {got_sha.hex()[:16]} want {want_sha.hex()[:16]}')
    board_id = raw[24:40].split(b'\0', 1)[0].decode('ascii', 'strict')
    build_label = raw[40:64].split(b'\0', 1)[0].decode('ascii', 'strict')
    guest_file_size, guest_chunk_count = struct.unpack_from('<QI', raw, 0x80)
    guest_file_sha256 = raw[0x90:0xB0]
    guest_index_sha256 = raw[0xB0:0xD0]
    fb_base, fb_bytes, fb_w, fb_h, fb_stride, fb_fmt = struct.unpack_from('<QQIIII', raw, 0x120)
    place_base, place_size, guest_base, guest_size, reserve_size, work_base, work_size = (
        struct.unpack_from('<7Q', raw, 0x140)
    )
    avoid_count, = struct.unpack_from('<I', raw, 0x178)
    if avoid_count > 4:
        raise ValueError(f'PIN.DAT avoid_count {avoid_count} > 4')
    avoid: List[Tuple[int, int, int]] = []
    for i in range(avoid_count):
        base, sz, tag, _res = struct.unpack_from('<QQII', raw, 0x180 + i * 24)
        avoid.append((base, sz, tag))
    return {
        'board_id': board_id,
        'build_label': build_label,
        'authorised_stores': auth_stores,
        'guest_file_size': guest_file_size,
        'guest_chunk_count': guest_chunk_count,
        'guest_file_sha256': guest_file_sha256,
        'guest_index_sha256': guest_index_sha256,
        'fb_base': fb_base,
        'fb_bytes': fb_bytes,
        'fb_width': fb_w,
        'fb_height': fb_h,
        'fb_stride': fb_stride,
        'fb_format': fb_fmt,
        'place_base': place_base,
        'place_size': place_size,
        'guest_base': guest_base,
        'guest_size': guest_size,
        'reserve_size': reserve_size,
        'work_base': work_base,
        'work_size': work_size,
        'avoid': avoid,
    }


def parse_efi_memory_map(raw: bytes, stride: int) -> List[dict]:
    if stride < 40 or stride > 4096 or (stride & 7):
        raise ValueError(f'invalid UEFI memory map stride {stride}')
    if not raw or len(raw) % stride != 0:
        raise ValueError(f'invalid UEFI memory map size {len(raw)} for stride {stride}')
    descs = []
    for off in range(0, len(raw), stride):
        mtype, _pad, phys, virt, pages, attr = struct.unpack_from('<IIQQQQ', raw, off)
        size = pages * PAGE_SIZE
        if pages and phys + size <= (1 << 64):
            descs.append({
                'type': mtype,
                'phys': phys,
                'virt': virt,
                'pages': pages,
                'size': size,
                'end': phys + size,
                'attr': attr,
            })
    if not descs:
        raise ValueError('UEFI memory map contains no descriptors')
    return descs


def _subtract_ranges(start: int, end: int, forbidden: Sequence[Tuple[int, int]]) -> List[Tuple[int, int]]:
    segs = [(start, end)]
    for fb, fe in forbidden:
        if fe <= fb:
            continue
        nxt = []
        for s, e in segs:
            if fe <= s or fb >= e:
                nxt.append((s, e))
            else:
                if fb > s:
                    nxt.append((s, fb))
                if fe < e:
                    nxt.append((fe, e))
        segs = nxt
    return segs


def select_guest_ram(
    descriptors: Sequence[dict],
    guest_size: int,
    forbidden: Sequence[Tuple[int, int]],
    override_addr: Optional[int] = None,
) -> Tuple[int, dict]:
    """Select a verified EfiConventionalMemory (WB) slot for GUEST.DAT, fail-closed."""
    if guest_size <= 0:
        raise ValueError('GUEST.DAT size must be positive')
    need = page_up(guest_size)
    conv = [
        d for d in descriptors
        if d['type'] == EFI_CONVENTIONAL_MEMORY and (d['attr'] & EFI_MEMORY_WB)
    ]
    if not conv:
        raise ValueError('no EfiConventionalMemory WB descriptors in UEFI memory map')

    if override_addr is not None:
        if override_addr <= 0 or (override_addr & (PAGE_SIZE - 1)):
            raise ValueError(f'guest override {override_addr:#x} is not 4 KiB page-aligned')
        end = override_addr + need
        if end > IPA_LIMIT:
            raise ValueError(f'guest override {override_addr:#x}..{end:#x} exceeds 36-bit limit {IPA_LIMIT:#x}')
        holder = None
        for d in conv:
            if d['phys'] <= override_addr and end <= d['end']:
                holder = d
                break
        if holder is None:
            raise ValueError(
                f'guest override {override_addr:#x}..{end:#x} is not wholly inside one '
                f'EfiConventionalMemory WB descriptor'
            )
        for fb, fe in forbidden:
            if ranges_overlap(override_addr, end, fb, fe):
                raise ValueError(
                    f'guest override {override_addr:#x}..{end:#x} overlaps reserved range {fb:#x}..{fe:#x}'
                )
        return override_addr, holder

    candidates: List[Tuple[int, int, int, dict]] = []
    for d in conv:
        hi = min(d['end'], IPA_LIMIT)
        if d['phys'] >= hi:
            continue
        for s, e in _subtract_ranges(d['phys'], hi, forbidden):
            aligned = align_up(s, GUEST_ALIGN)
            if aligned + need <= e:
                # Prefer high DRAM (>= 0x880000000) and the largest free segment.
                pref = 1 if aligned >= 0x880000000 else 0
                candidates.append((pref, e - aligned, aligned, d))
    if not candidates:
        raise ValueError(
            f'no verified EfiConventionalMemory WB region can hold {need:#x} bytes '
            f'({need / (1 << 20):.1f} MiB) disjoint from placement and q1n1 ranges'
        )
    candidates.sort(key=lambda c: (c[0], c[1]), reverse=True)
    _, _, chosen, holder = candidates[0]
    return chosen, holder


def plan_bundle_layout(
    info: dict,
    pin: dict,
    descriptors: Sequence[dict],
    file_sizes: Dict[str, int],
    guest_addr: Optional[int] = None,
) -> dict:
    """Compute and validate all target RAM addresses for a 5-file SP11 stick bundle."""
    stage_base = info.get('stage_base', 0)
    stage_size = info.get('stage_size', 0)
    heap_base = info.get('heap_base', 0)
    heap_size = info.get('heap_size', 0)
    if not stage_base or (stage_base & (PAGE_SIZE - 1)) or stage_size < (1 << 20):
        raise ValueError(f'target has no usable EFI_LOADER_CODE stage (base={stage_base:#x} size={stage_size:#x})')
    if not heap_base or (heap_base & (PAGE_SIZE - 1)) or heap_size < (2 << 20):
        raise ValueError(f'target has no usable scratch heap (base={heap_base:#x} size={heap_size:#x})')

    mon_sz = file_sizes['SNAPMON.BIN']
    rep_sz = file_sizes['SNAPREP.BIN']
    guest_sz = file_sizes['GUEST.DAT']
    pin_sz = file_sizes['PIN.DAT']
    rep_dat_sz = file_sizes['REPORT.DAT']

    if pin_sz != PIN_BYTES:
        raise ValueError(f'PIN.DAT size {pin_sz} != {PIN_BYTES}')
    if rep_dat_sz != REPORT_BYTES:
        raise ValueError(f'REPORT.DAT size {rep_dat_sz} != {REPORT_BYTES}')
    if guest_sz != pin['guest_file_size']:
        raise ValueError(f'GUEST.DAT size {guest_sz} != PIN.DAT guest_file_size {pin["guest_file_size"]}')

    snapmon_base = stage_base
    snapmon_alloc = page_up(mon_sz)
    snaprep_base = snapmon_base + snapmon_alloc
    snaprep_alloc = page_up(rep_sz)
    if snaprep_base + snaprep_alloc > stage_base + stage_size:
        raise ValueError(
            f'SNAPMON ({snapmon_alloc:#x}) + SNAPREP ({snaprep_alloc:#x}) exceed stage {stage_size:#x}'
        )

    # Heap layout: PIN.DAT, REPORT.DAT, preload_table, args_mon, args_rep, payload_stack (64 KiB).
    pin_base = heap_base
    report_base = pin_base + 0x10000
    report_alloc = page_up(REPORT_BYTES)  # 0x81000
    preload_base = align_up(report_base + report_alloc, 0x10000)
    args_mon_base = preload_base + 0x4000
    args_rep_base = args_mon_base + 0x1000
    stack_base = align_up(args_rep_base + 0x1000, 0x10000)
    heap_end = stack_base + PAYLOAD_STACK_BYTES
    if heap_end > heap_base + heap_size:
        raise ValueError(f'heap layout needs {heap_end - heap_base:#x} B, heap is {heap_size:#x} B')

    # Verify PIN.DAT's pinned placement is itself inside a single EfiConventionalMemory WB descriptor.
    pb, ps = pin['place_base'], pin['place_size']
    place_ok = any(
        d['type'] == EFI_CONVENTIONAL_MEMORY and (d['attr'] & EFI_MEMORY_WB)
        and d['phys'] <= pb and pb + ps <= d['end']
        for d in descriptors
    )
    if not place_ok:
        raise ValueError(
            f'PIN.DAT placement {pb:#x}..{pb + ps:#x} is not inside a single EfiConventionalMemory WB descriptor'
        )

    forbidden: List[Tuple[int, int]] = [
        (pb, pb + ps),
        (stage_base, stage_base + stage_size),
        (heap_base, heap_base + heap_size),
    ]
    for key_b, key_s in (
        ('image_base', 'image_size'),
        ('dma_base', 'dma_size'),
        ('fb_base', 'fb_size'),
        ('memory_map', 'memory_map_size'),
    ):
        b, s = info.get(key_b, 0), info.get(key_s, 0)
        if b and s:
            forbidden.append((b, b + page_up(s)))
    for ab, asz, _tag in pin['avoid']:
        forbidden.append((ab, ab + asz))

    guest_base, guest_desc = select_guest_ram(descriptors, guest_sz, forbidden, override_addr=guest_addr)

    # Confirm none of the declared bundle/runner ranges overlap PIN.DAT's placement.
    declared = [
        ('SNAPMON.BIN', snapmon_base, snapmon_alloc),
        ('SNAPREP.BIN', snaprep_base, snaprep_alloc),
        ('GUEST.DAT', guest_base, page_up(guest_sz)),
        ('PIN.DAT', pin_base, PAGE_SIZE),
        ('REPORT.DAT', report_base, report_alloc),
        ('preload_table', preload_base, PRELOAD_CACHE_BYTES),
        ('payload_stack', stack_base, PAYLOAD_STACK_BYTES),
        ('memory_map', info.get('memory_map', 0), info.get('memory_map_size', 0)),
    ]
    for name, b, s in declared:
        if b and s and ranges_overlap(b, b + s, pb, pb + ps):
            raise ValueError(f'{name} ({b:#x}..{b + s:#x}) overlaps PIN.DAT placement {pb:#x}..{pb + ps:#x}')

    return {
        'snapmon_base': snapmon_base, 'snapmon_size': mon_sz, 'snapmon_alloc': snapmon_alloc,
        'snaprep_base': snaprep_base, 'snaprep_size': rep_sz, 'snaprep_alloc': snaprep_alloc,
        'guest_base': guest_base, 'guest_size': guest_sz, 'guest_alloc': page_up(guest_sz),
        'guest_desc': guest_desc,
        'pin_base': pin_base, 'pin_size': pin_sz, 'pin_alloc': PAGE_SIZE,
        'report_base': report_base, 'report_size': REPORT_BYTES, 'report_alloc': report_alloc,
        'preload_base': preload_base, 'preload_size': PRELOAD_CACHE_BYTES,
        'args_mon_base': args_mon_base,
        'args_rep_base': args_rep_base,
        'stack_base': stack_base, 'stack_size': PAYLOAD_STACK_BYTES,
    }


def pack_preload_cache(entries: Sequence[Tuple[int, int, int, bytes, str]]) -> bytes:
    """Pack struct q1n1_preload_cache (platform/uefi/preload.h, 5024 bytes)."""
    if not (1 <= len(entries) <= PRELOAD_MAX):
        raise ValueError(f'preload entry count {len(entries)} out of range 1..{PRELOAD_MAX}')
    out = bytearray(struct.pack('<4Q', CACHE_MAGIC, 1, len(entries), CACHED_FILE_BYTES))
    for base, alloc, size, sha, path in entries:
        if len(sha) != 32:
            raise ValueError(f'bad sha256 length {len(sha)} for {path}')
        pbytes = path.encode('ascii')
        if len(pbytes) >= 256:
            raise ValueError(f'path too long: {path}')
        out += struct.pack('<QQQ32s256s', base, alloc, size, sha, pbytes.ljust(256, b'\0'))
    for _ in range(PRELOAD_MAX - len(entries)):
        out += bytes(CACHED_FILE_BYTES)
    assert len(out) == PRELOAD_CACHE_BYTES
    return bytes(out)


def pack_payload_args(
    info: dict,
    payload_base: int,
    payload_size: int,
    preload_table: int,
    stack_base: int,
    stack_size: int = PAYLOAD_STACK_BYTES,
) -> bytes:
    """Pack struct q1n1_payload_args ABI v1 (platform/uefi/sp11-payload-abi.h, 192 bytes)."""
    packed = struct.pack(
        '<QIIQQQQIIIIQQQQQQQ4Q5Q',
        PAYLOAD_ABI_MAGIC,
        PAYLOAD_ABI_VERSION,
        PAYLOAD_ARGS_BYTES,
        payload_base,
        payload_size,
        info['fb_base'],
        info['fb_size'],
        info['fb_width'],
        info['fb_height'],
        info['fb_stride'],
        info['fb_format'],
        info['memory_map'],
        info['memory_map_size'],
        info['memory_map_stride'],
        preload_table,
        PRELOAD_CACHE_BYTES,
        stack_base,
        stack_size,
        0, 0, 0, 0,       # ops: filled by sp11_cdc_launch_call on target
        0, 0, 0, 0, 0,    # reserved[5]
    )
    assert len(packed) == PAYLOAD_ARGS_BYTES
    return packed


def parse_launch_ext(raw: bytes) -> dict:
    if len(raw) != LAUNCH_EXT_BYTES:
        raise ValueError(f'launch extension size {len(raw)} != {LAUNCH_EXT_BYTES}')
    magic, version, call_addr, state_addr = struct.unpack('<4Q', raw)
    if magic != LAUNCH_EXT_MAGIC or version != LAUNCH_VERSION:
        raise ValueError(f'bad SP11 CDC launch extension: magic={magic:#x} version={version}')
    if not call_addr or not state_addr:
        raise ValueError('SP11 CDC launch extension has zero entry/state address')
    return {
        'magic': magic,
        'version': version,
        'launch_call': call_addr,
        'launch_state': state_addr,
    }


def parse_launch_state(raw: bytes) -> dict:
    if len(raw) != LAUNCH_STATE_BYTES:
        raise ValueError(f'launch state size {len(raw)} != {LAUNCH_STATE_BYTES}')
    vals = dict(zip(LAUNCH_STATE_FIELDS, struct.unpack(f'<{len(LAUNCH_STATE_FIELDS)}Q', raw)))
    if vals['magic'] != LAUNCH_STATE_MAGIC or vals['version'] != LAUNCH_VERSION:
        raise ValueError(f'bad launch state magic={vals["magic"]:#x} version={vals["version"]}')
    return vals


def decode_report_head(raw: bytes) -> dict:
    """Decode page 0 (296-byte struct sp11sb_report) of REPORT.DAT."""
    if len(raw) < REPORT_HEAD_BYTES:
        raise ValueError(f'REPORT.DAT too small ({len(raw)} < {REPORT_HEAD_BYTES})')
    if all(b == 0 for b in raw[:REPORT_HEAD_BYTES]):
        return {'empty': True}
    fields = struct.unpack_from('<8sIIIIQII7QII6Q4I3Q6Q4Q3Q', raw, 0)
    magic = fields[0]
    if magic != REPORT_MAGIC:
        raise ValueError(f'bad REPORT.DAT magic {magic!r}')
    return {
        'empty': False,
        'magic': magic.decode('ascii', 'replace'),
        'version': fields[1],
        'head_size': fields[2],
        'stage': fields[3],
        'stage_name': STAGE_NAMES.get(fields[3], f'STAGE_{fields[3]}'),
        'refusal': fields[4],
        'refusal_name': ERROR_NAMES.get(fields[4], f'ERR_{fields[4]}'),
        'refusal_detail': fields[5],
        'hash_policy': fields[6],
        'lines_printed': fields[7],
        'current_el': fields[8],
        'midr_el1': fields[9],
        'mpidr_el1': fields[10],
        'cntfrq_el0': fields[11],
        'hcr_el2': fields[12],
        'sctlr_el2': fields[13],
        'tcr_el2': fields[14],
        'pin_code': fields[15],
        'guest_code': fields[16],
        'guest_file_base': fields[17],
        'guest_file_size': fields[18],
        'place_base': fields[19],
        'place_size': fields[20],
        'desc_base': fields[21],
        'desc_pages': fields[22],
        'desc_index': fields[23],
        'chunks_total': fields[24],
        'chunks_copied': fields[25],
        'chunks_hashed': fields[26],
        'bytes_copied': fields[27],
        'bytes_hashed': fields[28],
        'counter_hz': fields[29],
        'ticks_enter': fields[30],
        'ticks_placed': fields[31],
        'ticks_copied': fields[32],
        'ticks_hashed': fields[33],
        'ticks_launch': fields[34],
        'ticks_return': fields[35],
        'monitor_out': fields[36],
        'work_base': fields[37],
        'work_size': fields[38],
        'params_pa': fields[39],
        'monitor_ret': fields[40],
        'monitor_status': fields[41],
        'monitor_entered': fields[42],
    }


def _open_proxy(device: Optional[str], serial: str, wait_s: float) -> Tuple[qp.Link, qp.Proxy, str]:
    deadline = time.monotonic() + max(0.0, wait_s)
    port = device
    while port is None:
        ports = qp.find_ports(serial=serial)
        if ports:
            port = ports[0]
            break
        if time.monotonic() >= deadline:
            raise qp.ProxyTimeout(f'no CDC port found for serial {serial!r} within {wait_s:.0f} s')
        time.sleep(0.25)
    link = qp.Link(port, timeout=10.0)
    link.nop(qp.FEATURE_DISABLE_DATA_CSUMS)
    proxy = qp.Proxy(link)
    return link, proxy, port


def _upload_verified(link: qp.Link, addr: int, data: bytes, label: str) -> bytes:
    digest = hashlib.sha256(data).digest()
    link.writemem(addr, data)
    got = link.readmem(addr, len(data))
    if hashlib.sha256(got).digest() != digest:
        raise qp.ProxyError(f'readback SHA-256 mismatch for {label} @ {addr:#x}')
    return digest


def _stream_upload_file(
    link: qp.Link,
    addr: int,
    path: Path,
    expected_sha: bytes,
    chunk_bytes: int = 2 << 20,
) -> None:
    total = path.stat().st_size
    h = hashlib.sha256()
    t0 = time.monotonic()
    sent = 0
    first_chunk = b''
    last_chunk = b''
    with path.open('rb') as f:
        while True:
            buf = f.read(chunk_bytes)
            if not buf:
                break
            if sent == 0:
                first_chunk = buf[:min(4096, len(buf))]
            last_chunk = buf[-min(4096, len(buf)):]
            h.update(buf)
            link.writemem(addr + sent, buf, timeout=30.0)
            sent += len(buf)
            dt = max(time.monotonic() - t0, 1e-3)
            pct = 100.0 * sent / total
            mib_s = (sent / (1 << 20)) / dt
            print(f'\r  upload {path.name}: {sent / (1 << 20):7.1f}/{total / (1 << 20):.1f} MiB '
                  f'({pct:5.1f}%, {mib_s:5.2f} MiB/s)', end='', flush=True)
    print()
    if sent != total:
        raise ValueError(f'{path.name} short read: {sent} != {total}')
    if h.digest() != expected_sha:
        raise ValueError(
            f'{path.name} local SHA-256 mismatch vs PIN.DAT: '
            f'got {h.hexdigest()[:16]} want {expected_sha.hex()[:16]}'
        )
    # Spot-check boundary pages in target RAM after streaming write.
    if link.readmem(addr, len(first_chunk)) != first_chunk:
        raise qp.ProxyError(f'{path.name} head page readback mismatch @ {addr:#x}')
    tail_addr = addr + total - len(last_chunk)
    if link.readmem(tail_addr, len(last_chunk)) != last_chunk:
        raise qp.ProxyError(f'{path.name} tail page readback mismatch @ {tail_addr:#x}')


def _read_launch_log(link: qp.Link, state_addr: int) -> Tuple[dict, str]:
    st = parse_launch_state(link.readmem(state_addr, LAUNCH_STATE_BYTES))
    text = ''
    if st['log_len']:
        n = min(st['log_len'], st['log_size'])
        text = link.readmem(st['log_base'], n).decode('ascii', 'replace')
    return st, text


def run_launch(args: argparse.Namespace) -> int:
    bundle_dir = Path(args.bundle_dir).resolve()
    paths = {name: bundle_dir / name for name, _ in BUNDLE_FILES}
    for name, p in paths.items():
        if not p.is_file():
            raise FileNotFoundError(f'missing bundle file: {p}')

    pin_bytes = paths['PIN.DAT'].read_bytes()
    pin = parse_pin(pin_bytes)
    mon_bytes = paths['SNAPMON.BIN'].read_bytes()
    rep_bytes = paths['SNAPREP.BIN'].read_bytes()
    with paths['GUEST.DAT'].open('rb') as gf:
        ghead = gf.read(GUEST_HEAD_BYTES)
    if len(ghead) != GUEST_HEAD_BYTES or ghead[:8] != GUEST_MAGIC:
        raise ValueError(f'bad GUEST.DAT header magic: {ghead[:8]!r}')

    file_sizes = {name: paths[name].stat().st_size for name, _ in BUNDLE_FILES}
    print(f'bundle: {bundle_dir} | board={pin["board_id"]} label={pin["build_label"]} '
          f'chunks={pin["guest_chunk_count"]} guest={file_sizes["GUEST.DAT"] / (1 << 20):.1f} MiB')

    link, proxy, port = _open_proxy(args.device, args.serial, args.wait)
    try:
        info = proxy.bootinfo()
        print(f'target: {port} | EL{info["current_el"]} bootinfo={info["address"]:#x} '
              f'size={info["size"]} stage={info["stage_base"]:#x}+{info["stage_size"]:#x} '
              f'heap={info["heap_base"]:#x}+{info["heap_size"]:#x}')
        if info['current_el'] != 2:
            raise qp.ProxyError(f'target is at EL{info["current_el"]}, expected EL2')
        if info['size'] < BOOTINFO_BASE_BYTES + LAUNCH_EXT_BYTES:
            raise qp.ProxyError(
                f'target Q1N1-CDC bootinfo size {info["size"]} lacks SP11LCH1 launch extension; '
                f'rebuild Q1N1-CDC.EFI'
            )
        ext = parse_launch_ext(link.readmem(info['address'] + BOOTINFO_BASE_BYTES, LAUNCH_EXT_BYTES))
        st0 = parse_launch_state(link.readmem(ext['launch_state'], LAUNCH_STATE_BYTES))
        print(f'launch: call={ext["launch_call"]:#x} state={ext["launch_state"]:#x} '
              f'log={st0["log_base"]:#x} ({st0["log_size"]} B)')

        map_raw = link.readmem(info['memory_map'], info['memory_map_size'])
        descs = parse_efi_memory_map(map_raw, info['memory_map_stride'])
        plan = plan_bundle_layout(info, pin, descs, file_sizes, guest_addr=args.guest_addr)

        print('plan:')
        print(f'  SNAPMON.BIN   @ {plan["snapmon_base"]:#012x} ({plan["snapmon_size"]} B, EFI_LOADER_CODE)')
        print(f'  SNAPREP.BIN   @ {plan["snaprep_base"]:#012x} ({plan["snaprep_size"]} B, EFI_LOADER_CODE)')
        print(f'  GUEST.DAT     @ {plan["guest_base"]:#012x} ({plan["guest_size"]} B, EfiConventionalMemory WB)')
        print(f'  PIN.DAT       @ {plan["pin_base"]:#012x} ({plan["pin_size"]} B)')
        print(f'  REPORT.DAT    @ {plan["report_base"]:#012x} ({plan["report_size"]} B)')
        print(f'  preload_table @ {plan["preload_base"]:#012x} ({plan["preload_size"]} B)')
        print(f'  args_mon/rep  @ {plan["args_mon_base"]:#012x} / {plan["args_rep_base"]:#012x}')
        print(f'  payload_stack @ {plan["stack_base"]:#012x} ({plan["stack_size"]} B)')
        print(f'  pinned place  @ {pin["place_base"]:#012x}..{pin["place_base"] + pin["place_size"]:#012x}')

        if args.dry_run:
            print('DRY RUN OK: bundle, memory map, and ABI layout validated; target RAM untouched.')
            return 0

        print('uploading payloads and metadata...')
        mon_sha = _upload_verified(link, plan['snapmon_base'], mon_bytes, 'SNAPMON.BIN')
        rep_sha = _upload_verified(link, plan['snaprep_base'], rep_bytes, 'SNAPREP.BIN')
        proxy.flush_code(plan['snapmon_base'], plan['snapmon_alloc'])
        proxy.flush_code(plan['snaprep_base'], plan['snaprep_alloc'])

        pin_sha = _upload_verified(link, plan['pin_base'], pin_bytes, 'PIN.DAT')
        zero_report = bytes(REPORT_BYTES)
        report_sha = _upload_verified(link, plan['report_base'], zero_report, 'REPORT.DAT')

        cache_bytes = pack_preload_cache([
            (plan['snapmon_base'], plan['snapmon_alloc'], plan['snapmon_size'], mon_sha, BUNDLE_FILES[0][1]),
            (plan['snaprep_base'], plan['snaprep_alloc'], plan['snaprep_size'], rep_sha, BUNDLE_FILES[1][1]),
            (plan['guest_base'], plan['guest_alloc'], plan['guest_size'], pin['guest_file_sha256'], BUNDLE_FILES[2][1]),
            (plan['pin_base'], plan['pin_alloc'], plan['pin_size'], pin_sha, BUNDLE_FILES[3][1]),
            (plan['report_base'], plan['report_alloc'], plan['report_size'], report_sha, BUNDLE_FILES[4][1]),
        ])
        _upload_verified(link, plan['preload_base'], cache_bytes, 'preload_table')

        args_mon = pack_payload_args(info, plan['snapmon_base'], plan['snapmon_size'],
                                     plan['preload_base'], plan['stack_base'], plan['stack_size'])
        args_rep = pack_payload_args(info, plan['snaprep_base'], plan['snaprep_size'],
                                     plan['preload_base'], plan['stack_base'], plan['stack_size'])
        _upload_verified(link, plan['args_mon_base'], args_mon, 'args_mon')
        _upload_verified(link, plan['args_rep_base'], args_rep, 'args_rep')

        print('uploading GUEST.DAT...')
        _stream_upload_file(link, plan['guest_base'], paths['GUEST.DAT'], pin['guest_file_sha256'])

        flags = LAUNCH_FLAG_QUIET_FB if args.quiet_fb else 0
        print(f'calling SNAPMON.BIN via P_CALL (timeout={args.timeout:.0f} s)...')
        t_mon = time.monotonic()
        ret_mon = proxy.call(ext['launch_call'], plan['args_mon_base'], flags, timeout=args.timeout)
        dt_mon = time.monotonic() - t_mon
        st_mon, log_mon = _read_launch_log(link, ext['launch_state'])
        print(f'SNAPMON returned {ret_mon:#x} in {dt_mon:.2f} s '
              f'(stack_ok={st_mon["stack_ok"]} lines={st_mon["lines"]} dropped={st_mon["dropped"]} '
              f'loads={st_mon["loads"]} faults={st_mon["faults"]} refused={st_mon["refused"]})')
        if log_mon:
            print('--- SNAPMON LOG ---')
            print(log_mon.rstrip('\n'))

        if not args.no_reporter:
            print('calling SNAPREP.BIN via P_CALL...')
            ret_rep = proxy.call(ext['launch_call'], plan['args_rep_base'], flags, timeout=60.0)
            st_rep, log_rep = _read_launch_log(link, ext['launch_state'])
            print(f'SNAPREP returned {ret_rep:#x} '
                  f'(stack_ok={st_rep["stack_ok"]} lines={st_rep["lines"]} dropped={st_rep["dropped"]})')
            if log_rep:
                print('--- SNAPREP LOG ---')
                print(log_rep.rstrip('\n'))

        report_raw = link.readmem(plan['report_base'], REPORT_BYTES, timeout=30.0)
        if args.save_report:
            out_path = Path(args.save_report)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(report_raw)
            print(f'saved REPORT.DAT ({len(report_raw)} B) -> {out_path}')

        rpt = decode_report_head(report_raw)
        if rpt.get('empty'):
            print('REPORT.DAT: EMPTY (head page all zero)')
        else:
            print(f'REPORT.DAT: stage={rpt["stage_name"]} refusal={rpt["refusal_name"]} '
                  f'detail={rpt["refusal_detail"]:#x} chunks={rpt["chunks_copied"]}/{rpt["chunks_total"]} '
                  f'mon_ret={rpt["monitor_ret"]:#x} mon_status={rpt["monitor_status"]:#x} '
                  f'mon_entered={rpt["monitor_entered"]:#x}')

        if args.reboot:
            print('sending P_REBOOT...')
            proxy.reboot()
        return 0 if ret_mon == 0 else 1
    finally:
        link.close()


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description='Launch an SP11 stick bundle over Q1N1-CDC USB-C proxy.')
    ap.add_argument('bundle_dir', help='Directory containing SNAPMON.BIN, SNAPREP.BIN, GUEST.DAT, PIN.DAT, REPORT.DAT')
    ap.add_argument('-d', '--device', help='Explicit CDC tty device path (default: auto-discover by serial)')
    ap.add_argument('--serial', default=qp.SP11_SERIAL, help=f'USB CDC serial (default: {qp.SP11_SERIAL})')
    ap.add_argument('--wait', type=float, default=120.0, help='Seconds to wait for CDC enumeration (default: 120)')
    ap.add_argument('--timeout', type=float, default=240.0, help='P_CALL timeout for SNAPMON.BIN in seconds (default: 240)')
    ap.add_argument('--guest-addr', type=lambda s: int(s, 0), default=None,
                    help='Explicit physical address for GUEST.DAT (still validated against UEFI memory map)')
    ap.add_argument('--dry-run', action='store_true',
                    help='Validate bundle, memory map, and ABI layout without writing RAM or calling payloads')
    ap.add_argument('--quiet-fb', action='store_true',
                    help='Capture ops.puts to RAM log only (skip framebuffer echo)')
    ap.add_argument('--no-reporter', action='store_true', help='Skip calling SNAPREP.BIN after SNAPMON.BIN')
    ap.add_argument('--save-report', help='Write pulled 516 KiB REPORT.DAT to this file')
    ap.add_argument('--reboot', action='store_true', help='Send P_REBOOT after reading back REPORT.DAT')
    return run_launch(ap.parse_args(argv))


if __name__ == '__main__':
    raise SystemExit(main())
