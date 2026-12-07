#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for tools/sp11-usb-launch.py: ABI struct packing, PIN.DAT parsing,
UEFI memory map selection & refusal cases, and REPORT.DAT decoding."""
from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest

TOOLS_DIR = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('sp11_usb_launch', TOOLS_DIR / 'sp11-usb-launch.py')
assert SPEC and SPEC.loader
UL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(UL)


def make_pin(
    *,
    place_base=0x880000000,
    place_size=0x1A8000000,
    guest_file_size=64 << 20,
    avoid=(),
    corrupt_sha=False,
) -> bytes:
    buf = bytearray(UL.PIN_BYTES)
    struct.pack_into('<8sIIII', buf, 0, UL.PIN_MAGIC, 1, UL.PIN_BYTES, 0, 7)
    buf[24:28] = b'sp11'
    buf[40:56] = b'M1RUN-UNIT-TEST0'
    struct.pack_into('<QI', buf, 0x80, guest_file_size, 12)
    buf[0x90:0xB0] = hashlib.sha256(b'guest').digest()
    buf[0xB0:0xD0] = hashlib.sha256(b'index').digest()
    struct.pack_into('<QQIIII', buf, 0x120, 0xE4800000, 0x1518000, 2880, 1920, 2880, 1)
    struct.pack_into('<7Q', buf, 0x140, place_base, place_size,
                     place_base, 0x180000000, 0x19000000, place_base + 0x199000000, 0xF000000)
    struct.pack_into('<I', buf, 0x178, len(avoid))
    for i, (b, s, tag) in enumerate(avoid):
        struct.pack_into('<QQII', buf, 0x180 + i * 24, b, s, tag, 0)
    sha = bytearray(hashlib.sha256(buf[:UL.PIN_BYTES - 32]).digest())
    if corrupt_sha:
        sha[0] ^= 0xFF
    buf[UL.PIN_BYTES - 32:] = sha
    return bytes(buf)


def make_efi_map(entries, stride=48) -> bytes:
    out = bytearray()
    for mtype, phys, pages, attr in entries:
        desc = struct.pack('<IIQQQQ', mtype, 0, phys, 0, pages, attr)
        out += desc.ljust(stride, b'\0')
    return bytes(out)


def base_info() -> dict:
    return {
        'stage_base': 0x90000000, 'stage_size': 4 << 20,
        'heap_base': 0x91000000, 'heap_size': 4 << 20,
        'dma_base': 0x92000000, 'dma_size': 1 << 20,
        'image_base': 0x93000000, 'image_size': 0x100000,
        'fb_base': 0xE4800000, 'fb_size': 0x1518000,
        'fb_width': 2880, 'fb_height': 1920, 'fb_stride': 2880, 'fb_format': 1,
        'memory_map': 0x94000000, 'memory_map_size': 48 * 4, 'memory_map_stride': 48,
    }


class TestSp11UsbLaunch(unittest.TestCase):
    def test_abi_packing_exact_sizes_and_offsets(self):
        info = base_info()
        args = UL.pack_payload_args(info, 0x90000000, 0x70000, 0x91100000, 0x91110000, 0x10000)
        self.assertEqual(len(args), 192)
        magic, ver, sz, pbase, psize = struct.unpack_from('<QIIQQ', args, 0)
        self.assertEqual((magic, ver, sz, pbase, psize), (UL.PAYLOAD_ABI_MAGIC, 1, 192, 0x90000000, 0x70000))
        ptable, ptab_sz, sbase, ssz = struct.unpack_from('<4Q', args, 88)
        self.assertEqual((ptable, ptab_sz, sbase, ssz), (0x91100000, 5024, 0x91110000, 0x10000))
        self.assertEqual(args[120:192], bytes(72))  # ops + reserved zeroed

        sha = bytes(range(32))
        entries = [(0x90000000 + i * 0x100000, 0x10000, 0x1234, sha, p) for i, (_, p) in enumerate(UL.BUNDLE_FILES)]
        cache = UL.pack_preload_cache(entries)
        self.assertEqual(len(cache), 5024)
        cmagic, cver, ccnt, cesz = struct.unpack_from('<4Q', cache, 0)
        self.assertEqual((cmagic, cver, ccnt, cesz), (UL.CACHE_MAGIC, 1, 5, 312))
        base0, alloc0, sz0, sha0, path0 = struct.unpack_from('<QQQ32s256s', cache, 32)
        self.assertEqual((base0, alloc0, sz0, sha0), (0x90000000, 0x10000, 0x1234, sha))
        self.assertEqual(path0.split(b'\0', 1)[0], b'\\SP11\\SNAPMON.BIN')

    def test_pin_parsing_and_sha_refusal(self):
        pin = UL.parse_pin(make_pin())
        self.assertEqual(pin['board_id'], 'sp11')
        self.assertEqual(pin['place_base'], 0x880000000)
        with self.assertRaises(ValueError):
            UL.parse_pin(make_pin(corrupt_sha=True))
        with self.assertRaises(ValueError):
            UL.parse_pin(b'short')

    def test_memory_map_selection_and_refusals(self):
        # SP11-like map: 0x880000000..0xC00000000 (14 GiB Conventional WB).
        raw_map = make_efi_map([
            (0, 0xE4800000, 0x1518, 0x1),                       # Reserved FB
            (2, 0x91000000, 0x400, 0x8),                        # LoaderData heap
            (7, 0x880000000, (14 << 30) // 4096, 0x8),          # Conventional WB 14 GiB
        ])
        descs = UL.parse_efi_memory_map(raw_map, 48)
        pin = UL.parse_pin(make_pin(guest_file_size=1933308800))
        sizes = {
            'SNAPMON.BIN': 448463, 'SNAPREP.BIN': 58634,
            'GUEST.DAT': 1933308800, 'PIN.DAT': 1024, 'REPORT.DAT': UL.REPORT_BYTES,
        }
        plan = UL.plan_bundle_layout(base_info(), pin, descs, sizes)
        self.assertGreaterEqual(plan['guest_base'], pin['place_base'] + pin['place_size'])
        self.assertEqual(plan['guest_base'] & (UL.GUEST_ALIGN - 1), 0)
        self.assertLessEqual(plan['guest_base'] + plan['guest_alloc'], 0xC00000000)

        # Refusal: override overlapping PIN.DAT placement.
        with self.assertRaises(ValueError):
            UL.plan_bundle_layout(base_info(), pin, descs, sizes, guest_addr=0x900000000)
        # Refusal: override in non-conventional memory (LoaderData).
        with self.assertRaises(ValueError):
            UL.plan_bundle_layout(base_info(), pin, descs, sizes, guest_addr=0x91000000)
        # Refusal: non-WB conventional descriptor.
        raw_nc = make_efi_map([(7, 0x880000000, (14 << 30) // 4096, 0x1)])
        with self.assertRaises(ValueError):
            UL.plan_bundle_layout(base_info(), pin, UL.parse_efi_memory_map(raw_nc, 48), sizes)
        # Refusal: GUEST.DAT too large to fit anywhere outside placement.
        raw_tight = make_efi_map([(7, 0x880000000, (0x1B0000000) // 4096, 0x8)])
        with self.assertRaises(ValueError):
            UL.plan_bundle_layout(base_info(), pin, UL.parse_efi_memory_map(raw_tight, 48), sizes)
        # Refusal: avoid range blocks override.
        pin_avoid = UL.parse_pin(make_pin(guest_file_size=64 << 20, avoid=[(0xA30000000, 128 << 20, 3)]))
        sizes_small = dict(sizes, **{'GUEST.DAT': 64 << 20})
        with self.assertRaises(ValueError):
            UL.plan_bundle_layout(base_info(), pin_avoid, descs, sizes_small, guest_addr=0xA30000000)
        # Refusal: missing stage_base.
        bad_info = dict(base_info(), stage_base=0, stage_size=0)
        with self.assertRaises(ValueError):
            UL.plan_bundle_layout(bad_info, pin_avoid, descs, sizes_small)

    def test_launch_ext_state_and_report_decode(self):
        ext = UL.parse_launch_ext(struct.pack('<4Q', UL.LAUNCH_EXT_MAGIC, 1, 0x80001000, 0x80002000))
        self.assertEqual(ext['launch_call'], 0x80001000)
        with self.assertRaises(ValueError):
            UL.parse_launch_ext(struct.pack('<4Q', 0xdeadbeef, 1, 1, 2))

        raw_st = struct.pack('<19Q', UL.LAUNCH_STATE_MAGIC, 1, 152, 0x80003000, 16384, 12,
                             1, 0, 4, 0, 0, 1, 0x90000000, 0, 1, 1, 2, 3, 4)
        st = UL.parse_launch_state(raw_st)
        self.assertEqual((st['log_len'], st['stack_ok'], st['calls']), (12, 1, 1))

        self.assertTrue(UL.decode_report_head(bytes(UL.REPORT_BYTES))['empty'])
        rpt_buf = bytearray(UL.REPORT_BYTES)
        struct.pack_into(
            '<8sIIIIQII7QII6Q4I3Q6Q4Q3Q', rpt_buf, 0,
            UL.REPORT_MAGIC, 1, UL.REPORT_HEAD_BYTES, 13, 0, 0, 1, 20,
            8, 0x511F0011, 0x80000000, 19200000, 0, 0, 0,
            0, 0, 0xA30000000, 1933308800, 0x880000000, 0x1A8000000, 0x880000000, 0x380000,
            5, 349, 349, 349, 1000, 1000, 19200000,
            10, 20, 30, 40, 50, 60,
            0x91011000, 0xA19000000, 0xF000000, 0x880100000,
            0, 0x1234, 1,
        )
        rpt = UL.decode_report_head(bytes(rpt_buf))
        self.assertEqual(rpt['stage_name'], 'DONE')
        self.assertEqual(rpt['refusal_name'], 'OK')
        self.assertEqual((rpt['chunks_copied'], rpt['monitor_status'], rpt['monitor_entered']), (349, 0x1234, 1))

    def test_real_stage18h_pin_if_present(self):
        p = Path('/Users/saeed/Dev/wt-hk/build/stage18h/bundle/SP11/PIN.DAT')
        if not p.is_file():
            self.skipTest('stage18h bundle not present')
        pin = UL.parse_pin(p.read_bytes())
        self.assertEqual(pin['board_id'], 'sp11')
        self.assertEqual(pin['place_base'], 0x880000000)


if __name__ == '__main__':
    unittest.main()
