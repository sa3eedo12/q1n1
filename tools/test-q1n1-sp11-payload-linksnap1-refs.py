#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Holds the register table of the payload linksnap1 (payloads/linksnap1-regs.h) and every citation of its two documents to the pinned public copies.

    LINKSNAP1_REFS_DIR=<dir>[:<dir>...] SNAPINTOSH_DIR=<main checkout> python3 tools/test-q1n1-sp11-payload-linksnap1-refs.py

The twelve files (Linux 7475ea8b58616b33c04afb976cf0fbaad9dd63fb) are found in LINKSNAP1_REFS_DIR, in SNAPINTOSH_DIR/build/sp11-stick-log/refs or in this tree's build/sp11-linksnap1/refs, each
checked against its digest (tools/sp11_payload_linksnap1_refs.py). SKIPs, never passes, when any is missing. Nothing here reads hardware. Evidence: VERIFIED means a pinned file says so."""
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import sp11_payload_linksnap1_refs as refs  # noqa: E402

DOCS = (ROOT / 'docs' / 'SP11-PAYLOAD-LINKSNAP1.md', ROOT / 'docs' / 'SP11-PAYLOAD-LINKSNAP1-EVIDENCE.md')


class Refs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directories = refs.refs_dirs()
        if not directories:
            raise unittest.SkipTest('no pinned copies: set LINKSNAP1_REFS_DIR (or SNAPINTOSH_DIR to a checkout with build/sp11-stick-log/refs)')
        try:
            cls.files = refs.load(directories)
        except ValueError as error:
            raise unittest.SkipTest(f'the pinned copies are not all here: {error}')
        cls.rows = refs.parse_rows((ROOT / 'payloads' / 'linksnap1-regs.h').read_text(encoding='utf-8'))

    def test_the_ledger_holds_in_every_file(self):
        self.assertEqual(refs.ledger_problems(self.files), [])

    def test_the_table_is_the_pinned_files_by_name(self):
        derived = refs.by_name(self.files)
        window = {'WIN_GCC': 'GCC', 'WIN_U0': 'U0', 'WIN_U1': 'U1', 'WIN_SMMU': 'SMMU'}
        self.assertEqual(len(self.rows), 100)
        self.assertEqual(set(derived), {row[1] for row in self.rows})
        for _, key, offset, win, block, flags, gate, arg in self.rows:
            self.assertEqual((window[win], offset), derived[key], key)

    def test_the_xhci_layout_the_gates_assume(self):
        xhci = self.files['xhci.h']
        cap, op, port = refs.struct_layout(xhci, 'xhci_cap_regs'), refs.struct_layout(xhci, 'xhci_op_regs'), refs.struct_layout(xhci, 'xhci_port_regs')
        self.assertEqual([cap[f][0] for f in ('hc_capbase', 'hcs_params1', 'hcs_params2', 'hcs_params3', 'hcc_params', 'db_off', 'run_regs_off', 'hcc_params2')], list(range(0, 0x20, 4)))
        self.assertEqual((op['command'][0], op['status'][0], op['page_size'][0], op['cmd_ring'][0], op['dcbaa_ptr'][0], op['config_reg'][0], op['port_regs'][0]), (0, 4, 8, 0x18, 0x30, 0x38, 0x400))
        self.assertEqual((port['portsc'][0], port['__size__'][0]), (0, 16))
        caps = self.files['xhci-caps.h']
        self.assertEqual((refs.evaluate(caps, 'HC_LENGTH'), refs.evaluate(caps, 'HCS_MAX_PORTS'), refs.evaluate(caps, 'HCS_MAX_INTRS')), (0xFF, 0xFF000000, 0x7FF00))

    def test_the_smmu_geometry_the_gates_assume(self):
        smmu = self.files['arm-smmu.h']
        self.assertEqual((refs.evaluate(smmu, 'ARM_SMMU_ID1_PAGESIZE'), refs.evaluate(smmu, 'ARM_SMMU_ID1_NUMPAGENDXB'), refs.evaluate(smmu, 'ARM_SMMU_ID1_NUMCB'), refs.evaluate(smmu, 'ARM_SMMU_ID0_NUMSMRG')),
                         (1 << 31, 7 << 28, 0xFF, 0xFF))
        # NUMPAGENDXB 6 and 4 KiB pages: numpage = 1 << 7 = 128 pages of the global spaces, so bank 3 is page 131: 0x83000.
        self.assertEqual((1 << (6 + 1)) + 3, 131)
        self.assertEqual(131 * 0x1000, 0x83000)
        self.assertEqual(refs.evaluate(smmu, 'ARM_SMMU_CBAR_TYPE'), 3 << 16)

    def test_the_devicetree_nodes_the_windows_come_from(self):
        text = '\n'.join(self.files['hamoa.dtsi'])
        for address, size in ((0x0A600000, 0xFC100), (0x0A800000, 0xFC100), (0x15000000, 0x100000), (0x00100000, 0x200000)):
            self.assertIn(f'reg = <0 0x{address:08x} 0 0x{size:x}>;', text)
        header = (ROOT / 'payloads' / 'linksnap1-regs.h').read_text(encoding='utf-8')
        for base in ('0x00100000u', '0x0a600000u', '0x0a800000u', '0x15000000u'):
            self.assertIn(base, header)


class Documents(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directories = refs.refs_dirs()
        if not directories:
            raise unittest.SkipTest('no pinned copies')
        try:
            cls.files = refs.load(directories)
        except ValueError as error:
            raise unittest.SkipTest(str(error))

    def test_every_citation_of_the_documents_lies_inside_a_ledger_range(self):
        ranges = {}
        for prefix, first, last, _, _ in refs.LEDGER:
            ranges.setdefault(prefix, []).append((first, last))
        for doc in DOCS:
            if not doc.is_file():
                self.skipTest(f'{doc.name} is not here')
            for prefix, first, last in refs.cited(doc.read_text(encoding='utf-8')):
                self.assertTrue(any(a <= first and last <= b for a, b in ranges.get(prefix, [])), f'{doc.name}: {prefix}:{first}-{last} is in no ledger range')


if __name__ == '__main__':
    unittest.main()
