#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Holds the two documents of the payload linksnap1 (docs/SP11-PAYLOAD-LINKSNAP1.md and docs/SP11-PAYLOAD-LINKSNAP1-EVIDENCE.md) to the code and the tests they describe.

    python3 tools/test-q1n1-sp11-payload-linksnap1-doc.py

The page printed in the document is the host test's golden page, line for line; every key of the register table is in the evidence table with its offset, its window and a risk class, and the
counts of the classes are the table's own; the numbers of the documents (rows, lines, loads, caps, the chain's rows) are the header's; every `prefix:line` citation lies inside a range of the ledger
of tools/sp11_payload_linksnap1_refs.py (which the refs test holds to the pinned files); the UV ids are the module's; every file the documents name exists; the documents keep the evidence labels and
say that the hardware was NOT RUN; each is under 50 KiB. Writes nothing. Nothing here ran on hardware."""
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import sp11_payload_linksnap1_refs as refs  # noqa: E402
import sp11_payload_linksnap1_mutants as mutants  # noqa: E402

MAIN = ROOT / 'docs' / 'SP11-PAYLOAD-LINKSNAP1.md'
EVIDENCE = ROOT / 'docs' / 'SP11-PAYLOAD-LINKSNAP1-EVIDENCE.md'
HEADER = ROOT / 'payloads' / 'linksnap1-regs.h'
SUITES = ROOT / 'tools' / 'test-q1n1-sp11-payload-linksnap1-suites.inc'
ROWS = refs.parse_rows(HEADER.read_text(encoding='utf-8'))
KEYS = [row[1] for row in ROWS]
# Files the documents name that live in the Snapintosh tree, not in the fork.
OUTSIDE = {'tools/sp11_linksnap1_parse.py', 'tools/test-sp11-linksnap1-parse.py'}


def expand(cell):
    """The keys of a first cell of the evidence table: `KEY` tokens, and `FIRST` to `LAST` ranges in the table's order."""
    keys, tokens = [], re.findall(r'`(\w+)`( to `(\w+)`)?', cell)
    for first, _, last in tokens:
        if last:
            keys.extend(KEYS[KEYS.index(first):KEYS.index(last) + 1])
        else:
            keys.append(first)
    return keys


def offsets(cell):
    """The offsets of a cell: `0x..` tokens, and `0x.. ` to `0x..` ranges in words."""
    out = set()
    for first, _, last in re.findall(r'`(0x[0-9a-f]+)`( to `(0x[0-9a-f]+)`)?', cell):
        if last:
            out.update(range(int(first, 16), int(last, 16) + 1, 4))
        else:
            out.add(int(first, 16))
    return out


class Documents(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.main = MAIN.read_text(encoding='utf-8')
        cls.evidence = EVIDENCE.read_text(encoding='utf-8')
        cls.header = HEADER.read_text(encoding='utf-8')

    def test_the_documents_are_small_labelled_and_say_nothing_ran(self):
        for path, text in ((MAIN, self.main), (EVIDENCE, self.evidence)):
            self.assertLess(path.stat().st_size, 50 * 1024, path.name)
            self.assertTrue(text.startswith('<!-- SPDX-License-Identifier: MIT -->'), path.name)
            for label in ('VERIFIED', 'OBSERVED', 'INFERRED', 'EXPERIMENTAL', 'UNKNOWN'):
                self.assertIn(label, text, f'{path.name}: {label}')
            self.assertIn('hardware NOT RUN', text, path.name)
        self.assertIn('authorises no run', self.main)

    def test_the_page_in_the_document_is_the_host_tests_golden_page(self):
        block = re.search(r'```text\n(.*?)\n```', self.main, re.S).group(1).split('\n')
        golden = re.findall(r'^    "(.*)",$', SUITES.read_text(encoding='utf-8').split('static const char *const GOLDEN[] = {')[1].split('};')[0], re.M)
        self.assertEqual(block, ['PAYLOAD LINKSNAP1 ' + line for line in golden])
        self.assertEqual(len(block), 33)
        self.assertTrue(all(len(line) <= 95 for line in block))

    def test_the_numbers_are_the_headers(self):
        self.assertEqual(len(ROWS), 100)
        lines = re.findall(r'\{R_\w+, R_\w+, B_\w+, 0, "\w+"\}', self.header)
        self.assertEqual(len(lines), 26)
        self.assertIn('#define LINKSNAP1_LINE_CAP 34u', self.header)
        self.assertIn('#define LINKSNAP1_LOAD_CAP 100u', self.header)
        self.assertIn('R_COUNT == 100 && LINES == 26', self.header)
        for text in (self.main,):
            for phrase in ('100 loads, 26 data lines, 33 lines', 'At most 34 lines', 'CAP=100/34', 'is 64 rows, at most 67', '34 + 34 lines and 9 runner rows are 77 against 73'):
                self.assertIn(phrase, text, phrase)
        self.assertEqual(9 + 21 + 34, 64)
        self.assertEqual(9 + 24 + 34, 67)
        self.assertEqual(9 + 34 + 34, 77)
        for base, size in (('0x0a600000', '0xfc100'), ('0x0a800000', '0xfc100'), ('0x15000000', '0x100000'), ('0x00100000', '0x200000')):
            self.assertIn(base + 'u', self.header)
            self.assertIn(base, self.evidence)
            self.assertIn(size, self.evidence)
        self.assertGreaterEqual(len(mutants.all_mutants(ROOT)), 370, 'the document says 370 and more seeded bugs')

    def test_every_row_is_in_the_evidence_table_with_its_offset_and_a_risk_class(self):
        table = {}
        classes = {'R0': 0, 'R1': 0, 'R2': 0}
        for line in self.evidence.split('\n'):
            cells = [cell.strip() for cell in line.strip().strip('|').split('|')]
            if len(cells) != 8 or not cells[0].startswith('`') or cells[6] not in classes:
                continue
            keys = expand(cells[0])
            for key in keys:
                self.assertNotIn(key, table, f'{key} is in the evidence table twice')
                table[key] = (cells[1], offsets(cells[2]), cells[6])
                classes[cells[6]] += 1
        self.assertEqual(sorted(table), sorted(KEYS))
        window = {'WIN_GCC': 'GCC', 'WIN_U0': 'U0 U1', 'WIN_U1': 'U0 U1', 'WIN_SMMU': 'SMMU'}
        for _, key, offset, win, block, flags, gate, arg in ROWS:
            self.assertEqual(table[key][0], window[win], key)
            self.assertIn(offset, table[key][1], f'{key}: offset 0x{offset:x} is not in the evidence table')
        self.assertEqual(classes, {'R0': 50, 'R1': 48, 'R2': 2})
        self.assertIn('R0 50, R1 48, R2 2', self.evidence)
        self.assertEqual({k for k, v in table.items() if v[2] == 'R2'}, {'HW8A', 'HW8B'})
        # A word of the first-read class is not in the set boots 5 and 18A read (the stick log's OBSERVED words).
        for key in ('GUA', 'HW0A', 'ID7', 'GFY0', 'SM2', 'CB0', 'MAI1', 'HS2A', 'DBOA'):
            self.assertEqual(table[key][2], 'R1' if key != 'HW8A' else 'R2', key)
        for key in ('GDSA', 'CAPA', 'CMDA', 'STSB', 'PR2B', 'IDA', 'GCB', 'SCR0', 'SM3', 'CB3', 'SCTL', 'FSY0'):
            self.assertEqual(table[key][2], 'R0', key)

    def test_the_gate_kinds_of_the_header_are_described(self):
        gates = {row[6] for row in ROWS}
        self.assertEqual(gates, {'GT_NONE', 'GT_CTRL', 'GT_OPER', 'GT_PORT', 'GT_SMR', 'GT_CB'})
        for phrase in ('controller open', 'operational', 'port `n`', 'match entry `i`', 'bank `n`'):
            self.assertIn(phrase, self.evidence)

    def test_every_citation_lies_inside_a_ledger_range_and_names_a_pinned_file(self):
        ranges = {}
        for prefix, first, last, _, _ in refs.LEDGER:
            ranges.setdefault(prefix, []).append((first, last))
        for path, text in ((MAIN, self.main), (EVIDENCE, self.evidence)):
            found = refs.cited(text)
            self.assertGreaterEqual(len(found), 15, path.name)
            for prefix, first, last in found:
                self.assertIn(prefix, refs.PREFIX)
                self.assertTrue(any(a <= first and last <= b for a, b in ranges.get(prefix, [])), f'{path.name}: {prefix}:{first}-{last} is in no ledger range')
        for prefix, name in refs.PREFIX.items():
            self.assertIn(name, self.evidence, f'the evidence document does not name {name}')
            self.assertIn(refs.PINNED[name], self.evidence, f'the evidence document does not hold the digest of {name}')

    def test_the_unverified_ids_are_the_modules(self):
        for text in (self.main, self.evidence):
            for uv in re.findall(r'\bUV\d+\b', text):
                self.assertIn(uv, refs.UNVERIFIED, uv)
        for uv in refs.UNVERIFIED:
            self.assertIn(f'**{uv}**', self.evidence, f'{uv} is not listed in the evidence document')

    def test_every_file_the_documents_name_exists(self):
        for path, text in ((MAIN, self.main), (EVIDENCE, self.evidence)):
            for name in set(re.findall(r'(?<![\w/.-])((?:tools|payloads)/[\w.-]+)', text)):
                if name in OUTSIDE:
                    continue
                self.assertTrue((ROOT / name).is_file(), f'{path.name} names {name}')
            for target in re.findall(r'\]\(([\w.-]+\.md)(?:#[\w-]*)?\)', text):
                self.assertTrue((ROOT / 'docs' / target).is_file(), f'{path.name} links {target}')

    def test_the_tests_it_names_exist_and_the_payload_stays_read_only(self):
        for name in ('test-q1n1-sp11-payload-linksnap1.py', 'test-q1n1-sp11-payload-linksnap1-doc.py', 'test-q1n1-sp11-payload-linksnap1-refs.py', 'test-q1n1-sp11-payload-qemu-linksnap1.py'):
            self.assertIn(name, self.main)
            self.assertTrue((ROOT / 'tools' / name).is_file(), name)
        source = (ROOT / 'payloads' / 'linksnap1.c').read_text(encoding='utf-8')
        for forbidden in ('__asm__ volatile("msr', 'smc #', 'hvc #', 'dsb', 'isb', 'ops.store', 'store32', 'volatile uint32_t *'):
            self.assertNotIn(forbidden, source.replace('((volatile uint8_t *)&c)[i]', ''), forbidden)
        self.assertEqual(source.count('SYSREG('), 1 + source.count('#define SYSREG('))     # CurrentEL once, plus the macro definitions


if __name__ == '__main__':
    unittest.main()
