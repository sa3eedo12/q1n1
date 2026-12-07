#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The document of the live-link ladder (docs/SP11-PAYLOAD-LLINK.md) held to the source: the numbers it quotes (the waits, the ladder's length, the reset delays), the addresses
of the S2CR and stream-match rows, the two SMC ids and the page lines it names are those of payloads/llink*.c and the write tables; and, where the pinned public Linux files
are at hand (a directory named by LLINK_REFS_DIR, or the ignored build/sp11-stick-log/refs/ of the Snapintosh checkout), every line it cites shows the text it must.

    python3 tools/test-q1n1-sp11-payload-llink-doc.py

SKIPs the citation check, and says so, without the files. Writes nothing. Hardware: NOT RUN."""
import json
import os
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
DOC = (ROOT / 'docs' / 'SP11-PAYLOAD-LLINK.md').read_text(encoding='utf-8')
SOURCE = ''.join((ROOT / 'payloads' / name).read_text(encoding='utf-8') for name in ('llink.c', 'llink-xhc.c', 'llink-priv.h'))
REFS = [Path(p) for p in (os.environ.get('LLINK_REFS_DIR'), str(ROOT.parent / 'copilot-worktrees' / 'Snapintosh' / 'sa3eedo12-improved-disco' / 'build' / 'sp11-stick-log' / 'refs'),
                          str(Path.home() / 'Dev' / 'lr1-scratch' / 'refs')) if p]


def define(name):
    return int(re.search(rf'#define {name} (\d+)u', SOURCE).group(1))


def ref(name):
    for directory in REFS:
        if (directory / name).is_file():
            return (directory / name).read_text(encoding='utf-8').splitlines()
    return None


class Numbers(unittest.TestCase):
    def test_the_waits_and_the_reset_delays_are_the_sources(self):
        base, step, ladder = define('RESET_BASE_S'), define('RESET_STEP_S'), define('LADDER_S')
        self.assertEqual((base, step, ladder, define('WAIT_PRE_S'), define('WAIT_NEW_S')), (30, 15, 25, 3, 8))
        self.assertIn(f'R/S + `{base} + {step} * code` s', DOC)
        self.assertIn(f'RESET_AFTER_RS={base}..{base + 3 * step} S', DOC)
        self.assertIn(f'{ladder} s after it', DOC)
        for code in range(4):
            self.assertIn(f'about {base + step * code} + L', DOC)
        self.assertLess(ladder, base, 'the code is known before the reset time')

    def test_the_smc_ids_and_the_table_addresses_are_the_sources(self):
        self.assertIn('0x8400000a', SOURCE.lower())
        self.assertIn('0x84000009', SOURCE.lower())
        for text in ('`0x8400000A`', '`0x84000009`'):
            self.assertIn(text, DOC)
        for n, (smr, s2cr, stream) in enumerate((('0x1500080C', '0x15000C0C', '0x80001420'), ('0x15000810', '0x15000C10', '0x80001460'))):
            table = json.loads((ROOT / 'payloads' / f'llink{n}.wtab.json').read_text(encoding='utf-8'))
            rows = {row['tag']: row for row in table['rows']}
            self.assertEqual(int(rows[f'SMR{3 + n}']['addr'], 16), int(smr, 16))
            self.assertEqual(int(rows[f'S2CR{3 + n}']['addr'], 16), int(s2cr, 16))
            self.assertEqual(int(rows[f'SMR{3 + n}']['found'][1], 16), int(stream, 16))
        self.assertIn('`0x1500080C`/`0x15000810`', DOC)
        self.assertIn('`0x15000C0C` / `0x15000C10`', DOC)
        self.assertIn('found `0x3`, new `0x10003`', DOC)

    def test_every_page_line_the_document_names_is_printed_by_the_source(self):
        for template in ('"RUN"', '"NOOP"', '"RESET"', '"PROGRAM"', '"PORT RESET P"', '"WARM RESET P"', '"ENUMERATE P"', 'NEXT %s%d AFTER %d S', 'NEXT SMMU S2CR', 'WITNESS PSCI_RESET',
                         'RESET_AFTER_RS', 'SMMU FIX=', 'VERDICT STOPPED=SMMU_FIX', 'VERDICT REFUSED=', 'NO_WITNESS', 'NO_WTAB_RUNNER', 'BEACON', 'PORT P%d', 'DEV P%d', 'MAC_GADGET',
                         'RESET CODE=', 'RESET RETURNED', 'END HALTED='):
            self.assertIn(template, SOURCE, template)
        for template in ('NEXT RUN AFTER', 'NEXT NOOP', 'NEXT SMMU S2CR', 'WITNESS PSCI_RESET', 'SMMU FIX=', 'VERDICT STOPPED=SMMU_FIX', 'NO_WITNESS', 'BEACON', 'NEXT WARM RESET',
                         'NEXT ENUMERATE', 'MAC_GADGET', 'RESET CODE=', 'RESET RETURNED', 'END HALTED='):
            self.assertIn(template, DOC, template)

    def test_the_document_says_what_it_must_say(self):
        for phrase in ('hardware NOT RUN', 'authorises no run', 'The Hello is not built', '**NEW**', 'EXPERIMENTAL', 'What cannot be known without a boot'):
            self.assertIn(phrase, DOC, phrase)
        self.assertLess(len(DOC.encode()), 51200)
        self.assertLess(len(DOC.splitlines()), 500)

    def test_the_files_are_within_the_size_rules_and_carry_the_licence(self):
        for name in ('llink.c', 'llink-xhc.c', 'llink-priv.h'):
            path = ROOT / 'payloads' / name
            self.assertLess(path.stat().st_size, 51200)
            self.assertLess(len(path.read_text().splitlines()), 1500)
            self.assertIn('SPDX-License-Identifier: MIT', path.read_text().splitlines()[0])


class Citations(unittest.TestCase):
    CASES = (
        ('psci.h', 42, 'SYSTEM_RESET'), ('psci.h', 50, 'PSCI_FEATURES'),
        ('arm-smmu.h', 100, 'GR0_SMR'), ('arm-smmu.h', 101, 'SMR_VALID'), ('arm-smmu.h', 105, 'GR0_S2CR'), ('arm-smmu.h', 113, 'S2CR_TYPE'), ('arm-smmu.h', 116, 'S2CR_TYPE_BYPASS'),
        ('xhci-port.h', 5, 'PORT_CONNECT'), ('xhci-port.h', 12, 'PORT_RESET'), ('xhci-port.h', 119, 'PORT_WR'),
        ('hamoa.dtsi', 5307, '0x1420'), ('hamoa.dtsi', 5398, '0x1460'), ('hamoa.dtsi', 8436, 'apps_smmu'), ('hamoa.dtsi', 8584, 'apss_watchdog'), ('hamoa.dtsi', 8589, 'Gunyah'),
        ('x1-el2.dtso', 10, 'apss_watchdog'), ('x1-el2.dtso', 11, 'okay'),
    )

    def test_each_cited_line_shows_its_text(self):
        seen = 0
        for name, number, text in self.CASES:
            lines = ref(name)
            if lines is None:
                continue
            seen += 1
            self.assertIn(text, lines[number - 1], f'{name}:{number}')
        if not seen:
            self.skipTest('no pinned Linux files at hand (set LLINK_REFS_DIR)')

    def test_the_q1n1_lines_the_document_cites_show_their_text(self):
        xhci = (ROOT / 'platform' / 'uefi' / 'xhci.c').read_text(encoding='utf-8').splitlines()
        self.assertIn('PORTSC_RW', xhci[38])
        self.assertIn('portsc_write(x, port, P_PR)', xhci[354])
        self.assertIn('xhci_address_device', xhci[381])


if __name__ == '__main__':
    sys.exit(0 if unittest.main(verbosity=1, exit=False).result.wasSuccessful() else 1)
