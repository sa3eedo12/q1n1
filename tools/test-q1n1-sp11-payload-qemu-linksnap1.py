#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The payload `linksnap1` behind the runner, under QEMU's EDK2 shell (docs/SP11-PAYLOAD-LINKSNAP1.md, docs/SP11-PAYLOAD-LINKSNAP1-EVIDENCE.md).

    python3 tools/test-q1n1-sp11-payload-qemu-linksnap1.py

Builds the runner and the payloads (SP11=1 PAYLOAD=1, fixture USB and stage tables), lays three sticks out as the stick is laid out (`linksnp1` alone, `state linksnp1` and `linksnp1 inpsnap2`: the
manifest tool refuses the nine-letter stem, so the file is named LINKSNP1.BIN) and boots QEMU's EDK2 shell on each, with a real ExitBootServices and a real EL2 (the stick layout, the boot
driver and the helpers are those of test-q1n1-sp11-payload-qemu.py).

QEMU has none of the windows the payload reads as the unit has them. The clock controller (0x00100000) lies in its flash, which reads back the firmware's own bytes where the firmware is and
zeros or ones in the padding after it; the USB windows (0x0a600000, 0x0a800000) and the SMMU (0x15000000) are not mapped, so a guarded load of them aborts. Every word the page prints under QEMU is
the flash's or an abort, and not a model of the unit: the test does not pin those words. It reads the words the page printed and decides, by its OWN statement of the rules (written here from the
design note, not from the payload: the page's check is binascii.crc_hqx, the gates, the dead windows and the all-ones stop are re-derived below), what the page must show: the order of the
blocks and lines, the check of every line, the state of every word (read, aborted, skipped, gated), where the page stops after an all-ones word, the counters of the end line and that the
runner's counters agree. What that proves: the binary runs at EL2 behind the runner, uses only its ops, keeps its stores on its own stack (the runner would refuse a load destination outside it),
announces every block before its first load, gates the way the words say, ends at the first all-ones word, turns an abort into FAULT:6 and reads nothing more in that window, prints nothing outside
the page font and never more than 34 lines, alone and in a chain. What it does not prove: anything about the unit's words or whether its windows answer (UNKNOWN, hardware NOT RUN), or the guard on Oryon.

SKIPs, never passes, without clang, lld-link, make, qemu-system-aarch64 or an EDK2 AArch64 firmware image. Evidence: EXPERIMENTAL (QEMU only); hardware NOT RUN. Writes only under
build/sp11-payload-qemu-linksnap1/."""
import binascii
import concurrent.futures
import importlib.util
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import sp11_payload_testlib as lib  # noqa: E402


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


qemu = load_module('sp11_payload_qemu_base_for_linksnap1', ROOT / 'tools' / 'test-q1n1-sp11-payload-qemu.py')
BUILD = ROOT / 'build' / 'sp11-payload-qemu-linksnap1'
sha, script, manifest, Boot = qemu.sha, qemu.script, qemu.manifest, qemu.Boot
AFTER = 'EL2 CONFIRMED AFTER EXITBOOTSERVICES'
PREFIX = 'PAYLOAD LINKSNAP1 '
HEADER = 'READ ONLY EL=2 STAGE=L0 CAP=100/34'
LEGEND = 'KEY=VALUE FAULT:6=ABORT SKIP=NOT READ GATED=NOT SAFE TO READ K=LINE CRC16'
FULL = 0xFFFFFFFF
# The page by the design note: the blocks in order and the keys of each block's lines.
BLOCKS = (
    ('GATE', (('GDSA', 'MSTA', 'CFGA', 'AGGA'), ('GDSB', 'MSTB', 'CFGB', 'AGGB'))),
    ('XHC', (('CAPA', 'HS1A', 'HS2A', 'HS3A'), ('HC1A', 'DBOA', 'RTOA', 'HC2A'), ('CAPB', 'HS1B', 'HS2B', 'HS3B'), ('HC1B', 'DBOB', 'RTOB', 'HC2B'), ('CMDA', 'STSA', 'DCBA', 'PR1A'),
             ('PR2A', 'CMDB', 'STSB', 'DCBB'), ('PR1B', 'PR2B'))),
    ('DWC', (('IDA', 'GCA', 'GSA', 'BE0A'), ('IDB', 'GCB', 'GSB', 'BE0B'), ('GUA', 'HW0A', 'HW1A', 'HW2A'), ('HW3A', 'HW4A', 'HW5A', 'HW6A'), ('HW7A', 'GUB', 'HW0B', 'HW1B'),
             ('HW2B', 'HW3B', 'HW4B', 'HW5B'), ('HW6B', 'HW7B', 'HW8A', 'HW8B'))),
    ('SMMU', (('SCR0', 'SACR', 'ID0', 'ID1'), ('ID2', 'ID7', 'GFSR', 'GFY0'), ('GFY1', 'GFY2', 'SM2', 'SM3'), ('SM4', 'SM5', 'SC2', 'SC3'), ('SC4', 'SC5', 'CB0', 'CB1'),
              ('CB2', 'CB3', 'CB4', 'CB5'), ('CB6', 'CB7', 'CA3', 'SCTL'), ('TCR', 'TCR2', 'TT0L', 'TT0H'), ('MAI0', 'MAI1', 'FSR', 'FALO'), ('FAHI', 'FSY0'))),
)
KEYS = [key for _, lines in BLOCKS for line in lines for key in line]
ANY = {'DCBA', 'DCBB', 'BE0A', 'BE0B', 'GUA', 'GUB', 'GFY0', 'GFY1', 'GFY2', 'SM2', 'SM3', 'SM4', 'SM5', 'SC2', 'SC3', 'SC4', 'SC5', 'CB0', 'CB1', 'CB2', 'CB3', 'CB4', 'CB5', 'CB6', 'CB7', 'CA3',
       'SCTL', 'TCR', 'TCR2', 'TT0L', 'TT0H', 'MAI0', 'MAI1', 'FSR', 'FALO', 'FAHI', 'FSY0'}
CODE = {'OK': 1, 'FAULT': 2, 'SKIP': 3, 'GATED': 5}
TOKEN = re.compile(r'^(?P<key>[A-Z][A-Z0-9]*)=(?P<value>FAULT:\d+|SKIP|GATED|0X[0-9A-F]+|\d+)$')


def window_of(key):
    block = next(b for b, lines in BLOCKS if any(key in line for line in lines))
    return 'GCC' if block == 'GATE' else 'SMMU' if block == 'SMMU' else 'U1' if key.endswith('B') else 'U0'


def opens(key, known):
    """The design's gate rules, re-derived here: `known` maps the keys that read (and are not all ones) to their words."""
    def ctrl(c):
        gds = known.get(f'GDS{c}')
        if gds is None or not gds >> 31:
            return False
        return all(f'{n}{c}' in known and not (known[f'{n}{c}'] >> 31 and (known[f'{n}{c}'] >> 28) & 7 != 2) for n in ('MST', 'CFG', 'AGG'))
    c = key[-1]
    if re.fullmatch(r'S[MC][2-5]', key):
        return 'ID0' in known and known['ID0'] & 255 > int(key[2])
    bank = int(key[2]) if re.fullmatch(r'CB\d', key) else 3 if key in ('CA3', 'SCTL', 'TCR', 'TCR2', 'TT0L', 'TT0H', 'MAI0', 'MAI1', 'FSR', 'FALO', 'FAHI', 'FSY0') else None
    if bank is not None:
        id1 = known.get('ID1')
        return id1 is not None and not id1 >> 31 and (id1 >> 28) & 7 == 6 and id1 & 255 > bank
    block = next(b for b, lines in BLOCKS if any(key in line for line in lines))
    if block in ('XHC', 'DWC'):
        if not ctrl(c):
            return False
        if key[:3] in ('CMD', 'STS', 'DCB', 'PR1', 'PR2'):
            cap = known.get(f'CAP{c}')
            if cap is None or cap & 255 != 0x20:
                return False
            if key.startswith('PR'):
                hs1 = known.get(f'HS1{c}')
                return hs1 is not None and hs1 >> 24 >= int(key[2])
        return True
    return True


def chain_stick(entries):
    files = {'SP11/PAYLOAD.MAN': manifest([(f'\\SP11\\{name}', data) for name, data in entries])}
    for name, data in entries:
        files[f'SP11/{name}'] = data
    return files


class Linksnap1Qemu(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for tool in ('clang', 'lld-link', 'ld.lld', 'make', 'qemu-system-aarch64'):
            if not lib.have(tool):
                raise unittest.SkipTest(f'{tool} not installed')
        cls.firmware = qemu.helpers.find_firmware()
        if not cls.firmware:
            raise unittest.SkipTest('no EDK2 aarch64 firmware (set Q1N1_EDK2_CODE)')
        qemu.BUILD = BUILD
        shutil.rmtree(BUILD, ignore_errors=True)
        BUILD.mkdir(parents=True)
        out = BUILD / 'out'
        built = subprocess.run(['make', '-f', 'platform/uefi/Makefile', f'OUT={out.relative_to(ROOT)}', '-j1', 'PAYLOAD=1']
                               + qemu.SP11_VARS + ['payload-runner', 'payloads'], cwd=ROOT, env=lib.ENV, capture_output=True, text=True)
        if built.returncode:
            raise RuntimeError('PAYLOAD=1 build failed:\n' + built.stdout[-2000:] + built.stderr[-2000:])
        cls.runner = out / 'q1n1-payload.efi'
        cls.bins = {name: (out / 'payloads' / f'{name}.bin').read_bytes() for name in ('state', 'linksnap1', 'inpsnap2')}
        boots = [
            Boot('alone', chain_stick([('LINKSNP1.BIN', cls.bins['linksnap1'])]), script(), marker='PAYLOAD DONE INDEX=0 RETURN=0X0 STACK=OK '),
            Boot('after-state', chain_stick([('STATE.BIN', cls.bins['state']), ('LINKSNP1.BIN', cls.bins['linksnap1'])]), script(), marker='PAYLOAD DONE INDEX=1 RETURN=0X0 STACK=OK '),
            Boot('with-inpsnap2', chain_stick([('LINKSNP1.BIN', cls.bins['linksnap1']), ('INPSNAP2.BIN', cls.bins['inpsnap2'])]), script(), marker='PAYLOAD DONE INDEX=1 RETURN=0X0 STACK=OK '),
        ]
        # One emulator at a time: two boots in parallel doubled the memory this test needs for no gain.
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            cls.runs = {boot.name: boot for boot in pool.map(lambda boot: qemu.run_boot(boot, cls.runner, cls.firmware), boots)}

    def after(self, name):
        text = self.runs[name].text
        self.assertIn(AFTER, text, f'{name}: the bounce was never confirmed; inspect {BUILD / (name + ".log")}')
        return text.split(AFTER, 1)[1]

    def lines(self, name, prefixes=('PAYLOAD ',)):
        return [line for line in self.after(name).split('\n') if line.startswith(prefixes)]

    def printed(self, name):
        return [line[len(PREFIX):] for line in self.lines(name) if line.startswith(PREFIX)]

    def done(self, name, index):
        found = [line for line in self.lines(name) if line.startswith(f'PAYLOAD DONE INDEX={index} ')]
        self.assertEqual(len(found), 1, found)
        return found[0]

    def analyse(self, name):
        """The page of boot `name` against the design note's rules; returns what the end line must say."""
        page = self.printed(name)
        self.assertEqual(page[0], HEADER)
        self.assertEqual(page[1], LEGEND)
        end = page[-1]
        self.assertTrue(end.startswith('END '), page)
        state, words, dead, stop, at = {}, {}, set(), None, 2
        for block, lines in BLOCKS:
            if stop:
                break
            self.assertEqual(page[at], f'NEXT {block}', f'the blocks are announced in the order of the design: {page[at:at + 2]}')
            at += 1
            for keys in lines:
                found = re.fullmatch(rf'{block} (.*) K=([0-9A-F]{{4}})', page[at])
                self.assertTrue(found, f'{block} line {page[at]!r}')
                tokens = [TOKEN.fullmatch(token) for token in found.group(1).split(' ')]
                self.assertTrue(all(tokens), page[at])
                self.assertEqual([t.group('key') for t in tokens], list(keys), page[at])
                data = b''
                for token in tokens:
                    key, text = token.group('key'), token.group('value')
                    known = {k: words[k] for k in words if state[k] == 'OK' and words[k] != FULL}
                    if stop:
                        want = 'SKIP'
                    elif not opens(key, known):
                        want = 'GATED'
                    elif window_of(key) in dead:
                        want = 'SKIP'
                    else:
                        want = None
                    got = 'GATED' if text == 'GATED' else 'SKIP' if text == 'SKIP' else 'FAULT' if text.startswith('FAULT:') else 'OK'
                    if want:
                        self.assertEqual(got, want, f'{key} must be {want}: {page[at]}')
                    else:
                        self.assertIn(got, ('OK', 'FAULT'), f'{key} read nothing and nothing explains it: {page[at]}')
                    value = int(text[6:]) if got == 'FAULT' else int(text, 16) if text.startswith('0X') else int(text) if got == 'OK' else 0
                    if got == 'OK' and not text.startswith('0X'):
                        self.assertLess(value, 10, f'{key}: a one-digit number is below 10')
                    if text.startswith('0X'):
                        self.assertGreaterEqual(value, 10)
                        self.assertEqual(text, f'0X{value:X}', 'the fewest upper-case hex digits')
                    state[key], words[key] = got, value
                    data += bytes([CODE[got]]) + value.to_bytes(4, 'little')
                    if got == 'FAULT':
                        dead.add(window_of(key))
                    if got == 'OK' and value == FULL and key not in ANY and not stop:
                        stop = key
                self.assertEqual(int(found.group(2), 16), binascii.crc_hqx(data, 0xFFFF), f'the check of {page[at]!r}')
                at += 1
                if stop:
                    break
        self.assertEqual(at, len(page) - 1, f'nothing but the end line is left after the last block: {page[at:]}')
        counts = {s: sum(1 for v in state.values() if v == s) for s in CODE}
        found = re.fullmatch(r'END LOADS=(\d+) FAULTS=(\d+) SKIPS=(\d+) GATED=(\d+) BLK=(0X[0-9A-F]+|\d+) CUTS=(\d+) LINES=(\d+) STOP=(\w+)', end)
        self.assertTrue(found, end)
        loads = counts['OK'] + counts['FAULT']
        self.assertEqual(tuple(int(found.group(i)) for i in (1, 2, 3, 4)), (loads, counts['FAULT'], counts['SKIP'], counts['GATED']), end)
        self.assertEqual(found.group(8), stop or 'NONE')
        self.assertEqual((int(found.group(6)), int(found.group(7))), (0, len(page)))
        self.assertLessEqual(len(page), 34)
        return {'loads': loads, 'faults': counts['FAULT'], 'stop': stop, 'state': state, 'words': words, 'lines': len(page)}

    def test_it_runs_to_the_end_behind_the_runner_alone_after_state_and_before_inpsnap2(self):
        for name, index in (('alone', 0), ('after-state', 1), ('with-inpsnap2', 0)):
            with self.subTest(boot=name):
                want = self.analyse(name)
                self.assertRegex(self.done(name, index), rf'^PAYLOAD DONE INDEX={index} RETURN=0X0 STACK=OK LOADS={want["loads"]} FAULTS={want["faults"]} REFUSED=0 LINES={want["lines"]} DROPPED=0$')
                self.assertNotIn('SYNCHRONOUS EXCEPTION', self.runs[name].text)
        self.assertEqual(self.printed('alone'), self.printed('after-state'), 'the same flash, the same page, whether state ran before it or not')
        chained = [line for line in self.printed('with-inpsnap2') if line.startswith(('READ ONLY EL=2 STAGE=L0', 'END LOADS='))]
        self.assertEqual(len(chained), 2)

    def test_the_chain_with_inpsnap2_prints_both_pages_within_the_rows_the_panel_draws(self):
        text = self.after('with-inpsnap2')
        both = [line for line in text.split('\n') if line.startswith('PAYLOAD ')]
        self.assertTrue(any(line.startswith('PAYLOAD INPSNAP2 READ ONLY') for line in both), 'the second payload printed its page')
        self.assertLessEqual(len(both), 73, 'the 73 rows seen drawn in boot 29 (docs/SP11-PAYLOAD-LINKSNAP1.md, the chain)')

    def test_the_loads_are_the_words_that_read_and_an_abort_ends_its_window(self):
        want = self.analyse('alone')
        self.assertEqual(want['loads'], len([k for k, s in want['state'].items() if s in ('OK', 'FAULT')]))
        for window in ('GCC', 'U0', 'U1', 'SMMU'):
            faulted = [k for k in KEYS if k in want['state'] and want['state'][k] == 'FAULT' and window_of(k) == window]
            self.assertLessEqual(len(faulted), 1, f'at most one abort in the window {window}: nothing is retried')

    def test_it_prints_nothing_outside_the_page_font(self):
        for name in self.runs:
            for line in self.lines(name):
                self.assertIsNotNone(qemu.FONT_LINE.fullmatch(line), line)
                self.assertLessEqual(len(line), 100)

    def test_no_boot_changes_a_file_of_the_stick(self):
        for name, boot in self.runs.items():
            self.assertFalse(boot.changed, f'{name}: a file on the stick changed')


if __name__ == '__main__':
    sys.exit(0 if unittest.main(verbosity=1, exit=False).result.wasSuccessful() else 1)
