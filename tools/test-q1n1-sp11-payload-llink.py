#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host tests of the live-link ladder (payloads/llink.c, docs/SP11-PAYLOAD-LLINK.md).

    python3 tools/test-q1n1-sp11-payload-llink.py

  Tables     the two write tables (payloads/llink0.wtab.json, llink1.wtab.json) pass the runner's rules (tools/sp11_wtab.py) and the generated headers are current.
  Model      tools/test-q1n1-sp11-payload-llink-model.c under ASan and UBSan: the real runner loop and the real payload against a model of the xHC, the SMMU, the counter and
             PSCI: the nominal ladder, devices of every speed, the hypotheses (a translated stream that hangs the SoC, one that ends with HSE), the refusals (no witness, no write
             table, a running controller), the faults of the write table, the reset that returns, the gates called with inputs no run makes.
  Mutants    nine seeded bugs, each of which the model must reject: no witness gate, a warm reset in any state, no warm reset at all, a warm reset twice, a doorbell with a
             target, the reset delay wrong, the code ignored, the wait before R/S gone, a stopped write table ignored.
  Binary     both builds through the Makefile's flags: two SMC instructions with the ids of PSCI_FEATURES and SYSTEM_RESET, the allow-list of the shared policy, one write table in
             the image, and (LLVM IR) every store of the code rooted in the payload's own stack but the two sinks of the A1 parts.
  Defaults   every other payload image of the tree is byte for byte what the commit this work was made on builds.

Writes only under build/sp11-payload-llink/. Hardware: NOT RUN. Evidence: EXPERIMENTAL (host model only)."""
import concurrent.futures
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import sp11_payload_testlib as lib  # noqa: E402
import sp11_wtab as wtab  # noqa: E402
import sp11_payload_xhci_audit as audit  # noqa: E402

BUILD = ROOT / 'build' / 'sp11-payload-llink'
UEFI, PAYLOADS = ROOT / 'platform' / 'uefi', ROOT / 'payloads'
MODEL_C = ROOT / 'tools' / 'test-q1n1-sp11-payload-llink-model.c'
RUNNER_SOURCES = ('sp11-payload-wtab.c', 'sp11-payload-run.c', 'sp11-payload-text.c', 'preload.c', 'sha256.c')
TOOLS = ('clang', 'ld.lld', 'make', 'llvm-objdump', 'llvm-readelf', 'llvm-objcopy')
BASE = '4138b2b'
PARTS = ('llink.c', 'llink-xhc.c', 'llink-priv.h')
PSCI_FEATURES, PSCI_SYSTEM_RESET = 0x8400000A, 0x84000009
lib.POLICIES['llink'] = {'registers': {'currentel', 'cntfrq_el0'}, 'smc': 2, 'smc_ids': (PSCI_FEATURES, PSCI_SYSTEM_RESET), 'bytes': 32768,
                         'forbid': {'isb', 'dmb', 'sb', 'sev', 'sevl'}, 'allow': {'dc': {'cvac', 'civac'}}}

# Seeded bugs: (file, needle, replacement). Each needle occurs exactly once; the model must fail with each of them.
MAIN, XHC, PRIV = 'payloads/llink.c', 'payloads/llink-xhc.c', 'payloads/llink-priv.h'
MUTANTS = {
    'no-witness-gate': (MAIN, '    if (!l.witness) {\n        refuse(&c, "NO_WITNESS", 0, 0);', '    if (0) {\n        refuse(&c, "NO_WITNESS", 0, 0);'),
    'warm-reset-in-any-state': (XHC, '(extra == P_WPR && pls != PLS_INACTIVE && pls != PLS_COMPLIANCE)', '(extra == P_WPR && pls > 15u)'),
    'no-warm-reset': (XHC, '(extra != P_PR && extra != P_WPR)', '(extra != P_PR)'),
    'warm-reset-twice': (XHC, ' && !(l->wpr_used >> p & 1u)) {', ') {'),
    'doorbell-with-a-target': (XHC, '    mmio_store32(windows[TARGET].base + off, 1u);', '    mmio_store32(windows[TARGET].base + off, 0u);'),
    'reset-delay-wrong': (PRIV, '#define RESET_BASE_S 30u', '#define RESET_BASE_S 3u'),
    'code-ignored': (MAIN, '        delay_s = RESET_BASE_S + RESET_STEP_S * l.code;', '        delay_s = RESET_BASE_S;'),
    'no-wait-before-rs': (MAIN, 'll_announce_group(&c, G_RUN, "RUN", 0, WAIT_NEW_S)', 'll_announce_group(&c, G_RUN, "RUN", 0, 0)'),
    'stopped-table-ignored': (MAIN, '        l->fix = ll_fix_refusal_is_clean(rc) ? FIX_NONE : FIX_STOPPED;\n        say(c, "SMMU FIX=%s RC=%d"',
                              '        l->fix = FIX_NONE;\n        say(c, "SMMU FIX=%s RC=%d"'),
}


def need_tools():
    for tool in TOOLS:
        if not lib.have(tool):
            raise unittest.SkipTest(f'{tool} not installed')


def build_model(name, root=ROOT):
    out = BUILD / name
    out.mkdir(parents=True, exist_ok=True)
    root = Path(root)
    flags = ['-std=gnu11', '-O1', '-g', '-Wall', '-Wextra', '-Werror', '-fsanitize=address,undefined', '-fno-sanitize-recover=undefined', '-DQ1N1_PAYLOAD_HOST_TEST=1',
             '-DSNAP_PLATFORM_SP11=1', '-DQ1N1_SP11_PAYLOAD=1', '-DQ1N1_SP11_WTAB=1', '-I.', f'-I{root / "payloads"}', f'-I{UEFI}', f'-I{PAYLOADS}']
    binary = out / 'model'
    done = lib.run(['clang', *flags, '-o', str(binary), str(MODEL_C), *[str(UEFI / s) for s in RUNNER_SOURCES]])
    if done.returncode:
        raise RuntimeError('the host model did not build:\n' + done.stderr[-2500:])
    return binary


def run_model(binary):
    return subprocess.run([str(binary)], capture_output=True, text=True, timeout=600, cwd=ROOT,
                          env=dict(lib.ENV, ASAN_OPTIONS='detect_stack_use_after_return=0:detect_leaks=0'))


def seeded_tree(name, edit):
    """A directory whose payloads/ holds copies of the payload files with one seeded bug; it is searched before the real payloads/ (the model includes llink.c by name)."""
    root = BUILD / f'src-{name}'
    shutil.rmtree(root, ignore_errors=True)
    (root / 'payloads').mkdir(parents=True)
    for part in PARTS:
        shutil.copy(PAYLOADS / part, root / 'payloads' / part)
    path = root / edit[0]
    text = path.read_text(encoding='utf-8')
    assert text.count(edit[1]) == 1, f'{name}: the needle occurs {text.count(edit[1])} times'
    path.write_text(text.replace(edit[1], edit[2], 1), encoding='utf-8')
    return root


class Tables(unittest.TestCase):
    def test_each_table_passes_the_runners_rules_and_its_header_is_current(self):
        for n in (0, 1):
            source = json.loads((PAYLOADS / f'llink{n}.wtab.json').read_text(encoding='utf-8'))
            table = wtab.Table(source)
            self.assertEqual(wtab.problems(table), [])
            self.assertEqual((PAYLOADS / f'llink{n}-table.h').read_text(encoding='utf-8'), wtab.emit_c(table), f'llink{n}-table.h is stale: rerun tools/sp11_wtab.py emit-c')
            rows = source['rows']
            self.assertEqual([r['tag'] for r in rows], [f'SMR{3 + n}', f'S2CR{3 + n}'])
            self.assertEqual(sum(1 for r in rows if int(r.get('mask', '0'), 16)), 1, 'exactly one row writes')
            write = rows[1]
            self.assertEqual((int(write['mask'], 16), int(write['value'], 16)), (0x30000, 0x10000), 'only S2CR.TYPE changes, to BYPASS')
            self.assertEqual(int(write['addr'], 16), 0x15000c00 + 4 * (3 + n))
            self.assertEqual(int(rows[0]['addr'], 16), 0x15000800 + 4 * (3 + n))
            self.assertEqual(write['undo']['kind'], 'restore')


class Model(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        need_tools()

    def test_the_real_runner_and_payload_pass_every_suite_against_the_model(self):
        done = run_model(build_model('real'))
        text = done.stdout + done.stderr
        self.assertEqual(done.returncode, 0, text[-3000:])
        self.assertRegex(text, r'MODEL LLINK0 CHECKS \d+ FAILS 0')
        for suite in ('nominal', 'link', 'fix', 'refusals', 'gates', 'pages'):
            self.assertRegex(text, rf'suite {suite}\s+ok')
        self.assertGreater(int(re.search(r'CHECKS (\d+)', text).group(1)), 500)

    def test_every_seeded_bug_is_rejected_by_the_model(self):
        def one(item):
            name, edit = item
            root = seeded_tree(name, edit)
            try:
                binary = build_model(f'mut-{name}', root)
            except RuntimeError as error:
                return name, 'build', str(error)[-300:]
            done = run_model(binary)
            return name, done.returncode, done.stdout + done.stderr
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(one, MUTANTS.items()))
        for name, rc, text in results:
            with self.subTest(mutant=name):
                self.assertNotEqual(rc, 'build', text)
                self.assertNotEqual(rc, 0, f'the model accepted the seeded bug {name}')
                self.assertRegex(text, r'FAIL \w+/')


class Binary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        need_tools()
        cls.built = {}
        for n in (0, 1):
            done, elf, flat = lib.build_payload(PAYLOADS / 'llink.c', BUILD / 'bin', name=f'llink{n}', extra_cflags=[f'-DXHCI_S1_CONTROLLER={n}'])
            if done.returncode:
                raise RuntimeError(done.stdout[-1500:] + done.stderr[-1500:])
            cls.built[n] = (elf, flat)

    def test_the_binary_is_held_to_the_shared_allow_list_with_two_smc_of_known_ids(self):
        for n, (elf, flat) in self.built.items():
            with self.subTest(controller=n):
                self.assertEqual(lib.binary_violations(elf, flat, lib.POLICIES['llink']), [])
                text = subprocess.run(['llvm-objdump', '-d', '--no-show-raw-insn', str(elf)], capture_output=True, text=True, env=lib.ENV).stdout
                self.assertEqual(len(re.findall(r'\bsmc\t#0', text)), 2)
                ids, unreadable = lib.smc_function_ids(text)
                self.assertEqual((sorted(ids), unreadable), ([PSCI_SYSTEM_RESET, PSCI_FEATURES], []))
                self.assertNotIn('llink_a1_attempt_unused', text, 'the A1 attempt is not in the binary')

    def test_exactly_one_write_table_is_in_the_image_and_it_is_the_controllers(self):
        for n, (elf, flat) in self.built.items():
            with self.subTest(controller=n):
                data = Path(flat).read_bytes()
                self.assertEqual(data.count(b'Q1N1WTB1'), 1)
                table = wtab.Table(json.loads((PAYLOADS / f'llink{n}.wtab.json').read_text(encoding='utf-8')))
                self.assertEqual(data.count(table.pack()), 1, 'the packed table of the JSON is in the image byte for byte')
                self.assertLess(len(data), 32768)
        for name in PARTS:
            self.assertLess((PAYLOADS / name).stat().st_size, 51200)
            self.assertLess(len((PAYLOADS / name).read_text().splitlines()), 1500)

    def test_every_store_of_the_code_is_rooted_in_the_payloads_own_stack_but_the_two_sinks(self):
        for n in (0, 1):
            with self.subTest(controller=n):
                out = BUILD / 'ir'
                out.mkdir(parents=True, exist_ok=True)
                ll = out / f'llink{n}.ll'
                done = lib.run(['clang'] + lib.payload_cflags() + [f'-DXHCI_S1_CONTROLLER={n}', '-Ipayloads', '-S', '-emit-llvm', str(PAYLOADS / 'llink.c'), '-o', str(ll)])
                self.assertEqual(done.returncode, 0, done.stderr[-1500:])
                # One unity translation unit: the compiler inlines the three readers of the runner's memory map (map_init and the two after it) into payload_entry, where the
                # A1 audit counts them as its own conversions. Their stores and calls are still held to the same rules.
                audit.INTTOPTR_READERS = tuple(audit.INTTOPTR_READERS) + ('payload_entry',)
                problems, counts = audit.provenance({'llink': ll.read_text(encoding='utf-8')})
                self.assertEqual(counts['sink_stores'], 2, counts)
                self.assertEqual(counts['by_root']['I'], 2, 'the two sinks are the only stores through an integer made a pointer')
                self.assertEqual(problems, [])


class Defaults(unittest.TestCase):
    def test_every_other_payload_image_is_what_the_base_commit_builds(self):
        need_tools()
        if subprocess.run(['git', 'cat-file', '-e', BASE], cwd=ROOT, capture_output=True).returncode:
            self.skipTest(f'{BASE} is not in this repository')
        base = BUILD / 'base-tree'
        shutil.rmtree(base, ignore_errors=True)
        base.mkdir(parents=True)
        archive = subprocess.run(['git', 'archive', BASE, 'payloads', 'platform/uefi', 'tools/sp11_payload_elfcheck.py'], cwd=ROOT, capture_output=True)
        self.assertEqual(archive.returncode, 0)
        subprocess.run(['tar', '-x', '-C', str(base)], input=archive.stdout, check=True)
        digests = {}
        for label, tree in (('base', base), ('mine', ROOT)):
            out = BUILD / f'images-{label}'
            shutil.rmtree(out, ignore_errors=True)
            done = subprocess.run(['make', '-f', 'platform/uefi/Makefile', f'OUT={out}', '-j4', 'payloads'], cwd=tree, env=lib.ENV, capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr[-1500:])
            digests[label] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((out / 'payloads').glob('*.bin'))}
        self.assertEqual(digests['mine'], digests['base'], '`make payloads` builds the images the base commit builds, and none of the ladder')
        self.assertGreaterEqual(len(digests['mine']), 23, 'the images of the base tree, the xhci0 and xhci1 images among them')
        self.assertIn('xhci0.bin', digests['mine'])
        self.assertFalse([k for k in digests['mine'] if k.startswith('llink')], 'the ladder has its own target, llink-payloads')

    def test_the_ladder_target_builds_both_controllers_with_the_same_bytes_as_the_test_build(self):
        need_tools()
        out = BUILD / 'images-llink'
        shutil.rmtree(out, ignore_errors=True)
        done = subprocess.run(['make', '-f', 'platform/uefi/Makefile', f'OUT={out}', '-j4', 'llink-payloads'], cwd=ROOT, env=lib.ENV, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr[-1500:])
        for n in (0, 1):
            _, _, flat = lib.build_payload(PAYLOADS / 'llink.c', BUILD / 'bin-compare', name=f'llink{n}', extra_cflags=[f'-DXHCI_S1_CONTROLLER={n}'])
            self.assertEqual((out / 'payloads' / f'llink{n}.bin').read_bytes(), Path(flat).read_bytes(), 'the Makefile and the test build the same bytes')


if __name__ == '__main__':
    sys.exit(0 if unittest.main(verbosity=1, exit=False).result.wasSuccessful() else 1)
