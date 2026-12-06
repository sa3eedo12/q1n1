# SPDX-License-Identifier: MIT
"""Seeded bugs of the payload `linksnap1` (payloads/linksnap1.c, payloads/linksnap1-regs.h) that the host test must refuse, each for its own reason
(tools/test-q1n1-sp11-payload-linksnap1.py runs them; docs/SP11-PAYLOAD-LINKSNAP1-EVIDENCE.md says what they cover). A mutant is a list of exact, once-only replacements (a needle that is not in the
text exactly once is a stale mutant: an error, never a pass) and names the stage that must refuse it and what that stage must say:

  harness  the native host test (tools/test-q1n1-sp11-payload-linksnap1.c) built over the mutant exits non-zero, every suite in `suites` is among the ones that FAILED, and its
           diagnostics hold `reason` (the text of the failed check or of the model's violation; for a crash the sanitizer's report)
  caps     the same, built with `defs` (a smaller line or load cap), which runs only the cap suite
  build    the mutant does not compile, and the compiler's message holds `reason` (a static assertion of the payload: a defence the compiler holds)
  audit    the IR audit (tools/sp11_payload_linksnap1_audit.py) reports a problem that holds `reason`
  binary   the mutant links and the `linksnap1` policy reports a violation that holds `reason`
  equivalent  the mutant removes a defence that another one covers (`reason` says which): the host test must PASS on it. A mutant of this stage is not a bug the tests miss, it is the proof
              that the defence is redundant; the document lists each one

The audit and binary mutants are never run natively: some of them store to a device address. The mutants of the table are generated from the header's text (a moved offset for every row,
a changed gate kind for every gated row, a changed window, block or flag for a sample); the others are written out below. Hardware: NOT RUN. Evidence: EXPERIMENTAL (host model and
compiled code only)."""
from collections import namedtuple
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sp11_payload_testlib as lib  # noqa: E402
import sp11_payload_linksnap1_audit as audit  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
C, H = 'payloads/linksnap1.c', 'payloads/linksnap1-regs.h'
STAGES = ('harness', 'caps', 'build', 'audit', 'binary', 'equivalent')
Mutant = namedtuple('Mutant', 'name edits stage suites reason defs')


def m(name, file, old, new, stage='harness', suites=(), reason='', defs=()):
    return Mutant(name, ((file, old, new),), stage, tuple(suites), reason, tuple(defs))


# ---- Generated from the table ---------------------------------------------------------------------------------------------------------------------------------------------------------
ROW = re.compile(r'X\((\w+), "(\w+)", (0x[0-9a-f]+), (WIN_\w+), (B_\w+), ([^,]+), (GT_\w+), (\d+)\)')
NEXT_WINDOW = {'WIN_GCC': 'WIN_U0', 'WIN_U0': 'WIN_U1', 'WIN_U1': 'WIN_SMMU', 'WIN_SMMU': 'WIN_GCC'}
NEXT_BLOCK = {'B_GATE': 'B_XHC', 'B_XHC': 'B_DWC', 'B_DWC': 'B_SMMU', 'B_SMMU': 'B_GATE'}
NEXT_GATE = {'GT_NONE': 'GT_CTRL', 'GT_CTRL': 'GT_OPER', 'GT_OPER': 'GT_CTRL', 'GT_PORT': 'GT_OPER', 'GT_SMR': 'GT_CB', 'GT_CB': 'GT_SMR'}
SAMPLE = ('GDSA', 'MSTB', 'CAPA', 'PR2B', 'IDB', 'HW8A', 'ID1', 'SM4', 'CB7', 'FSY0')
CHECK1 = 'r->win == x->win && r->off == x->off && !strcmp(r->key, x->key) && r->block == x->block'


def generated(root=ROOT):
    text = (Path(root) / H).read_text(encoding='utf-8')
    out = []
    for rid, key, off, win, block, flags, gate, arg in ROW.findall(text):
        head = f'X({rid}, "{key}", '
        full = f'{head}{off}, {win}, {block}, {flags}, {gate}, {arg})'
        out.append(m(f'row-offset-{key}', H, f'{head}{off}, ', f'{head}0x{int(off, 16) + 4:0{len(off) - 2}x}, ', suites=('table',), reason=f'{CHECK1}: {key}'))
        if gate != 'GT_NONE':
            out.append(m(f'row-gate-{key}', H, full, full.replace(f'{flags}, {gate},', f'{flags}, {NEXT_GATE[gate]},'), suites=('table',), reason=f'!strcmp(gate_name[r->gate]'))
        if key in SAMPLE:
            out.append(m(f'row-window-{key}', H, full, full.replace(f', {win}, ', f', {NEXT_WINDOW[win]}, '), suites=('table',), reason=f'{CHECK1}: {key}'))
            out.append(m(f'row-block-{key}', H, full, full.replace(f', {block}, ', f', {NEXT_BLOCK[block]}, '), suites=('table',), reason=f'{CHECK1}: {key}'))
            other = flags.replace('F_ANY', '0') if 'F_ANY' in flags else (flags + ' | F_ANY' if flags != '0' else 'F_ANY')
            out.append(m(f'row-any-flag-{key}', H, full, full.replace(f', {flags}, ', f', {other}, '), suites=('table',), reason=f'!!(r->flags & F_ANY) == x->any: {key}'))
            if arg != '0':
                out.append(m(f'row-arg-{key}', H, full, full[:-3] + f'{int(arg) + 1})', suites=('table',), reason='r->arg == x->arg'))
    return out


# ---- Written out ----------------------------------------------------------------------------------------------------------------------------------------------------------------------
TABLE = [
    m('gcc-window-base-moved', H, '{{0x00100000u, GCC_BYTES, 0}', '{{0x00101000u, GCC_BYTES, 0}', suites=('table',), reason='windows[w].base == XW[w].base'),
    m('usb0-window-is-usb2', H, '{0x0a600000u, DWC3_BYTES, 0}', '{0x0a200000u, DWC3_BYTES, 0}', suites=('table',), reason='windows[w].base == XW[w].base'),
    m('usb1-window-is-usb0', H, '{0x0a800000u, DWC3_BYTES, 0}', '{0x0a600000u, DWC3_BYTES, 0}', suites=('table',), reason='windows[w].base == XW[w].base'),
    m('smmu-window-is-the-pcie-smmu', H, '{0x15000000u, SMMU_BYTES, 0}', '{0x15400000u, SMMU_BYTES, 0}', suites=('table',), reason='windows[w].base == XW[w].base'),
    m('dwc3-window-size-short', H, '#define DWC3_BYTES 0xfc100u', '#define DWC3_BYTES 0xfc000u', suites=('table',), reason='windows[w].size == XW[w].size'),
    m('smmu-window-size-short', H, '#define SMMU_BYTES 0x100000u', '#define SMMU_BYTES 0x80000u', suites=('table',), reason='windows[w].size == XW[w].size'),
    m('block-head-xhc-renamed', H, '{"GATE", "XHC", "DWC", "SMMU"}', '{"GATE", "XH", "DWC", "SMMU"}', suites=('table',), reason='!strcmp(block_head[b], XB_HEAD[b])'),
    m('prefix-loses-the-version-digit', C, '#define PREFIX "PAYLOAD LINKSNAP1 "', '#define PREFIX "PAYLOAD LINKSNAP "', suites=('table',), reason='!strcmp(PREFIX, "PAYLOAD LINKSNAP1 ")'),
    m('crc-starts-from-zero', H, '#define CRC_INIT 0xffffu', '#define CRC_INIT 0x0000u', suites=('table',), reason='CRC_INIT == 0xffffu'),
    m('crc-polynomial-changed', H, '#define CRC_POLY 0x1021u', '#define CRC_POLY 0x8408u', suites=('table',), reason='CRC_POLY == 0x1021u'),
    m('state-numbers-swapped', H, 'enum { V_NONE, V_OK, V_FAULT, V_SKIP, V_BUDGET, V_GATED };', 'enum { V_NONE, V_OK, V_SKIP, V_FAULT, V_BUDGET, V_GATED };', suites=('table',), reason='V_FAULT == 2'),
    m('line-ends-early', H, '{R_CAPA, R_HC1A, B_XHC, 0, "XHC"}', '{R_CAPA, R_HS3A, B_XHC, 0, "XHC"}', suites=('table',), reason='d->first == XL_FIRST[l]'),
    m('line-head-wrong', H, '{R_IDA, R_IDB, B_DWC, 0, "DWC"}', '{R_IDA, R_IDB, B_DWC, 0, "DWX"}', suites=('table',), reason='!strcmp(d->head'),
    m('line-block-wrong', H, '{R_SM4, R_SC4, B_SMMU, 0, "SMMU"}', '{R_SM4, R_SC4, B_DWC, 0, "SMMU"}', suites=('table',), reason='d->block =='),
    m('controller-gate-rows-not-first', H, '    X(GDSA, "GDSA", 0x39004, WIN_GCC, B_GATE, F_GDSC, GT_NONE, 0) \\\n    X(MSTA, "MSTA", 0x39018, WIN_GCC, B_GATE, F_CBCR, GT_NONE, 0) \\\n',
      '    X(MSTA, "MSTA", 0x39018, WIN_GCC, B_GATE, F_CBCR, GT_NONE, 0) \\\n    X(GDSA, "GDSA", 0x39004, WIN_GCC, B_GATE, F_GDSC, GT_NONE, 0) \\\n', stage='build', reason='the gates index the controller gate rows by position'),
    m('capability-rows-apart', H, '    X(HS1A, "HS1A", 0x04, WIN_U0, B_XHC, 0, GT_CTRL, 0) \\\n    X(HS2A, "HS2A", 0x08, WIN_U0, B_XHC, 0, GT_CTRL, 0) \\\n',
      '    X(HS2A, "HS2A", 0x08, WIN_U0, B_XHC, 0, GT_CTRL, 0) \\\n    X(HS1A, "HS1A", 0x04, WIN_U0, B_XHC, 0, GT_CTRL, 0) \\\n', stage='build', reason='the gates index the capability rows by position'),
]

GATES = [
    m('no-power-check', C, '    if (!word_ok(c, first) || !(c->v[first].v >> 31 & 1)) return 0;', '    if (!word_ok(c, first)) return 0;', suites=('gate',), reason="this file's rule says its gate is closed"),
    m('power-bit-30', C, '!(c->v[first].v >> 31 & 1)', '!(c->v[first].v >> 30 & 1)', suites=('gate',), reason='page line'),
    m('power-word-unread-passes', C, '    if (!word_ok(c, first) || !(c->v[first].v >> 31 & 1)) return 0;', '    if (c->v[first].st == V_OK && !(c->v[first].v >> 31 & 1)) return 0;', stage='equivalent', reason='every clock word of the same window reads as unread too'),
    m('noc-fsm-ignored', C, '        if (word >> 31 & 1 && (word >> 28 & 7) != 2) return 0;', '        if (word >> 31 & 1) return 0;', suites=('gate',), reason='page line'),
    m('noc-fsm-three', C, '(word >> 28 & 7) != 2) return 0;', '(word >> 28 & 7) != 3) return 0;', suites=('gate',), reason='page line'),
    m('clock-off-ignored', C, '        if (word >> 31 & 1 && (word >> 28 & 7) != 2) return 0;', '        if (0) return 0;', suites=('gate',), reason="this file's rule says its gate is closed"),
    m('aggre-clock-not-checked', C, '    for (unsigned i = 1; i < 4; i++) {\n        uint32_t word;', '    for (unsigned i = 1; i < 3; i++) {\n        uint32_t word;', suites=('gate',), reason="this file's rule says its gate is closed"),
    m('master-clock-not-checked', C, '    for (unsigned i = 1; i < 4; i++) {\n        uint32_t word;', '    for (unsigned i = 2; i < 4; i++) {\n        uint32_t word;', suites=('gate',), reason="this file's rule says its gate is closed"),
    m('clock-word-unread-passes', C, '        if (!word_ok(c, first + i)) return 0;\n', '', suites=('gate',), reason='gate'),
    m('all-ones-clock-passes', C, '    return c->v[id].st == V_OK && c->v[id].v != 0xffffffffu;', '    return c->v[id].st == V_OK;', stage='equivalent', reason='an all-ones word of a gate row ends the page before any row that depends on it'),
    m('aborted-word-is-ok', C, '    return c->v[id].st == V_OK && c->v[id].v != 0xffffffffu;', '    return c->v[id].st != V_NONE && c->v[id].v != 0xffffffffu;', suites=('gate',), reason='gate'),
    m('controller-b-reads-controller-a-gate', C, '    unsigned first = 4u * k;', '    unsigned first = 0;', suites=('gate',), reason='gate'),
    m('controller-gate-rows-shifted', C, '    unsigned first = 4u * k;', '    unsigned first = 4u * k + (k ? 0u : 4u);', suites=('gate',), reason='gate'),
    m('caplength-not-checked', C, '    return ctrl_open(c, k) && word_ok(c, cap) && (c->v[cap].v & 0xffu) == 0x20u;', '    return ctrl_open(c, k) && word_ok(c, cap);', suites=('gate',), reason="this file's rule says its gate is closed"),
    m('caplength-0x21', C, '(c->v[cap].v & 0xffu) == 0x20u', '(c->v[cap].v & 0xffu) == 0x21u', suites=('gate',), reason='page line'),
    m('caplength-sixteen-bits', C, '(c->v[cap].v & 0xffu) == 0x20u', '(c->v[cap].v & 0xffffu) == 0x20u', suites=('gate',), reason='page line'),
    m('caplength-at-least', C, '(c->v[cap].v & 0xffu) == 0x20u', '(c->v[cap].v & 0xffu) >= 0x20u', suites=('gate',), reason="this file's rule says its gate is closed"),
    m('operational-ignores-controller-gate', C, '    return ctrl_open(c, k) && word_ok(c, cap) &&', '    return word_ok(c, cap) &&', stage='equivalent', reason='the capability word of a closed controller is GATED, never a word that read'),
    m('operational-reads-the-other-capability-word', C, '    unsigned cap = k ? R_CAPB : R_CAPA;\n    return ctrl_open', '    unsigned cap = k ? R_CAPA : R_CAPB;\n    return ctrl_open', suites=('gate',), reason='gate'),
    m('ports-need-more-than-the-port', C, '(c->v[hcs1].v >> 24) >= port', '(c->v[hcs1].v >> 24) > port', suites=('gate',), reason='page line'),
    m('ports-one-fewer', C, '(c->v[hcs1].v >> 24) >= port', '(c->v[hcs1].v >> 24) + 1u >= port', suites=('gate',), reason="this file's rule says its gate is closed"),
    m('ports-field-from-bit-23', C, '(c->v[hcs1].v >> 24) >= port', '(c->v[hcs1].v >> 23) >= port', suites=('gate',), reason='gate'),
    m('ports-from-the-wrong-word', C, '    unsigned hcs1 = (k ? R_CAPB : R_CAPA) + 1u;', '    unsigned hcs1 = (k ? R_CAPB : R_CAPA) + 2u;', suites=('gate',), reason='gate'),
    m('ports-ignore-operational-gate', C, '    return oper_open(c, k) && word_ok(c, hcs1)', '    return word_ok(c, hcs1)', suites=('gate',), reason="this file's rule says its gate is closed"),
    m('ports-hcs1-all-ones-passes', C, '    return oper_open(c, k) && word_ok(c, hcs1) &&', '    return oper_open(c, k) && c->v[hcs1].st == V_OK &&', stage='equivalent', reason='an all-ones HCSPARAMS1 ends the page before any port row'),
    m('match-entries-index-inclusive', C, '    return word_ok(c, R_ID0) && (c->v[R_ID0].v & 0xffu) > index;', '    return word_ok(c, R_ID0) && (c->v[R_ID0].v & 0xffu) >= index;', suites=('gate',), reason='page line'),
    m('match-entries-seven-bits', C, '(c->v[R_ID0].v & 0xffu) > index', '(c->v[R_ID0].v & 0x7fu) > index', suites=('gate',), reason='gate'),
    m('match-entries-from-id1', C, '    return word_ok(c, R_ID0) && (c->v[R_ID0].v & 0xffu) > index;', '    return word_ok(c, R_ID1) && (c->v[R_ID1].v & 0xffu) > index;', suites=('gate',), reason='gate'),
    m('match-entries-unread-passes', C, '    return word_ok(c, R_ID0) && (c->v[R_ID0].v & 0xffu) > index;', '    return (c->v[R_ID0].v & 0xffu) > index;', suites=('faults',), reason='page line'),
    m('banks-any-page-size', C, '    return word_ok(c, R_ID1) && !(id1 >> 31) &&', '    return word_ok(c, R_ID1) &&', suites=('gate',), reason="this file's rule says its gate is closed"),
    m('banks-any-page-count', C, ' && (id1 >> 28 & 7) == 6 &&', ' &&', suites=('gate',), reason="this file's rule says its gate is closed"),
    m('banks-page-count-seven', C, '(id1 >> 28 & 7) == 6', '(id1 >> 28 & 7) == 7', suites=('gate',), reason='page line'),
    m('banks-page-count-at-least-six', C, '(id1 >> 28 & 7) == 6', '(id1 >> 28 & 7) >= 6', suites=('gate',), reason="this file's rule says its gate is closed"),
    m('banks-count-inclusive', C, '(id1 & 0xffu) > bank', '(id1 & 0xffu) >= bank', suites=('gate',), reason='page line'),
    m('banks-count-seven-bits', C, '(id1 & 0xffu) > bank', '(id1 & 0x7fu) > bank', suites=('gate',), reason='gate'),
    m('banks-unread-passes', C, '    return word_ok(c, R_ID1) && !(id1 >> 31)', '    return !(id1 >> 31)', stage='equivalent', reason='an unread ID1 is zero or an abort code, and NUMPAGENDXB of those is not 6'),
    m('gate-kind-ctrl-is-operational', C, '    case GT_CTRL:\n        return !ctrl_open(c, k);', '    case GT_CTRL:\n        return !oper_open(c, k);', suites=('gate',), reason='page line'),
    m('gate-kind-oper-is-ctrl', C, '    case GT_OPER:\n        return !oper_open(c, k);', '    case GT_OPER:\n        return !ctrl_open(c, k);', suites=('gate',), reason="this file's rule says its gate is closed"),
    m('gate-kind-port-is-oper', C, '    case GT_PORT:\n        return !port_open(c, k, r->arg);', '    case GT_PORT:\n        return !oper_open(c, k);', suites=('gate',), reason="this file's rule says its gate is closed"),
    m('gate-kind-smr-is-bank', C, '    case GT_SMR:\n        return !smr_open(c, r->arg);', '    case GT_SMR:\n        return !bank_open(c, r->arg);', suites=('gate',), reason='gate'),
    m('gate-kind-bank-is-smr', C, '    case GT_CB:\n        return !bank_open(c, r->arg);', '    case GT_CB:\n        return !smr_open(c, r->arg);', suites=('gate',), reason='gate'),
    m('gate-none-is-closed', C, '    default:\n        return 0;\n    }\n}\n\n/* One row: its load', '    default:\n        return 1;\n    }\n}\n\n/* One row: its load', suites=('gate',), reason='page line'),
    m('gate-controller-from-the-wrong-window', C, '    unsigned k = r->win == WIN_U1;', '    unsigned k = r->win == WIN_U0;', suites=('gate',), reason='gate'),
    m('gate-argument-ignored', C, '        return !port_open(c, k, r->arg);', '        return !port_open(c, k, 1u);', suites=('gate',), reason="this file's rule says its gate is closed"),
]

READS = [
    m('a-gated-row-is-read-anyway', C, '            c->blocks |= 1u << regs[id].block;\n            return;\n        }\n        rc = rd32', '            c->blocks |= 1u << regs[id].block;\n        }\n        rc = rd32', suites=('gate',), reason="this file's rule says its gate is closed"),
    m('gated-rows-not-counted', C, '            w->st = V_GATED;\n            c->gated++;', '            w->st = V_GATED;', suites=('gate',), reason='GATED='),
    m('gated-rows-skipped-not-gated', C, '            w->st = V_GATED;', '            w->st = V_SKIP;', suites=('gate',), reason='page line'),
    m('gated-block-not-marked', C, '            c->gated++;\n            c->blocks |= 1u << regs[id].block;', '            c->gated++;', suites=('gate',), reason='BLK='),
    m('gate-checked-after-a-stop-reads', C, '    if (!c->stop) {\n        if (gate_closed(c, id)) {', '    if (1) {\n        if (c->stop) rc = RD_STOP;\n        else if (gate_closed(c, id)) {', stage='equivalent', reason='after a stop the row is SKIP either way'),
    m('all-ones-in-a-value-row-stops', C, ' && !(regs[id].flags & F_ANY)) c->stop = id + 1u;', ') c->stop = id + 1u;', suites=('stop',), reason='NONE'),
    m('all-ones-never-stops', C, '        if (word == 0xffffffffu && !(regs[id].flags & F_ANY)) c->stop = id + 1u;\n', '', suites=('stop',), reason='after the all-ones word'),
    m('stop-names-its-own-row-off-by-one', C, 'c->stop = id + 1u;', 'c->stop = id + 2u;', suites=('stop',), reason='page line'),
    m('stop-on-zero', C, 'if (word == 0xffffffffu && !(regs[id].flags & F_ANY))', 'if (word == 0 && !(regs[id].flags & F_ANY))', suites=('unit',), reason='page line'),
    m('stop-on-bit-31', C, 'if (word == 0xffffffffu && !(regs[id].flags & F_ANY))', 'if ((word >> 31) && !(regs[id].flags & F_ANY))', suites=('unit',), reason='page line'),
    m('abort-does-not-end-the-window', C, '    if (rc == RD_FAULT) c->dead |= 1u << win;', '', suites=('faults',), reason='after an abort in its window'),
    m('abort-ends-only-the-first-window', C, '    if (rc == RD_FAULT) c->dead |= 1u << win;', '    if (rc == RD_FAULT) c->dead |= 1u;', suites=('faults',), reason='after an abort in its window'),
    m('abort-ends-every-window', C, '    if (rc == RD_FAULT) c->dead |= 1u << win;', '    if (rc == RD_FAULT) c->dead |= 0xfu;', suites=('faults',), reason='page line'),
    m('dead-window-check-ignores-the-window', C, '    if (c->dead >> win & 1) return RD_DEAD;', '    if (c->dead) return RD_DEAD;', suites=('faults',), reason='page line'),
    m('dead-window-not-checked', C, '    if (c->dead >> win & 1) return RD_DEAD;\n', '', suites=('faults',), reason='after an abort in its window'),
    m('stop-not-checked-by-the-reader', C, '    if (c->stop) return RD_STOP;\n    if (c->dead', '    if (c->dead', suites=('units',), reason='rd_at(&c, WIN_GCC, 0, &v) == RD_STOP'),
    m('fault-code-lost', C, '        c->err = (uint32_t)err;', '        c->err = 0;', suites=('faults',), reason='FAULT:6'),
    m('fault-counted-twice', C, '        w->st = V_FAULT;\n        c->faults++;', '        w->st = V_FAULT;\n        c->faults += 2;', suites=('faults',), reason='FAULTS'),
    m('fault-block-not-marked', C, '        c->faults++;\n        c->blocks |= 1u << regs[id].block;', '        c->faults++;', suites=('faults',), reason='BLK='),
    m('skip-not-counted', C, '        w->st = V_SKIP;\n        c->skips++;', '        w->st = V_SKIP;', suites=('faults',), reason='SKIPS='),
    m('unaligned-offset-allowed', C, '    if (off & 3) return RD_ALIGN;\n', '', suites=('units',), reason='RD_ALIGN'),
    m('offset-at-the-end-allowed', C, '    if (off >= windows[win].size) return RD_RANGE;', '    if (off > windows[win].size) return RD_RANGE;', suites=('units',), reason='RD_RANGE'),
    m('offset-range-not-checked', C, '    if (off >= windows[win].size) return RD_RANGE;\n', '', suites=('units',), reason='RD_RANGE'),
    m('window-index-past-the-table-allowed', C, '    if (win >= WINDOWS) return RD_RANGE;', '    if (win > WINDOWS) return RD_RANGE;', reason='runtime error: index 4 out of bounds'),
    m('row-past-the-table-allowed', C, '    if (id >= R_COUNT) return RD_RANGE;', '    if (id > R_COUNT) return RD_RANGE;', reason='runtime error: index 100 out of bounds'),
    m('load-cap-is-inclusive', C, '    if (c->loads >= LOAD_CAP) return RD_BUDGET;', '    if (c->loads > LOAD_CAP) return RD_BUDGET;', suites=('units',), reason='RD_BUDGET'),
    m('load-not-counted', C, '    c->loads++;\n    err = c->load32', '    err = c->load32', suites=('units',), reason='LOADS='),
    m('load-address-is-the-offset', C, 'rc = load(c, windows[win].base + off, value);', 'rc = load(c, off, value);', suites=('unit',), reason='load of'),
    m('window-base-plus-window-size', C, 'rc = load(c, windows[win].base + off, value);', 'rc = load(c, windows[win].base + windows[win].size + off, value);', suites=('unit',), reason='load of'),
    m('the-value-is-masked', C, '    *value = c->word;\n    return RD_OK;', '    *value = c->word & 0xffffu;\n    return RD_OK;', suites=('unit',), reason='page line'),
    m('a-row-is-read-twice', C, '        rc = rd32(c, id, &word);\n', '        rc = rd32(c, id, &word);\n        if (rc == RD_OK) rc = rd32(c, id, &word);\n', suites=('unit',), reason='read twice'),
    m('first-block-skipped', C, 'for (unsigned block = 0; block < BLOCKS; block++) run_block(&c, block);', 'for (unsigned block = 1; block < BLOCKS; block++) run_block(&c, block);', suites=('unit',), reason='the page has'),
    m('blocks-in-reverse-order', C, 'for (unsigned block = 0; block < BLOCKS; block++) run_block(&c, block);', 'for (unsigned block = BLOCKS; block--;) run_block(&c, block);', suites=('unit',), reason='after a later block'),
    m('block-not-announced', C, '    if (!announce(c, block)) {\n        c->blocks |= 1u << block;\n        return;\n    }\n', '', suites=('unit',), reason='as the last line'),
    m('block-read-when-its-announcement-has-no-room', C, '    if (!announce(c, block)) {\n        c->blocks |= 1u << block;\n        return;\n    }\n', '    if (!announce(c, block)) c->blocks |= 1u << block;\n', stage='caps', suites=('caps',), reason='page line', defs=('-DLINKSNAP1_LINE_CAP=6u',)),
    m('lines-read-after-the-page-is-full', C, '    if (!room(c)) {\n        c->cuts++;\n        c->blocks |= 1u << d->block;\n        return;\n    }\n    for (unsigned id', '    for (unsigned id', stage='caps', suites=('caps',), reason='before the line before it was printed', defs=('-DLINKSNAP1_LINE_CAP=12u',)),
    m('a-line-is-printed-before-it-is-read', C, '    for (unsigned id = d->first; id < d->end; id++) read_row(c, id);\n    pl_begin(&line);', '    pl_begin(&line);', suites=('unit',), reason='NA'),
    m('stop-ends-only-its-line', C, '    for (unsigned li = 0; li < LINES && !c->stop; li++) {', '    for (unsigned li = 0; li < LINES; li++) {', suites=('stop',), reason='the page has'),
    m('stop-does-not-end-the-blocks', C, '    if (c->stop) return;\n    if (!announce', '    if (!announce', suites=('stop',), reason='the page has'),
    m('stop-block-bits-missing', C, '    if (c.stop) {\n        for (unsigned block = regs[c.stop - 1u].block; block < BLOCKS; block++) c.blocks |= 1u << block;\n    }\n', '', suites=('stop',), reason='BLK='),
]

TEXT = [
    m('header-says-stage-l1', C, '"READ ONLY EL=2 STAGE=L0 CAP="', '"READ ONLY EL=2 STAGE=L1 CAP="', suites=('unit',), reason='STAGE=L1'),
    m('header-caps-swapped', C, '    dec(&line, LOAD_CAP);\n    tx(&line, "/");\n    dec(&line, LINE_CAP);', '    dec(&line, LINE_CAP);\n    tx(&line, "/");\n    dec(&line, LOAD_CAP);', suites=('unit',), reason='CAP=34/100'),
    m('legend-line-lost', C, '    say(&c, LEGEND, 0);\n', '', suites=('unit',), reason='the page has'),
    m('legend-forgets-gated', C, 'GATED=NOT SAFE TO READ ', '', suites=('unit',), reason='SKIP=NOT READ K=LINE'),
    m('next-has-a-colon', C, 'tx(&line, "NEXT ");', 'tx(&line, "NEXT: ");', suites=('unit',), reason='NEXT: GATE'),
    m('end-says-load', C, 'tx(&line, "END LOADS=");', 'tx(&line, "END LOAD=");', suites=('unit',), reason='END LOAD='),
    m('end-forgets-gated', C, '    tx(&line, " GATED=");\n    dec(&line, c.gated);\n', '', suites=('unit',), reason='END LOADS=100 FAULTS=0 SKIPS=0 BLK=0'),
    m('end-lines-without-itself', C, '    dec(&line, c.lines + 1u);\n', '    dec(&line, c.lines);\n', suites=('unit',), reason='LINES=32'),
    m('end-blocks-in-decimal', C, '    num(&c, &line, c.blocks);\n', '    dec(&line, c.blocks);\n', suites=('stop',), reason='BLK=14'),
    m('end-stop-names-the-next-row', C, '    if (c.stop) tx(&line, regs[c.stop - 1u].key);', '    if (c.stop) tx(&line, regs[c.stop].key);', suites=('stop',), reason='STOP='),
    m('k-label-changed', C, '    tx(&line, " K=");\n', '    tx(&line, " CK=");\n', suites=('unit',), reason=' CK='),
    m('k-check-shifted', C, '    hex4(&line, crc);\n    emit(c, &line, 0);', '    hex4(&line, crc >> 1);\n    emit(c, &line, 0);', suites=('unit',), reason='K='),
    m('crc-ignores-the-state', C, '    crc = crc_byte(crc, w->st);\n', '', suites=('unit',), reason='K='),
    m('crc-high-byte-first', C, 'w->v >> 8 * byte & 0xffu', 'w->v >> 8 * (3 - byte) & 0xffu', suites=('unit',), reason='K='),
    m('crc-bit-order', C, '(crc & 0x8000u ? crc << 1 ^ CRC_POLY : crc << 1)', '(crc & 0x0001u ? crc >> 1 ^ CRC_POLY : crc >> 1)', suites=('decode',), reason='crc == 0x29b1u'),
    m('key-and-value-run-together', C, '    tx(line, " ");\n    tx(line, regs[id].key);', '    tx(line, regs[id].key);', suites=('unit',), reason='GATEGDSA'),
    m('equals-is-a-colon', C, '    tx(line, "=");\n    switch (w->st) {', '    tx(line, ":");\n    switch (w->st) {', suites=('unit',), reason='GDSA:'),
    m('numbers-all-decimal', C, '    if (value < 10) dec(line, value);\n    else hx(c, line, value);', '    dec(line, value);', suites=('unit',), reason='GDSA=4162'),
    m('number-hex-from-nine', C, '    if (value < 10) dec(line, value);', '    if (value < 9) dec(line, value);', suites=('units',), reason='90XA'),
    m('hex-in-lower-case', C, '"0123456789ABCDEF"[value >> shift & 15]', '"0123456789abcdef"[value >> shift & 15]', suites=('unit',), reason='not in the page font'),
    m('hex4-three-digits', C, '    for (unsigned shift = 16; shift;) {', '    for (unsigned shift = 12; shift;) {', suites=('unit',), reason='K='),
    m('hex4-overruns-a-full-line', C, '        if (line->len < Q1N1_PAYLOAD_LINE_MAX) line->buf[line->len++] = "0123456789ABCDEF"[value >> shift & 15];', '        line->buf[line->len++] = "0123456789ABCDEF"[value >> shift & 15];', reason="runtime error: index 101 out of bounds for type 'char[101]'"),
    m('dec-prints-nothing-for-zero', C, "    do {\n        digits[n++] = (char)('0' + value % 10);\n        value /= 10;\n    } while (value);\n", "    while (value) {\n        digits[n++] = (char)('0' + value % 10);\n        value /= 10;\n    }\n", suites=('units',), reason='0,10,18446744073709551615'),
    m('fault-has-an-equals', C, 'tx(line, "FAULT:");', 'tx(line, "FAULT=");', suites=('decode',), reason='FAULT='),
    m('fault-code-not-printed', C, '        tx(line, "FAULT:");\n        dec(line, w->v);\n', '        tx(line, "FAULT:");\n', suites=('decode',), reason='FAULT:'),
    m('gated-says-gate', C, 'tx(line, "GATED");', 'tx(line, "GATE");', suites=('decode',), reason='GATE'),
    m('skip-says-skipped', C, 'tx(line, "SKIP");', 'tx(line, "SKIPPED");', suites=('decode',), reason='SKIPPED'),
    m('budget-says-budge', C, 'tx(line, "BUDGET");', 'tx(line, "BUDGE");', stage='caps', suites=('caps',), reason='BUDGE', defs=('-DLINKSNAP1_LOAD_CAP=60u',)),
    m('not-at-el2-text', C, 'say(&c, "SKIPPED_NOT_AT_EL2", 1);', 'say(&c, "SKIPPED NOT AT EL2", 1);', suites=('el',), reason='SKIPPED_NOT_AT_EL2'),
    m('no-el-check', C, '    if ((SYSREG(CurrentEL) >> 2 & 3) != 2) {', '    if (0) {', suites=('el',), reason='SKIPPED_NOT_AT_EL2'),
    m('no-load32-check', C, '    if (!c.load32) {', '    if (0) {', reason='SEGV'),
    m('el-read-twice', C, '    if ((SYSREG(CurrentEL) >> 2 & 3) != 2) {', '    if ((SYSREG(CurrentEL) >> 2 & 3) != 2 || (SYSREG(CurrentEL) >> 2 & 3) != 2) {', suites=('el',), reason='m_sysreg_reads == 1'),
    m('room-takes-the-closing-slot', C, '    return c->lines + CLOSING_LINES < LINE_CAP;', '    return c->lines < LINE_CAP;', suites=('units',), reason='!emit(&c, &line, 0)'),
    m('room-is-always-there', C, '    return c->lines + CLOSING_LINES < LINE_CAP;', '    return 1;', stage='caps', suites=('caps',), reason='more lines than', defs=('-DLINKSNAP1_LINE_CAP=12u',)),
    m('closing-line-ignores-the-cap', C, 'if (closing ? c->lines >= LINE_CAP : !room(c)) {', 'if (!room(c)) {', suites=('units',), reason='emit(&c, &line, 1)'),
    m('a-cut-line-is-not-counted', C, '        c->cuts++;\n        return 0;\n    }\n    c->lines++;', '        return 0;\n    }\n    c->lines++;', suites=('units',), reason='c.cuts == 1'),
]

BUILD = [
    m('load-cap-below-the-table', H, '#define LINKSNAP1_LOAD_CAP 100u', '#define LINKSNAP1_LOAD_CAP 99u', stage='build', reason='the loads of every row fit the load cap'),
    m('line-cap-below-the-page', H, '#define LINKSNAP1_LINE_CAP 34u', '#define LINKSNAP1_LINE_CAP 32u', stage='build', reason='the page with every gate open fits the line cap'),
    m('packed-line-too-short', H, '#define LINE_FILL (Q1N1_PAYLOAD_LINE_MAX - 5u)', '#define LINE_FILL (Q1N1_PAYLOAD_LINE_MAX - 20u)', stage='build', reason='a line of four words fits'),
    m('a-row-more', H, '    X(FSY0, "FSY0", 0x83068, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 3)', '    X(FSY0, "FSY0", 0x83068, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 3) \\\n    X(FSY1, "FSY1", 0x8306c, WIN_SMMU, B_SMMU, F_ANY, GT_CB, 3)', stage='build', reason='the table has 100 rows'),
    m('a-register-row-of-36-bytes', H, '    uint32_t pad2[3];', '    uint32_t pad2[4];', stage='build', reason='a register row is 32 bytes'),
    m('a-word-record-of-12-bytes', C, '    uint8_t st, pad[3];', '    uint8_t st, pad[7];', stage='build', reason='a word record is 8 bytes'),
    m('a-window-that-is-not-whole-words', H, '#define SMMU_BYTES 0x100000u', '#define SMMU_BYTES 0x100002u', stage='build', reason='a window is a whole number of words'),
    m('a-line-row-of-20-bytes', H, '    char head[12];', '    char head[16];', stage='build', reason='a line row is 16 bytes'),
    m('legend-too-long', C, '#define LEGEND "KEY=VALUE FAULT:6=ABORT', '#define LEGEND "KEY=VALUE KEY=VALUE KEY=VALUE FAULT:6=ABORT', stage='build', reason='the legend fits a line'),
]

AUDIT = [
    m('a-word-is-read-without-the-guard', C, '    err = c->load32(phys, &c->word);\n', '    err = 0;\n    c->word = *(volatile uint32_t *)(uintptr_t)phys;\n', stage='audit', reason='turns no number into a pointer'),
    m('a-word-is-stored-to-the-device', C, '    c->loads++;\n', '    c->loads++;\n    *(volatile uint32_t *)(uintptr_t)(windows[WIN_U0].base + 0x20u) = 0;\n', stage='audit', reason="stores through a pointer that is not its own stack (root ['U'])"),
    m('the-run-bit-is-stored', C, '    c->loads++;\n', '    c->loads++;\n    *(volatile uint32_t *)(uintptr_t)(windows[WIN_U1].base + 0x20u) = 1;\n', stage='audit', reason="stores through a pointer that is not its own stack (root ['U'])"),
    m('the-smmu-is-written', C, '    c->loads++;\n', '    c->loads++;\n    *(volatile uint32_t *)(uintptr_t)(windows[WIN_SMMU].base + 0x83000u) = 0;\n', stage='audit', reason="stores through a pointer that is not its own stack (root ['U'])"),
    m('the-arguments-are-written', C, '    c.puts = a->ops.puts;\n', '    ((struct q1n1_payload_args *)a)->reserved[0] = 1;\n    c.puts = a->ops.puts;\n', stage='audit', reason='stores through the arguments the runner passed'),
    m('a-pointer-is-kept-in-memory', C, '    c->lines++;\n', '    c->lines++;\n    { struct pl_line *volatile keep = (struct pl_line *)line; keep->len = 0; }\n', stage='audit', reason="root ['L']"),
    m('the-loads-are-counted-atomically', C, '    c->loads++;\n', '    __atomic_fetch_add(&c->loads, 1, __ATOMIC_SEQ_CST);\n', stage='audit', reason='atomic or a fence'),
    m('a-word-is-stored-to-the-device-in-the-binary', C, '    c->loads++;\n', '    c->loads++;\n    *(volatile uint32_t *)(uintptr_t)(windows[WIN_U0].base + 0x20u) = 0;\n', stage='binary', reason="not provably the payload's own stack"),
    m('a-word-is-loaded-without-the-guard-in-the-binary', C, '    err = c->load32(phys, &c->word);\n', '    err = 0;\n    c->word = *(volatile uint32_t *)(uintptr_t)phys;\n', stage='binary', reason='is not provably the stack'),
    m('a-secure-monitor-call', C, '    if (!pl_args_ok(a)) return Q1N1_PAYLOAD_RET_BAD_ARGS;\n', '    if (!pl_args_ok(a)) return Q1N1_PAYLOAD_RET_BAD_ARGS;\n    __asm__ volatile("smc #0" ::: "memory");\n', stage='binary', reason='smc'),
    m('a-data-barrier', C, '    c->loads++;\n', '    c->loads++;\n    __asm__ volatile("dsb sy" ::: "memory");\n', stage='binary', reason='forbidden instruction dsb'),
    m('an-instruction-barrier', C, '    c->loads++;\n', '    c->loads++;\n    __asm__ volatile("isb" ::: "memory");\n', stage='binary', reason='forbidden instruction isb'),
    m('the-counter-frequency-is-read', C, '    c.puts = a->ops.puts;\n', '    c.puts = a->ops.puts;\n    c.word += (uint32_t)(SYSREG(cntfrq_el0) & 0);\n', stage='binary', reason='registers read'),
    m('a-system-register-is-written', C, '    c.puts = a->ops.puts;\n', '    c.puts = a->ops.puts;\n    __asm__ volatile("msr daifset, #2" ::: "memory");\n', stage='binary', reason='forbidden instruction msr'),
    m('a-hypervisor-call', C, '    c.puts = a->ops.puts;\n', '    c.puts = a->ops.puts;\n    __asm__ volatile("hvc #0" ::: "memory");\n', stage='binary', reason='forbidden instruction hvc'),
]


def all_mutants(root=ROOT):
    """Every seeded bug, in the order of the document: the generated ones of the table, then the written-out groups."""
    return generated(root) + TABLE + GATES + READS + TEXT + BUILD + AUDIT


# ---- Running a mutant -----------------------------------------------------------------------------------------------------------------------------------------------------------------
def stale(mutant, texts):
    """The edits of `mutant` whose needle is not exactly once in the text of its file, as the earlier edits of the same mutant leave it ({file: text} in)."""
    texts, found = dict(texts), []
    for file, old, new in mutant.edits:
        if texts[file].count(old) != 1:
            found.append((mutant.name, file, old[:60], texts[file].count(old)))
        texts[file] = texts[file].replace(old, new, 1)
    return found


def apply(mutant, directory, root=ROOT):
    """Writes the two sources of `root` into `directory` with the edits of `mutant` (none for None); returns the path of linksnap1.c."""
    directory = Path(directory)
    shutil.rmtree(directory, ignore_errors=True)
    directory.mkdir(parents=True)
    texts = {file: (Path(root) / file).read_text(encoding='utf-8') for file in (C, H)}
    if mutant is not None:
        bad = stale(mutant, texts)
        if bad:
            raise ValueError(f'stale mutant: {bad}')
        for file, old, new in mutant.edits:
            texts[file] = texts[file].replace(old, new, 1)
    for file, text in texts.items():
        (directory / Path(file).name).write_text(text, encoding='utf-8')
    return directory / 'linksnap1.c'


def build_harness(source, out, defs=(), root=ROOT):
    """(CompletedProcess, binary): the host test built over `source` under ASan and UBSan; -Werror is off, a seeded bug may be sloppy."""
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    flags = ['-std=gnu11', '-O1', '-Wall', '-Wextra', '-Wno-error', '-DQ1N1_PAYLOAD_HOST_TEST=1', '-Iplatform/uefi', '-Ipayloads', f'-DLINKSNAP1_SRC="{source}"', *defs,
             '-fsanitize=address,undefined', '-fno-sanitize-recover=undefined']
    return lib.run(['clang', *flags, '-o', str(out), str(Path(root) / 'tools' / 'test-q1n1-sp11-payload-linksnap1.c')], cwd=root), out


def suite_results(text):
    return dict(re.findall(r'^SUITE (\w+)\s+(ok|FAIL)\b', text, re.M))


def check(mutant, work, root=ROOT):
    """(refused, why) of one mutant: refused is True only when the stage the mutant names refuses it for the reason it names; `why` says what happened otherwise."""
    work = Path(work)
    source = apply(mutant, work / 'src', root)
    if mutant.stage == 'equivalent':
        built, binary = build_harness(source, work / 'harness', mutant.defs, root)
        if built.returncode:
            return False, 'the equivalent mutant does not compile: ' + built.stderr[-300:]
        done = lib.run([str(binary)], cwd=root, timeout=300)
        return done.returncode == 0, 'the host test passes, as an equivalent mutant must' if done.returncode == 0 else 'the host test refused it, so it is not equivalent: ' + done.stderr[-300:]
    if mutant.stage in ('harness', 'caps'):
        built, binary = build_harness(source, work / 'harness', mutant.defs, root)
        if built.returncode:
            return False, 'the seeded bug does not compile, so nothing was shown: ' + built.stderr[-300:]
        try:
            done = lib.run([str(binary)], cwd=root, timeout=300)
        except subprocess.TimeoutExpired:
            return False, 'timed out: a seeded bug must be refused by a failed check, not a hang'
        output = done.stdout + done.stderr
        if done.returncode == 0:
            return False, 'the host test passed on a seeded bug'
        failed = sorted(name for name, status in suite_results(done.stdout).items() if status == 'FAIL')
        if not set(mutant.suites) <= set(failed):
            return False, f'wanted {list(mutant.suites)} among the failing suites, got {failed}'
        if mutant.reason not in output:
            fails = [line[:260] for line in output.splitlines() if line.startswith('FAIL') or 'AddressSanitizer' in line or 'runtime error' in line][:3]
            return False, f'refused (suites {failed}), but not for the reason it names: ' + ' | '.join(fails)
        return True, f'suites {failed}'
    if mutant.stage == 'build':
        done, _, _ = lib.build_payload(source, work / 'bin', name='linksnap1', extra_cflags=('-Wno-error',), root=root)
        if not done.returncode:
            return False, 'the seeded bug compiled and linked'
        text = done.stdout + done.stderr
        return (mutant.reason in text), (text[-300:] if mutant.reason not in text else 'refused by the compiler')
    if mutant.stage == 'audit':
        problems, _ = audit.provenance(audit.build_ir(source, work / 'ir', root, extra=('-Wno-error',)))
        return any(mutant.reason in problem for problem in problems), ' | '.join(problems[:4])
    done, elf, flat = lib.build_payload(source, work / 'bin', name='linksnap1', extra_cflags=('-Wno-error',), root=root)
    if done.returncode:
        return mutant.reason in done.stdout + done.stderr, (done.stdout + done.stderr)[-300:]
    problems = lib.binary_violations(elf, flat, lib.POLICIES['linksnap1'])
    return any(mutant.reason in problem for problem in problems), ' | '.join(problems[:4])
