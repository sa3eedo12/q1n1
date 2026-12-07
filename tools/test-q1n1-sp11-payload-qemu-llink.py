#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The live-link ladder (payload llink, docs/SP11-PAYLOAD-LLINK.md) at a real EL2 under QEMU's EDK2 shell, against QEMU's own xHC and a USB keyboard on it.

    python3 tools/test-q1n1-sp11-payload-qemu-llink.py

Builds the write-table runner (SP11=1 PAYLOAD=1 WTAB=1, fixture USB and stage tables), boots QEMU on `virt,virtualization=on,gic-version=3` with `-device qemu-xhci` once to read
where EDK2 put the controller's BAR, builds the payload for that controller (the macros of payloads/xhci-regs.h that aim it at a window: no DWC3 core, no SMMU, CAPLENGTH 0x40,
HCIVERSION 1.0) and boots the stick twice:
  * with a `usb-kbd` on the controller: the whole ladder against an xHC that was written independently of it: reset, program, run, No Op, the port reset (PR) of a connected
    port, ENABLE_SLOT, ADDRESS_DEVICE and GET_DESCRIPTOR(DEVICE), the device's descriptor on the page, and then PSCI SYSTEM_RESET (QEMU's PSCI takes the call: with -no-reboot the
    machine ends) the time after R/S that the code names (75 s for code 3), measured on QEMU's counter;
  * with no device: code 1 and the reset 45 s after R/S.
The SMMU's rows cannot run here (there is no SMMU at its address: the runner refuses the table's rows and the page says FIX=NONE): the host model of the ladder holds that path.
What it proves: the programming order, the structures of the enumeration and the reset timing are what a second xHC implementation and QEMU's PSCI accept. What it does not prove:
anything about the unit's DWC3, its SMMU, its clocks or its PHY (QEMU's DMA is coherent and unmapped), or that a USB-C port will ever show a device. Hardware NOT RUN.
SKIPs, never passes, without clang, lld-link, make, qemu-system-aarch64 or an EDK2 AArch64 firmware image. Writes only under build/sp11-payload-qemu-llink/."""
import concurrent.futures
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import sp11_payload_testlib as lib  # noqa: E402
import sp11_payload_ecv_lib as ecv  # noqa: E402
import importlib.util  # noqa: E402

BUILD = ROOT / 'build' / 'sp11-payload-qemu-llink'
PREFIX = 'PAYLOAD LLINK '
QEMU_DEFINES = ['-DXHCI_S1_CONTROLLER=1', '-DXHCI_S1_U1_BASE=UINT64_C({bar:#x})', '-DXHCI_S1_WINDOW=0x4000u', '-DXHCI_S1_SMMU_BASE=0', '-DXHCI_S1_DWC3_ID=0',
                '-DXHCI_S1_CAPLENGTH=0x40u', '-DXHCI_S1_HCIVERSION=0x0100u']


def load_xhci_test():
    spec = importlib.util.spec_from_file_location('qemu_xhci_base', ROOT / 'tools' / 'test-q1n1-sp11-payload-qemu-xhci.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Boot:
    def __init__(self, name, files, devices, timeout=300):
        self.name, self.files, self.devices, self.timeout = name, files, devices, timeout
        self.text, self.stamps, self.ended = '', {}, None


def run_boot(boot, runner, firmware, startup, devices):
    """The A1 test's boot, with the devices of this one, and the wall-clock second at which QEMU ended (a guest reset ends it under -no-reboot)."""
    base = ecv.qemu_base()
    esp = BUILD / boot.name
    shutil.rmtree(esp, ignore_errors=True)
    (esp / 'SP11').mkdir(parents=True)
    shutil.copy(runner, esp / 'SP11' / 'Q1N1-PAYLOAD.EFI')
    for relative, data in boot.files.items():
        (esp / relative).parent.mkdir(parents=True, exist_ok=True)
        (esp / relative).write_bytes(data)
    (esp / 'startup.nsh').write_text(startup)
    serial = BUILD / f'{boot.name}.log'
    serial.unlink(missing_ok=True)
    cmd = ['qemu-system-aarch64', '-machine', 'virt,virtualization=on,gic-version=3', '-accel', 'tcg', '-cpu', 'max', '-smp', '1', '-m', '512M',
           '-bios', firmware, '-drive', f'format=raw,file=fat:rw:{esp}', '-device', 'ramfb', '-device', 'qemu-xhci,id=xhc,p2=1,p3=1', *devices, '-display', 'none',
           '-monitor', 'none', '-nic', 'none', '-serial', f'file:{serial}', '-no-reboot']
    proc = subprocess.Popen(cmd, env=lib.ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + boot.timeout
        while time.monotonic() < deadline and proc.poll() is None:
            time.sleep(0.2)
            if not serial.exists():
                continue
            boot.text = base.helpers.ANSI.sub('', serial.read_text(errors='replace').replace('\r', ''))
            now = time.monotonic()
            for line in boot.text.split('\n'):
                if line.startswith('PAYLOAD ') and line not in boot.stamps:
                    boot.stamps[line] = now
        if proc.poll() is not None:
            boot.ended = time.monotonic()
            boot.text = base.helpers.ANSI.sub('', serial.read_text(errors='replace').replace('\r', ''))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
    return boot


class LlinkQemu(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for tool in ('clang', 'lld-link', 'ld.lld', 'make', 'qemu-system-aarch64', 'llvm-objdump'):
            if not lib.have(tool):
                raise unittest.SkipTest(f'{tool} not installed')
        cls.firmware = ecv.find_firmware()
        if not cls.firmware:
            raise unittest.SkipTest('no EDK2 aarch64 firmware (set Q1N1_EDK2_CODE)')
        cls.base = load_xhci_test()
        shutil.rmtree(BUILD, ignore_errors=True)
        BUILD.mkdir(parents=True)
        out = BUILD / 'out'
        built = subprocess.run(['make', '-f', 'platform/uefi/Makefile', f'OUT={out.relative_to(ROOT)}', '-j4', 'PAYLOAD=1', 'WTAB=1'] + ecv.qemu_base().SP11_VARS +
                               ['payload-runner'], cwd=ROOT, env=lib.ENV, capture_output=True, text=True)
        if built.returncode:
            raise RuntimeError('WTAB=1 runner build failed:\n' + built.stdout[-2000:] + built.stderr[-2000:])
        cls.runner = out / 'q1n1-payload.efi'
        probe = cls.base.Boot('probe', {}, cls.base.probe_startup(), 'PROBE_DONE', timeout=120)
        cls.base.BUILD = BUILD
        cls.base.run_boot(probe, cls.runner, cls.firmware)
        found = cls.base.bar0_of(probe.text)
        if not found:
            raise unittest.SkipTest('the shell shows no qemu-xhci at 00:01.0:\n' + probe.text[-1500:])
        cls.bar = found[0]
        done, _, flat = lib.build_payload(ROOT / 'payloads' / 'llink.c', BUILD / 'bin', name='llinkq',
                                          extra_cflags=[d.format(bar=cls.bar) for d in QEMU_DEFINES])
        if done.returncode:
            raise RuntimeError(done.stdout[-1500:] + done.stderr[-1500:])
        done, _, fix = lib.build_payload(ROOT / 'tools' / 'testdata' / 'sp11-payload-fixture-xhciq.c', BUILD / 'fix', name='xhciq')
        if done.returncode:
            raise RuntimeError(done.stdout[-800:] + done.stderr[-800:])
        files = ecv.stick([('XHCIQ.BIN', Path(fix).read_bytes()), ('LLINK1.BIN', Path(flat).read_bytes())])
        startup = ecv.qemu_base().script('--el2 --uart')
        boots = [Boot('kbd', files, ['-device', 'usb-kbd,bus=xhc.0']), Boot('empty', files, [])]
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            cls.runs = {boot.name: boot for boot in pool.map(lambda boot: run_boot(boot, cls.runner, cls.firmware, startup, boot.devices), boots)}

    def page(self, name):
        boot = self.runs[name]
        self.assertIsNotNone(boot.ended, f'{name}: QEMU did not end (no reset?):\n{boot.text[-2500:]}')
        return [line[len(PREFIX):] for line in boot.text.split('\n') if line.startswith(PREFIX)]

    def seconds(self, name, before, after=None):
        boot = self.runs[name]
        first = lambda prefix: next(t for line, t in sorted(boot.stamps.items(), key=lambda kv: kv[1]) if line.startswith(prefix))  # noqa: E731
        return (boot.ended if after is None else first(after)) - first(before)

    def test_the_ladder_enumerates_a_keyboard_on_qemus_independent_xhc_and_resets_at_code_three(self):
        page = '\n'.join(self.page('kbd'))
        self.assertRegex(page, r'WITNESS PSCI_RESET=OK ARENA=\d PAGES=\d')
        self.assertRegex(page, r'SMMU FIX=NONE RC=\d+', 'the unit-only SMMU rows read all ones here, the runner stops at the found check, and the ladder goes on')
        self.assertIn('WTAB STOP WHY=FOUND ROW=0', self.runs['kbd'].text)
        self.assertRegex(page, r'NEXT ARENA \d \w+ 0X[0-9A-F]+ PAGES \d AFTER 3 S\nNEXT RESET AFTER 3 S\nNEXT PROGRAM AFTER 3 S\nNEXT RUN AFTER 8 S\nNEXT NOOP AFTER 2 S\n'
                              r'RS ARENA=\d NOOP_OK STAGE=NOOP CC=1 STS=0X[0-9A-F]+(:\w+(\.\w+)*)? EV=\d+ PSC=\d+ SMMU=SAME')
        self.assertRegex(page, r'NEXT PORT RESET P\d AFTER 3 S')
        self.assertRegex(page, r'NEXT ENUMERATE P\d AFTER 3 S\nDEV P\d USB=0X110 CLASS=0X\w+ MPS0=8 VID=0X0 PID=0X0\n', 'QEMU attaches a full speed device: its first 8 bytes, as designed')
        self.assertRegex(page, r'VERDICT NOOP_OK ARENA=\d CODE=3 ENUMERATED\nRESET CODE=3 AFTER=\d+ S ')
        self.assertNotIn('RESET RETURNED', page)

    def test_the_reset_follows_the_run_by_the_time_the_code_names_on_qemus_counter(self):
        run_to_end = self.seconds('kbd', PREFIX + 'NEXT RUN AFTER 8 S')
        # from the NEXT RUN line: eight seconds of announcement, then R/S, then 30 + 8 * 3 seconds, plus QEMU's own start-up and exit
        self.assertTrue(8 + 75 - 3 <= run_to_end <= 8 + 75 + 4, f'{run_to_end:.1f} s from NEXT RUN to the end of the machine')
        noop_to_reset = self.seconds('kbd', PREFIX + 'NEXT NOOP AFTER 2 S')
        self.assertTrue(75 - 4 <= noop_to_reset <= 75 + 4, f'{noop_to_reset:.1f} s from NEXT NOOP to the end')

    def test_with_no_device_the_code_is_one_and_the_reset_is_eight_seconds_sooner_than_code_two(self):
        page = '\n'.join(self.page('empty'))
        self.assertRegex(page, r'VERDICT NOOP_OK ARENA=\d CODE=1 NOOP\nRESET CODE=1 AFTER=\d+ S ')
        self.assertNotIn('DEV P', page)
        noop_to_reset = self.seconds('empty', PREFIX + 'NEXT NOOP AFTER 2 S')
        self.assertTrue(45 - 4 <= noop_to_reset <= 45 + 4, f'{noop_to_reset:.1f} s from NEXT NOOP to the end')

    def test_the_payload_returned_nothing_after_the_reset_and_no_file_of_the_stick_is_the_payloads_to_change(self):
        for name in ('kbd', 'empty'):
            self.assertNotIn('PAYLOAD DONE INDEX=1', self.runs[name].text, 'a reset does not return to the runner')


if __name__ == '__main__':
    sys.exit(0 if unittest.main(verbosity=1, exit=False).result.wasSuccessful() else 1)
