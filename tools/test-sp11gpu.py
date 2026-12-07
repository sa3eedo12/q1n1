#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host unit tests for tools/sp11gpu.py (no hardware access)."""
from __future__ import annotations

import json
from pathlib import Path
import struct
import sys
import unittest

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
import sp11gpu as S  # noqa: E402


def make_fake_cmd_db() -> bytes:
    """Build a minimal valid AOP cmd-db v1 blob matching Boot 40 E1 entries."""
    buf = bytearray(S.CMD_DB_SIZE)
    struct.pack_into('<II', buf, 0, 1, S.CMD_DB_MAGIC)
    # Two resource lists: ARC (slv_id=3, 4 entries) and BCM (slv_id=5, 4 entries)
    arc_entries = [
        (b'cx.lvl',   0x30000, struct.pack('<9H', 0, 16, 64, 128, 192, 256, 320, 384, 416)),
        (b'mx.lvl',   0x30010, struct.pack('<10H', 0, 16, 64, 128, 192, 224, 256, 320, 384, 416)),
        (b'gfx.lvl',  0x30050, struct.pack('<14H', 0, 56, 64, 128, 192, 224, 256, 320, 384, 416, 432, 448, 452, 456)),
        (b'gmxc.lvl', 0x300C0, struct.pack('<14H', 0, 16, 64, 128, 192, 224, 256, 320, 384, 416, 432, 448, 452, 456)),
    ]
    bcm_entries = [
        (b'MC0', 0x50000, struct.pack('<IHB', 1000, 16, 0)),
        (b'SH0', 0x50004, struct.pack('<IHB', 1000, 16, 1)),
        (b'ACV', 0x50068, struct.pack('<IHB', 1, 1, 2)),
        (b'CN0', 0x50010, struct.pack('<IHB', 1000, 8, 3)),
    ]
    base = 8 + 8 * 16 + 8
    hdr_cur = 0
    dat_cur = 0x1000
    for list_idx, (slv_id, entries) in enumerate(((3, arc_entries), (5, bcm_entries))):
        struct.pack_into('<HHHHH6x', buf, 8 + list_idx * 16, slv_id, hdr_cur, dat_cur, len(entries), 1)
        aux_off = 0
        for name, addr, aux in entries:
            struct.pack_into('<8sIIIHH', buf, base + hdr_cur, name.ljust(8, b'\x00'), 0, 0, addr, len(aux), aux_off)
            buf[base + dat_cur + aux_off:base + dat_cur + aux_off + len(aux)] = aux
            hdr_cur += 24
            aux_off += (len(aux) + 7) & ~7
        dat_cur += 0x400
    return bytes(buf)


def make_fake_gmu_fw() -> bytes:
    """Build a synthetic valid GMU firmware with icache, ITCM, DTCM blocks."""
    icache = b'\x11\x22\x33\x44' * 64
    itcm = b'\x55\x66\x77\x88' * 16
    dtcm = struct.pack('<I', 0x40030011) * 4
    return (
        struct.pack('<4I', S.GMU_ICACHE_VA, len(icache), 1, 0) + icache +
        struct.pack('<4I', 0x0, len(itcm), 2, 0) + itcm +
        struct.pack('<4I', 0x43FE0, len(dtcm), 3, 0) + dtcm
    )


class FakeSP11Proxy:
    """In-memory behavioral model of the SP11 EL2 proxy + GPU/GMU/SMMU for host testing."""

    def __init__(self, heap_base: int = 0xCDABC000, temp_tenths: int = 420):
        self.heap_base = heap_base
        self.heap_size = 4 << 20
        self.mem: dict[int, bytearray] = {
            heap_base: bytearray(self.heap_size),
            S.CMD_DB_PA: bytearray(make_fake_cmd_db()),
        }
        self.regs: dict[int, int] = {
            S.QFPROM_SPEED_BIN_PA: 0x80038000,
            S.GCC_GPU_CFG_AHB_CBCR: 0x00000001,
            S.GCC_PROC_VOTE_ENA: 0x00E0657B,
            S.GCC_GPU_MEMNOC_GFX_CBCR: 0x00000001,
            S.GCC_DDRSS_GPU_AXI_CBCR: 0x00000001,
            S.GPU_CC_CX_GDSCR: 0x0022F801,
            S.GPU_CC_CX_GDS_HW_CTRL: 0x0000DFF4,
            S.GPU_CC_GX_GDSCR: 0x00222801,
            S.GPU_CC_PLL1_MODE: 0x00000100,
            S.GMU_CM3_SYSRESET: 1,
            S.GMU_SPTPRAC_PWR_CLK_STATUS: 0x3,
            S.SMMU_SCR0: 0x002F0406,
            S.SMMU_ID1: 0x40000019,
            S.SMMU_SMR_BASE + 4 * S.SMMU_RESERVED_SMR: 0x80000003,
            S.SMMU_S2CR_BASE + 4 * S.SMMU_RESERVED_SMR: 0x03000016,
        }
        for idx in S.TSENS3_GPU_SENSORS:
            self.regs[S.TSENS3_TM_BASE + S.TSENS3_TM_SN_STATUS_OFF + 4 * idx] = S.TSENS3_SN_VALID | (temp_tenths & 0xFFF)
        for addr in S.RSCC_TCS_STATUS_ADDRS:
            self.regs[addr] = 1
        self.write_trace: list[tuple[int, int]] = []
        self.hfi_seen: list[int] = []

    def bootinfo(self) -> dict:
        return {
            'current_el': 2, 'stage_generation': 41, 'gic_distributor': 0x17000000,
            'heap_base': self.heap_base, 'heap_size': self.heap_size,
            'fb_base': 0xE4800000, 'fb_width': 2880, 'fb_height': 1920,
        }

    def _find_buf(self, addr: int, size: int):
        for base, buf in self.mem.items():
            if base <= addr and addr + size <= base + len(buf):
                return buf, addr - base
        raise KeyError(f'unmapped DRAM {addr:#x}+{size:#x}')

    def readmem(self, addr: int, size: int) -> bytes:
        buf, off = self._find_buf(addr, size)
        return bytes(buf[off:off + size])

    def writemem(self, addr: int, data: bytes) -> None:
        buf, off = self._find_buf(addr, len(data))
        buf[off:off + len(data)] = data

    def dc_cvac(self, _addr: int, _size: int) -> None:
        pass

    def dc_civac(self, _addr: int, _size: int) -> None:
        pass

    def read32(self, addr: int) -> int:
        return self.regs.get(addr, 0)

    def _cb0_walk(self, va: int) -> int:
        ttbr = self.regs[S.SMMU_CB_BASE + S.SMMU_CB_TTBR0] | (self.regs[S.SMMU_CB_BASE + S.SMMU_CB_TTBR0_HI] << 32)
        e1 = struct.unpack('<Q', self.readmem(ttbr + 8 * ((va >> 30) & 3), 8))[0]
        e2 = struct.unpack('<Q', self.readmem((e1 & S.PTE_ADDR_MASK) + 8 * ((va >> 21) & 0x1FF), 8))[0]
        leaf = struct.unpack('<Q', self.readmem((e2 & S.PTE_ADDR_MASK) + 8 * ((va >> 12) & 0x1FF), 8))[0]
        return (leaf & S.PTE_ADDR_MASK) | (va & 0xFFF)

    def _handle_hfi_doorbell(self) -> None:
        hfi_pa = self.heap_base + S.ARENA_OFF['gmu_hfi'][0]
        cmd_hdr_pa = hfi_pa + 4 * S.HFI_TABLE_DWORDS
        rsp_hdr_pa = cmd_hdr_pa + 4 * S.HFI_QHDR_DWORDS
        cmd_data_pa = hfi_pa + S.HFI_QUEUE_BYTES
        rsp_data_pa = hfi_pa + 2 * S.HFI_QUEUE_BYTES
        chdr = list(struct.unpack('<12I', self.readmem(cmd_hdr_pa, 48)))
        size, rd, wr = chdr[3], chdr[10], chdr[11]
        if rd == wr:
            return
        first = struct.unpack('<I', self.readmem(cmd_data_pa + 4 * rd, 4))[0]
        dwords = (first >> 8) & 0xFF
        msg_id = first & 0xFF
        seq = (first >> 20) & 0xFFF
        self.hfi_seen.append(msg_id)
        nxt = (rd + dwords) % size
        nxt = (nxt + (-nxt % 4)) % size
        self.writemem(cmd_hdr_pa + 40, struct.pack('<I', nxt))
        # Post ACK to response queue
        rhdr = list(struct.unpack('<12I', self.readmem(rsp_hdr_pa, 48)))
        rsize, rwr = rhdr[3], rhdr[11]
        ack_hdr = S.hfi_header(seq, msg_id, 3, S.HFI_MSG_TYPE_ACK)
        ack = [ack_hdr, first, 0, S.HFI_PAD]
        for i, w in enumerate(ack):
            self.writemem(rsp_data_pa + 4 * ((rwr + i) % rsize), struct.pack('<I', w))
        self.writemem(rsp_hdr_pa + 44, struct.pack('<I', (rwr + 4) % rsize))
        self.regs[S.GMU_GMU2HOST_INTR_INFO] = self.regs.get(S.GMU_GMU2HOST_INTR_INFO, 0) | S.GMU2HOST_MSGQ
        if msg_id == S.HFI_MSG_PREPARE_SLUMBER:
            self.regs[S.GMU_SPTPRAC_PWR_CLK_STATUS] = 0x3

    def _handle_ring(self, wptr: int) -> None:
        rb_pa = self.heap_base + S.ARENA_OFF['cp_rb'][0]
        ring_dwords = S.ARENA_OFF['cp_rb'][1] // 4
        rptr = self.regs.get(S.CP_RB_RPTR, 0)
        while rptr != wptr:
            hdr = struct.unpack('<I', self.readmem(rb_pa + 4 * (rptr % ring_dwords), 4))[0]
            count = hdr & 0x3FFF
            opcode = (hdr >> 16) & 0x7F
            words = [struct.unpack('<I', self.readmem(rb_pa + 4 * ((rptr + 1 + i) % ring_dwords), 4))[0]
                     for i in range(count)]
            if opcode == S.CP_MEM_WRITE:
                va = words[0] | (words[1] << 32)
                self.writemem(self._cb0_walk(va), struct.pack('<I', words[2]))
            elif opcode == S.CP_MEMCPY:
                nbytes = words[0] * 4
                src_va = words[1] | (words[2] << 32)
                dst_va = words[3] | (words[4] << 32)
                for off in range(0, nbytes, 4096):
                    chunk = min(4096, nbytes - off)
                    self.writemem(self._cb0_walk(dst_va + off), self.readmem(self._cb0_walk(src_va + off), chunk))
            rptr = (rptr + 1 + count) % ring_dwords
        self.regs[S.CP_RB_RPTR] = rptr

    def write32(self, addr: int, val: int) -> None:
        self.write_trace.append((addr, val))
        self.regs[addr] = val & 0xFFFFFFFF
        if addr == S.GPU_CC_CX_GDSCR:
            if val & S.GDSC_SW_COLLAPSE:
                self.regs[S.GPU_CC_CX_GDS_HW_CTRL] = 0x0000DFF4
            else:
                self.regs[S.GPU_CC_CX_GDS_HW_CTRL] = 0xB8889FE0
        elif addr == S.GPU_CC_PLL1_OPMODE:
            if val == S.PLL_OPMODE_RUN:
                self.regs[S.GPU_CC_PLL1_MODE] |= S.PLL_MODE_LOCK_DET
            else:
                self.regs[S.GPU_CC_PLL1_MODE] &= ~S.PLL_MODE_LOCK_DET
        elif addr in (S.GPU_CC_GMU_RCG_CMD, S.GPU_CC_HUB_RCG_CMD):
            self.regs[addr] = val & ~S.RCG_UPDATE
        elif addr == S.GMU_CM3_SYSRESET and (val & 1) == 0:
            self.regs[S.GMU_CM3_FW_INIT_RESULT] = S.GMU_INIT_OK_VAL
        elif addr == S.GMU_HFI_CTRL_INIT and (val & 1):
            self.regs[S.GMU_HFI_CTRL_STATUS] = 1
        elif addr == S.GMU_GMU2HOST_INTR_CLR:
            self.regs[S.GMU_GMU2HOST_INTR_INFO] = self.regs.get(S.GMU_GMU2HOST_INTR_INFO, 0) & ~val
        elif addr == S.GMU_HOST2GMU_INTR_SET:
            if val & 1:
                self._handle_hfi_doorbell()
            if val & S.OOB_GPU_SET_REQ:
                self.regs[S.GMU_GMU2HOST_INTR_INFO] = self.regs.get(S.GMU_GMU2HOST_INTR_INFO, 0) | S.OOB_GPU_SET_ACK
                self.regs[S.GMU_SPTPRAC_PWR_CLK_STATUS] = 0
        elif addr == S.CP_RB_WPTR:
            self._handle_ring(val)


class TestSP11GPU(unittest.TestCase):
    def test_verified_register_offsets(self):
        self.assertEqual(S.CMD_DB_PA, 0x81C60000)
        self.assertEqual(S.QFPROM_SPEED_BIN_PA, 0x221C8118)
        self.assertEqual(S.GCC_PROC_VOTE_ENA, 0x00152000)
        self.assertEqual(S.GPU_CC_PLL1_BASE, 0x03D91000)
        self.assertEqual(S.GPU_CC_PLL1_OPMODE, 0x03D91004)
        self.assertEqual(S.GPU_CC_PLL1_L_VAL, 0x03D91010)
        self.assertEqual(S.GPU_CC_PLL1_USER_CTL, 0x03D91018)
        self.assertEqual(S.GPU_CC_PLL1_CONFIG_CTL, 0x03D91020)
        self.assertEqual(S.GPU_CC_CX_GDSCR, 0x03D99108)
        self.assertEqual(S.GPU_CC_CX_GDS_HW_CTRL, 0x03D9953C)
        self.assertEqual(S.GPU_CC_GMU_RCG_CMD, 0x03D99318)
        self.assertEqual(S.GPU_CC_HUB_RCG_CMD, 0x03D993EC)
        self.assertEqual(S.RSCC_SEQ_MEM_0, 0x03D50550)
        self.assertEqual(S.SMMU_BASE, 0x03DA0000)
        self.assertEqual(S.SMMU_CB_BASE, 0x03DC0000)
        self.assertEqual(S.GMU_SPTPRAC_PWR_CLK_STATUS, 0x03D7E340)
        self.assertEqual(S.GMU_HFI_CTRL_STATUS, 0x03D7E600)
        self.assertEqual(S.RBBM_STATUS, 0x03D00840)
        self.assertEqual(S.RBBM_INT_0_STATUS, 0x03D00804)
        self.assertEqual(S.CP_SQE_CNTL, 0x03D02020)
        self.assertEqual(S.GBIF_HALT, 0x03D0F114)
        self.assertEqual(S.RBBM_SECVID_TRUST_CNTL, 0x03D3D000)

    def test_pdc_0b28xxxx_refused(self):
        p = FakeSP11Proxy()
        s = S.SP11Session(p, allow_writes=True)
        for bad in (0x0B280000, 0x0B280550, 0x0B28FFFC):
            with self.assertRaises(S.Refused):
                s.rd32(bad)
            with self.assertRaises(S.Refused):
                s.wr32(bad, 1)
            with self.assertRaises(S.Refused):
                s.readmem(bad, 4)
            with self.assertRaises(S.Refused):
                s.writemem(bad, b'\x00\x00\x00\x00')
        self.assertEqual(p.write_trace, [])
        # RSCC 0x03d50550 is allowed
        s.wr32(S.RSCC_SEQ_MEM_0, S.RSCC_A740_SEQMEM[0])
        self.assertEqual(p.read32(S.RSCC_SEQ_MEM_0), S.RSCC_A740_SEQMEM[0])

    def test_cp_memcpy_ceiling_and_alignment(self):
        for ok_sz in (4, 4096, 65536, 524288, 1 << 20):
            pkt = S.build_cp_memcpy(S.CP_COPY_SRC_VA, S.CP_COPY_DST_VA, ok_sz)
            self.assertEqual(len(pkt), 6)
            self.assertEqual((pkt[0] >> 16) & 0x7F, S.CP_MEMCPY)
            self.assertEqual(pkt[1], ok_sz // 4)
        for bad_sz in (0, -4, 3, 4098, (1 << 20) + 4, 2 << 20, 4 << 20):
            with self.assertRaises(S.Refused):
                S.build_cp_memcpy(S.CP_COPY_SRC_VA, S.CP_COPY_DST_VA, bad_sz)

    def test_hfi_packet_builders(self):
        cmd_db = S.parse_cmd_db(make_fake_cmd_db())
        perf = S.build_perf_table_a7xx(cmd_db, seq=1)
        bw = S.build_bw_table_a7xx(cmd_db, seq=2)
        cfs = S.build_core_fw_start(seq=3)
        st = S.build_hfi_start(seq=4)
        vote = S.build_gx_bw_perf_vote(seq=5, perf_idx=1, bw_idx=1)
        slum = S.build_prepare_slumber(seq=6)
        self.assertEqual(perf[0], 0x00103B04)
        self.assertEqual(len(perf), 0x3B)
        self.assertEqual(bw[0], 0x0020A003)
        self.assertEqual(len(bw), 0xA0)
        self.assertEqual(cfs[0], 0x0030020E)
        self.assertEqual(st[0], 0x0040010A)
        self.assertEqual(vote[0], 0x0050041E)
        self.assertEqual(slum[0], 0x00600321)

    def test_lpae_page_tables(self):
        base = 0xCDABC000
        gmu_pt = S.build_gmu_tables(base)
        self.assertEqual(gmu_pt.walk(S.GMU_ICACHE_VA)[0], base + S.ARENA_OFF['gmu_icache'][0])
        self.assertEqual(gmu_pt.walk(S.GMU_DUMMY_VA)[0], base + S.ARENA_OFF['gmu_dummy'][0] + 0x10000)
        self.assertEqual(gmu_pt.walk(S.GMU_HFI_VA)[0], base + S.ARENA_OFF['gmu_hfi'][0])
        self.assertIsNone(gmu_pt.walk(0x80000000))

        gpu_pt = S.build_gpu_tables(base, include_copy=True, coherent=True)
        pa, leaf = gpu_pt.walk(S.CP_RB_VA)
        self.assertEqual(pa, base + S.ARENA_OFF['cp_rb'][0])
        self.assertEqual((leaf >> 2) & 7, 1)  # AttrIndx 1 (WB)
        self.assertEqual((leaf >> 8) & 3, 3)  # SH = IS (coherent)
        # Monitor mirror window [1 GiB, 4 GiB): L1 entries 1..3 must be empty
        l1 = struct.unpack_from('<4Q', gpu_pt.tables[gpu_pt.root], 0)
        self.assertNotEqual(l1[0], 0)
        self.assertEqual(l1[1:], (0, 0, 0))
        # Reject duplicate mapping
        with self.assertRaises(S.Refused):
            gpu_pt.map(S.CP_RB_VA, base + 0x1000, 4096, S.PTE_UNPRIV_RW_WB)

    def test_end_to_end_survey_up_memcpy_quiesce(self):
        p = FakeSP11Proxy()
        # Write synthetic firmware into build/test-fw inside repo (never /tmp!)
        fw_dir = Path(__file__).resolve().parents[1] / 'build/test-sp11gpu-fw'
        fw_dir.mkdir(parents=True, exist_ok=True)
        (fw_dir / 'gen70500_gmu.bin').write_bytes(make_fake_gmu_fw())
        (fw_dir / 'gen70500_sqe.fw').write_bytes(b'\x00\x00\x00\x00' + b'\x90' * 128)
        adopt_path = fw_dir / 'adopt.json'

        # 1. Read-only survey writes nothing
        out = {}
        S.cmd_survey(S.SP11Session(p, allow_writes=False), out, None)
        self.assertEqual(out['qfprom']['speed_bin'], 2)
        self.assertEqual(p.write_trace, [])

        # 2. Missing --write is refused by CLI
        with self.assertRaises(S.Refused):
            S.main(['up', '--fw-dir', str(fw_dir)], proxy=p)

        # 3. Full E2-E6 bring-up + adopt record
        rc = S.main(['--write', '--out', str(fw_dir / 'up.json'), 'up', '--fw-dir', str(fw_dir),
                     '--adopt', str(adopt_path)], proxy=p)
        self.assertEqual(rc, 0)
        adopt = json.loads(adopt_path.read_text())
        self.assertEqual(adopt['schema'], S.ADOPT_SCHEMA)
        self.assertEqual(adopt['chip_id'], S.CHIP_ID)
        self.assertTrue(adopt['ready'])
        self.assertEqual(p.hfi_seen, [4, 3, 14, 10, 30])
        self.assertEqual(p.read32(S.SMMU_SMR_BASE + 4 * S.SMMU_RESERVED_SMR), 0x80000003)
        # Regression check: UCHE_WRITE_THRU_BASE must be 0xE07 (not 0xE0B = UCHE_GMEM_RANGE_MIN)
        self.assertEqual(S.UCHE_WRITE_THRU_BASE, S.GPU_BASE + 0xE07 * 4)
        self.assertEqual(S.UCHE_TRAP_BASE, S.GPU_BASE + 0xE09 * 4)
        self.assertEqual(p.read32(S.UCHE_WRITE_THRU_BASE), 0xFFFFF000)
        self.assertEqual(p.read32(S.GPU_BASE + 0xE0B * 4), 16 << 20)

        # 4. CP_MEMCPY refuses > 1 MiB BEFORE writing anything
        writes_before = len(p.write_trace)
        with self.assertRaises(S.Refused):
            S.main(['--write', 'memcpy', '--sizes', '4K,2M'], proxy=p)
        self.assertEqual(len(p.write_trace), writes_before)

        # 5. CP_MEMCPY 4K..1M ladder passes bit-exact
        rc = S.main(['--write', '--out', str(fw_dir / 'mc.json'), 'memcpy', '--sizes', '4K,64K,1M', '--coherency'],
                    proxy=p)
        self.assertEqual(rc, 0)
        mc = json.loads((fw_dir / 'mc.json').read_text())
        self.assertEqual([r['bytes'] for r in mc['memcpy']], [4096, 65536, 1048576])
        self.assertTrue(all(r['exact'] for r in mc['memcpy']))

        # 6. Clean quiesce: NEVER writes GBIF_HALT=1 or RBBM_GBIF_HALT=1 before PREPARE_SLUMBER!
        q_start = len(p.write_trace)
        rc = S.main(['--write', '--out', str(fw_dir / 'q.json'), 'quiesce'], proxy=p)
        self.assertEqual(rc, 0)
        q_writes = p.write_trace[q_start:]
        self.assertIn(S.HFI_MSG_PREPARE_SLUMBER, p.hfi_seen)
        self.assertFalse(any(a in (S.GBIF_HALT, S.RBBM_GBIF_HALT) and v != 0 for a, v in q_writes))
        self.assertFalse(any(0x0B280000 <= a < 0x0B290000 for a, _ in p.write_trace))
        self.assertEqual(p.read32(S.SMMU_SMR_BASE + 4 * S.SMMU_RESERVED_SMR), 0x80000003)
        self.assertEqual(p.read32(S.GPU_CC_CX_GDS_HW_CTRL) & S.GDSC_PWR_ON, 0)

        # 7. Over-temp ceiling refuses bring-up before any register write
        hot = FakeSP11Proxy(temp_tenths=820)
        with self.assertRaises(S.Refused):
            S.main(['--write', 'up', '--fw-dir', str(fw_dir), '--max-temp', '75'], proxy=hot)
        self.assertEqual(hot.write_trace, [])


if __name__ == '__main__':
    unittest.main()
