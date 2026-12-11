#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Reusable live GPU bring-up tool for Surface Pro 11 (X1E80100 "Hamoa", Adreno X1-85, chip_id 0x43050c01).

Verified live on SP11 in Boots 40-41 (E1-E7) over q1n1 USB-C CDC-ACM proxy (sa3eedo12/q1n1).
Modeled on tools/a16gpu.py / a16gpu_stage3.py / a16gpu_adopt.py for A16.

Subcommands:
  sp11gpu.py survey                     # READ-ONLY: E1/E2 cmd-db, QFPROM, TSENS3, GCC/GPUCC, SMMU (if CX on)
  sp11gpu.py up --write [--adopt FILE]  # E2-E6 bring-up; optional --adopt writes q1n1-adreno-adopt-v1 JSON
  sp11gpu.py memcpy --write [--sizes 4K,64K,256K,512K,1M] [--coherency]
                                        # CP_MEMCPY self-test ladder (strictly <= 1 MiB per packet)
  sp11gpu.py quiesce --write            # Clean SQE halt -> OOB_CLEAR -> HFI PREPARE_SLUMBER -> GMU/SMMU/CX off

Safety invariants (enforced unconditionally before any hardware access):
  1. Never touch gmu_pdc (0x0b280000..0x0b28ffff) — raises Refused.
  2. Never submit CP_MEMCPY > 1 MiB (1,048,576 B) or non-dword-aligned — raises Refused (AGENTS.md rule 5).
  3. Never write GBIF_HALT=1 before HFI PREPARE_SLUMBER in quiesce (Boot 41 E6/E7 finding).
  4. Never touch SMR[24] (SID 3 -> CB22, UEFI/firmware-owned).
  5. Writes require explicit --write; thermal ceiling checked via TSENS3 GPU sensors s5..s12.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import time

TOOLS = Path(__file__).resolve().parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

_spec = importlib.util.spec_from_file_location('q1n1proxy', TOOLS / 'q1n1proxy.py')
q1n1proxy = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(q1n1proxy)

# ---------------------------------------------------------------- constants & safety ceilings
CHIP_ID = 0x43050C01
GMU_CHIPID_WORD = 0x07050001
ADOPT_SCHEMA = 'q1n1-adreno-adopt-v1'
MAX_CP_MEMCPY_BYTES = 1 << 20                # 1 MiB hard ceiling (AGENTS.md rule 5)
DEFAULT_MAX_TEMP_C = 75.0                    # conservative GPU TSENS3 abort ceiling
DEFAULT_START_TEMP_C = 60.0

FORBIDDEN_WINDOWS = (
    (0x0B280000, 0x0B290000, 'gmu_pdc (NEVER touch on SP11)'),
)

# Verified X1E80100 ("Hamoa") / Adreno X1-85 addresses (OBSERVED Boots 40-41, LNX hamoa.dtsi / a6xx.xml)
CMD_DB_PA = 0x81C60000
CMD_DB_SIZE = 0x20000
CMD_DB_MAGIC = 0x0C0330DB
QFPROM_SPEED_BIN_PA = 0x221C8118

TSENS3_TM_BASE = 0x0C274000
TSENS3_TM_SN_STATUS_OFF = 0xA0               # tsens-v2.c TM_Sn_STATUS_OFF
TSENS3_SN_VALID = 1 << 21                    # VALID bit 21; LAST_TEMP bits [11:0] signed deci-Celsius
TSENS3_SROT_BASE = 0x0C225000
TSENS3_GPU_SENSORS = range(5, 13)            # gpuss-0..7: sensors 5..12

# GCC (0x00100000)
GCC_PROC_VOTE_ENA = 0x00152000
GCC_VOTE_GPLL0_CPH = 1 << 15
GCC_GPU_BCR = 0x00171000
GCC_GPU_CFG_AHB_CBCR = 0x00171004
GCC_QMIP_GPU_AHB_CBCR = 0x00171008
GCC_GPU_MEMNOC_GFX_CBCR = 0x00171010
GCC_GPU_SNOC_DVM_GFX_CBCR = 0x00171018
GCC_DDRSS_GPU_AXI_CBCR = 0x0017115C

# GPUCC (0x03D90000) — LUCID_OLE offsets per Linux clk-alpha-pll.c
GPU_CC_PLL1_BASE = 0x03D91000                # LUCID_OLE 440 MHz
GPU_CC_PLL1_MODE = GPU_CC_PLL1_BASE + 0x00
GPU_CC_PLL1_OPMODE = GPU_CC_PLL1_BASE + 0x04
GPU_CC_PLL1_STATE = GPU_CC_PLL1_BASE + 0x08
GPU_CC_PLL1_STATUS = GPU_CC_PLL1_BASE + 0x0C
GPU_CC_PLL1_L_VAL = GPU_CC_PLL1_BASE + 0x10
GPU_CC_PLL1_ALPHA_VAL = GPU_CC_PLL1_BASE + 0x14
GPU_CC_PLL1_USER_CTL = GPU_CC_PLL1_BASE + 0x18
GPU_CC_PLL1_USER_CTL_U = GPU_CC_PLL1_BASE + 0x1C
GPU_CC_PLL1_CONFIG_CTL = GPU_CC_PLL1_BASE + 0x20
GPU_CC_PLL1_CONFIG_CTL_U = GPU_CC_PLL1_BASE + 0x24
GPU_CC_PLL1_CONFIG_CTL_U1 = GPU_CC_PLL1_BASE + 0x28
GPU_CC_PLL1_TEST_CTL = GPU_CC_PLL1_BASE + 0x2C
GPU_CC_PLL1_TEST_CTL_U = GPU_CC_PLL1_BASE + 0x30
GPU_CC_PLL1_TEST_CTL_U1 = GPU_CC_PLL1_BASE + 0x34
GPU_CC_PLL1_TEST_CTL_U2 = GPU_CC_PLL1_BASE + 0x38

PLL1_L_VAL_440MHZ = 0x44440016               # Boot 40 E3a: 440 MHz (LNX gpucc-x1e80100.c)
PLL1_ALPHA_440MHZ = 0x0000EAAA
PLL1_USER_CTL_VAL = 0x00000007
PLL1_USER_CTL_U_VAL = 0x00000005
PLL1_CONFIG_CTL_VAL = 0x20485699
PLL1_CONFIG_CTL_U_VAL = 0x00182261
PLL1_CONFIG_CTL_U1_VAL = 0x82AA299C
PLL1_TEST_CTL_VAL = 0x00000000
PLL1_TEST_CTL_U_VAL = 0x00000003
PLL1_TEST_CTL_U1_VAL = 0x00009000
PLL1_TEST_CTL_U2_VAL = 0x00000034
PLL_MODE_OUTCTRL = 1 << 0
PLL_MODE_RESET_N = 1 << 2
PLL_MODE_LOCK_DET = 1 << 31
PLL_OPMODE_STANDBY = 0
PLL_OPMODE_RUN = 1

GPU_CC_HLOS1_VOTE_GPU_SMMU_CBCR = 0x03D97000
GPU_CC_CXO_AON_CBCR = 0x03D99004
GPU_CC_DEMET_CBCR = 0x03D9900C
GPU_CC_GX_GDSCR = 0x03D9905C
GPU_CC_GX_CFG_GDSCR = 0x03D99060
GPU_CC_CX_GDSCR = 0x03D99108
GPU_CC_CX_CFG_GDSCR = 0x03D9910C
GPU_CC_AHB_CBCR = 0x03D9911C
GPU_CC_CX_GMU_CBCR = 0x03D9913C
GPU_CC_CXO_CBCR = 0x03D99144
GPU_CC_HUB_CX_INT_CBCR = 0x03D99148
GPU_CC_MEMNOC_GFX_CBCR = 0x03D99150
GPU_CC_GMU_RCG_CMD = 0x03D99318
GPU_CC_GMU_RCG_CFG = 0x03D9931C
GPU_CC_CB_CBCR = 0x03D993A4
GPU_CC_HUB_RCG_CMD = 0x03D993EC
GPU_CC_HUB_RCG_CFG = 0x03D993F0
GPU_CC_CX_GDS_HW_CTRL = 0x03D9953C

GDSC_SW_COLLAPSE = 1 << 0
GDSC_HW_CONTROL = 1 << 1
GDSC_RETAIN_FF = 1 << 11
GDSC_PWR_ON = 1 << 31
RCG_UPDATE = 1 << 0
RCG_ROOT_EN = 1 << 1
GMU_RCG_CFG_220MHZ = 0x00000303              # PLL1 (src 3) / 2 -> 220 MHz
HUB_RCG_CFG_200MHZ = 0x00000505              # GPLL0 (src 5) / 3 -> 200 MHz

# CX_MISC (0x03D9E000)
CX_MISC_TCM_RET_CNTL = 0x03D9E0E4

# RSCC (0x03D50000) — NEVER gmu_pdc 0x0B28xxxx
RSCC_BASE = 0x03D50000
RSCC_RSC_STATUS0_DRV0 = RSCC_BASE + 0x0004 * 4
RSCC_PDC_SEQ_START_ADDR = RSCC_BASE + 0x0008 * 4
RSCC_SEQ_BUSY_DRV0 = RSCC_BASE + 0x0101 * 4
RSCC_SEQ_MEM_0 = RSCC_BASE + 0x0154 * 4      # 0x03D50550..0x03D50560
RSCC_A740_SEQMEM = (0xEAAAE5A0, 0xE1A1EBAB, 0xA2E0A581, 0xECAC82E2, 0x0020EDAD)
RSCC_TCS_OFFSETS = (0x0346, 0x03EE, 0x0496, 0x053E, 0x05E6, 0x068E, 0x0736, 0x07DE, 0x0886, 0x092E)
RSCC_TCS_STATUS_ADDRS = tuple(RSCC_BASE + (o + 4) * 4 for o in RSCC_TCS_OFFSETS)

# GPU SMMU (0x03DA0000): NUMSMRG=25, NUMCB=25, pgsize=4 KiB, numpages=32 -> CB base = 0x03DC0000
SMMU_BASE = 0x03DA0000
SMMU_SCR0 = SMMU_BASE + 0x0000
SMMU_ID0 = SMMU_BASE + 0x0020
SMMU_ID1 = SMMU_BASE + 0x0024
SMMU_ID2 = SMMU_BASE + 0x0028
SMMU_ID7 = SMMU_BASE + 0x003C
SMMU_SGFSR = SMMU_BASE + 0x0048
SMMU_SMR_BASE = SMMU_BASE + 0x0800
SMMU_S2CR_BASE = SMMU_BASE + 0x0C00
SMMU_CBAR_BASE = SMMU_BASE + 0x1000
SMMU_CBA2R_BASE = SMMU_BASE + 0x1800
SMMU_CB_BASE = SMMU_BASE + 32 * 0x1000       # 0x03DC0000
SMMU_NUMSMRG = 25
SMMU_NUMCB = 25
SMMU_RESERVED_SMR = 24                       # SMR[24] = SID 3 -> CB22 (untouched)

SMMU_CB_SCTLR = 0x000
SMMU_CB_ACTLR = 0x004
SMMU_CB_TCR2 = 0x010
SMMU_CB_TTBR0 = 0x020
SMMU_CB_TTBR0_HI = 0x024
SMMU_CB_TTBR1 = 0x028
SMMU_CB_TTBR1_HI = 0x02C
SMMU_CB_TCR = 0x030
SMMU_CB_MAIR0 = 0x038
SMMU_CB_MAIR1 = 0x03C
SMMU_CB_FSR = 0x058
SMMU_CB_FAR = 0x060
SMMU_CB_FAR_HI = 0x064
SMMU_CB_FSYNR0 = 0x068
SMMU_CB_TLBIASID = 0x610
SMMU_CB_TLBSYNC = 0x7F0
SMMU_CB_TLBSTATUS = 0x7F4

GPU_CB, GMU_CB = 0, 1
GPU_SMR_0, GPU_SID_0 = 0, 0
GMU_SMR, GMU_SID = 1, 5
GPU_SMR_1, GPU_SID_1 = 2, 1

SMR_VALID = 1 << 31
S2CR_TYPE_TRANS = 0
S2CR_TYPE_FAULT = 2
CB_SCTLR_VAL = 0x00000167
CB_CBAR_VAL = 0x0001F300                     # S1 translate, weakest bypass attrs (BPSHCFG NSH, MEMATTR WB)
CB_CBA2R_VA64 = 0x00000001
CB_TCR_T0SZ32 = 0x00802020
CB_TCR_T0SZ30 = 0x0080201E                     # 34-bit GPU VA [0, 16 GiB) for ADRENO_VA_WIDE=1
CB_TCR2_VAL = 0x00038072
CB_MAIR0_VAL = 0xF404FF44                    # idx0=0x44 (NC), idx1=0xFF (WB)
CB_FSR_FAULT_MASK = 0xC00001FE

# LPAE stage-1 descriptor bits (4 KiB granule, T0SZ=32 -> start level 1)
PTE_TYPE_TABLE = 3
PTE_TYPE_PAGE = 3
PTE_ADDR_MASK = 0x0000FFFFFFFFF000
PTE_ATTR_NC = 0 << 2                         # MAIR0 index 0 (0x44)
PTE_ATTR_WB = 1 << 2                         # MAIR0 index 1 (0xFF)
PTE_AP_UNPRIV = 1 << 6
PTE_AP_RDONLY = 1 << 7
PTE_SH_OS = 2 << 8
PTE_SH_IS = 3 << 8
PTE_AF = 1 << 10
PTE_NG = 1 << 11

PTE_PRIV_RW_NC = PTE_NG | PTE_AF | PTE_SH_OS | PTE_ATTR_NC
PTE_PRIV_RW_WB = PTE_NG | PTE_AF | PTE_SH_IS | PTE_ATTR_WB
PTE_UNPRIV_RW_NC = PTE_PRIV_RW_NC | PTE_AP_UNPRIV
PTE_UNPRIV_RW_WB = PTE_PRIV_RW_WB | PTE_AP_UNPRIV

# GMU (0x03D00000 + 4 * dword)
GPU_BASE = 0x03D00000
GMU_ITCM_BASE = GPU_BASE + 0x1B400 * 4       # 0x03D6D000 (16 KiB)
GMU_DTCM_BASE = GPU_BASE + 0x1C400 * 4       # 0x03D71000 (16 KiB)
GMU_TCM_SIZE = 0x4000
GMU_CORE_FW_VERSION_PA = GMU_DTCM_BASE + 0x3FE0
GMU_ICACHE_CONFIG = GPU_BASE + 0x1F400 * 4
GMU_DCACHE_CONFIG = GPU_BASE + 0x1F401 * 4
GMU_SYS_BUS_CONFIG = GPU_BASE + 0x1F40F * 4
GMU_CM3_SYSRESET = GPU_BASE + 0x1F800 * 4    # 0x03D7E000
GMU_CM3_BOOT_CONFIG = GPU_BASE + 0x1F801 * 4
GMU_CM3_FW_BUSY = GPU_BASE + 0x1F81A * 4
GMU_CM3_FW_INIT_RESULT = GPU_BASE + 0x1F81C * 4
GMU_CM3_CFG = GPU_BASE + 0x1F82D * 4
GMU_SPTPRAC_PWR_CLK_STATUS = GPU_BASE + 0x1F8D0 * 4   # 0x03D7E340
GMU_CX_FAL_INTF = GPU_BASE + 0x1F8F0 * 4
GMU_CX_FALNEXT_INTF = GPU_BASE + 0x1F8F1 * 4
GMU_HFI_CTRL_STATUS = GPU_BASE + 0x1F980 * 4          # 0x03D7E600
GMU_HFI_QTBL_INFO = GPU_BASE + 0x1F984 * 4
GMU_HFI_QTBL_ADDR = GPU_BASE + 0x1F985 * 4
GMU_HFI_CTRL_INIT = GPU_BASE + 0x1F986 * 4
GMU_GMU2HOST_INTR_CLR = GPU_BASE + 0x1F991 * 4
GMU_GMU2HOST_INTR_INFO = GPU_BASE + 0x1F992 * 4
GMU_HOST2GMU_INTR_SET = GPU_BASE + 0x1F994 * 4
GMU_GENERAL_8 = GPU_BASE + 0x1F9CD * 4
GMU_GENERAL_9 = GPU_BASE + 0x1F9CE * 4
GMU_GENERAL_10 = GPU_BASE + 0x1F9CF * 4
GMU_RSCC_CONTROL_REQ = GPU_BASE + 0x23B07 * 4
GMU_RSCC_CONTROL_ACK = GPU_BASE + 0x23B08 * 4
GMU_AHB_FENCE_RANGE_0 = GPU_BASE + 0x23B11 * 4
GMU_AHB_FENCE_STATUS = GPU_BASE + 0x23B13 * 4

GMU_CM3_CFG_VAL = 0x4052
GMU_BOOT_CONFIG_VAL = 2
GMU_FENCE_RANGE_0_VAL = (1 << 31) | (0x32 << 18) | 0x8A0
GMU_INIT_OK_MASK = 0x1FF
GMU_INIT_OK_VAL = 0x100
OOB_GPU_SET_REQ = 1 << 30
OOB_GPU_SET_ACK = 1 << 31
OOB_GPU_SET_CLEAR = 1 << 31
GMU2HOST_MSGQ = 1 << 0

# HFI (A7XX non-legacy, Boot 41 E4/E7 verified)
HFI_MSG_BW_TABLE = 3
HFI_MSG_PERF_TABLE = 4
HFI_MSG_START = 10
HFI_MSG_CORE_FW_START = 14
HFI_MSG_GX_BW_PERF_VOTE = 30
HFI_MSG_PREPARE_SLUMBER = 33
HFI_F2H_MSG_ACK = 126
HFI_MSG_TYPE_CMD = 0
HFI_MSG_TYPE_ACK = 1
HFI_PAD = 0xFAFAFAFA
HFI_QUEUES = 3
HFI_TABLE_DWORDS = 6
HFI_QHDR_DWORDS = 12
HFI_QUEUE_BYTES = 4096
HFI_QUEUE_DWORDS = HFI_QUEUE_BYTES // 4

# GX registers (A7XX gen70500, 0x03D00000 + 4 * dword)
RBBM_GBIF_CLIENT_QOS_CNTL = GPU_BASE + 0x011 * 4
RBBM_GBIF_HALT = GPU_BASE + 0x016 * 4        # 0x03D00058
RBBM_GBIF_HALT_ACK = GPU_BASE + 0x017 * 4    # 0x03D0005C
RBBM_INTERFACE_HANG_INT_CNTL = GPU_BASE + 0x01F * 4
RBBM_INT_0_MASK = GPU_BASE + 0x038 * 4
RBBM_INT_0_STATUS = GPU_BASE + 0x201 * 4     # 0x03D00804
RBBM_STATUS = GPU_BASE + 0x210 * 4           # 0x03D00840
RBBM_PERFCTR_CNTL = GPU_BASE + 0x500 * 4
CP_RB_BASE = GPU_BASE + 0x800 * 4            # 0x03D02000
CP_RB_CNTL = GPU_BASE + 0x802 * 4            # 0x03D02008
CP_RB_RPTR_ADDR = GPU_BASE + 0x804 * 4       # 0x03D02010
CP_RB_RPTR = GPU_BASE + 0x806 * 4            # 0x03D02018
CP_RB_WPTR = GPU_BASE + 0x807 * 4            # 0x03D0201C
CP_SQE_CNTL = GPU_BASE + 0x808 * 4           # 0x03D02020
CP_HW_FAULT = GPU_BASE + 0x821 * 4           # 0x03D02084
CP_INTERRUPT_STATUS = GPU_BASE + 0x823 * 4   # 0x03D0208C
CP_SQE_INSTR_BASE = GPU_BASE + 0x830 * 4     # 0x03D020C0
CP_APRIV_CNTL = GPU_BASE + 0x844 * 4         # 0x03D02110
CP_PROTECT_CNTL = GPU_BASE + 0x84F * 4       # 0x03D0213C
UCHE_WRITE_THRU_BASE = GPU_BASE + 0xE07 * 4
UCHE_TRAP_BASE = GPU_BASE + 0xE09 * 4
UCHE_CLIENT_PF = GPU_BASE + 0xE19 * 4
GBIF_HALT = GPU_BASE + 0x3C45 * 4            # 0x03D0F114 (NEVER write 1 before PREPARE_SLUMBER!)
GBIF_HALT_ACK = GPU_BASE + 0x3C46 * 4        # 0x03D0F118
RBBM_SECVID_TRUST_CNTL = GPU_BASE + 0xF400 * 4     # 0x03D3D000
RBBM_SECVID_TSB_TRUSTED_BASE = GPU_BASE + 0xF800 * 4
RBBM_SECVID_TSB_TRUSTED_SIZE = GPU_BASE + 0xF802 * 4
RBBM_SECVID_TSB_CNTL = GPU_BASE + 0xF803 * 4

# PM4 opcodes (Adreno A7XX)
CP_NOP = 16
CP_WAIT_MEM_WRITES = 18
CP_THREAD_CONTROL = 23
CP_WAIT_FOR_IDLE = 38
CP_MEM_WRITE = 61
CP_ME_INIT = 72
CP_MEMCPY = 117

# Arena layout (4 MiB scratch heap from q1n1 bootinfo.heap_base, e.g. 0xcdabc000)
ARENA_MIN_SIZE = 4 << 20
ARENA_ADOPT_SIZE = 16 << 20
ARENA_ADOPT_POOL = (0x400000, 0x700000)      # 7 MiB SMMU pool (>= 0x603000 adreno.POOL_BYTES) in 16 MiB arena
ARENA_OFF = {
    'cb1_tables': (0x000000, 0x010000),      # 64 KiB LPAE tables for GMU CB1
    'cb0_tables': (0x010000, 0x010000),      # 64 KiB LPAE tables for GPU CB0
    'gmu_log':    (0x020000, 0x004000),      # 16 KiB GMU log
    'gmu_hfi':    (0x024000, 0x004000),      # 16 KiB HFI table + 3 queues
    'gmu_dummy':  (0x028000, 0x014000),      # 80 KiB GMU prealloc scratch (0x100000/200000/300000/60000000)
    'gmu_icache': (0x040000, 0x020000),      # 128 KiB GMU icache (80,532 B used)
    'cp_sqe':     (0x060000, 0x020000),      # 128 KiB SQE firmware (77,328 B used)
    'cp_rb':      (0x080000, 0x008000),      # 32 KiB ring buffer (BUFSZ=12 -> 0x20C)
    'cp_memptrs': (0x088000, 0x001000),      # 4 KiB shadow RPTR (+0x0) + fences (+0x100, +0x104)
    'state':      (0x089000, 0x001000),      # 4 KiB QA1A16S3 host record for opt-in SNAP_GPU_DVFS
    'snap_smmu':  (0x090000, 0x104000),      # 1040 KiB monitor SMMU pool (>= 1028 KiB adreno.POOL_BYTES)
    'copy_src':   (0x1A0000, 0x100000),      # 1 MiB CP_MEMCPY source buffer
    'copy_dst':   (0x2A0000, 0x100000),      # 1 MiB CP_MEMCPY destination buffer
}

# GPU & GMU IOVAs (GMU Cortex-M3 external data aperture starts at 0x60000000)
GMU_ICACHE_VA = 0x00004000
GMU_DUMMY_VA = 0x60000000
GMU_LOG_VA = 0x60004000
GMU_HFI_VA = 0x60008000

CP_SQE_VA = 0x00100000
CP_RB_VA = 0x00200000
CP_MEMPTRS_VA = 0x00300000
CP_RPTR_SHADOW_OFF = 0x000
CP_FENCE_OFF = 0x100
MONITOR_FENCE_OFF = 0x080
CP_COPY_SRC_VA = 0x00400000
CP_COPY_DST_VA = 0x00500000
CP_RB_CNTL_32K = 0x0000020C                  # BUFSZ=12 (2^(12+1) = 8192 dwords = 32 KiB), NO_UPDATE=0

# X1E80100 GPU OPPs (upstream Linux arch/arm64/boot/dts/qcom/x1e80100.dtsi, pre-ACD):
#   OPP 1 (default): 300 MHz LOW_SVS (valid all speed bins 0x1f)
#   OPP 2:           390 MHz LOW_SVS (valid all speed bins 0x1f)
#   OPP 3:           550 MHz SVS (valid all speed bins 0x1f)
#   OPP 4:           687 MHz SVS_L1 (valid speed_bin 0..3 / 0x0f)
#   OPP 5..8:        744..1000 MHz SVS_L2..TURBO (valid speed_bin 0..3 / 0x0f; requires --gpu-dvfs)
#   OPP 9:           1100 MHz TURBO_L1 (valid speed_bin 0..2 / 0x07; requires --gpu-dvfs)
X1E_GPU_OPPS = (
    (300_000_000, 64, 2136719),              # OPP 1: 300 MHz (LOW_SVS, Boot 41 verified)
    (390_000_000, 64, 3000000),              # OPP 2: 390 MHz (LOW_SVS)
    (550_000_000, 128, 6074219),             # OPP 3: 550 MHz (SVS)
    (687_000_000, 192, 8171875),             # OPP 4: 687 MHz (SVS_L1)
    (744_000_000, 224, 10687500),            # OPP 5: 744 MHz (SVS_L2)
    (800_000_000, 256, 12449219),            # OPP 6: 800 MHz (NOM)
    (925_000_000, 320, 14398438),            # OPP 7: 925 MHz (NOM_L1)
    (1_000_000_000, 384, 14398438),          # OPP 8: 1000 MHz (TURBO)
    (1_100_000_000, 416, 14398438),          # OPP 9: 1100 MHz (TURBO_L1)
)
X1E_GMU_OPPS = (
    (220_000_000, 64),
)

BCM_COMMIT = 1 << 30
BCM_VALID = 1 << 29

# ---------------------------------------------------------------- exceptions


class SP11Error(Exception):
    exit_code = 2


class Refused(SP11Error):
    """Safety invariant violated; no hardware access was sent."""
    exit_code = 6


class PollTimeout(SP11Error):
    exit_code = 2


def hx(v: int) -> str:
    return f'{v:#010x}'


def check_address(addr: int) -> None:
    """Refuse any access to forbidden windows (notably gmu_pdc 0x0b28xxxx)."""
    for lo, hi, reason in FORBIDDEN_WINDOWS:
        if lo <= addr < hi:
            raise Refused(f'address {addr:#010x} is inside forbidden window {lo:#010x}..{hi:#010x}: {reason}')


# ---------------------------------------------------------------- PM4 & HFI pure builders


def pm4_parity(v: int) -> int:
    return (bin(v & 0xFFFF).count('1') ^ 1) & 1


def pkt7(opcode: int, count: int) -> int:
    return 0x70000000 | (count & 0x3FFF) | (pm4_parity(count) << 15) | ((opcode & 0x7F) << 16) | (pm4_parity(opcode) << 23)


def build_cp_me_init() -> list[int]:
    """A7XX CP_THREAD_CONTROL + CP_ME_INIT (10 dwords, Boot 41 E6 verified)."""
    mask = (1 << 0) | (1 << 1) | (1 << 3) | (1 << 6)
    return [
        pkt7(CP_THREAD_CONTROL, 1), 1 << 27,
        pkt7(CP_ME_INIT, 7), mask, 0x00000003, 0x20000000, 0x00000002, 0, 0, 1 << 31,
    ]


def build_cp_mem_write(va: int, value: int) -> list[int]:
    return [pkt7(CP_MEM_WRITE, 3), va & 0xFFFFFFFF, (va >> 32) & 0xFFFFFFFF, value & 0xFFFFFFFF]


def build_cp_memcpy(src_va: int, dst_va: int, size_bytes: int) -> list[int]:
    """Build a CP_MEMCPY PM4 packet. Strictly refuses size > 1 MiB or non-dword-aligned."""
    if size_bytes <= 0 or size_bytes % 4 != 0:
        raise Refused(f'CP_MEMCPY size {size_bytes} must be positive and 4-byte aligned')
    if size_bytes > MAX_CP_MEMCPY_BYTES:
        raise Refused(f'CP_MEMCPY size {size_bytes} exceeds 1 MiB safety ceiling ({MAX_CP_MEMCPY_BYTES})')
    return [
        pkt7(CP_MEMCPY, 5),
        size_bytes // 4,
        src_va & 0xFFFFFFFF, (src_va >> 32) & 0xFFFFFFFF,
        dst_va & 0xFFFFFFFF, (dst_va >> 32) & 0xFFFFFFFF,
    ]


def hfi_header(seq: int, msg_id: int, dwords: int, msg_type: int = HFI_MSG_TYPE_CMD) -> int:
    return ((seq & 0xFFF) << 20) | ((msg_type & 0xF) << 16) | ((dwords & 0xFF) << 8) | (msg_id & 0xFF)


def build_hfi_table_image(hfi_va: int) -> bytes:
    """a6xx_hfi_init non-legacy table + 3 queue headers (cmd=0, rsp=1, dbg=2)."""
    hdr = struct.pack('<6I', 0, 4 * (HFI_TABLE_DWORDS + HFI_QUEUES * HFI_QHDR_DWORDS),
                      HFI_TABLE_DWORDS, HFI_QHDR_DWORDS, HFI_QUEUES, HFI_QUEUES)
    qhdrs = b''.join(
        struct.pack('<12I', 1, hfi_va + HFI_QUEUE_BYTES * (i + 1), (10 << 8) | i,
                    HFI_QUEUE_DWORDS, 0, 0, 1, 1, 1, 0, 0, 0)
        for i in range(HFI_QUEUES)
    )
    return hdr + qhdrs


def _arc_vote(pri: list[int], sec: list[int], level: int) -> int:
    pidx = next((i for i, v in enumerate(pri) if v >= level), None)
    if pidx is None:
        raise SP11Error(f'RPMh level {level} not found in primary rail {pri}')
    sidx = 0
    for i, v in enumerate(sec):
        if v >= level:
            sidx = i
            break
        if v:
            sidx = i
    return ((pri[pidx] & 0xFFFF) << 16) | ((sidx & 0xFF) << 8) | (pidx & 0xFF)


def _bcm_word(commit: bool, valid: bool, x: int, y: int) -> int:
    return (BCM_COMMIT if commit else 0) | (BCM_VALID if valid else 0) | ((x & 0x3FFF) << 14) | (y & 0x3FFF)


def build_perf_table_a7xx(cmd_db: dict, seq: int = 1, max_opps: int = 1) -> list[int]:
    """A7XX non-legacy HFI_MSG_PERF_TABLE (id=4, 59 dwords = 0x3b, Boot 41 E4 verified)."""
    gfx = cmd_db['gfx.lvl']['levels']
    gmxc = cmd_db.get('gmxc.lvl', cmd_db['mx.lvl'])['levels']
    cx = cmd_db['cx.lvl']['levels']
    mx = cmd_db['mx.lvl']['levels']
    gpu = [(0, 0)] + [(hz, lvl) for hz, lvl, _bw in X1E_GPU_OPPS[:max_opps]]
    gmu = [(0, 0)] + list(X1E_GMU_OPPS[:1])
    # struct a6xx_hfi_msg_perf_table (Linux a6xx_hfi.h):
    # hdr(1) + num_gpu(1) + num_gmu(1) + gx_votes[16]*3 (vote, acd, freq) + cx_votes[4]*2 (vote, freq) = 59 (0x3b)
    payload = [len(gpu), len(gmu)]
    for i in range(16):
        if i < len(gpu):
            hz, lvl = gpu[i]
            payload += [_arc_vote(gfx, gmxc, lvl), 0xFFFFFFFF, hz // 1000]
        else:
            payload += [0, 0, 0]
    for i in range(4):
        if i < len(gmu):
            hz, lvl = gmu[i]
            payload += [_arc_vote(cx, mx, lvl), hz // 1000]
        else:
            payload += [0, 0]
    total = 1 + len(payload)
    assert total == 0x3B, f'unexpected perf table size {total:#x}'
    return [hfi_header(seq, HFI_MSG_PERF_TABLE, total)] + payload


def build_bw_table_a7xx(cmd_db: dict, seq: int = 2, max_opps: int = 1) -> list[int]:
    """A7XX non-legacy HFI_MSG_BW_TABLE (id=3, 160 dwords = 0xa0, Boot 41 E4 verified)."""
    mc0 = cmd_db['MC0']['addr']
    sh0 = cmd_db['SH0']['addr']
    acv = cmd_db['ACV']['addr']
    cn0 = cmd_db.get('CN0', {'addr': 0})['addr']
    sh0_u, sh0_w, _ = struct.unpack_from('<IHB', bytes.fromhex(cmd_db['SH0']['aux_hex']))
    mc0_u, mc0_w, _ = struct.unpack_from('<IHB', bytes.fromhex(cmd_db['MC0']['aux_hex']))
    bws = [0] + sorted({bw for _hz, _lvl, bw in X1E_GPU_OPPS[:max_opps]})
    addrs = [sh0, mc0, acv]
    rows = []
    for bw in bws:
        if bw == 0:
            rows.append([_bcm_word(True, False, 0, 0), _bcm_word(True, False, 0, 0), _bcm_word(True, False, 0, 0)])
        else:
            v_sh0 = min(max(bw * sh0_w // 16 * 1000 // max(sh0_u, 1), 1), 0x3FFF)
            v_mc0 = min(max(bw * mc0_w // 4 * 1000 // max(mc0_u, 1), 1), 0x3FFF)
            acv_cmd = _bcm_word(True, True, 0, 1 << 3) if bw >= 16_500_000 else _bcm_word(True, False, 0, 0)
            rows.append([_bcm_word(True, True, v_sh0, v_sh0), _bcm_word(True, True, v_mc0, v_mc0), acv_cmd])
    ddr_wait = 0x7
    payload = [len(bws), 1, len(addrs), 1, ddr_wait]
    payload += [cn0] + [0] * 5
    payload += [_bcm_word(True, False, 0, 0)] + [0] * 5
    payload += [_bcm_word(True, True, 0, 1)] + [0] * 5
    payload += addrs + [0] * (8 - len(addrs))
    for i in range(16):
        r = rows[i] if i < len(rows) else []
        payload += r + [0] * (8 - len(r))
    total = 1 + len(payload)
    assert total == 0xA0, f'unexpected bw table size {total:#x}'
    return [hfi_header(seq, HFI_MSG_BW_TABLE, total)] + payload


def build_core_fw_start(seq: int = 3) -> list[int]:
    return [hfi_header(seq, HFI_MSG_CORE_FW_START, 2), 0]


def build_hfi_start(seq: int = 4) -> list[int]:
    return [hfi_header(seq, HFI_MSG_START, 1)]


def build_gx_bw_perf_vote(seq: int = 5, perf_idx: int = 1, bw_idx: int = 1) -> list[int]:
    return [hfi_header(seq, HFI_MSG_GX_BW_PERF_VOTE, 4), 1, perf_idx, bw_idx]


def build_prepare_slumber(seq: int = 6) -> list[int]:
    return [hfi_header(seq, HFI_MSG_PREPARE_SLUMBER, 3), 0, 0]


# ---------------------------------------------------------------- LPAE stage-1 page tables


class PageTables:
    """AArch64 4 KiB stage-1 LPAE tables (T0SZ=32, 3 levels starting at L1)."""

    def __init__(self, pool_pa: int, pool_size: int):
        if pool_pa % 4096 or pool_size % 4096 or pool_size < 12288:
            raise Refused(f'bad page-table pool {pool_pa:#x}+{pool_size:#x}')
        self.pool_pa = pool_pa
        self.pool_size = pool_size
        self.used = 0
        self.tables: dict[int, bytearray] = {}
        self.root = self._alloc()

    def _alloc(self) -> int:
        if self.used + 4096 > self.pool_size:
            raise Refused('LPAE page-table pool exhausted')
        pa = self.pool_pa + self.used
        self.used += 4096
        self.tables[pa] = bytearray(4096)
        return pa

    def _get(self, table: int, idx: int) -> int:
        return struct.unpack_from('<Q', self.tables[table], 8 * idx)[0]

    def _set(self, table: int, idx: int, val: int) -> None:
        struct.pack_into('<Q', self.tables[table], 8 * idx, val)

    def _next(self, table: int, idx: int) -> int:
        e = self._get(table, idx)
        if (e & 3) == PTE_TYPE_TABLE:
            return e & PTE_ADDR_MASK
        if e:
            raise Refused(f'LPAE overlap at table {table:#x}[{idx}]={e:#x}')
        child = self._alloc()
        self._set(table, idx, child | PTE_TYPE_TABLE)
        return child

    def map(self, va: int, pa: int, size: int, attrs: int) -> None:
        if va % 4096 or pa % 4096 or size % 4096 or size <= 0 or va + size > (1 << 32):
            raise Refused(f'invalid LPAE mapping {va:#x}->{pa:#x}+{size:#x}')
        for off in range(0, size, 4096):
            v = va + off
            l2 = self._next(self.root, (v >> 30) & 3)
            l3 = self._next(l2, (v >> 21) & 0x1FF)
            slot = (v >> 12) & 0x1FF
            if self._get(l3, slot):
                raise Refused(f'VA {v:#x} already mapped')
            self._set(l3, slot, (pa + off) | attrs | PTE_TYPE_PAGE)

    def image(self) -> bytes:
        return b''.join(bytes(self.tables[self.pool_pa + 4096 * i]) for i in range(self.used // 4096))

    def walk(self, va: int) -> tuple[int, int] | None:
        if va < 0 or va >= (1 << 32):
            return None
        e1 = self._get(self.root, (va >> 30) & 3)
        if (e1 & 3) != PTE_TYPE_TABLE:
            return None
        e2 = self._get(e1 & PTE_ADDR_MASK, (va >> 21) & 0x1FF)
        if (e2 & 3) != PTE_TYPE_TABLE:
            return None
        leaf = self._get(e2 & PTE_ADDR_MASK, (va >> 12) & 0x1FF)
        if (leaf & 3) != PTE_TYPE_PAGE:
            return None
        return (leaf & PTE_ADDR_MASK) | (va & 0xFFF), leaf


def build_gmu_tables(arena_base: int) -> PageTables:
    """CB1 (GMU SID 5) tables: icache + gen70500_gmu prealloc regions (0x100000/200000/300000/60000000) + log + HFI."""
    pt = PageTables(arena_base + ARENA_OFF['cb1_tables'][0], ARENA_OFF['cb1_tables'][1])
    pt.map(GMU_ICACHE_VA, arena_base + ARENA_OFF['gmu_icache'][0], ARENA_OFF['gmu_icache'][1], PTE_PRIV_RW_NC)
    dum = arena_base + ARENA_OFF['gmu_dummy'][0]
    pt.map(0x00100000, dum + 0x00000, 0x8000, PTE_PRIV_RW_NC)
    pt.map(0x00200000, dum + 0x08000, 0x4000, PTE_PRIV_RW_NC)
    pt.map(0x00300000, dum + 0x0C000, 0x4000, PTE_PRIV_RW_NC)
    pt.map(GMU_DUMMY_VA, dum + 0x10000, 0x4000, PTE_UNPRIV_RW_NC)
    pt.map(GMU_LOG_VA, arena_base + ARENA_OFF['gmu_log'][0], ARENA_OFF['gmu_log'][1], PTE_UNPRIV_RW_NC)
    pt.map(GMU_HFI_VA, arena_base + ARENA_OFF['gmu_hfi'][0], ARENA_OFF['gmu_hfi'][1], PTE_UNPRIV_RW_NC)
    return pt


def build_gpu_tables(arena_base: int, include_copy: bool = True, coherent: bool = True) -> PageTables:
    """CB0 (GPU SID 0 & 1) tables: SQE, ring, memptrs, optional copy buffers; L1[1..3] empty for monitor."""
    pt = PageTables(arena_base + ARENA_OFF['cb0_tables'][0], ARENA_OFF['cb0_tables'][1])
    priv = PTE_PRIV_RW_WB if coherent else PTE_PRIV_RW_NC
    leaf = PTE_UNPRIV_RW_WB if coherent else PTE_UNPRIV_RW_NC
    pt.map(CP_SQE_VA, arena_base + ARENA_OFF['cp_sqe'][0], ARENA_OFF['cp_sqe'][1], priv)
    pt.map(CP_RB_VA, arena_base + ARENA_OFF['cp_rb'][0], ARENA_OFF['cp_rb'][1], priv)
    pt.map(CP_MEMPTRS_VA, arena_base + ARENA_OFF['cp_memptrs'][0], ARENA_OFF['cp_memptrs'][1], priv)
    if include_copy:
        pt.map(CP_COPY_SRC_VA, arena_base + ARENA_OFF['copy_src'][0], ARENA_OFF['copy_src'][1], leaf)
        pt.map(CP_COPY_DST_VA, arena_base + ARENA_OFF['copy_dst'][0], ARENA_OFF['copy_dst'][1], leaf)
    return pt


# ---------------------------------------------------------------- checked proxy session


class SP11Session:
    """Guarded proxy wrapper enforcing forbidden-window and --write rules."""

    def __init__(self, proxy, allow_writes: bool = False, clock=time.monotonic):
        self.p = proxy
        self.allow_writes = allow_writes
        self.clock = clock
        self.writes: list[tuple[int, int]] = []

    def rd32(self, addr: int) -> int:
        check_address(addr)
        return self.p.read32(addr) & 0xFFFFFFFF

    def wr32(self, addr: int, val: int) -> None:
        check_address(addr)
        if not self.allow_writes:
            raise Refused(f'write {addr:#010x} = {val:#010x} refused without --write')
        val &= 0xFFFFFFFF
        self.writes.append((addr, val))
        self.p.write32(addr, val)

    def wr64(self, addr: int, val: int) -> None:
        self.wr32(addr, val & 0xFFFFFFFF)
        self.wr32(addr + 4, (val >> 32) & 0xFFFFFFFF)

    def readmem(self, addr: int, size: int) -> bytes:
        check_address(addr)
        return self.p.readmem(addr, size)

    def writemem(self, addr: int, data: bytes) -> None:
        check_address(addr)
        if not self.allow_writes:
            raise Refused(f'writemem {addr:#010x}+{len(data):#x} refused without --write')
        self.p.writemem(addr, data)

    def dc_cvac(self, addr: int, size: int) -> None:
        if hasattr(self.p, 'dc_cvac'):
            self.p.dc_cvac(addr, size)
        elif hasattr(self.p, 'dc_cvau'):
            self.p.dc_cvau(addr, size)

    def dc_civac(self, addr: int, size: int) -> None:
        if hasattr(self.p, 'dc_civac'):
            self.p.dc_civac(addr, size)

    def poll32(self, addr: int, mask: int, expect: int, timeout_s: float = 0.5, max_reads: int = 200) -> int:
        deadline = self.clock() + timeout_s
        last = 0
        for i in range(max_reads):
            last = self.rd32(addr)
            if (last & mask) == expect:
                return last
            if i >= 1 and self.clock() > deadline:
                break
        raise PollTimeout(f'poll {addr:#010x} mask={mask:#x} expect={expect:#x} timed out (last={last:#x})')


# ---------------------------------------------------------------- cmd-db, QFPROM, TSENS3, firmware


def parse_cmd_db(blob: bytes) -> dict:
    """Parse Qualcomm AOP cmd-db v1 at 0x81c60000."""
    if len(blob) < 64:
        raise SP11Error('cmd-db blob too short')
    ver, magic = struct.unpack_from('<II', blob, 0)
    if magic != CMD_DB_MAGIC:
        raise SP11Error(f'bad cmd-db magic {magic:#010x} (expected {CMD_DB_MAGIC:#010x})')
    out: dict[str, dict] = {'_version': ver, '_magic': hx(magic)}
    # struct cmd_db_header (drivers/soc/qcom/cmd-db.c): version(4), magic(4),
    # rsc_hdr[8] at offset 8 (each 16B: slv_id, hdr_off, data_off, cnt, ver, res[3]),
    # checksum(4) at 136, reserved(4) at 140, data[] at 144 (0x90).
    data_start = 8 + 8 * 16 + 8
    for h in range(8):
        slv_id, hdr_off, data_off, cnt, _v = struct.unpack_from('<HHHHH6x', blob, 8 + h * 16)
        if not slv_id or not cnt:
            continue
        base_hdr = data_start + hdr_off
        base_dat = data_start + data_off
        for i in range(cnt):
            off = base_hdr + i * 24
            if off + 24 > len(blob):
                break
            raw_id, _p0, _p1, addr, aux_len, aux_off = struct.unpack_from('<8sIIIHH', blob, off)
            key = raw_id.split(b'\x00', 1)[0].decode('ascii', 'ignore')
            aux = blob[base_dat + aux_off:base_dat + aux_off + aux_len] if aux_len else b''
            entry: dict = {'addr': addr, 'slv_id': slv_id, 'aux_hex': aux.hex()}
            if key.endswith('.lvl'):
                entry['levels'] = [struct.unpack_from('<H', aux, j)[0] for j in range(0, len(aux) - 1, 2)]
            out[key] = entry
    return out


def decode_speed_bin(qfprom_val: int) -> tuple[int, int]:
    """Boot 40 E1 observed: 0x221c8118 = 0x80038000 -> fuse=7 -> speed_bin=2."""
    fuse = (qfprom_val >> 15) & 0x7
    return fuse, (2 if fuse == 7 else fuse)


def read_tsens3_gpu(s: SP11Session) -> list[float]:
    """Read TSENS3 GPU sensors s5..s12 in Celsius (tsens-v2.c: TM+0xa0+4n, bit 21 VALID, [11:0] signed deci-C)."""
    temps = []
    for idx in TSENS3_GPU_SENSORS:
        raw = s.rd32(TSENS3_TM_BASE + TSENS3_TM_SN_STATUS_OFF + 4 * idx)
        if raw & TSENS3_SN_VALID:
            code = raw & 0xFFF
            if code & 0x800:
                code -= 0x1000
            temps.append(round(code / 10.0, 1))
    return temps


def parse_gmu_fw(data: bytes) -> list[dict]:
    blocks, off = [], 0
    while off + 16 <= len(data):
        addr, size, kind, val = struct.unpack_from('<4I', data, off)
        if off + 16 + size > len(data):
            raise SP11Error(f'GMU firmware truncated at {off:#x}')
        blocks.append({'addr': addr, 'size': size, 'type': kind, 'value': val, 'data': data[off + 16:off + 16 + size]})
        off += 16 + size
    if off != len(data):
        raise SP11Error('GMU firmware has trailing bytes')
    return blocks


# ---------------------------------------------------------------- hardware stages (E1..E7)


def cmd_survey(s: SP11Session, out: dict, _args) -> dict:
    info = s.p.bootinfo()
    out['bootinfo'] = {
        'current_el': hx(info['current_el']),
        'heap_base': hx(info['heap_base']), 'heap_size': hx(info['heap_size']),
        'fb_base': hx(info['fb_base']), 'fb_width': info['fb_width'], 'fb_height': info['fb_height'],
    }
    temps = read_tsens3_gpu(s)
    out['tsens3_gpu_c'] = temps
    qf = s.rd32(QFPROM_SPEED_BIN_PA)
    fuse, speed_bin = decode_speed_bin(qf)
    out['qfprom'] = {'raw': hx(qf), 'fuse': fuse, 'speed_bin': speed_bin}
    cmd_db = parse_cmd_db(s.readmem(CMD_DB_PA, CMD_DB_SIZE))
    out['cmd_db'] = {k: {'addr': hx(v['addr']), **({'levels': v['levels']} if 'levels' in v else {})}
                     for k, v in cmd_db.items() if k in ('cx.lvl', 'mx.lvl', 'gfx.lvl', 'gmxc.lvl', 'MC0', 'SH0', 'ACV', 'CN0')}
    out['gcc'] = {
        'cfg_ahb': hx(s.rd32(GCC_GPU_CFG_AHB_CBCR)),
        'proc_vote_ena': hx(s.rd32(GCC_PROC_VOTE_ENA)),
        'memnoc': hx(s.rd32(GCC_GPU_MEMNOC_GFX_CBCR)),
        'axi': hx(s.rd32(GCC_DDRSS_GPU_AXI_CBCR)),
    }
    cx_gdscr = s.rd32(GPU_CC_CX_GDSCR)
    cx_hw = s.rd32(GPU_CC_CX_GDS_HW_CTRL)
    cx_on = bool(cx_hw & GDSC_PWR_ON) and not (cx_gdscr & GDSC_SW_COLLAPSE)
    out['gpucc'] = {
        'cx_gdscr': hx(cx_gdscr), 'cx_hw_ctrl': hx(cx_hw), 'cx_on': cx_on,
        'gx_gdscr': hx(s.rd32(GPU_CC_GX_GDSCR)),
        'pll1_mode': hx(s.rd32(GPU_CC_PLL1_MODE)),
        'gmu_rcg_cfg': hx(s.rd32(GPU_CC_GMU_RCG_CFG)),
        'hub_rcg_cfg': hx(s.rd32(GPU_CC_HUB_RCG_CFG)),
    }
    if cx_on:
        out['behind_cx'] = {
            'tcm_ret': hx(s.rd32(CX_MISC_TCM_RET_CNTL)),
            'gmu_sysreset': hx(s.rd32(GMU_CM3_SYSRESET)),
            'gmu_init_result': hx(s.rd32(GMU_CM3_FW_INIT_RESULT)),
            'gmu_gx_status': hx(s.rd32(GMU_SPTPRAC_PWR_CLK_STATUS)),
            'smmu_scr0': hx(s.rd32(SMMU_SCR0)),
            'smmu_id1': hx(s.rd32(SMMU_ID1)),
            'smmu_sgfsr': hx(s.rd32(SMMU_SGFSR)),
        }
    return out


def _smmu_tlbi(s: SP11Session, cb: int) -> None:
    base = SMMU_CB_BASE + cb * 0x1000
    s.wr32(base + SMMU_CB_TLBIASID, cb)
    s.wr32(base + SMMU_CB_TLBSYNC, 0)
    s.poll32(base + SMMU_CB_TLBSTATUS, 1, 0)


def _smmu_program_cb(s: SP11Session, cb: int, ttbr0: int, smrs: list[tuple[int, int]],
                     tcr: int = CB_TCR_T0SZ32) -> None:
    for smr_idx, _sid in smrs:
        if smr_idx == SMMU_RESERVED_SMR or not (0 <= smr_idx < SMMU_NUMSMRG):
            raise Refused(f'SMR[{smr_idx}] is reserved or out of range')
    base = SMMU_CB_BASE + cb * 0x1000
    s.wr32(base + SMMU_CB_SCTLR, 0)
    s.wr32(SMMU_CBA2R_BASE + 4 * cb, CB_CBA2R_VA64)
    s.wr32(SMMU_CBAR_BASE + 4 * cb, CB_CBAR_VAL)
    s.wr32(base + SMMU_CB_TCR2, CB_TCR2_VAL)
    s.wr32(base + SMMU_CB_TCR, tcr)
    s.wr32(base + SMMU_CB_TTBR0, ttbr0 & 0xFFFFFFFF)
    s.wr32(base + SMMU_CB_TTBR0_HI, (ttbr0 >> 32) & 0xFFFFFFFF)
    s.wr32(base + SMMU_CB_TTBR1, 0)
    s.wr32(base + SMMU_CB_TTBR1_HI, cb << 16)
    s.wr32(base + SMMU_CB_MAIR0, CB_MAIR0_VAL)
    s.wr32(base + SMMU_CB_MAIR1, 0)
    s.wr32(base + SMMU_CB_FSR, 0xFFFFFFFF)
    s.wr32(base + SMMU_CB_SCTLR, CB_SCTLR_VAL)
    _smmu_tlbi(s, cb)
    for smr_idx, sid in smrs:
        s.wr32(SMMU_S2CR_BASE + 4 * smr_idx, (S2CR_TYPE_TRANS << 16) | cb)
        s.wr32(SMMU_SMR_BASE + 4 * smr_idx, SMR_VALID | (sid & 0x7FFF))


def _smmu_disable_cb(s: SP11Session, cb: int, smr_indices: list[int]) -> None:
    for smr_idx in smr_indices:
        if smr_idx == SMMU_RESERVED_SMR:
            raise Refused('refusing to touch reserved SMR[24]')
        s.wr32(SMMU_S2CR_BASE + 4 * smr_idx, S2CR_TYPE_FAULT << 16)
        s.wr32(SMMU_SMR_BASE + 4 * smr_idx, 0)
    s.wr32(SMMU_CB_BASE + cb * 0x1000 + SMMU_CB_SCTLR, 0)
    _smmu_tlbi(s, cb)


def _rcg_set(s: SP11Session, cmd_addr: int, cfg_addr: int, cfg_val: int) -> None:
    s.wr32(cfg_addr, cfg_val)
    s.wr32(cmd_addr, RCG_UPDATE)
    s.poll32(cmd_addr, RCG_UPDATE, 0)


def _hfi_send(s: SP11Session, hfi_pa: int, words: list[int]) -> list[int]:
    cmd_hdr_pa = hfi_pa + 4 * HFI_TABLE_DWORDS
    rsp_hdr_pa = cmd_hdr_pa + 4 * HFI_QHDR_DWORDS
    cmd_data_pa = hfi_pa + HFI_QUEUE_BYTES
    rsp_data_pa = hfi_pa + 2 * HFI_QUEUE_BYTES
    hdr = struct.unpack('<12I', s.readmem(cmd_hdr_pa, 48))
    size, wr = hdr[3], hdr[11]
    padded = list(words)
    while (wr + len(padded)) % 4:
        padded.append(HFI_PAD)
    for i, w in enumerate(padded):
        idx = (wr + i) % size
        s.writemem(cmd_data_pa + 4 * idx, struct.pack('<I', w))
    new_wr = (wr + len(padded)) % size
    s.writemem(cmd_hdr_pa + 44, struct.pack('<I', new_wr))
    s.dc_cvac(hfi_pa, 4 * HFI_QUEUE_BYTES)
    s.wr32(GMU_HOST2GMU_INTR_SET, 1)
    s.poll32(GMU_GMU2HOST_INTR_INFO, GMU2HOST_MSGQ, GMU2HOST_MSGQ, timeout_s=1.0)
    s.wr32(GMU_GMU2HOST_INTR_CLR, GMU2HOST_MSGQ)
    s.dc_civac(hfi_pa, 4 * HFI_QUEUE_BYTES)
    rhdr = struct.unpack('<12I', s.readmem(rsp_hdr_pa, 48))
    rsize, rrd = rhdr[3], rhdr[10]
    first = struct.unpack('<I', s.readmem(rsp_data_pa + 4 * rrd, 4))[0]
    dwords = (first >> 8) & 0xFF
    if not 1 <= dwords <= 19:
        raise SP11Error(f'bad HFI response header {first:#010x}')
    resp = [struct.unpack('<I', s.readmem(rsp_data_pa + 4 * ((rrd + i) % rsize), 4))[0] for i in range(dwords)]
    next_rd = (rrd + dwords) % rsize
    next_rd = (next_rd + (-next_rd % 4)) % rsize
    s.writemem(rsp_hdr_pa + 40, struct.pack('<I', next_rd))
    s.dc_cvac(rsp_hdr_pa, 64)
    if len(resp) < 3 or resp[1] != words[0] or resp[2] != 0:
        raise SP11Error(f'HFI ACK error for {words[0]:#010x}: {[hx(w) for w in resp]}')
    return resp


def _ring_submit(s: SP11Session, rb_pa: int, wptr: int, words: list[int], ring_dwords: int) -> int:
    for w in words:
        s.writemem(rb_pa + 4 * (wptr % ring_dwords), struct.pack('<I', w))
        wptr = (wptr + 1) % ring_dwords
    s.dc_cvac(rb_pa, ring_dwords * 4)
    s.wr32(CP_RB_WPTR, wptr)
    s.poll32(CP_RB_RPTR, 0xFFFFFFFF, wptr, timeout_s=1.0)
    return wptr


def cmd_up(s: SP11Session, out: dict, args) -> dict:
    """E2-E6 full bring-up. Optionally writes q1n1-adreno-adopt-v1 JSON for monitor adoption."""
    info = s.p.bootinfo()
    if getattr(args, 'arena', None):
        arena_base = int(str(args.arena), 0)
        if arena_base & 0xFFFFF:
            raise Refused(f'--arena {arena_base:#x} must be 1 MiB aligned')
        # ADRENO_VA_WIDE + SNAP_ADRENO_COHERENT self-test uses scratch at arena+0x1400000..0x1a03000 (32 MiB arena).
        arena_size = (32 << 20) if getattr(args, 'va_wide', False) else ARENA_ADOPT_SIZE
        pool_off, pool_size = ARENA_ADOPT_POOL
    else:
        arena_base = info['heap_base']
        arena_size = ARENA_MIN_SIZE
        pool_off, pool_size = ARENA_OFF['snap_smmu']
        if info['heap_size'] < ARENA_MIN_SIZE:
            raise SP11Error(f'heap_size {info["heap_size"]:#x} < required {ARENA_MIN_SIZE:#x}')
    temps = read_tsens3_gpu(s)
    if temps and max(temps) > args.max_temp:
        raise Refused(f'TSENS3 GPU temp {max(temps)} C exceeds ceiling {args.max_temp} C')
    fw_dir = Path(args.fw_dir)
    gmu_fw = (fw_dir / 'gen70500_gmu.bin').read_bytes()
    sqe_fw = (fw_dir / 'gen70500_sqe.fw').read_bytes()
    if len(sqe_fw) <= 4:
        raise SP11Error('gen70500_sqe.fw too small')
    # Read AOP cmd-db (static RPMh table) in 4 KiB chunks with local cache to avoid CDC stalls across repeated boots.
    cmd_db_cache = Path('/tmp/sp11-cmd-db.bin')
    if cmd_db_cache.exists() and cmd_db_cache.stat().st_size == CMD_DB_SIZE:
        cmd_db_raw = cmd_db_cache.read_bytes()
    else:
        cmd_db_raw = b''.join(s.readmem(CMD_DB_PA + off, min(0x1000, CMD_DB_SIZE - off)) for off in range(0, CMD_DB_SIZE, 0x1000))
        cmd_db_cache.write_bytes(cmd_db_raw)
    cmd_db = parse_cmd_db(cmd_db_raw)
    gpu_opp = int(getattr(args, 'gpu_opp', 1) or 1)
    if not (1 <= gpu_opp <= len(X1E_GPU_OPPS)):
        raise Refused(f'--gpu-opp {gpu_opp} out of safe range 1..{len(X1E_GPU_OPPS)}')
    gpu_dvfs = bool(getattr(args, 'gpu_dvfs', False))
    if gpu_opp > 4 and not gpu_dvfs:
        raise Refused(f'--gpu-opp {gpu_opp} (>687 MHz) requires --gpu-dvfs dynamic thermal scaling')
    qf_pre = s.rd32(QFPROM_SPEED_BIN_PA)
    _, sb_pre = decode_speed_bin(qf_pre)
    if gpu_opp > 8 and sb_pre > 2:
        raise Refused(f'--gpu-opp {gpu_opp} (1100 MHz) refused for speed_bin={sb_pre} (requires <= 2)')
    if gpu_opp > 4 and sb_pre > 3:
        raise Refused(f'--gpu-opp {gpu_opp} refused for speed_bin={sb_pre} (requires <= 3)')
    # Always send initial OPP 1 (300 MHz) vote first so cold GMU boot initializes GX cleanly.
    # With --gpu-dvfs, leave GMU at OPP 1 (with the full 1..gpu_opp perf/bw table loaded) and
    # publish the QA1A16S3 host record so EL2 SNAP_GPU_DVFS governs 300..687 MHz dynamically.
    hfi_msgs = [
        build_perf_table_a7xx(cmd_db, seq=1, max_opps=gpu_opp),
        build_bw_table_a7xx(cmd_db, seq=2, max_opps=gpu_opp),
        build_core_fw_start(seq=3),
        build_hfi_start(seq=4),
        build_gx_bw_perf_vote(seq=5, perf_idx=1, bw_idx=1),
    ]
    last_hfi_seq = 5
    if gpu_opp > 1 and not gpu_dvfs:
        hfi_msgs.append(build_gx_bw_perf_vote(seq=6, perf_idx=gpu_opp, bw_idx=gpu_opp))
        last_hfi_seq = 6
    hfi_msgs = tuple(hfi_msgs)
    qf = s.rd32(QFPROM_SPEED_BIN_PA)
    _, speed_bin = decode_speed_bin(qf)

    # E2: CX GDSC on
    gdscr = s.rd32(GPU_CC_CX_GDSCR)
    s.wr32(GPU_CC_CX_GDSCR, gdscr & ~GDSC_SW_COLLAPSE)
    s.poll32(GPU_CC_CX_GDS_HW_CTRL, GDSC_PWR_ON, GDSC_PWR_ON)

    # E3a: GCC vote + PLL1 440 MHz + GMU 220 MHz + HUB 200 MHz
    gcc_vote = s.rd32(GCC_PROC_VOTE_ENA)
    s.wr32(GCC_PROC_VOTE_ENA, gcc_vote | GCC_VOTE_GPLL0_CPH)
    s.wr32(GPU_CC_PLL1_MODE, 0)
    s.wr32(GPU_CC_PLL1_OPMODE, PLL_OPMODE_STANDBY)
    s.wr32(GPU_CC_PLL1_L_VAL, PLL1_L_VAL_440MHZ)
    s.wr32(GPU_CC_PLL1_ALPHA_VAL, PLL1_ALPHA_440MHZ)
    s.wr32(GPU_CC_PLL1_CONFIG_CTL, PLL1_CONFIG_CTL_VAL)
    s.wr32(GPU_CC_PLL1_CONFIG_CTL_U, PLL1_CONFIG_CTL_U_VAL)
    s.wr32(GPU_CC_PLL1_CONFIG_CTL_U1, PLL1_CONFIG_CTL_U1_VAL)
    s.wr32(GPU_CC_PLL1_TEST_CTL, PLL1_TEST_CTL_VAL)
    s.wr32(GPU_CC_PLL1_TEST_CTL_U, PLL1_TEST_CTL_U_VAL)
    s.wr32(GPU_CC_PLL1_TEST_CTL_U1, PLL1_TEST_CTL_U1_VAL)
    s.wr32(GPU_CC_PLL1_TEST_CTL_U2, PLL1_TEST_CTL_U2_VAL)
    s.wr32(GPU_CC_PLL1_USER_CTL, PLL1_USER_CTL_VAL)
    s.wr32(GPU_CC_PLL1_USER_CTL_U, PLL1_USER_CTL_U_VAL)
    s.wr32(GPU_CC_PLL1_MODE, PLL_MODE_RESET_N)
    s.wr32(GPU_CC_PLL1_OPMODE, PLL_OPMODE_RUN)
    s.poll32(GPU_CC_PLL1_MODE, PLL_MODE_LOCK_DET, PLL_MODE_LOCK_DET)
    s.wr32(GPU_CC_PLL1_MODE, PLL_MODE_RESET_N | PLL_MODE_OUTCTRL)
    _rcg_set(s, GPU_CC_GMU_RCG_CMD, GPU_CC_GMU_RCG_CFG, GMU_RCG_CFG_220MHZ)
    _rcg_set(s, GPU_CC_HUB_RCG_CMD, GPU_CC_HUB_RCG_CFG, HUB_RCG_CFG_200MHZ)

    # E3b: GPU SMMU CB1 (GMU SID 5)
    cb1_pt = build_gmu_tables(arena_base)
    cb1_img = cb1_pt.image()
    s.writemem(arena_base + ARENA_OFF['cb1_tables'][0], cb1_img)
    s.dc_cvac(arena_base + ARENA_OFF['cb1_tables'][0], len(cb1_img))
    _smmu_program_cb(s, GMU_CB, cb1_pt.root, [(GMU_SMR, GMU_SID)])

    # RSCC A740 handshake + seqmem (0x03D50010..0x03D50560; NEVER touches 0x0B28xxxx)
    s.wr32(RSCC_BASE + 0x0004 * 4, 1 << 24)     # GPU_RSCC_RSC_STATUS0_DRV0: disable SDE clock gating
    s.wr32(RSCC_BASE + 0x000B * 4, 0x00000001)  # RSCC_PDC_SLAVE_ID_DRV0
    s.wr32(RSCC_BASE + 0x000E * 4, 0x00000000)  # RSCC_HIDDEN_TCS_CMD0_DATA
    s.wr32(RSCC_BASE + 0x000D * 4, 0x00000000)  # RSCC_HIDDEN_TCS_CMD0_ADDR
    s.wr32(RSCC_BASE + 0x0010 * 4, 0x00000000)  # RSCC_HIDDEN_TCS_CMD0_DATA + 2
    s.wr32(RSCC_BASE + 0x000F * 4, 0x00000000)  # RSCC_HIDDEN_TCS_CMD0_ADDR + 2
    s.wr32(RSCC_BASE + 0x0012 * 4, 0x80000021)  # RSCC_HIDDEN_TCS_CMD0_DATA + 4 (A740/X1E)
    s.wr32(RSCC_BASE + 0x0011 * 4, 0x00000000)  # RSCC_HIDDEN_TCS_CMD0_ADDR + 4
    s.wr32(RSCC_BASE + 0x0100 * 4, 0x00000000)  # RSCC_OVERRIDE_START_ADDR
    s.wr32(RSCC_BASE + 0x0008 * 4, 0x00004520)  # RSCC_PDC_SEQ_START_ADDR
    s.wr32(RSCC_BASE + 0x0009 * 4, 0x00004510)  # RSCC_PDC_MATCH_VALUE_LO
    s.wr32(RSCC_BASE + 0x000A * 4, 0x00004514)  # RSCC_PDC_MATCH_VALUE_HI
    for i, w in enumerate(RSCC_A740_SEQMEM):
        s.wr32(RSCC_SEQ_MEM_0 + 4 * i, w)

    # E3c: GMU firmware load + cold boot
    s.wr32(GMU_CM3_SYSRESET, 1)
    s.wr32(GMU_CX_FALNEXT_INTF, 1)
    s.wr32(GMU_CX_FAL_INTF, 1)
    s.wr32(CX_MISC_TCM_RET_CNTL, 1)
    icache_pa = arena_base + ARENA_OFF['gmu_icache'][0]
    hfi_pa = arena_base + ARENA_OFF['gmu_hfi'][0]
    log_pa = arena_base + ARENA_OFF['gmu_log'][0]
    s.writemem(log_pa, b'\x00' * ARENA_OFF['gmu_log'][1])
    s.writemem(arena_base + ARENA_OFF['gmu_dummy'][0], b'\x00' * ARENA_OFF['gmu_dummy'][1])
    s.dc_cvac(arena_base + ARENA_OFF['gmu_dummy'][0], ARENA_OFF['gmu_dummy'][1])
    s.writemem(hfi_pa, b'\x00' * ARENA_OFF['gmu_hfi'][1])
    s.writemem(hfi_pa, build_hfi_table_image(GMU_HFI_VA))
    for blk in parse_gmu_fw(gmu_fw):
        if not blk['size']:
            continue
        addr, data = blk['addr'], blk['data']
        if 0x0 <= addr < GMU_TCM_SIZE:
            for i in range(0, len(data), 4):
                s.wr32(GMU_ITCM_BASE + addr + i, struct.unpack_from('<I', data, i)[0])
        elif 0x10004000 <= addr < 0x10004000 + GMU_TCM_SIZE:
            off = addr - 0x10004000
            for i in range(0, len(data), 4):
                s.wr32(GMU_DTCM_BASE + off + i, struct.unpack_from('<I', data, i)[0])
        elif GMU_ICACHE_VA <= addr < GMU_ICACHE_VA + ARENA_OFF['gmu_icache'][1]:
            s.writemem(icache_pa + (addr - GMU_ICACHE_VA), data)
    s.dc_cvac(icache_pa, ARENA_OFF['gmu_icache'][1])
    s.dc_cvac(hfi_pa, ARENA_OFF['gmu_hfi'][1])
    s.dc_cvac(log_pa, ARENA_OFF['gmu_log'][1])

    s.wr32(GMU_CM3_FW_INIT_RESULT, 0)
    s.wr32(GMU_CM3_BOOT_CONFIG, GMU_BOOT_CONFIG_VAL)
    s.wr32(GMU_HFI_QTBL_ADDR, GMU_HFI_VA)
    s.wr32(GMU_HFI_QTBL_INFO, 1)
    s.wr32(GMU_AHB_FENCE_RANGE_0, GMU_FENCE_RANGE_0_VAL)
    s.wr32(GMU_CM3_CFG, GMU_CM3_CFG_VAL)
    s.wr32(GMU_GENERAL_10, GMU_CHIPID_WORD)
    s.wr32(GMU_GENERAL_8, (GMU_LOG_VA & 0xFFFFF000) | ((ARENA_OFF['gmu_log'][1] // 4096 - 1) & 0xFF))
    s.wr32(GMU_SYS_BUS_CONFIG, 1)
    s.wr32(GMU_ICACHE_CONFIG, 1)
    s.wr32(GMU_DCACHE_CONFIG, 1)
    s.wr32(GMU_GENERAL_9, 0)
    s.wr32(GMU_CM3_SYSRESET, 0)
    init_res = s.poll32(GMU_CM3_FW_INIT_RESULT, GMU_INIT_OK_MASK, GMU_INIT_OK_VAL, timeout_s=1.0)

    # E4: HFI non-legacy handshake (5 messages @ 300 MHz lowest OPP)
    s.wr32(GMU_HFI_CTRL_INIT, 1)
    s.poll32(GMU_HFI_CTRL_STATUS, 1, 1, timeout_s=1.0)
    hfi_acks = []
    for msg in hfi_msgs:
        hfi_acks.append([hx(w) for w in _hfi_send(s, hfi_pa, msg)])

    # Publish QA1A16S3 host record at arena+0x089000 (word0=magic, word2=arena, word5=boot_token,
    # word6=hfi_token, word7=hfi_seq, word21=hfi_opps) when --gpu-dvfs is enabled; zero otherwise
    # so non-DVFS boots fail closed if paired with a SNAP_GPU_DVFS monitor by mistake.
    state_pa = arena_base + ARENA_OFF['state'][0]
    host_rec = bytearray(256)
    if gpu_dvfs:
        struct.pack_into('<Q', host_rec, 0 * 8, 0x3353363141314151)  # "QA1A16S3"
        struct.pack_into('<Q', host_rec, 2 * 8, arena_base)
        struct.pack_into('<Q', host_rec, 5 * 8, 1)                   # boot_token
        struct.pack_into('<Q', host_rec, 6 * 8, 1)                   # hfi_token
        struct.pack_into('<Q', host_rec, 7 * 8, last_hfi_seq)        # hfi_seq
        struct.pack_into('<Q', host_rec, 21 * 8, gpu_opp)            # hfi_opps
    s.writemem(state_pa, bytes(host_rec))
    s.dc_cvac(state_pa, len(host_rec))

    # E5: OOB_GPU_SET -> GX ON
    s.wr32(GMU_HOST2GMU_INTR_SET, OOB_GPU_SET_REQ)
    s.poll32(GMU_GMU2HOST_INTR_INFO, OOB_GPU_SET_ACK, OOB_GPU_SET_ACK, timeout_s=1.0)
    s.wr32(GMU_GMU2HOST_INTR_CLR, OOB_GPU_SET_ACK)
    gx_status = s.poll32(GMU_SPTPRAC_PWR_CLK_STATUS, 0x3, 0, timeout_s=1.0)

    # E6: CB0 (SID 0 & SID 1) + SQE + A7XX hw_init + CP_ME_INIT + zap-less SECVID=0 + fence
    cb0_pt = build_gpu_tables(arena_base, include_copy=True, coherent=True)
    cb0_img = cb0_pt.image()
    s.writemem(arena_base + ARENA_OFF['cb0_tables'][0], cb0_img)
    s.dc_cvac(arena_base + ARENA_OFF['cb0_tables'][0], len(cb0_img))
    cb0_tcr = CB_TCR_T0SZ30 if getattr(args, 'va_wide', False) else CB_TCR_T0SZ32
    _smmu_program_cb(s, GPU_CB, cb0_pt.root, [(GPU_SMR_0, GPU_SID_0), (GPU_SMR_1, GPU_SID_1)], tcr=cb0_tcr)

    sqe_pa = arena_base + ARENA_OFF['cp_sqe'][0]
    rb_pa = arena_base + ARENA_OFF['cp_rb'][0]
    memptrs_pa = arena_base + ARENA_OFF['cp_memptrs'][0]
    rb_dwords = ARENA_OFF['cp_rb'][1] // 4
    s.writemem(sqe_pa, sqe_fw[4:])
    s.dc_cvac(sqe_pa, len(sqe_fw) - 4)
    s.writemem(rb_pa, b'\x00' * ARENA_OFF['cp_rb'][1])
    s.writemem(memptrs_pa, b'\x00' * ARENA_OFF['cp_memptrs'][1])
    s.dc_cvac(rb_pa, ARENA_OFF['cp_rb'][1])
    s.dc_cvac(memptrs_pa, ARENA_OFF['cp_memptrs'][1])

    s.wr32(GBIF_HALT, 0)
    s.wr32(RBBM_GBIF_HALT, 0)
    s.wr32(RBBM_SECVID_TSB_CNTL, 0)
    s.wr64(RBBM_SECVID_TSB_TRUSTED_BASE, 0)
    s.wr32(RBBM_SECVID_TSB_TRUSTED_SIZE, 0)
    s.wr32(RBBM_GBIF_CLIENT_QOS_CNTL, 0x02120212)
    s.wr32(GPU_BASE + 4 * 0x0E3A, 0x010240E0)                  # UCHE_GBIF_GX_CONFIG (Linux a7xx hw_init)
    s.wr64(UCHE_TRAP_BASE, 0x0001FFFFFFFFF000)
    s.wr64(UCHE_WRITE_THRU_BASE, 0x0001FFFFFFFFF000)
    s.wr64(GPU_BASE + 4 * 0x0E0B, 16 << 20)                    # UCHE_GMEM_RANGE_MIN (a740/X1-85: 16 MiB)
    s.wr64(GPU_BASE + 4 * 0x0E0D, (16 << 20) + (3 << 20) - 1)  # UCHE_GMEM_RANGE_MAX (3 MiB GMEM)
    s.wr32(GPU_BASE + 4 * 0x0E17, 1 << 23)                     # UCHE_CACHE_WAYS
    s.wr32(GPU_BASE + 4 * 0x0E3C, 0x0006690E)                  # UCHE_CMDQ_CONFIG (Linux a7xx hw_init)
    s.wr32(GPU_BASE + 4 * 0x0E01, (1 << 23) | (3 << 21))       # UCHE_MODE_CNTL (HBB=16 -> hbb_lo=3, min_acc=64b)
    # Linux a6xx_set_ubwc_config for X1-85 (UBWC 4.0, HBB=16 -> hbb_lo=3, hbb_hi=0, min_acc_len_64b=1, amsbc=1)
    s.wr32(GPU_BASE + 4 * 0x8E08, (1 << 11) | (1 << 4) | (1 << 3) | (3 << 1))  # RB_NC_MODE_CNTL
    s.wr32(GPU_BASE + 4 * 0xB604, (1 << 3) | (3 << 1))                         # TPL1_NC_MODE_CNTL
    s.wr32(GPU_BASE + 4 * 0xAE02, (2 << 4) | (1 << 3) | (3 << 1))              # SP_NC_MODE_CNTL
    for pipe_id in (1, 2):                                     # PIPE_BR, PIPE_BV -> GRAS_NC_MODE_CNTL
        s.wr32(GPU_BASE + 4 * 0x0A00, pipe_id << 12)           # CP_APERTURE_CNTL_HOST
        s.wr32(GPU_BASE + 4 * 0x8602, 3 << 5)                  # GRAS_NC_MODE_CNTL (hbb_lo=3)
    s.wr32(GPU_BASE + 4 * 0x0A00, 0)                           # CP_APERTURE_CNTL_HOST -> PIPE_NONE
    s.wr32(GPU_BASE + 4 * 0x8E28, s.rd32(GPU_BASE + 4 * 0x8E28) | (1 << 11))   # RB_CMP_DBG_ECO_CNTL
    s.wr32(UCHE_CLIENT_PF, (1 << 7) | 1)
    s.wr32(RBBM_PERFCTR_CNTL, 1)
    s.wr32(CP_APRIV_CNTL, 0x0000007F)
    s.wr32(GPU_BASE + 4 * 0x0AD0, 0x0000007F)                  # CP_BV_APRIV_CNTL (Linux a7xx hw_init)
    s.wr32(GPU_BASE + 4 * 0x0B31, 0x0000007F)                  # CP_LPAC_APRIV_CNTL (Linux a7xx hw_init)
    s.wr64(CP_SQE_INSTR_BASE, CP_SQE_VA)
    s.wr64(CP_RB_BASE, CP_RB_VA)
    s.wr32(CP_RB_CNTL, CP_RB_CNTL_32K)
    s.wr64(CP_RB_RPTR_ADDR, CP_MEMPTRS_VA + CP_RPTR_SHADOW_OFF)
    s.wr64(GPU_BASE + 4 * 0x0A98, CP_MEMPTRS_VA + 0x200)       # CP_BV_RB_RPTR_ADDR (clear of 0x00..0x180 fences)
    s.wr32(CP_SQE_CNTL, 1)

    wptr = _ring_submit(s, rb_pa, 0, build_cp_me_init(), rb_dwords)
    s.wr32(RBBM_SECVID_TRUST_CNTL, 0)
    secvid = s.rd32(RBBM_SECVID_TRUST_CNTL)
    if secvid != 0:
        raise SP11Error(f'RBBM_SECVID_TRUST_CNTL readback {secvid:#x} != 0')

    fence_val = 0xF3A00001
    wptr = _ring_submit(s, rb_pa, wptr, build_cp_mem_write(CP_MEMPTRS_VA + CP_FENCE_OFF, fence_val), rb_dwords)
    s.dc_civac(memptrs_pa + CP_FENCE_OFF, 64)
    got_fence = struct.unpack('<I', s.readmem(memptrs_pa + CP_FENCE_OFF, 4))[0]
    if got_fence != fence_val:
        raise SP11Error(f'GPU fence mismatch: got {got_fence:#010x}, expected {fence_val:#010x}')

    out.update({
        'chip_id': hx(CHIP_ID), 'speed_bin': speed_bin,
        'gmu_init_result': hx(init_res), 'hfi_acks': hfi_acks,
        'gx_status': hx(gx_status), 'secvid': hx(secvid),
        'fence': hx(got_fence), 'wptr': wptr, 'cb0_ttbr0': hx(cb0_pt.root),
    })

    if args.adopt:
        record = {
            'schema': ADOPT_SCHEMA, 'ready': True, 'chip_id': CHIP_ID,
            'stage_generation': info['stage_generation'], 'gicd': info.get('gic_distributor') or 0x17000000,
            'arena': {'base': arena_base, 'size': arena_size},
            'cb0': {'ttbr0': cb0_pt.root, 'tcr': cb0_tcr, 'sctlr': CB_SCTLR_VAL},
            'ring': {'pa': rb_pa, 'va': CP_RB_VA, 'dwords': rb_dwords, 'wptr': wptr},
            'memptrs': {'pa': memptrs_pa, 'va': CP_MEMPTRS_VA},
            'fence': {'pa': memptrs_pa + MONITOR_FENCE_OFF, 'va': CP_MEMPTRS_VA + MONITOR_FENCE_OFF},
            'pool': {'pa': arena_base + pool_off, 'size': pool_size},
            'tz_init_done': False, 'gmu_pwr_clk_status': gx_status,
        }
        Path(args.adopt).write_text(json.dumps(record, indent=1) + '\n')
        out['adopt_record'] = str(args.adopt)
    return out


def _parse_size(tok: str) -> int:
    t = tok.strip().upper()
    if t.endswith('M'):
        return int(t[:-1]) * (1 << 20)
    if t.endswith('K'):
        return int(t[:-1]) * 1024
    return int(t, 0)


def cmd_memcpy(s: SP11Session, out: dict, args) -> dict:
    """CP_MEMCPY RAM self-test ladder (strictly <= 1 MiB per packet, AGENTS.md rule 5)."""
    sizes = [_parse_size(tok) for tok in args.sizes.split(',') if tok.strip()]
    for sz in sizes:
        build_cp_memcpy(CP_COPY_SRC_VA, CP_COPY_DST_VA, sz)   # validate ceiling before touching HW
    info = s.p.bootinfo()
    if getattr(args, 'arena', None):
        arena_base = int(str(args.arena), 0)
    else:
        cb1_pa = (s.rd32(SMMU_CB_BASE + GMU_CB * 0x1000 + SMMU_CB_TTBR0) |
                  (s.rd32(SMMU_CB_BASE + GMU_CB * 0x1000 + SMMU_CB_TTBR0_HI) << 32)) & PTE_ADDR_MASK
        arena_base = cb1_pa or info['heap_base']
    rb_pa = arena_base + ARENA_OFF['cp_rb'][0]
    rb_dwords = ARENA_OFF['cp_rb'][1] // 4
    src_pa = arena_base + ARENA_OFF['copy_src'][0]
    dst_pa = arena_base + ARENA_OFF['copy_dst'][0]
    wptr = s.rd32(CP_RB_WPTR)
    results = []
    for sz in sizes:
        pkt = build_cp_memcpy(CP_COPY_SRC_VA, CP_COPY_DST_VA, sz)
        pattern = bytes((i * 37 + (sz >> 12)) & 0xFF for i in range(sz))
        s.writemem(src_pa, pattern)
        s.writemem(dst_pa, b'\xA5' * sz)
        if not args.coherency:
            s.dc_cvac(src_pa, sz)
            s.dc_cvac(dst_pa, sz)
        t0 = s.clock()
        wptr = _ring_submit(s, rb_pa, wptr, pkt, rb_dwords)
        dt_ms = round((s.clock() - t0) * 1000.0, 2)
        if not args.coherency:
            s.dc_civac(dst_pa, sz)
        got = s.readmem(dst_pa, sz)
        exact = (got == pattern)
        err = (s.rd32(RBBM_INT_0_STATUS), s.rd32(CP_INTERRUPT_STATUS), s.rd32(CP_HW_FAULT))
        results.append({'bytes': sz, 'exact': exact, 'ms': dt_ms, 'err': [hx(e) for e in err]})
        if not exact or any(err):
            raise SP11Error(f'CP_MEMCPY {sz} B failed: exact={exact} err={[hx(e) for e in err]}')
    out['memcpy'] = results
    out['wptr'] = wptr
    return out


def cmd_quiesce(s: SP11Session, out: dict, args) -> dict:
    """Clean reverse-order quiesce. NEVER writes GBIF_HALT=1 before HFI PREPARE_SLUMBER!"""
    info = s.p.bootinfo()
    steps = []

    cx_hw = s.rd32(GPU_CC_CX_GDS_HW_CTRL)
    if cx_hw & GDSC_PWR_ON:
        if getattr(args, 'arena', None):
            arena_base = int(str(args.arena), 0)
        else:
            cb1_pa = (s.rd32(SMMU_CB_BASE + GMU_CB * 0x1000 + SMMU_CB_TTBR0) |
                      (s.rd32(SMMU_CB_BASE + GMU_CB * 0x1000 + SMMU_CB_TTBR0_HI) << 32)) & PTE_ADDR_MASK
            arena_base = cb1_pa or info['heap_base']
        hfi_pa = arena_base + ARENA_OFF['gmu_hfi'][0]
        gx_on = (s.rd32(GMU_SPTPRAC_PWR_CLK_STATUS) & 0x3) == 0
        if gx_on:
            # 1. Halt SQE cleanly before clearing OOB
            s.wr32(CP_SQE_CNTL, 0)
            steps.append('sqe_halted')
            # 2. OOB_GPU_SET_CLEAR
            s.wr32(GMU_HOST2GMU_INTR_SET, OOB_GPU_SET_CLEAR)
            steps.append('oob_cleared')
        # 3. HFI PREPARE_SLUMBER while GMU/HFI is still up (NEVER write GBIF_HALT=1 before this!)
        if (s.rd32(GMU_CM3_SYSRESET) & 1) == 0 and (s.rd32(GMU_HFI_CTRL_STATUS) & 1):
            slumber_seq = 6
            state_pa = arena_base + ARENA_OFF['state'][0]
            s.dc_civac(state_pa, 256)
            rec = s.readmem(state_pa, 64)
            if len(rec) >= 64 and struct.unpack_from('<Q', rec, 0)[0] == 0x3353363141314151:
                slumber_seq = (struct.unpack_from('<Q', rec, 7 * 8)[0] + 1) % 0xFFF
            try:
                ack = _hfi_send(s, hfi_pa, build_prepare_slumber(seq=slumber_seq))
                out['slumber_ack'] = [hx(w) for w in ack]
                steps.append('prepare_slumber')
            except PollTimeout as exc:
                out['slumber_timeout'] = str(exc)
                steps.append('prepare_slumber_timeout')
        # 4. GMU halt + TCM_RET clear + RSCC TCS idle check
        s.wr32(GMU_CM3_SYSRESET, 1)
        s.wr32(CX_MISC_TCM_RET_CNTL, 0)
        tcs_idle = [s.rd32(a) & 1 for a in RSCC_TCS_STATUS_ADDRS]
        out['rscc_tcs_idle'] = tcs_idle
        steps.append('gmu_halted')
        # 5. SMMU CB0 (SID 0, 1) & CB1 (SID 5) disable (SMR[24] untouched!)
        _smmu_disable_cb(s, GPU_CB, [GPU_SMR_0, GPU_SMR_1])
        _smmu_disable_cb(s, GMU_CB, [GMU_SMR])
        steps.append('smmu_disabled')

    # 6. Park RCGs on XO, PLL1 standby, restore GCC vote
    _rcg_set(s, GPU_CC_HUB_RCG_CMD, GPU_CC_HUB_RCG_CFG, 0)
    _rcg_set(s, GPU_CC_GMU_RCG_CMD, GPU_CC_GMU_RCG_CFG, 0)
    s.wr32(GPU_CC_PLL1_MODE, PLL_MODE_RESET_N)
    s.wr32(GPU_CC_PLL1_OPMODE, PLL_OPMODE_STANDBY)
    gcc_vote = s.rd32(GCC_PROC_VOTE_ENA)
    s.wr32(GCC_PROC_VOTE_ENA, gcc_vote & ~GCC_VOTE_GPLL0_CPH)
    steps.append('clocks_restored')

    # 7. CX GDSC collapse
    gdscr = s.rd32(GPU_CC_CX_GDSCR)
    s.wr32(GPU_CC_CX_GDSCR, gdscr | GDSC_SW_COLLAPSE)
    s.poll32(GPU_CC_CX_GDS_HW_CTRL, GDSC_PWR_ON, 0)
    steps.append('cx_collapsed')
    out['steps'] = steps
    out['cx_gdscr_after'] = hx(s.rd32(GPU_CC_CX_GDSCR))
    return out


# ---------------------------------------------------------------- CLI


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description='SP11 Adreno X1-85 live GPU bring-up tool (E1-E7)')
    p.add_argument('--port', help='q1n1 USB-C CDC-ACM tty path (default: auto-discover SP11-Q1N1-EL2)')
    p.add_argument('--write', action='store_true', help='allow hardware writes (required for up/memcpy/quiesce)')
    p.add_argument('--out', help='optional JSON report path')
    sub = p.add_subparsers(dest='cmd', required=True)
    sub.add_parser('survey', help='read-only E1/E2 hardware survey')
    up = sub.add_parser('up', help='E2-E6 full bring-up (+ optional --adopt record)')
    up.add_argument('--fw-dir', default='downloads/firmware', help='directory holding gen70500_gmu.bin and gen70500_sqe.fw')
    up.add_argument('--adopt', help='write q1n1-adreno-adopt-v1 JSON record for Snapintosh monitor adoption')
    up.add_argument('--arena', help='1 MiB-aligned 16 MiB conventional-RAM arena PA for monitor adoption (default: 4 MiB heap)')
    up.add_argument('--max-temp', type=float, default=DEFAULT_MAX_TEMP_C, help='TSENS3 GPU abort ceiling (C)')
    mc = sub.add_parser('memcpy', help='CP_MEMCPY self-test ladder (strictly <= 1 MiB)')
    mc.add_argument('--sizes', default='4K,64K,256K,512K,1M', help='comma-separated sizes (each <= 1M)')
    mc.add_argument('--coherency', action='store_true', help='skip explicit CPU cache maint (U10 coherency test)')
    mc.add_argument('--arena', help='optional arena PA (default: auto-read from CB1 TTBR0 or heap)')
    q = sub.add_parser('quiesce', help='clean reverse-order GPU quiesce (PREPARE_SLUMBER before any halt)')
    q.add_argument('--arena', help='optional arena PA (default: auto-read from CB1 TTBR0 or heap)')
    return p


def main(argv=None, proxy=None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd != 'survey' and not args.write:
        raise Refused(f'subcommand {args.cmd!r} writes hardware registers: pass --write explicitly')
    if proxy is None:
        proxy = q1n1proxy.connect(device=args.port, serial=q1n1proxy.SP11_SERIAL)
    s = SP11Session(proxy, allow_writes=args.write)
    out: dict = {'cmd': args.cmd}
    dispatch = {'survey': cmd_survey, 'up': cmd_up, 'memcpy': cmd_memcpy, 'quiesce': cmd_quiesce}
    dispatch[args.cmd](s, out, args)
    text = json.dumps(out, indent=2)
    if args.out:
        Path(args.out).write_text(text + '\n')
    else:
        print(text)
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except SP11Error as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        raise SystemExit(exc.exit_code)
