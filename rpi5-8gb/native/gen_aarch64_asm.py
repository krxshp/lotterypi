#!/usr/bin/env python3
"""Generate AArch64 SHA-256d scan kernels for Cortex-A72 (Raspberry Pi 4).

Outputs native/sha256d_aarch64.S containing:
  - sha256d_n4_chunk_aarch64  : 4-way zero-spill software-pipelined NEON scan
  - sha256d_h13_chunk_aarch64 : 13-way (8 NEON + 5 scalar, 6.5 lanes/pass)
                                dual-issue hybrid scan tuned for Cortex-A72's
                                3-wide decode, F0/F1+ALU pipes, and 48 KiB L1i:
                                - Packed ldp-reachable scalar constant tables
                                  in the fixed table, the shared-round stack
                                  slots, and the prepared job context
                                - Permanently free w28 in the hot loop for
                                  1-uop `ldp w25, w28` round-constant pair loads
                                - Reordered .Lvk / VCTX layouts unlocking all
                                  23 `ldp q` vector constant-pair loads
                                - Packed (target_top, hit_mask) `ldp` checks,
                                  M-pipe burst spreading, SHL + USRA rotations,
                                  and batch_k=32 macro-batching
"""

import re
from pathlib import Path

K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

# Placed at offset 0..512 of .Lvk_sha256d so all adjacent pairs sit within
# AArch64 `ldp qA, qB` signed immediate range (-1024..+1008).
EXTRAS = [
    ("P1_K15_640",   (K[15] + 640) & 0xffffffff),
    ("BIT31",        0x80000000),
    ("P1_K20_80",    (K[20] + 0x80000000) & 0xffffffff),
    ("C640",         640),
    ("P1_K22_640",   (K[22] + 640) & 0xffffffff),
    ("SIGMA0_640",   0x00a00055),
    ("P1_K30_S0",    (K[30] + 0x00a00055) & 0xffffffff),
    ("P2_R0_A",      0xfc08884d),
    ("P2_R0_E",      0x98c7e2a2),
    ("H0",           0x6a09e667),
    ("H1",           0xbb67ae85),
    ("H2",           0x3c6ef372),
    ("H4",           0x510e527f),
    ("H5",           0x9b05688c),
    ("P2_R1_HK",     0x90bb1e3c),
    ("P2_R2_HK",     0x50c6645b),
    ("P2_R3_HK",     0x3ac42e24),
    ("P2_K8_W8",     0x5807aa98),
    ("P2_K15_W15",   0xc19bf274),
    ("SIGMA1_256",   0x00a00000),
    ("P2_K17_S1",    (K[17] + 0x00a00000) & 0xffffffff),
    ("C256",         256),
    ("P2_K22_256",   (K[22] + 256) & 0xffffffff),
    ("SIGMA0_80",    0x11002000),
    ("P2_K23_S0",    (K[23] + 0x11002000) & 0xffffffff),
    ("BIT31_P2",     0x80000000),
    ("P2_K24_80",    (K[24] + 0x80000000) & 0xffffffff),
    ("SIGMA0_256",   0x00400022),
    ("P2_K30_S0",    (K[30] + 0x00400022) & 0xffffffff),
    ("C256_P2",      256),
    ("P2_K31_256",   (K[31] + 256) & 0xffffffff),
    ("P2_K60_H7",    0xec9fcd13),
    ("P2_R1_BC_XOR", 0xd16e48e2),
]
EIDX = {name: i for i, (name, _) in enumerate(EXTRAS)}
KOFF = len(EXTRAS)

# Byte offsets into struct sha256d_midstate_ctx (checked via _Static_assert in C).
CTX = {
    "mid": 0, "state3": 32,
    "r3_a_base": 64, "r3_e_base": 68,
    "r4_hk": 72, "r5_hk": 76, "r6_hk": 80,
    "r4_bc_xor": 84, "r4_bc_and": 88, "r4_fg_xor": 92,
    "w16": 96, "w17": 100, "w18_base": 104, "w19_base": 108,
    "w16_k16": 112, "w17_k17": 116, "w18_k18": 120, "w19_k19": 124,
    "w16_k23": 128, "w17_k24": 132,
    "w31_base": 136, "w32_base": 140, "w31_k31": 144, "w32_k32": 148,
}

# Reordered so every (base, base+K) vector pair is adjacent for `ldp q30, q24`.
VCTX_FIELDS = [
    ("r3_a_base", 64), ("r3_e_base", 68),
    ("s3_0", 32), ("s3_1", 36), ("s3_2", 40), ("s3_4", 48), ("s3_5", 52),
    ("r4_hk", 72), ("r5_hk", 76), ("r6_hk", 80), ("r4_bc_xor", 84),
    ("w16_k16", 112), ("w17_k17", 116),
    ("w18_base", 104), ("w18_k18", 120),
    ("w19_base", 108), ("w19_k19", 124),
    ("w16", 96),       ("w16_k23", 128),
    ("w17", 100),      ("w17_k24", 132),
    ("w31_base", 136), ("w31_k31", 144),
    ("w32_base", 140), ("w32_k32", 148),
    ("mid0", 0), ("mid1", 4), ("mid2", 8), ("mid3", 12),
    ("mid4", 16), ("mid5", 20), ("mid6", 24), ("mid7", 28),
]
VCTX = {name: i * 16 for i, (name, _) in enumerate(VCTX_FIELDS)}

# Packed scalar constant tables for 1-uop `ldp wA, wB` loads:
# The fixed table occupies 256 bytes immediately before .Lvk_sha256d.
# The shared rounds copy their first 24 constants to [sp, #0..95] because
# x29 uses different vector table offsets in the first and second hashes.
# The prepared job table occupies [x30, #-256..-4].
SP_WORDS = (
    [("K", r) for r in range(32, 64)]  # 0..124
    + [("E", "P2_R1_HK"), ("E", "P2_R2_HK"), ("E", "P2_R3_HK"),
       ("K", 4), ("K", 5), ("K", 6), ("K", 7), ("E", "P2_K8_W8"),
       ("K", 9), ("K", 10), ("K", 11), ("K", 12), ("K", 13), ("K", 14),
       ("E", "P2_K15_W15"), ("K", 16)]  # 128..188
    + [("K", 18), ("K", 19), ("K", 20), ("K", 21),
       ("E", "P2_K22_256"), ("E", "P2_K24_80"),
       ("K", 25), ("K", 26), ("K", 27), ("K", 28), ("K", 29),
       ("E", "P2_K31_256")]  # 192..236
    + [("E", "SIGMA0_256"), ("E", "P2_K30_S0")]  # 240..244
)
assert len(SP_WORDS) == 62
FIXED_SCALAR_BYTES = 256
SHARED_SCALAR_ROUNDS = 24

X30_WORDS = (
    # P1 init (-256..-228)
    [("C", CTX["r3_a_base"]), ("C", CTX["r3_e_base"]),
     ("C", CTX["state3"] + 0), ("C", CTX["state3"] + 4),
     ("C", CTX["state3"] + 8), ("C", CTX["r4_bc_xor"]),
     ("C", CTX["state3"] + 16), ("C", CTX["state3"] + 20)]
    # P1 mid[0..7] (-224..-196)
    + [("C", i * 4) for i in range(8)]
    # P1 r=4..17 (-192..-140)
    + [("C", CTX["r4_hk"]), ("C", CTX["r5_hk"]), ("C", CTX["r6_hk"]),
       ("K", 7), ("K", 8), ("K", 9), ("K", 10), ("K", 11), ("K", 12), ("K", 13), ("K", 14),
       ("E", "P1_K15_640"), ("C", CTX["w16_k16"]), ("C", CTX["w17_k17"])]
    # P1 sparse pairs (-136..-84)
    + [("C", CTX["w18_base"]), ("C", CTX["w18_k18"]),
       ("C", CTX["w19_base"]), ("C", CTX["w19_k19"]),
       ("C", CTX["w16"]),      ("C", CTX["w16_k23"]),
       ("C", CTX["w17"]),      ("C", CTX["w17_k24"]),
       ("E", "SIGMA0_640"),    ("E", "P1_K30_S0"),
       ("C", CTX["w31_base"]), ("C", CTX["w31_k31"]),
       ("C", CTX["w32_base"]), ("C", CTX["w32_k32"])]
    # P1 r=20..29 extras (-80..-52)
    + [("E", "P1_K20_80"), ("K", 21), ("E", "P1_K22_640"),
       ("K", 25), ("K", 26), ("K", 27), ("K", 28), ("K", 29)]
    # P2 init (-48..-20)
    + [("E", "P2_R0_A"), ("E", "P2_R0_E"),
       ("E", "H0"), ("E", "H1"),
       ("E", "H2"), ("E", "P2_R1_BC_XOR"),
       ("E", "H4"), ("E", "H5")]
    # P2 sparse pairs (-16..-4)
    + [("E", "SIGMA1_256"), ("E", "P2_K17_S1"),
       ("E", "SIGMA0_80"),  ("E", "P2_K23_S0")]
)
assert len(X30_WORDS) == 64

SP_K32 = 0
FIXED_P2_R1 = 128
FIXED_P2_R18 = 192
FIXED_P2_S0_256 = 240
TTOP_OFF = 248
HMASK_OFF = 252
S_STEP_OFF = 312

X30_P1_INIT = -256
X30_MID     = -224
X30_P1_R4   = -192
X30_W18     = -136
X30_W19     = -128
X30_W16_23  = -120
X30_W17_24  = -112
X30_P1_R30  = -104
X30_W31     = -96
X30_W32     = -88
X30_P1_R20  = -80
X30_P2_INIT = -48
X30_P2_R17  = -16
X30_P2_R23  = -8

# The prepared tables are 16-byte aligned in sha256d_midstate_ctx.
H13_CTX_TABLE_OFFSET = 160
H13_CTX_VECTOR_OFFSET = H13_CTX_TABLE_OFFSET + len(X30_WORDS) * 4
H13_CTX_PTR_SLOT = 392
SAVE_BASE = 1200
BUF_BASE = 1360

W_N = [f"v{8 + i}" for i in range(16)]

# Rounds 9 through 14 consume only constants because the message words are zero.
P2_CONSTANT_PAIRS = (9, 11, 13)


def rot(st):
    return [st[7], st[0], st[1], st[2], st[3], st[4], st[5], st[6]]


def ld_vk_e(qreg, name):
    return f"ldr {qreg}, [x29, #{EIDX[name] * 16}]"


def ld_vk_k(qreg, r):
    return f"ldr {qreg}, [x29, #{(KOFF + r) * 16}]"


def ld_vctx(qreg, name):
    return f"ldr {qreg}, [x30, #{VCTX[name]}]"


def load_fixed_scalar_constant(reg, offset):
    return f"ldr {reg}, [x29, #{offset - FIXED_SCALAR_BYTES}]"


def load_fixed_scalar_pair(first, second, offset):
    return f"ldp {first}, {second}, [x29, #{offset - FIXED_SCALAR_BYTES}]"


def is_shift(ins):
    return ins.split()[0] in ("shl", "ushr", "usra")


def smart_mix(r_ins, w_ins):
    """Alternate shift and ALU vector instructions to maximize F0/F1 overlap."""
    if not w_ins:
        return r_ins
    res = []
    i = j = 0
    nr, nw = len(r_ins), len(w_ins)
    # Give the first independent ALU instruction priority when a shift is also ready.
    last_shift = True
    while i < nr or j < nw:
        if i >= nr:
            res.append(w_ins[j]); j += 1
        elif j >= nw:
            res.append(r_ins[i]); i += 1
        else:
            rs, ws = is_shift(r_ins[i]), is_shift(w_ins[j])
            if last_shift:
                pick_r = True if (not rs and ws) else (False if (rs and not ws) else (i * nw <= j * nr))
            else:
                pick_r = True if (rs and not ws) else (False if (not rs and ws) else (i * nw <= j * nr))
            if pick_r:
                res.append(r_ins[i]); last_shift = rs; i += 1
            else:
                res.append(w_ins[j]); last_shift = ws; j += 1
    return res


def schedule_neon_rounds(instructions):
    """List-schedule the mixed compression and message instructions across two rounds."""
    writers = {}
    readers = {}
    dependencies = []
    inputs = []
    pipes = []
    for index, instruction in enumerate(instructions):
        op, operands = instruction.split(" ", 1)
        registers = re.findall(r"\b[vqsd](\d+)\b", operands)
        destination_count = 2 if op == "ldp" else 1
        writes = set(registers[:destination_count])
        reads = set(registers[destination_count:])
        if op in ("usra", "bsl", "bit", "bif"):
            reads.update(writes)

        producers = {writers[reg] for reg in reads if reg in writers}
        required = producers | {writers[reg] for reg in writes if reg in writers}
        for reg in writes:
            # Preserve readers of the old value before overwriting the register.
            required.update(readers.pop(reg, ()))
            writers[reg] = index
        for reg in reads - writes:
            readers.setdefault(reg, set()).add(index)
        dependencies.append(required)
        inputs.append(producers)

        if op in ("ldp", "ldr"):
            pipes.append("load")
        elif is_shift(instruction):
            pipes.append("shift")
        else:
            pipes.append("alu")

    # Use estimated latencies along the remaining true-dependency chains.
    latencies = {"load": 4, "shift": 2, "alu": 1}
    critical = [0] * len(instructions)
    for index in reversed(range(len(instructions))):
        depth = critical[index] + latencies[pipes[index]]
        for producer in inputs[index]:
            critical[producer] = max(critical[producer], depth)

    ready_window = 10
    order = {}
    output = []

    def priority(index):
        spacing = min((len(output) - order[producer] for producer in inputs[index]), default=5)
        score = 1 * min(spacing, 5) + 1 * critical[index] - index
        return score, -index

    while len(output) < len(instructions):
        first = next(index for index in range(len(instructions)) if index not in order)
        # Preserve proximity to the original mix while allowing motion between rounds.
        end = min(first + ready_window + 1, len(instructions))
        ready = [index for index in range(first, end)
                 if index not in order and dependencies[index] <= order.keys()]
        index = max(ready, key=priority)
        order[index] = len(output)
        output.append(instructions[index])
    return output


def interleave(n_ins, s_ins):
    """Interleave single NEON instructions with pairs of scalar instructions."""
    if not s_ins:
        return list(n_ins)
    if not n_ins:
        return list(s_ins)
    res = []
    i = j = 0
    nn, ns = len(n_ins), len(s_ins)
    # Start with a scalar pair and give it priority when both streams are even.
    while i < nn or j < ns:
        if i < nn and (j >= ns or i * ns < j * nn):
            res.append(n_ins[i])
            i += 1
        else:
            res.extend(s_ins[j:j + 2])
            j += 2
    return res


# Each rotate adds the disjoint halves (x << (32 - n)) and (x >> n).
# On Cortex-A72, USRA.4S issues once per cycle on F1. SRI.4S issues
# once every two cycles on that pipe.
def v_sig0_3(dst, t1, t2, x):
    return [
        f"shl {dst}.4s, {x}.4s, #25",
        f"shl {t1}.4s, {x}.4s, #14",
        f"ushr {t2}.4s, {x}.4s, #3",
        f"usra {dst}.4s, {x}.4s, #7",
        f"usra {t1}.4s, {x}.4s, #18",
        f"eor {dst}.16b, {dst}.16b, {t2}.16b",
        f"eor {dst}.16b, {dst}.16b, {t1}.16b",
    ]


def v_sig1_3(dst, t1, t2, x):
    return [
        f"shl {dst}.4s, {x}.4s, #15",
        f"shl {t1}.4s, {x}.4s, #13",
        f"ushr {t2}.4s, {x}.4s, #10",
        f"usra {dst}.4s, {x}.4s, #17",
        f"usra {t1}.4s, {x}.4s, #19",
        f"eor {dst}.16b, {dst}.16b, {t2}.16b",
        f"eor {dst}.16b, {dst}.16b, {t1}.16b",
    ]


def gen_wk_p1(r):
    """Compute Pass 1 W[r&15] and leave wk in v24 (clobbers v24, v29, v30)."""
    if r == 4: return [ld_vctx("q24", "r4_hk")]
    if r == 5: return [ld_vctx("q24", "r5_hk")]
    if r == 6: return [ld_vctx("q24", "r6_hk")]
    if 7 <= r <= 14: return [ld_vk_k("q24", r)]
    if r == 15: return [ld_vk_e("q24", "P1_K15_640")]
    if r == 16: return [ld_vctx("q24", "w16_k16")]
    if r == 17: return [ld_vctx("q24", "w17_k17")]
    if r == 18:
        return v_sig0_3("v29", "v30", "v24", W_N[3]) + [
            f"ldp q30, q24, [x30, #{VCTX['w18_base']}]",
            f"add {W_N[2]}.4s, v30.4s, v29.4s", "add v24.4s, v24.4s, v29.4s"]
    if r == 19:
        return [f"ldp q30, q24, [x30, #{VCTX['w19_base']}]",
                f"add v24.4s, v24.4s, {W_N[3]}.4s", f"add {W_N[3]}.4s, v30.4s, {W_N[3]}.4s"]
    if r == 20:
        return v_sig1_3("v29", "v30", "v24", W_N[2]) + [
            f"ldp q30, q24, [x29, #{EIDX['BIT31'] * 16}]",
            f"add {W_N[4]}.4s, v30.4s, v29.4s", "add v24.4s, v24.4s, v29.4s"]
    if r == 21:
        return v_sig1_3(W_N[5], "v29", "v30", W_N[3]) + [
            ld_vk_k("q24", 21), f"add v24.4s, v24.4s, {W_N[5]}.4s"]
    if r == 22:
        return v_sig1_3("v29", "v30", "v24", W_N[4]) + [
            f"ldp q30, q24, [x29, #{EIDX['C640'] * 16}]",
            f"add {W_N[6]}.4s, v30.4s, v29.4s", "add v24.4s, v24.4s, v29.4s"]
    if r == 23:
        return v_sig1_3("v29", "v30", "v24", W_N[5]) + [
            f"ldp q30, q24, [x30, #{VCTX['w16']}]",
            f"add {W_N[7]}.4s, v30.4s, v29.4s", "add v24.4s, v24.4s, v29.4s"]
    if r == 24:
        return v_sig1_3("v29", "v30", "v24", W_N[6]) + [
            f"ldp q30, q24, [x30, #{VCTX['w17']}]",
            f"add {W_N[8]}.4s, v30.4s, v29.4s", "add v24.4s, v24.4s, v29.4s"]
    if 25 <= r <= 29:
        s = r & 15
        # W[13] is first written in round 29, leaving v21 free to carry K[26] or K[28].
        if r in (25, 27):
            constants = [f"ldp q24, q21, [x29, #{(KOFF + r) * 16}]"]
        elif r in (26, 28):
            constants = []
        else:
            constants = [ld_vk_k("q24", r)]
        wk_reg = "v21" if r in (26, 28) else "v24"
        return v_sig1_3("v29", "v30", "v24", W_N[s - 2]) + constants + [
            f"add {W_N[s]}.4s, {W_N[s - 7]}.4s, v29.4s",
            f"add v24.4s, {wk_reg}.4s, {W_N[s]}.4s",
        ]
    if r == 30:
        return v_sig1_3("v29", "v30", "v24", W_N[12]) + [
            f"add v29.4s, {W_N[7]}.4s, v29.4s",
            f"ldp q30, q24, [x29, #{EIDX['SIGMA0_640'] * 16}]",
            f"add {W_N[14]}.4s, v30.4s, v29.4s", "add v24.4s, v24.4s, v29.4s"]
    if r == 31:
        return v_sig1_3("v29", "v30", "v24", W_N[13]) + [
            f"add v29.4s, {W_N[8]}.4s, v29.4s",
            f"ldp q30, q24, [x30, #{VCTX['w31_base']}]",
            f"add {W_N[15]}.4s, v30.4s, v29.4s", "add v24.4s, v24.4s, v29.4s"]
    if r == 32:
        return v_sig1_3("v29", "v30", "v24", W_N[14]) + [
            f"add v29.4s, {W_N[9]}.4s, v29.4s",
            f"ldp q30, q24, [x30, #{VCTX['w32_base']}]",
            f"add {W_N[0]}.4s, v30.4s, v29.4s", "add v24.4s, v24.4s, v29.4s"]
    s = r & 15
    ws, w1, w9, w14 = W_N[s], W_N[(s + 1) & 15], W_N[(s + 9) & 15], W_N[(s + 14) & 15]
    ins = [ld_vctx("q9", "w17")] if r == 33 else []
    ins += [
        f"add {ws}.4s, {ws}.4s, {w9}.4s",
        f"shl v29.4s, {w1}.4s, #25", f"shl v30.4s, {w1}.4s, #14", f"ushr v24.4s, {w1}.4s, #3",
        f"usra v29.4s, {w1}.4s, #7",  f"usra v30.4s, {w1}.4s, #18",
        "eor v29.16b, v29.16b, v24.16b", f"shl v24.4s, {w14}.4s, #15",
        "eor v29.16b, v29.16b, v30.16b", f"shl v30.4s, {w14}.4s, #13",
        f"add {ws}.4s, {ws}.4s, v29.4s", f"ushr v29.4s, {w14}.4s, #10",
        f"usra v24.4s, {w14}.4s, #17", f"usra v30.4s, {w14}.4s, #19",
        "eor v24.16b, v24.16b, v29.16b", ld_vk_k("q29", r),
        "eor v24.16b, v24.16b, v30.16b", f"add {ws}.4s, {ws}.4s, v24.4s",
        f"add v24.4s, v29.4s, {ws}.4s",
    ]
    return ins


def gen_wk_p2(r):
    """Prepare Pass 2 W+K in v24, with paired constants carried in v30."""
    if r == 1: return [ld_vk_e("q24", "P2_R1_HK"), f"add v24.4s, v24.4s, {W_N[1]}.4s"]
    if r == 2: return [ld_vk_e("q24", "P2_R2_HK"), f"add v24.4s, v24.4s, {W_N[2]}.4s"]
    if r == 3: return [ld_vk_e("q24", "P2_R3_HK"), f"add v24.4s, v24.4s, {W_N[3]}.4s"]
    if 4 <= r <= 7: return [ld_vk_k("q24", r), f"add v24.4s, v24.4s, {W_N[r]}.4s"]
    if r == 8: return [ld_vk_e("q24", "P2_K8_W8")]
    if r in P2_CONSTANT_PAIRS:
        return [f"ldp q24, q30, [x29, #{(KOFF + r) * 16}]"]
    if r - 1 in P2_CONSTANT_PAIRS:
        # The preceding round already loaded this constant in v30.
        return []
    if r == 15: return [ld_vk_e("q24", "P2_K15_W15")]
    if r == 16:
        return v_sig0_3("v29", "v30", "v24", W_N[1]) + [
            ld_vk_k("q24", 16), f"add {W_N[0]}.4s, {W_N[0]}.4s, v29.4s", f"add v24.4s, v24.4s, {W_N[0]}.4s"]
    if r == 17:
        return v_sig0_3("v29", "v30", "v24", W_N[2]) + [
            f"add v29.4s, {W_N[1]}.4s, v29.4s",
            f"ldp q30, q24, [x29, #{EIDX['SIGMA1_256'] * 16}]",
            f"add {W_N[1]}.4s, v29.4s, v30.4s", "add v24.4s, v29.4s, v24.4s"]
    if 18 <= r <= 21:
        s = r & 15
        return v_sig0_3("v29", "v30", "v24", W_N[s + 1]) + [f"add {W_N[s]}.4s, {W_N[s]}.4s, v29.4s"] + \
            v_sig1_3("v29", "v30", "v24", W_N[s - 2]) + [
            ld_vk_k("q24", r), f"add {W_N[s]}.4s, {W_N[s]}.4s, v29.4s", f"add v24.4s, v24.4s, {W_N[s]}.4s"]
    if r == 22:
        return v_sig0_3("v29", "v30", "v24", W_N[7]) + [f"add {W_N[6]}.4s, {W_N[6]}.4s, v29.4s"] + \
            v_sig1_3("v29", "v30", "v24", W_N[4]) + [
            f"add v29.4s, {W_N[6]}.4s, v29.4s",
            f"ldp q30, q24, [x29, #{EIDX['C256'] * 16}]",
            f"add {W_N[6]}.4s, v29.4s, v30.4s", "add v24.4s, v29.4s, v24.4s"]
    if r == 23:
        return [f"add {W_N[7]}.4s, {W_N[7]}.4s, {W_N[0]}.4s"] + \
            v_sig1_3("v29", "v30", "v24", W_N[5]) + [
            f"add v29.4s, {W_N[7]}.4s, v29.4s",
            f"ldp q30, q24, [x29, #{EIDX['SIGMA0_80'] * 16}]",
            f"add {W_N[7]}.4s, v29.4s, v30.4s", "add v24.4s, v29.4s, v24.4s"]
    if r == 24:
        return v_sig1_3("v29", "v30", "v24", W_N[6]) + [
            f"add v29.4s, {W_N[1]}.4s, v29.4s",
            f"ldp q30, q24, [x29, #{EIDX['BIT31_P2'] * 16}]",
            f"add {W_N[8]}.4s, v29.4s, v30.4s", "add v24.4s, v29.4s, v24.4s"]
    if 25 <= r <= 29:
        s = r & 15
        return v_sig1_3("v29", "v30", "v24", W_N[s - 2]) + [
            ld_vk_k("q24", r), f"add {W_N[s]}.4s, {W_N[s - 7]}.4s, v29.4s", f"add v24.4s, v24.4s, {W_N[s]}.4s"]
    if r == 30:
        return v_sig1_3("v29", "v30", "v24", W_N[12]) + [
            f"add v29.4s, {W_N[7]}.4s, v29.4s",
            f"ldp q30, q24, [x29, #{EIDX['SIGMA0_256'] * 16}]",
            f"add {W_N[14]}.4s, v29.4s, v30.4s", "add v24.4s, v29.4s, v24.4s"]
    if r == 31:
        return v_sig0_3("v29", "v30", "v24", W_N[0]) + [f"add {W_N[15]}.4s, {W_N[8]}.4s, v29.4s"] + \
            v_sig1_3("v29", "v30", "v24", W_N[13]) + [
            f"add v29.4s, {W_N[15]}.4s, v29.4s",
            f"ldp q30, q24, [x29, #{EIDX['C256_P2'] * 16}]",
            f"add {W_N[15]}.4s, v29.4s, v30.4s", "add v24.4s, v29.4s, v24.4s"]
    s = r & 15
    ws, w1, w9, w14 = W_N[s], W_N[(s + 1) & 15], W_N[(s + 9) & 15], W_N[(s + 14) & 15]
    k_ldr = ld_vk_e("q29", "P2_K60_H7") if r == 60 else ld_vk_k("q29", r)
    return [
        f"add {ws}.4s, {ws}.4s, {w9}.4s",
        f"shl v29.4s, {w1}.4s, #25", f"shl v30.4s, {w1}.4s, #14", f"ushr v24.4s, {w1}.4s, #3",
        f"usra v29.4s, {w1}.4s, #7",  f"usra v30.4s, {w1}.4s, #18",
        "eor v29.16b, v29.16b, v24.16b", f"shl v24.4s, {w14}.4s, #15",
        "eor v29.16b, v29.16b, v30.16b", f"shl v30.4s, {w14}.4s, #13",
        f"add {ws}.4s, {ws}.4s, v29.4s", f"ushr v29.4s, {w14}.4s, #10",
        f"usra v24.4s, {w14}.4s, #17", f"usra v30.4s, {w14}.4s, #19",
        "eor v24.16b, v24.16b, v29.16b", k_ldr,
        "eor v24.16b, v24.16b, v30.16b", f"add {ws}.4s, {ws}.4s, v24.4s",
        f"add v24.4s, v29.4s, {ws}.4s",
    ]


def gen_v_round(st, fast_lat=False, hk_ready=False, bcx_ldr=None, e_only=False,
                wk_reg="v24", fold_tail=False, overwrite_choose_g=False):
    a, b, c, d, e, f, g_, h = st
    pre = [f"mov {h}.16b, {wk_reg}.16b"] if hk_ready else [f"add {h}.4s, {h}.4s, {wk_reg}.4s"]
    if e_only:
        shift6 = f"shl v25.4s, {e}.4s, #26"
        shift11 = f"shl v26.4s, {e}.4s, #21"
        shift25 = f"shl v27.4s, {e}.4s, #7"
        choice = "v31"
        if overwrite_choose_g:
            # The filter has already folded g's contribution to the next h.
            # BIT overwrites g with Choose(e, f, g) once g has no further use.
            choice = g_
            choose = [shift6, shift11, f"bit {g_}.16b, {f}.16b, {e}.16b", shift25]
        else:
            choose = [
                shift6, f"mov v31.16b, {e}.16b",
                shift11, f"bsl v31.16b, {f}.16b, {g_}.16b",
                shift25,
            ]
        sigma1 = [
            f"usra v25.4s, {e}.4s, #6", f"usra v26.4s, {e}.4s, #11",
            f"usra v27.4s, {e}.4s, #25", "eor v25.16b, v25.16b, v26.16b",
            "eor v25.16b, v25.16b, v27.16b",
        ]
        if fold_tail:
            # Consume W+K before mixing in the next round's message instructions.
            pre = choose + [f"add {choice}.4s, {choice}.4s, {wk_reg}.4s"]
            return pre, sigma1 + [f"add {d}.4s, {d}.4s, {choice}.4s",
                                  f"add {d}.4s, {d}.4s, v25.4s"]
        return pre, choose + [f"add {h}.4s, {h}.4s, v31.4s"] + sigma1 + [
            f"add {h}.4s, {h}.4s, v25.4s", f"add {d}.4s, {d}.4s, {h}.4s",
        ]
    bcx_op = bcx_ldr if bcx_ldr else f"eor v31.16b, {b}.16b, {c}.16b"
    if fast_lat:
        ins = [
            f"shl v25.4s, {e}.4s, #26", f"mov v31.16b, {e}.16b",
            f"shl v26.4s, {e}.4s, #21", f"bsl v31.16b, {f}.16b, {g_}.16b",
            f"shl v27.4s, {e}.4s, #7",  f"add {h}.4s, {h}.4s, v31.4s",
            f"usra v25.4s, {e}.4s, #6",  bcx_op,
            f"usra v26.4s, {e}.4s, #11", f"add {d}.4s, {d}.4s, {h}.4s",
            f"usra v27.4s, {e}.4s, #25", f"bsl v31.16b, {a}.16b, {b}.16b",
            f"shl v28.4s, {a}.4s, #30", "eor v25.16b, v25.16b, v26.16b",
            f"add {h}.4s, {h}.4s, v31.4s", f"shl v26.4s, {a}.4s, #19",
            "eor v25.16b, v25.16b, v27.16b", f"shl v27.4s, {a}.4s, #10",
            f"add {d}.4s, {d}.4s, v25.4s", f"usra v28.4s, {a}.4s, #2",
            f"add {h}.4s, {h}.4s, v25.4s", f"usra v26.4s, {a}.4s, #13",
            f"usra v27.4s, {a}.4s, #22", "eor v28.16b, v28.16b, v26.16b",
            "eor v28.16b, v28.16b, v27.16b", f"add {h}.4s, {h}.4s, v28.4s",
        ]
    else:
        ins = [
            f"shl v25.4s, {e}.4s, #26", f"mov v31.16b, {e}.16b",
            f"shl v26.4s, {e}.4s, #21", f"bsl v31.16b, {f}.16b, {g_}.16b",
            f"shl v27.4s, {e}.4s, #7",  f"add {h}.4s, {h}.4s, v31.4s",
            f"usra v25.4s, {e}.4s, #6",  bcx_op,
            f"usra v26.4s, {e}.4s, #11", f"shl v28.4s, {a}.4s, #30",
            f"usra v27.4s, {e}.4s, #25", f"bsl v31.16b, {a}.16b, {b}.16b",
            "eor v25.16b, v25.16b, v26.16b", f"shl v26.4s, {a}.4s, #19",
            "eor v25.16b, v25.16b, v27.16b", f"shl v27.4s, {a}.4s, #10",
            f"add {h}.4s, {h}.4s, v25.4s", f"usra v28.4s, {a}.4s, #2",
            f"add {d}.4s, {d}.4s, {h}.4s", f"usra v26.4s, {a}.4s, #13",
            f"usra v27.4s, {a}.4s, #22", "eor v28.16b, v28.16b, v26.16b",
            "eor v28.16b, v28.16b, v27.16b", "add v31.4s, v31.4s, v28.4s",
            f"add {h}.4s, {h}.4s, v31.4s",
        ]
    return pre, ins


def emit_neon_range_p1(r_start, r_end_excl, st_in, fast_lat=False, prime_first=False,
                       prep_next=True, mixer=smart_mix):
    out = []
    st = list(st_in)
    if prime_first:
        out += gen_wk_p1(r_start)
    for r in range(r_start, r_end_excl):
        hk_ready = (r <= 6)
        bcx_ldr = f"ldr q31, [x30, #{VCTX['r4_bc_xor']}]" if r == 4 else None
        pre, r_ins = gen_v_round(st, fast_lat=fast_lat, hk_ready=hk_ready, bcx_ldr=bcx_ldr)
        w_next = gen_wk_p1(r + 1) if (r + 1 < r_end_excl or prep_next) and r < 63 else []
        out += pre + mixer(r_ins, w_next)
        st = rot(st)
    return out, st


def emit_neon_range_p2(r_start, r_end_excl, st_in, fast_lat=False, prime_first=False,
                       prep_next=True, mixer=smart_mix, fold_tail=False):
    out = []
    pending = []
    schedule_start = 23
    st = list(st_in)
    if prime_first:
        out += gen_wk_p2(r_start)
    if fold_tail:
        # The round-60 filter needs only e. In rounds 57-60 the four d+h
        # sums use distinct state words already available at the start.
        assert (r_start, r_end_excl) == (57, 61)
        tail_state = st
        for _ in range(4):
            d, h = tail_state[3], tail_state[7]
            out.append(f"add {d}.4s, {d}.4s, {h}.4s")
            tail_state = rot(tail_state)
    for r in range(r_start, r_end_excl):
        hk_ready = (r <= 3)
        bcx_ldr = f"ldr q31, [x29, #{EIDX['P2_R1_BC_XOR'] * 16}]" if r == 1 else None
        e_only = (r >= 57)
        wk_reg = "v30" if r - 1 in P2_CONSTANT_PAIRS else "v24"
        pre, r_ins = gen_v_round(st, fast_lat=fast_lat, hk_ready=hk_ready,
                                 bcx_ldr=bcx_ldr, e_only=e_only, wk_reg=wk_reg, fold_tail=fold_tail,
                                 overwrite_choose_g=fold_tail and r >= 59)
        w_next = gen_wk_p2(r + 1) if (r + 1 < r_end_excl or prep_next) and r < 60 else []
        instructions = pre + mixer(r_ins, w_next)
        if not fast_lat and r >= schedule_start:
            # Keep each scheduling window inside this inline block.
            pending.extend(instructions)
            end_of_pair = (r - schedule_start) % 2 == 1
            if end_of_pair or r + 1 == r_end_excl:
                out.extend(schedule_neon_rounds(pending))
                pending.clear()
        else:
            out.extend(instructions)
        st = rot(st)
    return out, st


def emit_neon_rel9():
    """9 full NEON rounds starting at W_N[0], st=v0..v7, v24=wk(r0). Leaves v24=wk(r0+9)."""
    rounds = []
    st = ["v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7"]
    for i in range(9):
        r_rel = 32 + i
        pre, r_ins = gen_v_round(st, fast_lat=False)
        s = (r_rel + 1) & 15
        ws, w1, w9, w14 = W_N[s], W_N[(s + 1) & 15], W_N[(s + 9) & 15], W_N[(s + 14) & 15]
        w_next = [
            f"add {ws}.4s, {ws}.4s, {w9}.4s",
            f"shl v29.4s, {w1}.4s, #25", f"shl v30.4s, {w1}.4s, #14", f"ushr v24.4s, {w1}.4s, #3",
            f"usra v29.4s, {w1}.4s, #7",  f"usra v30.4s, {w1}.4s, #18",
            "eor v29.16b, v29.16b, v24.16b", f"shl v24.4s, {w14}.4s, #15",
            "eor v29.16b, v29.16b, v30.16b", f"shl v30.4s, {w14}.4s, #13",
            f"add {ws}.4s, {ws}.4s, v29.4s", f"ushr v29.4s, {w14}.4s, #10",
            f"usra v24.4s, {w14}.4s, #17", f"usra v30.4s, {w14}.4s, #19",
            "eor v24.16b, v24.16b, v29.16b", ld_vk_k("q29", r_rel + 1),
            "eor v24.16b, v24.16b, v30.16b", f"add {ws}.4s, {ws}.4s, v24.4s",
            f"add v24.4s, v29.4s, {ws}.4s",
        ]
        rounds.append(pre + smart_mix(r_ins, w_next))
        st = rot(st)

    out = []
    for i in range(0, len(rounds), 2):
        instructions = [ins for one_round in rounds[i:i + 2] for ins in one_round]
        out.extend(schedule_neon_rounds(instructions))
    return out, st


def _scalar_helpers(out, bcx_st):
    W = [f"w{8 + i}" for i in range(16)]

    def s_round(st, hk_ready=False, k_reg="w25"):
        a, b, c, d, e, f, g_, h = st
        bcx = bcx_st[0]
        nbcx = "w27" if bcx == "w24" else "w24"
        if hk_ready:
            out.extend([
                f"eor w26, {f}, {g_}", f"ror {nbcx}, {e}, #6", f"and w26, {e}, w26",
                f"eor {nbcx}, {nbcx}, {e}, ror #11", f"eor w26, {g_}, w26",
                f"eor {nbcx}, {nbcx}, {e}, ror #25", f"add {h}, {k_reg}, w26", f"add {h}, {h}, {nbcx}",
            ])
        else:
            out.extend([
                f"add {h}, {h}, {k_reg}", f"and w26, {e}, {f}", f"bic w25, {g_}, {e}",
                f"ror {nbcx}, {e}, #6", "orr w26, w26, w25", f"eor {nbcx}, {nbcx}, {e}, ror #11",
                f"add {h}, {h}, w26", f"eor {nbcx}, {nbcx}, {e}, ror #25", f"add {h}, {h}, {nbcx}",
            ])
        out.extend([
            f"add {d}, {d}, {h}", f"eor {nbcx}, {a}, {b}", f"ror w25, {a}, #2",
            f"and w26, {nbcx}, {bcx}", f"eor w25, w25, {a}, ror #13", f"eor w26, {b}, w26",
            f"eor w25, w25, {a}, ror #22", "add w26, w26, w25", f"add {h}, {h}, w26",
        ])
        bcx_st[0] = nbcx

    def s_sigma0(dst, x):
        out.extend([f"ror {dst}, {x}, #7", f"eor {dst}, {dst}, {x}, ror #18", f"eor {dst}, {dst}, {x}, lsr #3"])

    def s_sigma1(dst, x):
        out.extend([f"ror {dst}, {x}, #17", f"eor {dst}, {dst}, {x}, ror #19", f"eor {dst}, {dst}, {x}, lsr #10"])

    def s_w_step_k(s, k_insn=None, k_src="w25"):
        """M-pipe spread W step with early K load/pair-load."""
        ws, w1, w9, w14 = W[s], W[(s + 1) & 15], W[(s + 9) & 15], W[(s + 14) & 15]
        out.extend([
            f"ror w25, {w1}, #7",
            f"eor w25, w25, {w1}, ror #18",
            f"ror w26, {w14}, #17",
            f"eor w26, w26, {w14}, ror #19",
            f"add {ws}, {ws}, {w9}",
            f"eor w25, w25, {w1}, lsr #3",
            f"add {ws}, {ws}, w25",
        ])
        if k_insn:
            out.append(k_insn)
        out.extend([
            f"eor w26, w26, {w14}, lsr #10",
            f"add {ws}, {ws}, w26",
            f"add w25, {k_src}, {ws}",
        ])

    return W, s_round, s_sigma0, s_sigma1, s_w_step_k


def _emit_scalar_p1_r4_to_r31(out, bcx_st, nonce_slot_off, step_slot_off):
    W, s_round, s_sigma0, s_sigma1, _ = _scalar_helpers(out, bcx_st)
    out.extend([
        f"ldr w25, [sp, #{nonce_slot_off}]", f"ldr w26, [sp, #{step_slot_off}]",
        "add w26, w25, w26", f"str w26, [sp, #{nonce_slot_off}]", f"rev {W[3]}, w25",
        f"ldp w4, w0, [x30, #{X30_P1_INIT}]", f"add w4, w4, {W[3]}", f"add w0, w0, {W[3]}",
        f"ldp w5, w6, [x30, #{X30_P1_INIT + 8}]",
        f"ldp w7, w24, [x30, #{X30_P1_INIT + 16}]",
        f"ldp w1, w2, [x30, #{X30_P1_INIT + 24}]",
    ])
    st = ["w4", "w5", "w6", "w7", "w0", "w1", "w2", "w3"]
    for r in range(4, 18, 2):
        off = X30_P1_R4 + (r - 4) * 4
        out.append(f"ldp w25, w28, [x30, #{off}]")
        s_round(st, hk_ready=(r <= 6), k_reg="w25"); st = rot(st)
        s_round(st, hk_ready=(r + 1 <= 6), k_reg="w28"); st = rot(st)
    s_sigma0("w26", W[3])
    out.extend([f"ldp {W[2]}, w25, [x30, #{X30_W18}]", f"add {W[2]}, {W[2]}, w26", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    out.extend([f"ldp w26, w25, [x30, #{X30_W19}]", f"add w25, w25, {W[3]}", f"add {W[3]}, w26, {W[3]}"])
    s_round(st); st = rot(st)
    s_sigma1("w26", W[2])
    out.extend([f"eor {W[4]}, w26, #0x80000000", f"ldp w25, w28, [x30, #{X30_P1_R20}]", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    s_sigma1(W[5], W[3]); out.append(f"add w25, w28, {W[5]}")
    s_round(st); st = rot(st)
    s_sigma1("w26", W[4])
    out.extend([f"add {W[6]}, w26, #640", f"ldp w25, w28, [x30, #{X30_P1_R20 + 8}]", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    s_sigma1("w26", W[5])
    out.extend([f"ldp {W[7]}, w25, [x30, #{X30_W16_23}]", f"add {W[7]}, {W[7]}, w26", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    s_sigma1("w26", W[6])
    out.extend([f"ldp {W[8]}, w25, [x30, #{X30_W17_24}]", f"add {W[8]}, {W[8]}, w26", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    s_sigma1("w26", W[7]); out.extend([f"add {W[9]}, {W[2]}, w26", f"add w25, w28, {W[9]}"])
    s_round(st); st = rot(st)
    for r in (26, 28):
        off = X30_P1_R20 + 16 + (r - 26) * 4
        s = r & 15
        s_sigma1("w26", W[s - 2])
        out.extend([f"add {W[s]}, {W[s - 7]}, w26", f"ldp w25, w28, [x30, #{off}]", f"add w25, w25, {W[s]}"])
        s_round(st); st = rot(st)
        s2 = (r + 1) & 15
        s_sigma1("w26", W[s2 - 2])
        out.extend([f"add {W[s2]}, {W[s2 - 7]}, w26", f"add w25, w28, {W[s2]}"])
        s_round(st); st = rot(st)
    s_sigma1("w26", W[12])
    out.extend([f"add w26, {W[7]}, w26", f"ldp {W[14]}, w25, [x30, #{X30_P1_R30}]",
                f"add {W[14]}, {W[14]}, w26", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    s_sigma1("w26", W[13])
    out.extend([f"add w26, {W[8]}, w26", f"ldp {W[15]}, w25, [x30, #{X30_W31}]",
                f"add {W[15]}, {W[15]}, w26", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    assert st == ["w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7"]
    return st


def emit_scalar_p1(nonce_slot_off, step_slot_off):
    out = []
    bcx_st = ["w24"]
    st = _emit_scalar_p1_r4_to_r31(out, bcx_st, nonce_slot_off, step_slot_off)
    W, s_round, _, s_sigma1, s_w_step_k = _scalar_helpers(out, bcx_st)
    s_sigma1("w26", W[14])
    out.extend([f"add w26, {W[9]}, w26", f"ldp {W[0]}, w25, [x30, #{X30_W32}]",
                f"add {W[0]}, {W[0]}, w26", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    out.append(f"ldr {W[1]}, [x30, #{X30_W17_24}]")
    for r in range(33, 63, 2):
        s_w_step_k(r & 15, load_fixed_scalar_pair("w25", "w28", SP_K32 + (r - 32) * 4), "w25")
        s_round(st); st = rot(st)
        s_w_step_k((r + 1) & 15, None, "w28")
        s_round(st); st = rot(st)
    s_w_step_k(63 & 15, load_fixed_scalar_constant("w25", SP_K32 + 31 * 4), "w25")
    s_round(st); st = rot(st)
    assert st == ["w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7"]
    for i in range(0, 8, 2):
        out.extend([f"ldp w25, w26, [x30, #{X30_MID + i * 4}]",
                    f"add {W[i]}, w25, {st[i]}", f"add {W[i+1]}, w26, {st[i+1]}"])
    return out


def emit_scalar_p1_split(nonce_slot_off, step_slot_off):
    pre_out, post_out = [], []
    bcx_st = ["w24"]
    st = _emit_scalar_p1_r4_to_r31(pre_out, bcx_st, nonce_slot_off, step_slot_off)
    W = [f"w{8 + i}" for i in range(16)]
    pre_out.extend([
        f"ldr {W[0]}, [x30, #{X30_W16_23}]",
        f"ldr {W[1]}, [x30, #{X30_W17_24}]",
        "mov w27, w24",
    ])
    bcx_st[0] = "w27"

    W3, s_round3, _, _, s_w_step_k3 = _scalar_helpers(post_out, bcx_st)
    for r in range(56, 64, 2):
        s_w_step_k3(r & 15, load_fixed_scalar_pair("w25", "w28", SP_K32 + (r - 32) * 4), "w25")
        s_round3(st); st = rot(st)
        s_w_step_k3((r + 1) & 15, None, "w28")
        s_round3(st); st = rot(st)
    assert st == ["w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7"]
    for i in range(0, 8, 2):
        post_out.extend([f"ldp w25, w26, [x30, #{X30_MID + i * 4}]",
                         f"add {W3[i]}, w25, {st[i]}", f"add {W3[i+1]}, w26, {st[i+1]}"])
    return pre_out, post_out


def emit_scalar_mid24_stack():
    """24 full scalar rounds r=32..55 using 12 `ldp w25, w28` and early `h += K`."""
    out = []
    bcx_st = ["w27"]
    W = [f"w{8 + i}" for i in range(16)]
    st = ["w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7"]
    for i in range(SHARED_SCALAR_ROUNDS):
        s = i & 15
        a, b, c, d, e, f, g_, h = st
        ws, w1, w9, w14 = W[s], W[(s + 1) & 15], W[(s + 9) & 15], W[(s + 14) & 15]
        bcx = bcx_st[0]
        nbcx = "w27" if bcx == "w24" else "w24"
        if (i & 1) == 0:
            out.extend([
                f"ror w25, {w1}, #7",
                f"eor w25, w25, {w1}, ror #18",
                f"ror w26, {w14}, #17",
                f"eor w26, w26, {w14}, ror #19",
                f"add {ws}, {ws}, {w9}",
                f"eor w25, w25, {w1}, lsr #3",
                f"add {ws}, {ws}, w25",
                f"ldp w25, w28, [sp, #{SP_K32 + i * 4}]",
                f"eor w26, w26, {w14}, lsr #10",
                f"add {ws}, {ws}, w26",
                f"add {h}, {h}, w25",
                f"add {h}, {h}, {ws}",
            ])
        else:
            out.extend([
                f"add {h}, {h}, w28",
                f"ror w25, {w1}, #7",
                f"eor w25, w25, {w1}, ror #18",
                f"ror w26, {w14}, #17",
                f"eor w26, w26, {w14}, ror #19",
                f"add {ws}, {ws}, {w9}",
                f"eor w25, w25, {w1}, lsr #3",
                f"add {ws}, {ws}, w25",
                f"eor w26, w26, {w14}, lsr #10",
                f"add {ws}, {ws}, w26",
                f"add {h}, {h}, {ws}",
            ])
        out.extend([
            f"and w26, {e}, {f}", f"bic w25, {g_}, {e}",
            f"ror {nbcx}, {e}, #6", "orr w26, w26, w25", f"eor {nbcx}, {nbcx}, {e}, ror #11",
            f"add {h}, {h}, w26", f"eor {nbcx}, {nbcx}, {e}, ror #25", f"add {h}, {h}, {nbcx}",
            f"add {d}, {d}, {h}", f"eor {nbcx}, {a}, {b}", f"ror w25, {a}, #2",
            f"and w26, {nbcx}, {bcx}", f"eor w25, w25, {a}, ror #13", f"eor w26, {b}, w26",
            f"eor w25, w25, {a}, ror #22", "add w26, w26, w25", f"add {h}, {h}, w26",
        ])
        bcx_st[0] = nbcx
        st = rot(st)
    assert st == ["w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7"]
    assert bcx_st[0] == "w27"
    return out


def emit_scalar_p2_split():
    pre_out, post_out = [], []
    bcx_st = ["w24"]
    W, s_round, s_sigma0, s_sigma1, _ = _scalar_helpers(pre_out, bcx_st)
    pre_out.extend([
        f"ldp w7, w3, [x30, #{X30_P2_INIT}]",
        f"add w7, w7, {W[0]}", f"add w3, w3, {W[0]}",
        f"ldp w0, w1, [x30, #{X30_P2_INIT + 8}]",
        f"ldp w2, w24, [x30, #{X30_P2_INIT + 16}]",
        f"ldp w4, w5, [x30, #{X30_P2_INIT + 24}]",
    ])
    st = ["w7", "w0", "w1", "w2", "w3", "w4", "w5", "w6"]
    for r in range(1, 15, 2):
        off = FIXED_P2_R1 + (r - 1) * 4
        pre_out.append(load_fixed_scalar_pair("w25", "w28", off))
        if r <= 7:
            pre_out.append(f"add w25, w25, {W[r]}")
        s_round(st, hk_ready=(r <= 3), k_reg="w25"); st = rot(st)
        if r + 1 <= 7:
            pre_out.append(f"add w28, w28, {W[r + 1]}")
        s_round(st, hk_ready=(r + 1 <= 3), k_reg="w28"); st = rot(st)
    pre_out.append(load_fixed_scalar_pair("w25", "w28", FIXED_P2_R1 + 14 * 4))
    s_round(st, k_reg="w25"); st = rot(st)
    s_sigma0("w26", W[1]); pre_out.extend([f"add {W[0]}, {W[0]}, w26", f"add w25, w28, {W[0]}"])
    s_round(st); st = rot(st)
    s_sigma0("w26", W[2])
    pre_out.extend([f"add w26, {W[1]}, w26", f"ldp {W[1]}, w25, [x30, #{X30_P2_R17}]",
                    f"add {W[1]}, {W[1]}, w26", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    for r in (18, 20):
        off = FIXED_P2_R18 + (r - 18) * 4
        for sub_i, rr in enumerate((r, r + 1)):
            s = rr & 15
            s_sigma0("w26", W[s + 1]); pre_out.append(f"add {W[s]}, {W[s]}, w26")
            s_sigma1("w26", W[s - 2]); pre_out.append(f"add {W[s]}, {W[s]}, w26")
            if sub_i == 0:
                pre_out.extend([load_fixed_scalar_pair("w25", "w28", off), f"add w25, w25, {W[s]}"])
            else:
                pre_out.append(f"add w25, w28, {W[s]}")
            s_round(st); st = rot(st)
    s_sigma0("w26", W[7]); pre_out.append(f"add {W[6]}, {W[6]}, w26")
    s_sigma1("w26", W[4]); pre_out.append(f"add w26, {W[6]}, w26")
    pre_out.extend([f"add {W[6]}, w26, #256", load_fixed_scalar_pair("w25", "w28", FIXED_P2_R18 + 16), "add w25, w25, w26"])
    s_round(st); st = rot(st)
    pre_out.append(f"add {W[7]}, {W[7]}, {W[0]}")
    s_sigma1("w26", W[5]); pre_out.append(f"add w26, {W[7]}, w26")
    pre_out.extend([f"ldp {W[7]}, w25, [x30, #{X30_P2_R23}]", f"add {W[7]}, {W[7]}, w26", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    s_sigma1("w26", W[6]); pre_out.append(f"add w26, {W[1]}, w26")
    pre_out.extend([f"eor {W[8]}, w26, #0x80000000", "add w25, w28, w26"])
    s_round(st); st = rot(st)
    for r in (25, 27):
        off = FIXED_P2_R18 + 24 + (r - 25) * 4
        s = r & 15
        s_sigma1("w26", W[s - 2])
        pre_out.extend([f"add {W[s]}, {W[s - 7]}, w26", load_fixed_scalar_pair("w25", "w28", off), f"add w25, w25, {W[s]}"])
        s_round(st); st = rot(st)
        s2 = (r + 1) & 15
        s_sigma1("w26", W[s2 - 2])
        pre_out.extend([f"add {W[s2]}, {W[s2 - 7]}, w26", f"add w25, w28, {W[s2]}"])
        s_round(st); st = rot(st)
    s_sigma1("w26", W[11])
    pre_out.extend([f"add {W[13]}, {W[6]}, w26", load_fixed_scalar_pair("w25", "w28", FIXED_P2_R18 + 40), f"add w25, w25, {W[13]}"])
    s_round(st); st = rot(st)
    s_sigma1("w26", W[12]); pre_out.append(f"add w26, {W[7]}, w26")
    pre_out.extend([load_fixed_scalar_pair(W[14], "w25", FIXED_P2_S0_256), f"add {W[14]}, {W[14]}, w26", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    s_sigma0("w26", W[0]); pre_out.append(f"add {W[15]}, {W[8]}, w26")
    s_sigma1("w26", W[13]); pre_out.append(f"add w26, {W[15]}, w26")
    pre_out.extend([f"add {W[15]}, w26, #256", "add w25, w28, w26"])
    s_round(st); st = rot(st)
    assert st == ["w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7"]
    assert bcx_st[0] == "w27"

    W3, s_round3, _, _, s_w_step_k3 = _scalar_helpers(post_out, bcx_st)
    s_w_step_k3(8, load_fixed_scalar_pair("w25", "w28", SP_K32 + 24 * 4), "w25")
    s_round3(st); st = rot(st)
    for r in range(57, 61):
        s = r & 15
        if r == 57:
            s_w_step_k3(s, None, "w28")
        elif r == 58:
            s_w_step_k3(s, load_fixed_scalar_pair("w25", "w28", SP_K32 + 26 * 4), "w25")
        elif r == 59:
            s_w_step_k3(s, None, "w28")
        else:
            s_w_step_k3(s, f"ldr w25, [x29, #{EIDX['P2_K60_H7'] * 16}]", "w25")
        a, b, c, d, e, f, g_, h = st
        post_out.extend([
            f"add {h}, {h}, w25", f"and w26, {e}, {f}", f"bic w25, {g_}, {e}",
            f"ror w27, {e}, #6", "orr w26, w26, w25", f"eor w27, w27, {e}, ror #11",
            f"add {h}, {h}, w26", f"eor w27, w27, {e}, ror #25", f"add {h}, {h}, w27",
            f"add {d}, {d}, {h}",
        ])
        st = rot(st)
    assert st[4] == "w7"
    post_out.extend([
        "rev w25, w7",
        f"ldp w26, w27, [sp, #{TTOP_OFF}]",
        "cmp w25, w26",
        "orr w25, w27, #2",
        "csel w27, w25, w27, ls",
        f"str w27, [sp, #{HMASK_OFF}]",
    ])
    return pre_out, post_out


NEON_CHECK_GP = [
    "fmov w25, s24",
    f"ldp w26, w27, [sp, #{TTOP_OFF}]",
    "cmp w25, w26",
    "orr w25, w27, #1",
    "csel w27, w25, w27, ls",
    f"str w27, [sp, #{HMASK_OFF}]",
]


def emit_n4_func(fn_name):
    """4-way zero-spill software-pipelined NEON scan (~19.0 KiB)."""
    body = [
        "ldp q25, q26, [sp, #160]",
        "add v26.4s, v25.4s, v26.4s", "str q26, [sp, #160]",
        f"rev32 {W_N[3]}.16b, v25.16b",
        "ldp q24, q25, [x30, #0]",
        f"add v4.4s, v24.4s, {W_N[3]}.4s", f"add v0.4s, v25.4s, {W_N[3]}.4s",
        f"ldp q5, q6, [x30, #{VCTX['s3_0']}]", ld_vctx("q7", "s3_2"),
        f"ldp q1, q2, [x30, #{VCTX['s3_4']}]",
    ]
    ins, st = emit_neon_range_p1(4, 64, ["v4", "v5", "v6", "v7", "v0", "v1", "v2", "v3"],
                                 fast_lat=True, prime_first=True, prep_next=False)
    body += ins
    for i in range(0, 8, 2):
        body += [f"ldp q24, q25, [x30, #{VCTX[f'mid{i}']}]",
                 f"add {W_N[i]}.4s, v24.4s, {st[i]}.4s", f"add {W_N[i+1]}.4s, v25.4s, {st[i+1]}.4s"]
    body += [
        f"ldp q24, q25, [x29, #{EIDX['P2_R0_A'] * 16}]",
        f"add v7.4s, v24.4s, {W_N[0]}.4s", f"add v3.4s, v25.4s, {W_N[0]}.4s",
        f"ldp q0, q1, [x29, #{EIDX['H0'] * 16}]", ld_vk_e("q2", "H2"),
        f"ldp q4, q5, [x29, #{EIDX['H4'] * 16}]",
    ]
    ins, st = emit_neon_range_p2(1, 61, ["v7", "v0", "v1", "v2", "v3", "v4", "v5", "v6"],
                                 fast_lat=True, prime_first=True, prep_next=False)
    body += ins
    assert st[4] == "v7"
    body += ["rev32 v24.16b, v7.16b", "uminv s24, v24.4s"]

    lines = [
        ".align 6",
        f".global {fn_name}",
        f".hidden {fn_name}",
        f".type {fn_name}, %function",
        f"{fn_name}:",
        "    sub sp, sp, #768",
        "    stp x19, x20, [sp, #0]",   "    stp x21, x22, [sp, #16]",
        "    stp x23, x24, [sp, #32]",  "    stp x25, x26, [sp, #48]",
        "    stp x27, x28, [sp, #64]",  "    stp x29, x30, [sp, #80]",
        "    stp d8, d9, [sp, #96]",    "    stp d10, d11, [sp, #112]",
        "    stp d12, d13, [sp, #128]", "    stp d14, d15, [sp, #144]",
        "    mov x28, x0",
        "    adr x29, .Lvk_sha256d",
        "    add x30, sp, #240",
    ]
    for idx, (_, off) in enumerate(VCTX_FIELDS):
        lines += [f"    ldr w10, [x28, #{off}]", "    dup v24.4s, w10", f"    str q24, [x30, #{idx * 16}]"]
    lines += [
        "    add w10, w1, w2", "    add w11, w10, w2", "    add w12, w11, w2",
        "    stp w1, w10, [sp, #160]", "    stp w11, w12, [sp, #168]",
        "    lsl w14, w2, #2",
        "    dup v24.4s, w14", "    str q24, [sp, #176]",
        "    str w3, [sp, #200]", "    str w4, [sp, #204]",
        "    str w3, [sp, #208]", "    str x5, [sp, #224]",
        f"    cbz w3, .Ldone_{fn_name}",
        ".align 6", f".Lloop_{fn_name}:",
    ]
    for insn in body:
        lines.append("    " + insn)
    lines += [
        "    fmov w25, s24",
        "    ldr w26, [sp, #204]",
        "    ldr w10, [sp, #200]",
        "    sub w10, w10, #1",
        "    str w10, [sp, #200]",
        "    cmp w25, w26",
        f"    b.ls .Lhit_{fn_name}",
        f"    cbnz w10, .Lloop_{fn_name}",
        f".Ldone_{fn_name}:",
        "    ldr w10, [sp, #208]", "    ldr x5, [sp, #224]", "    str w10, [x5]",
        "    mov w0, #0", f"    b .Lexit_{fn_name}",
        f".Lhit_{fn_name}:",
        "    ldr w11, [sp, #208]", "    sub w11, w11, w10",
        "    ldr x5, [sp, #224]", "    str w11, [x5]", "    mov w0, #1",
        f".Lexit_{fn_name}:",
        "    ldp d8, d9, [sp, #96]",    "    ldp d10, d11, [sp, #112]",
        "    ldp d12, d13, [sp, #128]", "    ldp d14, d15, [sp, #144]",
        "    ldp x19, x20, [sp, #0]",   "    ldp x21, x22, [sp, #16]",
        "    ldp x23, x24, [sp, #32]",  "    ldp x25, x26, [sp, #48]",
        "    ldp x27, x28, [sp, #64]",  "    ldp x29, x30, [sp, #80]",
        "    add sp, sp, #768", "    ret",
        f".size {fn_name}, .-{fn_name}",
    ]
    return lines


def emit_h13_func(fn_name, batch_k=32):
    """13-way (8 NEON + 5 scalar, batch_k=32 macro-batch) hybrid scan (~45.7 KiB)."""
    frame = ((BUF_BASE + batch_k * 32 + 63) // 64) * 64
    mixer = smart_mix

    n_blk_ins, st_after = emit_neon_rel9()
    s_mid24 = emit_scalar_mid24_stack()
    blk_ins = interleave(n_blk_ins, s_mid24)

    sp2_pre, sp2_post = emit_scalar_p2_split()
    s2_p1_pre, s2_p1_post = emit_scalar_p1_split(296, S_STEP_OFF)

    n_seg1 = [
        "ldp q25, q26, [sp, #256]",
        "add v26.4s, v25.4s, v26.4s", "str q26, [sp, #256]",
        f"rev32 {W_N[3]}.16b, v25.16b",
        "ldp q24, q25, [x30, #0]",
        f"add v4.4s, v24.4s, {W_N[3]}.4s", f"add v0.4s, v25.4s, {W_N[3]}.4s",
        f"ldp q5, q6, [x30, #{VCTX['s3_0']}]", ld_vctx("q7", "s3_2"),
        f"ldp q1, q2, [x30, #{VCTX['s3_4']}]",
    ]
    ins, st = emit_neon_range_p1(4, 48, ["v4", "v5", "v6", "v7", "v0", "v1", "v2", "v3"],
                                 prime_first=True, prep_next=True, mixer=mixer)
    n_seg1 += ins
    assert st == ["v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7"]
    seg1_ins = interleave(n_seg1, emit_scalar_p1(288, S_STEP_OFF) + sp2_pre)

    n_seg2, st = emit_neon_range_p1(57, 64, st_after, prime_first=False, prep_next=False, mixer=mixer)
    assert st == ["v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7"]
    for i in range(0, 8, 2):
        n_seg2 += [f"ldp q24, q25, [x30, #{VCTX[f'mid{i}']}]",
                   f"add {W_N[i]}.4s, v24.4s, {st[i]}.4s", f"add {W_N[i+1]}.4s, v25.4s, {st[i+1]}.4s"]
    n_seg2 += [
        f"ldp q24, q25, [x29, #{EIDX['P2_R0_A'] * 16}]",
        f"add v7.4s, v24.4s, {W_N[0]}.4s", f"add v3.4s, v25.4s, {W_N[0]}.4s",
        f"ldp q0, q1, [x29, #{EIDX['H0'] * 16}]", ld_vk_e("q2", "H2"),
        f"ldp q4, q5, [x29, #{EIDX['H4'] * 16}]",
    ]
    ins, st = emit_neon_range_p2(1, 32, ["v7", "v0", "v1", "v2", "v3", "v4", "v5", "v6"],
                                 prime_first=True, prep_next=True, mixer=mixer)
    n_seg2 += ins
    assert st == ["v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7"]
    seg2_ins = interleave(n_seg2, sp2_post + emit_scalar_p1(292, S_STEP_OFF) + sp2_pre)

    n_seg3, st_mid = emit_neon_range_p2(41, 43, st_after, prime_first=False, prep_next=True, mixer=mixer)
    seg3_ins = interleave(n_seg3, sp2_post)

    n_pre3, st48 = emit_neon_range_p2(43, 48, st_mid, prime_first=False, prep_next=True, mixer=mixer)
    assert st48 == ["v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7"]
    pre3_p0 = interleave(n_pre3, s2_p1_pre)
    pre3_p1 = interleave(n_pre3, sp2_pre)

    n_post3, st61 = emit_neon_range_p2(57, 61, st_after, prep_next=False,
                                       mixer=mixer, fold_tail=True)
    assert st61[4] == "v7"
    n_post3 += ["rev32 v24.16b, v7.16b", "uminv s24, v24.4s"]
    post3_p0 = interleave(n_post3, s2_p1_post) + NEON_CHECK_GP
    post3_p1 = interleave(n_post3, sp2_post) + NEON_CHECK_GP

    lines = [
        ".align 6",
        f".global {fn_name}",
        f".hidden {fn_name}",
        f".type {fn_name}, %function",
        f"{fn_name}:",
        f"    sub sp, sp, #{frame}",
        f"    add x10, sp, #{SAVE_BASE}",
        "    stp x19, x20, [x10, #0]",   "    stp x21, x22, [x10, #16]",
        "    stp x23, x24, [x10, #32]",  "    stp x25, x26, [x10, #48]",
        "    stp x27, x28, [x10, #64]",  "    stp x29, x30, [x10, #80]",
        "    stp d8, d9, [x10, #96]",    "    stp d10, d11, [x10, #112]",
        "    stp d12, d13, [x10, #128]", "    stp d14, d15, [x10, #144]",
        "    mov x28, x0",
        "    adr x29, .Lvk_sha256d",
        # Keep the job table pointer across shared-block calls, which use x30 as LR.
        f"    add x30, x0, #{H13_CTX_VECTOR_OFFSET}",
        f"    str x30, [sp, #{H13_CTX_PTR_SLOT}]",
    ]
    lines.append("    adr x9, .Lhybrid_scalar_constants")
    for off in range(0, SHARED_SCALAR_ROUNDS * 4, 32):
        lines.extend([f"    ldp q24, q25, [x9, #{off}]",
                      f"    stp q24, q25, [sp, #{off}]"])
    lines += [
        "    add w10, w1, w2", "    add w11, w10, w2", "    add w12, w11, w2",
        "    str w1, [sp, #256]", "    str w10, [sp, #260]", "    str w11, [sp, #264]", "    str w12, [sp, #268]",
        "    add w13, w12, w2", "    add w14, w13, w2", "    add w15, w14, w2", "    add w16, w15, w2",
        "    str w13, [sp, #352]", "    str w14, [sp, #356]", "    str w15, [sp, #360]", "    str w16, [sp, #364]",
        "    add w17, w16, w2", "    add w18, w17, w2", "    add w19, w18, w2", "    add w20, w19, w2", "    add w21, w20, w2",
        "    str w17, [sp, #288]", "    str w18, [sp, #292]", "    str w19, [sp, #296]",
        "    str w20, [sp, #384]", "    str w21, [sp, #388]",
        "    mov w14, #13", "    mul w14, w2, w14", f"    str w14, [sp, #{S_STEP_OFF}]",
        "    dup v24.4s, w14", "    str q24, [sp, #272]",
        "    str w3, [sp, #316]", f"    str w4, [sp, #{TTOP_OFF}]", "    str w3, [sp, #324]",
        "    str x5, [sp, #328]", f"    str wzr, [sp, #{HMASK_OFF}]",
        f"    cbz w3, .Ldone_{fn_name}",

        ".align 6", f".Lmacro_{fn_name}:",
        "    ldr w10, [sp, #316]", f"    mov w11, #{batch_k}",
        "    cmp w10, w11", "    csel w10, w10, w11, lo",
        "    str w10, [sp, #336]", "    str wzr, [sp, #340]", "    str wzr, [sp, #344]",

        ".align 6", f".Lpass_{fn_name}:",
    ]
    for ins in seg1_ins:
        lines.append("    " + ins)
    lines += ["    add x29, x29, #256", f"    bl .Lblk_{fn_name}", "    sub x29, x29, #256", f"    ldr x30, [sp, #{H13_CTX_PTR_SLOT}]"]
    for ins in seg2_ins:
        lines.append("    " + ins)
    lines += [f"    bl .Lblk_{fn_name}", f"    ldr x30, [sp, #{H13_CTX_PTR_SLOT}]"]
    for ins in seg3_ins:
        lines.append("    " + ins)
    lines += ["    ldr w25, [sp, #344]", f"    cbnz w25, .Lpre1_{fn_name}"]
    for ins in pre3_p0:
        lines.append("    " + ins)
    lines += [
        f"    b .Lcall3_{fn_name}",
        ".align 6", f".Lpre1_{fn_name}:",
        "    ldr w25, [sp, #340]", f"    add x26, sp, #{BUF_BASE}", "    add x26, x26, x25, lsl #5",
        "    ldp w8,  w9,  [x26, #0]",  "    ldp w10, w11, [x26, #8]",
        "    ldp w12, w13, [x26, #16]", "    ldp w14, w15, [x26, #24]",
    ]
    for ins in pre3_p1:
        lines.append("    " + ins)
    lines += [
        f".Lcall3_{fn_name}:",
        "    add x29, x29, #256", f"    bl .Lblk_{fn_name}", "    sub x29, x29, #256", f"    ldr x30, [sp, #{H13_CTX_PTR_SLOT}]",
        "    ldr w25, [sp, #344]", f"    cbnz w25, .Lpost1_{fn_name}",
    ]
    for ins in post3_p0:
        lines.append("    " + ins)
    lines += [
        "    ldr w25, [sp, #340]", f"    add x27, sp, #{BUF_BASE}", "    add x27, x27, x25, lsl #5",
        "    stp w8,  w9,  [x27, #0]",  "    stp w10, w11, [x27, #8]",
        "    stp w12, w13, [x27, #16]", "    stp w14, w15, [x27, #24]",
        "    add w25, w25, #1", "    str w25, [sp, #340]",
        "    ldr w26, [sp, #336]", "    cmp w25, w26", f"    blo .Lpass_{fn_name}",
        "    ldr q24, [sp, #256]", "    ldr q25, [sp, #352]", "    str q25, [sp, #256]", "    str q24, [sp, #352]",
        "    ldr w10, [sp, #288]", "    ldr w11, [sp, #292]", "    ldr w12, [sp, #384]", "    ldr w13, [sp, #388]",
        "    str w12, [sp, #288]", "    str w13, [sp, #292]", "    str w10, [sp, #384]", "    str w11, [sp, #388]",
        "    str wzr, [sp, #340]", "    mov w10, #1", "    str w10, [sp, #344]",
        f"    b .Lpass_{fn_name}",

        ".align 6", f".Lpost1_{fn_name}:",
    ]
    for ins in post3_p1:
        lines.append("    " + ins)
    lines += [
        "    ldr w25, [sp, #340]", "    add w25, w25, #1", "    str w25, [sp, #340]",
        "    ldr w26, [sp, #336]", "    cmp w25, w26", f"    blo .Lpass_{fn_name}",
        "    ldr q24, [sp, #256]", "    ldr q25, [sp, #352]", "    str q25, [sp, #256]", "    str q24, [sp, #352]",
        "    ldr w10, [sp, #288]", "    ldr w11, [sp, #292]", "    ldr w12, [sp, #384]", "    ldr w13, [sp, #388]",
        "    str w12, [sp, #288]", "    str w13, [sp, #292]", "    str w10, [sp, #384]", "    str w11, [sp, #388]",
        "    ldr w10, [sp, #316]", "    ldr w11, [sp, #336]", "    sub w10, w10, w11", "    str w10, [sp, #316]",
        f"    ldr w27, [sp, #{HMASK_OFF}]", f"    cbnz w27, .Lhit_{fn_name}", f"    cbnz w10, .Lmacro_{fn_name}",

        f".Ldone_{fn_name}:",
        "    ldr w10, [sp, #324]", "    ldr x5, [sp, #328]", "    str w10, [x5]", "    mov w0, #0", f"    b .Lexit_{fn_name}",
        f".Lhit_{fn_name}:",
        "    ldr w11, [sp, #324]", "    sub w11, w11, w10", "    ldr x5, [sp, #328]", "    str w11, [x5]", "    mov w0, w27",
        f".Lexit_{fn_name}:",
        f"    add x10, sp, #{SAVE_BASE}",
        "    ldp d8, d9, [x10, #96]",    "    ldp d10, d11, [x10, #112]",
        "    ldp d12, d13, [x10, #128]", "    ldp d14, d15, [x10, #144]",
        "    ldp x19, x20, [x10, #0]",   "    ldp x21, x22, [x10, #16]",
        "    ldp x23, x24, [x10, #32]",  "    ldp x25, x26, [x10, #48]",
        "    ldp x27, x28, [x10, #64]",  "    ldp x29, x30, [x10, #80]",
        f"    add sp, sp, #{frame}", "    ret",

        # Start the shared rounds 48 bytes into a Cortex-A72 instruction-cache line.
        ".align 6", ".space 48", f".Lblk_{fn_name}:",
    ]
    for ins in blk_ins:
        lines.append("    " + ins)
    lines += [
        "    ret",
        f".size {fn_name}, .-{fn_name}",
    ]
    return lines



def write_hybrid_context_initializer():
    """Emit the scalar and broadcast NEON tables in their assembly load order."""
    lines = [
        "/* Generated by native/gen_aarch64_asm.py. */",
        f"    _Static_assert(offsetof(struct sha256d_midstate_ctx, pi4_tables) == {H13_CTX_TABLE_OFFSET},",
        '                   "Pi 4 table offset");',
        f"    _Static_assert(sizeof(ctx->pi4_tables) == {(len(X30_WORDS) + len(VCTX_FIELDS) * 4) * 4},",
        '                   "Pi 4 table size");',
        "    uint32_t *words = ctx->pi4_tables;",
        "",
    ]
    constants = dict(EXTRAS)
    for index, (kind, value) in enumerate(X30_WORDS):
        if kind == "C":
            lines.append(f"    memcpy(words + {index}, (const uint8_t *)ctx + {value}, sizeof(*words));")
        else:
            word = K[value] if kind == "K" else constants[value]
            lines.append(f"    words[{index}] = UINT32_C(0x{word:08x});")
    lines.append("")
    for index, (_, offset) in enumerate(VCTX_FIELDS):
        slot = len(X30_WORDS) + index * 4
        lines.extend([
            f"    memcpy(words + {slot}, (const uint8_t *)ctx + {offset}, sizeof(*words));",
            "    for (unsigned lane = 1; lane < 4; ++lane)",
            f"        words[{slot} + lane] = words[{slot}];",
        ])
    destination = Path(__file__).with_name("sha256d_pi4_tables.inc")
    destination.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def main():
    out = [
        "/* Generated by native/gen_aarch64_asm.py — do not edit by hand. */",
        ".text",
        "",
    ]
    out += emit_n4_func("sha256d_n4_chunk_aarch64")
    out.append("")
    out += emit_h13_func("sha256d_h13_chunk_aarch64", batch_k=32)
    out += ["", ".align 4", ".Lhybrid_scalar_constants:"]
    constants = dict(EXTRAS)
    for kind, val in SP_WORDS:
        word = K[val] if kind == "K" else constants[val]
        out.append(f"    .word 0x{word:08x}")
    # Pad the fixed scalar table to 256 bytes.
    out.append("    .word 0, 0")
    out += [
        "",
        ".align 4",
        ".Lvk_sha256d:",
    ]
    for _, v in EXTRAS:
        out.append(f"    .word 0x{v:08x}, 0x{v:08x}, 0x{v:08x}, 0x{v:08x}")
    for v in K:
        out.append(f"    .word 0x{v:08x}, 0x{v:08x}, 0x{v:08x}, 0x{v:08x}")
    out += [
        "",
        '.section .note.GNU-stack,"",%progbits',
        "",
    ]
    dst = Path(__file__).resolve().parent / "sha256d_aarch64.S"
    dst.write_text("\n".join(out), encoding="utf-8", newline="\n")
    write_hybrid_context_initializer()
    print(f"Wrote {dst} ({len(out)} lines)")


if __name__ == "__main__":
    main()
