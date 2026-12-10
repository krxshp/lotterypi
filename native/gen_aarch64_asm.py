#!/usr/bin/env python3
"""Generate AArch64 SHA-256d scan kernels for Cortex-A72 (Raspberry Pi 4).

Outputs native/sha256d_aarch64.S containing:
  - sha256d_n4_chunk_aarch64  : 4-way zero-spill software-pipelined NEON scan
  - sha256d_h13_chunk_aarch64 : 13-way (8 NEON + 5 scalar, 6.5 lanes/pass)
                                dual-issue hybrid scan tuned for Cortex-A72's
                                48 KiB 3-way L1i cache
"""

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
    ("P2_K24_80",    (K[24] + 0x80000000) & 0xffffffff),
    ("SIGMA0_256",   0x00400022),
    ("P2_K30_S0",    (K[30] + 0x00400022) & 0xffffffff),
    ("P2_K31_256",   (K[31] + 256) & 0xffffffff),
    ("P2_K60_H7",    0xec9fcd13),
    ("P2_R1_BC_XOR", 0xd16e48e2),
    ("P2_R1_BC_AND", 0x2a01a605),
    ("P2_R1_FG_XOR", 0xca0b3af3),
]
EIDX = {name: 64 + i for i, (name, _) in enumerate(EXTRAS)}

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

VCTX_FIELDS = [
    ("r3_a_base", 64), ("r3_e_base", 68),
    ("s3_0", 32), ("s3_1", 36), ("s3_2", 40), ("s3_4", 48), ("s3_5", 52),
    ("r4_hk", 72), ("r5_hk", 76), ("r6_hk", 80), ("r4_bc_xor", 84),
    ("w16", 96), ("w17", 100), ("w18_base", 104), ("w19_base", 108),
    ("w16_k16", 112), ("w17_k17", 116), ("w18_k18", 120), ("w19_k19", 124),
    ("w16_k23", 128), ("w17_k24", 132),
    ("w31_base", 136), ("w32_base", 140), ("w31_k31", 144), ("w32_k32", 148),
    ("mid0", 0), ("mid1", 4), ("mid2", 8), ("mid3", 12),
    ("mid4", 16), ("mid5", 20), ("mid6", 24), ("mid7", 28),
]
VCTX = {name: i * 16 for i, (name, _) in enumerate(VCTX_FIELDS)}

W_N = [f"v{8 + i}" for i in range(16)]


def rot(st):
    return [st[7], st[0], st[1], st[2], st[3], st[4], st[5], st[6]]


def ld_vk(qreg, idx):
    return f"ldr {qreg}, [x29, #{idx * 16}]"


def ld_vctx(qreg, name):
    return f"ldr {qreg}, [x30, #{VCTX[name]}]"


def is_shift(ins):
    return ins.split()[0] in ("shl", "ushr", "usra")


def smart_mix(r_ins, w_ins):
    """Alternate shift and ALU vector instructions to maximize F0/F1 overlap."""
    if not w_ins:
        return r_ins
    res = []
    i = j = 0
    nr, nw = len(r_ins), len(w_ins)
    last_shift = False
    while i < nr or j < nw:
        if i >= nr:
            res.append(w_ins[j])
            j += 1
        elif j >= nw:
            res.append(r_ins[i])
            i += 1
        else:
            rs, ws = is_shift(r_ins[i]), is_shift(w_ins[j])
            if last_shift:
                pick_r = True if (not rs and ws) else (False if (rs and not ws) else (i * nw <= j * nr))
            else:
                pick_r = True if (rs and not ws) else (False if (not rs and ws) else (i * nw <= j * nr))
            if pick_r:
                res.append(r_ins[i])
                last_shift = rs
                i += 1
            else:
                res.append(w_ins[j])
                last_shift = ws
                j += 1
    return res


def interleave(n_ins, s_ins):
    """Interleave short NEON and scalar groups in proportion to stream length."""
    if not s_ins:
        return list(n_ins)
    if not n_ins:
        return list(s_ins)
    res = []
    i = j = 0
    nn, ns = len(n_ins), len(s_ins)
    while i < nn or j < ns:
        if i < nn and (j >= ns or i * ns <= j * nn):
            res.extend(n_ins[i:i + 2])
            i += 2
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
    if 7 <= r <= 14: return [ld_vk("q24", r)]
    if r == 15: return [ld_vk("q24", EIDX["P1_K15_640"])]
    if r == 16: return [ld_vctx("q24", "w16_k16")]
    if r == 17: return [ld_vctx("q24", "w17_k17")]
    if r == 18:
        ins = v_sig0_3("v29", "v30", "v24", W_N[3])
        ins += [ld_vctx("q30", "w18_base"), ld_vctx("q24", "w18_k18"),
                f"add {W_N[2]}.4s, v30.4s, v29.4s", "add v24.4s, v24.4s, v29.4s"]
        return ins
    if r == 19:
        return [ld_vctx("q24", "w19_k19"), ld_vctx("q30", "w19_base"),
                f"add v24.4s, v24.4s, {W_N[3]}.4s", f"add {W_N[3]}.4s, v30.4s, {W_N[3]}.4s"]
    if r == 20:
        ins = v_sig1_3("v29", "v30", "v24", W_N[2])
        ins += [ld_vk("q30", EIDX["BIT31"]), ld_vk("q24", EIDX["P1_K20_80"]),
                f"add {W_N[4]}.4s, v30.4s, v29.4s", "add v24.4s, v24.4s, v29.4s"]
        return ins
    if r == 21:
        ins = v_sig1_3(W_N[5], "v29", "v30", W_N[3])
        ins += [ld_vk("q24", 21), f"add v24.4s, v24.4s, {W_N[5]}.4s"]
        return ins
    if r == 22:
        ins = v_sig1_3("v29", "v30", "v24", W_N[4])
        ins += [ld_vk("q30", EIDX["C640"]), ld_vk("q24", EIDX["P1_K22_640"]),
                f"add {W_N[6]}.4s, v30.4s, v29.4s", "add v24.4s, v24.4s, v29.4s"]
        return ins
    if r == 23:
        ins = v_sig1_3("v29", "v30", "v24", W_N[5])
        ins += [ld_vctx("q30", "w16"), ld_vctx("q24", "w16_k23"),
                f"add {W_N[7]}.4s, v30.4s, v29.4s", "add v24.4s, v24.4s, v29.4s"]
        return ins
    if r == 24:
        ins = v_sig1_3("v29", "v30", "v24", W_N[6])
        ins += [ld_vctx("q30", "w17"), ld_vctx("q24", "w17_k24"),
                f"add {W_N[8]}.4s, v30.4s, v29.4s", "add v24.4s, v24.4s, v29.4s"]
        return ins
    if 25 <= r <= 29:
        s = r & 15
        ins = v_sig1_3("v29", "v30", "v24", W_N[s - 2])
        ins += [ld_vk("q24", r), f"add {W_N[s]}.4s, {W_N[s - 7]}.4s, v29.4s", f"add v24.4s, v24.4s, {W_N[s]}.4s"]
        return ins
    if r == 30:
        ins = v_sig1_3("v29", "v30", "v24", W_N[12])
        ins += [f"add v29.4s, {W_N[7]}.4s, v29.4s", ld_vk("q30", EIDX["SIGMA0_640"]), ld_vk("q24", EIDX["P1_K30_S0"]),
                f"add {W_N[14]}.4s, v30.4s, v29.4s", "add v24.4s, v24.4s, v29.4s"]
        return ins
    if r == 31:
        ins = v_sig1_3("v29", "v30", "v24", W_N[13])
        ins += [f"add v29.4s, {W_N[8]}.4s, v29.4s", ld_vctx("q30", "w31_base"), ld_vctx("q24", "w31_k31"),
                f"add {W_N[15]}.4s, v30.4s, v29.4s", "add v24.4s, v24.4s, v29.4s"]
        return ins
    if r == 32:
        ins = v_sig1_3("v29", "v30", "v24", W_N[14])
        ins += [f"add v29.4s, {W_N[9]}.4s, v29.4s", ld_vctx("q30", "w32_base"), ld_vctx("q24", "w32_k32"),
                f"add {W_N[0]}.4s, v30.4s, v29.4s", "add v24.4s, v24.4s, v29.4s"]
        return ins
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
        "eor v24.16b, v24.16b, v29.16b", ld_vk("q29", r),
        "eor v24.16b, v24.16b, v30.16b", f"add {ws}.4s, {ws}.4s, v24.4s",
        f"add v24.4s, v29.4s, {ws}.4s",
    ]
    return ins


def gen_wk_p2(r):
    """Compute Pass 2 W[r&15] and leave wk in v24 (clobbers v24, v29, v30)."""
    if r == 1: return [ld_vk("q24", EIDX["P2_R1_HK"]), f"add v24.4s, v24.4s, {W_N[1]}.4s"]
    if r == 2: return [ld_vk("q24", EIDX["P2_R2_HK"]), f"add v24.4s, v24.4s, {W_N[2]}.4s"]
    if r == 3: return [ld_vk("q24", EIDX["P2_R3_HK"]), f"add v24.4s, v24.4s, {W_N[3]}.4s"]
    if 4 <= r <= 7: return [ld_vk("q24", r), f"add v24.4s, v24.4s, {W_N[r]}.4s"]
    if r == 8: return [ld_vk("q24", EIDX["P2_K8_W8"])]
    if 9 <= r <= 14: return [ld_vk("q24", r)]
    if r == 15: return [ld_vk("q24", EIDX["P2_K15_W15"])]
    if r == 16:
        ins = v_sig0_3("v29", "v30", "v24", W_N[1])
        ins += [ld_vk("q24", 16), f"add {W_N[0]}.4s, {W_N[0]}.4s, v29.4s", f"add v24.4s, v24.4s, {W_N[0]}.4s"]
        return ins
    if r == 17:
        ins = v_sig0_3("v29", "v30", "v24", W_N[2])
        ins += [f"add v29.4s, {W_N[1]}.4s, v29.4s", ld_vk("q30", EIDX["SIGMA1_256"]), ld_vk("q24", EIDX["P2_K17_S1"]),
                f"add {W_N[1]}.4s, v29.4s, v30.4s", "add v24.4s, v29.4s, v24.4s"]
        return ins
    if 18 <= r <= 21:
        s = r & 15
        ins = v_sig0_3("v29", "v30", "v24", W_N[s + 1])
        ins += [f"add {W_N[s]}.4s, {W_N[s]}.4s, v29.4s"]
        ins += v_sig1_3("v29", "v30", "v24", W_N[s - 2])
        ins += [ld_vk("q24", r), f"add {W_N[s]}.4s, {W_N[s]}.4s, v29.4s", f"add v24.4s, v24.4s, {W_N[s]}.4s"]
        return ins
    if r == 22:
        ins = v_sig0_3("v29", "v30", "v24", W_N[7])
        ins += [f"add {W_N[6]}.4s, {W_N[6]}.4s, v29.4s"]
        ins += v_sig1_3("v29", "v30", "v24", W_N[4])
        ins += [f"add v29.4s, {W_N[6]}.4s, v29.4s", ld_vk("q30", EIDX["C256"]), ld_vk("q24", EIDX["P2_K22_256"]),
                f"add {W_N[6]}.4s, v29.4s, v30.4s", "add v24.4s, v29.4s, v24.4s"]
        return ins
    if r == 23:
        ins = [f"add {W_N[7]}.4s, {W_N[7]}.4s, {W_N[0]}.4s"]
        ins += v_sig1_3("v29", "v30", "v24", W_N[5])
        ins += [f"add v29.4s, {W_N[7]}.4s, v29.4s", ld_vk("q30", EIDX["SIGMA0_80"]), ld_vk("q24", EIDX["P2_K23_S0"]),
                f"add {W_N[7]}.4s, v29.4s, v30.4s", "add v24.4s, v29.4s, v24.4s"]
        return ins
    if r == 24:
        ins = v_sig1_3("v29", "v30", "v24", W_N[6])
        ins += [f"add v29.4s, {W_N[1]}.4s, v29.4s", ld_vk("q30", EIDX["BIT31"]), ld_vk("q24", EIDX["P2_K24_80"]),
                f"add {W_N[8]}.4s, v29.4s, v30.4s", "add v24.4s, v29.4s, v24.4s"]
        return ins
    if 25 <= r <= 29:
        s = r & 15
        ins = v_sig1_3("v29", "v30", "v24", W_N[s - 2])
        ins += [ld_vk("q24", r), f"add {W_N[s]}.4s, {W_N[s - 7]}.4s, v29.4s", f"add v24.4s, v24.4s, {W_N[s]}.4s"]
        return ins
    if r == 30:
        ins = v_sig1_3("v29", "v30", "v24", W_N[12])
        ins += [f"add v29.4s, {W_N[7]}.4s, v29.4s", ld_vk("q30", EIDX["SIGMA0_256"]), ld_vk("q24", EIDX["P2_K30_S0"]),
                f"add {W_N[14]}.4s, v29.4s, v30.4s", "add v24.4s, v29.4s, v24.4s"]
        return ins
    if r == 31:
        ins = v_sig0_3("v29", "v30", "v24", W_N[0])
        ins += [f"add {W_N[15]}.4s, {W_N[8]}.4s, v29.4s"]
        ins += v_sig1_3("v29", "v30", "v24", W_N[13])
        ins += [f"add v29.4s, {W_N[15]}.4s, v29.4s", ld_vk("q30", EIDX["C256"]), ld_vk("q24", EIDX["P2_K31_256"]),
                f"add {W_N[15]}.4s, v29.4s, v30.4s", "add v24.4s, v29.4s, v24.4s"]
        return ins
    s = r & 15
    ws, w1, w9, w14 = W_N[s], W_N[(s + 1) & 15], W_N[(s + 9) & 15], W_N[(s + 14) & 15]
    kidx = EIDX["P2_K60_H7"] if r == 60 else r
    return [
        f"add {ws}.4s, {ws}.4s, {w9}.4s",
        f"shl v29.4s, {w1}.4s, #25", f"shl v30.4s, {w1}.4s, #14", f"ushr v24.4s, {w1}.4s, #3",
        f"usra v29.4s, {w1}.4s, #7",  f"usra v30.4s, {w1}.4s, #18",
        "eor v29.16b, v29.16b, v24.16b", f"shl v24.4s, {w14}.4s, #15",
        "eor v29.16b, v29.16b, v30.16b", f"shl v30.4s, {w14}.4s, #13",
        f"add {ws}.4s, {ws}.4s, v29.4s", f"ushr v29.4s, {w14}.4s, #10",
        f"usra v24.4s, {w14}.4s, #17", f"usra v30.4s, {w14}.4s, #19",
        "eor v24.16b, v24.16b, v29.16b", ld_vk("q29", kidx),
        "eor v24.16b, v24.16b, v30.16b", f"add {ws}.4s, {ws}.4s, v24.4s",
        f"add v24.4s, v29.4s, {ws}.4s",
    ]


def gen_v_round(st, fast_lat=False, hk_ready=False, bcx_ldr=None, e_only=False):
    a, b, c, d, e, f, g_, h = st
    pre = [f"mov {h}.16b, v24.16b"] if hk_ready else [f"add {h}.4s, {h}.4s, v24.4s"]
    if e_only:
        ins = [
            f"shl v25.4s, {e}.4s, #26", f"mov v31.16b, {e}.16b",
            f"shl v26.4s, {e}.4s, #21", f"bsl v31.16b, {f}.16b, {g_}.16b",
            f"shl v27.4s, {e}.4s, #7",  f"add {h}.4s, {h}.4s, v31.4s",
            f"usra v25.4s, {e}.4s, #6",  f"usra v26.4s, {e}.4s, #11",
            f"usra v27.4s, {e}.4s, #25", "eor v25.16b, v25.16b, v26.16b",
            "eor v25.16b, v25.16b, v27.16b", f"add {h}.4s, {h}.4s, v25.4s",
            f"add {d}.4s, {d}.4s, {h}.4s",
        ]
        return pre, ins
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


def emit_neon_range_p1(r_start, r_end_excl, st_in, fast_lat=False, prime_first=False, prep_next=True):
    out = []
    st = list(st_in)
    if prime_first:
        out += gen_wk_p1(r_start)
    for r in range(r_start, r_end_excl):
        hk_ready = (r <= 6)
        bcx_ldr = f"ldr q31, [x30, #{VCTX['r4_bc_xor']}]" if r == 4 else None
        pre, r_ins = gen_v_round(st, fast_lat=fast_lat, hk_ready=hk_ready, bcx_ldr=bcx_ldr)
        w_next = gen_wk_p1(r + 1) if (r + 1 < r_end_excl or prep_next) and r < 63 else []
        out += pre + smart_mix(r_ins, w_next)
        st = rot(st)
    return out, st


def emit_neon_range_p2(r_start, r_end_excl, st_in, fast_lat=False, prime_first=False, prep_next=True):
    out = []
    st = list(st_in)
    if prime_first:
        out += gen_wk_p2(r_start)
    for r in range(r_start, r_end_excl):
        hk_ready = (r <= 3)
        bcx_ldr = f"ldr q31, [x29, #{EIDX['P2_R1_BC_XOR'] * 16}]" if r == 1 else None
        e_only = (r >= 57)
        pre, r_ins = gen_v_round(st, fast_lat=fast_lat, hk_ready=hk_ready, bcx_ldr=bcx_ldr, e_only=e_only)
        w_next = gen_wk_p2(r + 1) if (r + 1 < r_end_excl or prep_next) and r < 60 else []
        out += pre + smart_mix(r_ins, w_next)
        st = rot(st)
    return out, st


def emit_neon_rel9():
    """9 full NEON rounds starting at W_N[0], st=v0..v7, v24=wk(r0). Leaves v24=wk(r0+9)."""
    out = []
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
            "eor v24.16b, v24.16b, v29.16b", ld_vk("q29", r_rel + 1),
            "eor v24.16b, v24.16b, v30.16b", f"add {ws}.4s, {ws}.4s, v24.4s",
            f"add v24.4s, v29.4s, {ws}.4s",
        ]
        out += pre + smart_mix(r_ins, w_next)
        st = rot(st)
    return out, st


def _scalar_helpers(out, bcx_st):
    W = [f"w{8 + i}" for i in range(16)]
    def ld_k(wreg, idx):
        out.append(f"ldr {wreg}, [x29, #{idx * 16}]")
    def s_round(st, hk_ready=False):
        a, b, c, d, e, f, g_, h = st
        bcx = bcx_st[0]
        nbcx = "w27" if bcx == "w24" else "w24"
        if hk_ready:
            out.extend([
                f"eor w26, {f}, {g_}", f"ror {nbcx}, {e}, #6", f"and w26, {e}, w26",
                f"eor {nbcx}, {nbcx}, {e}, ror #11", f"eor w26, {g_}, w26",
                f"eor {nbcx}, {nbcx}, {e}, ror #25", f"add {h}, w25, w26", f"add {h}, {h}, {nbcx}",
            ])
        else:
            out.extend([
                f"add {h}, {h}, w25", f"and w26, {e}, {f}", f"bic w25, {g_}, {e}",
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
    def s_w_step(s):
        ws, w1, w9, w14 = W[s], W[(s + 1) & 15], W[(s + 9) & 15], W[(s + 14) & 15]
        out.extend([
            f"ror w25, {w1}, #7", f"ror w26, {w14}, #17", f"add {ws}, {ws}, {w9}",
            f"eor w25, w25, {w1}, ror #18", f"eor w26, w26, {w14}, ror #19",
            f"eor w25, w25, {w1}, lsr #3",  f"eor w26, w26, {w14}, lsr #10",
            f"add {ws}, {ws}, w25", f"add {ws}, {ws}, w26",
        ])
    return W, ld_k, s_round, s_sigma0, s_sigma1, s_w_step


def emit_scalar_p1(nonce_slot_off, step_slot_off):
    out = []
    bcx_st = ["w24"]
    W, ld_k, s_round, s_sigma0, s_sigma1, s_w_step = _scalar_helpers(out, bcx_st)
    out.extend([
        f"ldr w25, [sp, #{nonce_slot_off}]", f"ldr w26, [sp, #{step_slot_off}]",
        "add w26, w25, w26", f"str w26, [sp, #{nonce_slot_off}]", f"rev {W[3]}, w25",
        f"ldp w4, w0, [x28, #{CTX['r3_a_base']}]", f"add w4, w4, {W[3]}", f"add w0, w0, {W[3]}",
        f"ldp w5, w6, [x28, #{CTX['state3']}]", f"ldr w7, [x28, #{CTX['state3'] + 8}]",
        f"ldp w1, w2, [x28, #{CTX['state3'] + 16}]", "mov w3, #0",
        f"ldr w24, [x28, #{CTX['r4_bc_xor']}]",
    ])
    st = ["w4", "w5", "w6", "w7", "w0", "w1", "w2", "w3"]
    for nm in ("r4_hk", "r5_hk", "r6_hk"):
        out.append(f"ldr w25, [x28, #{CTX[nm]}]"); s_round(st, hk_ready=True); st = rot(st)
    for r in range(7, 15):
        ld_k("w25", r); s_round(st); st = rot(st)
    ld_k("w25", EIDX["P1_K15_640"]); s_round(st); st = rot(st)
    out.append(f"ldr w25, [x28, #{CTX['w16_k16']}]"); s_round(st); st = rot(st)
    out.append(f"ldr w25, [x28, #{CTX['w17_k17']}]"); s_round(st); st = rot(st)
    s_sigma0("w26", W[3])
    out.extend([f"ldr {W[2]}, [x28, #{CTX['w18_base']}]", f"add {W[2]}, {W[2]}, w26",
                f"ldr w25, [x28, #{CTX['w18_k18']}]", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    out.extend([f"ldr w25, [x28, #{CTX['w19_k19']}]", f"add w25, w25, {W[3]}",
                f"ldr w26, [x28, #{CTX['w19_base']}]", f"add {W[3]}, w26, {W[3]}"])
    s_round(st); st = rot(st)
    s_sigma1("w26", W[2])
    ld_k("w25", EIDX["BIT31"]); out.append(f"add {W[4]}, w26, w25")
    ld_k("w25", EIDX["P1_K20_80"]); out.append("add w25, w25, w26")
    s_round(st); st = rot(st)
    s_sigma1(W[5], W[3]); ld_k("w25", 21); out.append(f"add w25, w25, {W[5]}")
    s_round(st); st = rot(st)
    s_sigma1("w26", W[4]); out.append(f"add {W[6]}, w26, #640")
    ld_k("w25", EIDX["P1_K22_640"]); out.append("add w25, w25, w26")
    s_round(st); st = rot(st)
    s_sigma1("w26", W[5])
    out.extend([f"ldr {W[7]}, [x28, #{CTX['w16']}]", f"add {W[7]}, {W[7]}, w26",
                f"ldr w25, [x28, #{CTX['w16_k23']}]", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    s_sigma1("w26", W[6])
    out.extend([f"ldr {W[8]}, [x28, #{CTX['w17']}]", f"add {W[8]}, {W[8]}, w26",
                f"ldr w25, [x28, #{CTX['w17_k24']}]", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    for r in range(25, 30):
        s = r & 15
        s_sigma1("w26", W[s - 2]); out.append(f"add {W[s]}, {W[s - 7]}, w26")
        ld_k("w25", r); out.append(f"add w25, w25, {W[s]}")
        s_round(st); st = rot(st)
    s_sigma1("w26", W[12]); out.append(f"add w26, {W[7]}, w26")
    ld_k("w25", EIDX["SIGMA0_640"]); out.append(f"add {W[14]}, w26, w25")
    ld_k("w25", EIDX["P1_K30_S0"]); out.append("add w25, w25, w26")
    s_round(st); st = rot(st)
    s_sigma1("w26", W[13]); out.append(f"add w26, {W[8]}, w26")
    out.extend([f"ldr {W[15]}, [x28, #{CTX['w31_base']}]", f"add {W[15]}, {W[15]}, w26",
                f"ldr w25, [x28, #{CTX['w31_k31']}]", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    s_sigma1("w26", W[14]); out.append(f"add w26, {W[9]}, w26")
    out.extend([f"ldr {W[0]}, [x28, #{CTX['w32_base']}]", f"add {W[0]}, {W[0]}, w26",
                f"ldr w25, [x28, #{CTX['w32_k32']}]", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    out.append(f"ldr {W[1]}, [x28, #{CTX['w17']}]")
    for r in range(33, 64):
        s = r & 15
        s_w_step(s); ld_k("w25", r); out.append(f"add w25, w25, {W[s]}")
        s_round(st); st = rot(st)
    assert st == ["w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7"]
    for i in range(8):
        out.extend([f"ldr w25, [x28, #{i * 4}]", f"add {W[i]}, w25, {st[i]}"])
    return out


def emit_scalar_p1_split(nonce_slot_off, step_slot_off):
    pre_out, post_out = [], []
    bcx_st = ["w24"]
    W, ld_k, s_round, s_sigma0, s_sigma1, s_w_step = _scalar_helpers(pre_out, bcx_st)
    pre_out.extend([
        f"ldr w25, [sp, #{nonce_slot_off}]", f"ldr w26, [sp, #{step_slot_off}]",
        "add w26, w25, w26", f"str w26, [sp, #{nonce_slot_off}]", f"rev {W[3]}, w25",
        f"ldp w4, w0, [x28, #{CTX['r3_a_base']}]", f"add w4, w4, {W[3]}", f"add w0, w0, {W[3]}",
        f"ldp w5, w6, [x28, #{CTX['state3']}]", f"ldr w7, [x28, #{CTX['state3'] + 8}]",
        f"ldp w1, w2, [x28, #{CTX['state3'] + 16}]", "mov w3, #0",
        f"ldr w24, [x28, #{CTX['r4_bc_xor']}]",
    ])
    st = ["w4", "w5", "w6", "w7", "w0", "w1", "w2", "w3"]
    for nm in ("r4_hk", "r5_hk", "r6_hk"):
        pre_out.append(f"ldr w25, [x28, #{CTX[nm]}]"); s_round(st, hk_ready=True); st = rot(st)
    for r in range(7, 15):
        ld_k("w25", r); s_round(st); st = rot(st)
    ld_k("w25", EIDX["P1_K15_640"]); s_round(st); st = rot(st)
    pre_out.append(f"ldr w25, [x28, #{CTX['w16_k16']}]"); s_round(st); st = rot(st)
    pre_out.append(f"ldr w25, [x28, #{CTX['w17_k17']}]"); s_round(st); st = rot(st)
    s_sigma0("w26", W[3])
    pre_out.extend([f"ldr {W[2]}, [x28, #{CTX['w18_base']}]", f"add {W[2]}, {W[2]}, w26",
                    f"ldr w25, [x28, #{CTX['w18_k18']}]", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    pre_out.extend([f"ldr w25, [x28, #{CTX['w19_k19']}]", f"add w25, w25, {W[3]}",
                    f"ldr w26, [x28, #{CTX['w19_base']}]", f"add {W[3]}, w26, {W[3]}"])
    s_round(st); st = rot(st)
    s_sigma1("w26", W[2])
    ld_k("w25", EIDX["BIT31"]); pre_out.append(f"add {W[4]}, w26, w25")
    ld_k("w25", EIDX["P1_K20_80"]); pre_out.append("add w25, w25, w26")
    s_round(st); st = rot(st)
    s_sigma1(W[5], W[3]); ld_k("w25", 21); pre_out.append(f"add w25, w25, {W[5]}")
    s_round(st); st = rot(st)
    s_sigma1("w26", W[4]); pre_out.append(f"add {W[6]}, w26, #640")
    ld_k("w25", EIDX["P1_K22_640"]); pre_out.append("add w25, w25, w26")
    s_round(st); st = rot(st)
    s_sigma1("w26", W[5])
    pre_out.extend([f"ldr {W[7]}, [x28, #{CTX['w16']}]", f"add {W[7]}, {W[7]}, w26",
                    f"ldr w25, [x28, #{CTX['w16_k23']}]", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    s_sigma1("w26", W[6])
    pre_out.extend([f"ldr {W[8]}, [x28, #{CTX['w17']}]", f"add {W[8]}, {W[8]}, w26",
                    f"ldr w25, [x28, #{CTX['w17_k24']}]", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    for r in range(25, 30):
        s = r & 15
        s_sigma1("w26", W[s - 2]); pre_out.append(f"add {W[s]}, {W[s - 7]}, w26")
        ld_k("w25", r); pre_out.append(f"add w25, w25, {W[s]}")
        s_round(st); st = rot(st)
    s_sigma1("w26", W[12]); pre_out.append(f"add w26, {W[7]}, w26")
    ld_k("w25", EIDX["SIGMA0_640"]); pre_out.append(f"add {W[14]}, w26, w25")
    ld_k("w25", EIDX["P1_K30_S0"]); pre_out.append("add w25, w25, w26")
    s_round(st); st = rot(st)
    s_sigma1("w26", W[13]); pre_out.append(f"add w26, {W[8]}, w26")
    pre_out.extend([f"ldr {W[15]}, [x28, #{CTX['w31_base']}]", f"add {W[15]}, {W[15]}, w26",
                    f"ldr w25, [x28, #{CTX['w31_k31']}]", "add w25, w25, w26"])
    s_round(st); st = rot(st)
    pre_out.append(f"ldr {W[0]}, [x28, #{CTX['w16']}]")
    pre_out.append(f"ldr {W[1]}, [x28, #{CTX['w17']}]")
    pre_out.append("mov w27, w24")
    assert st == ["w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7"]
    bcx_st[0] = "w27"

    W3, ld_k3, s_round3, _, _, s_w_step3 = _scalar_helpers(post_out, bcx_st)
    for r in range(56, 64):
        s = r & 15
        s_w_step3(s); ld_k3("w25", r); post_out.append(f"add w25, w25, {W3[s]}")
        s_round3(st); st = rot(st)
    assert st == ["w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7"]
    for i in range(8):
        post_out.extend([f"ldr w25, [x28, #{i * 4}]", f"add {W3[i]}, w25, {st[i]}"])
    return pre_out, post_out


def emit_scalar_mid24_stack():
    out = []
    bcx_st = ["w27"]
    W, _, s_round, _, _, s_w_step = _scalar_helpers(out, bcx_st)
    st = ["w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7"]
    for r in range(32, 56):
        s = r & 15
        s_w_step(s); out.append(f"ldr w25, [sp, #{1056 + (r - 32) * 4}]"); out.append(f"add w25, w25, {W[s]}")
        s_round(st); st = rot(st)
    assert st == ["w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7"]
    assert bcx_st[0] == "w27"
    return out


def emit_scalar_p2_split():
    pre_out, post_out = [], []
    bcx_st = ["w24"]
    W, ld_k, s_round, s_sigma0, s_sigma1, s_w_step = _scalar_helpers(pre_out, bcx_st)
    ld_k("w7", EIDX["P2_R0_A"]); pre_out.append(f"add w7, w7, {W[0]}")
    ld_k("w3", EIDX["P2_R0_E"]); pre_out.append(f"add w3, w3, {W[0]}")
    ld_k("w0", EIDX["H0"]); ld_k("w1", EIDX["H1"]); ld_k("w2", EIDX["H2"])
    ld_k("w4", EIDX["H4"]); ld_k("w5", EIDX["H5"]); pre_out.append("mov w6, #0")
    ld_k("w24", EIDX["P2_R1_BC_XOR"]); bcx_st[0] = "w24"
    st = ["w7", "w0", "w1", "w2", "w3", "w4", "w5", "w6"]
    for r, nm in ((1, "P2_R1_HK"), (2, "P2_R2_HK"), (3, "P2_R3_HK")):
        ld_k("w25", EIDX[nm]); pre_out.append(f"add w25, w25, {W[r]}"); s_round(st, hk_ready=True); st = rot(st)
    for r in range(4, 8):
        ld_k("w25", r); pre_out.append(f"add w25, w25, {W[r]}"); s_round(st); st = rot(st)
    ld_k("w25", EIDX["P2_K8_W8"]); s_round(st); st = rot(st)
    for r in range(9, 15):
        ld_k("w25", r); s_round(st); st = rot(st)
    ld_k("w25", EIDX["P2_K15_W15"]); s_round(st); st = rot(st)
    s_sigma0("w26", W[1]); pre_out.append(f"add {W[0]}, {W[0]}, w26")
    ld_k("w25", 16); pre_out.append(f"add w25, w25, {W[0]}"); s_round(st); st = rot(st)
    s_sigma0("w26", W[2]); pre_out.append(f"add w26, {W[1]}, w26")
    ld_k("w25", EIDX["SIGMA1_256"]); pre_out.append(f"add {W[1]}, w26, w25")
    ld_k("w25", EIDX["P2_K17_S1"]); pre_out.append("add w25, w25, w26"); s_round(st); st = rot(st)
    for r in range(18, 22):
        s = r & 15
        s_sigma0("w26", W[s + 1]); pre_out.append(f"add {W[s]}, {W[s]}, w26")
        s_sigma1("w26", W[s - 2]); pre_out.append(f"add {W[s]}, {W[s]}, w26")
        ld_k("w25", r); pre_out.append(f"add w25, w25, {W[s]}"); s_round(st); st = rot(st)
    s_sigma0("w26", W[7]); pre_out.append(f"add {W[6]}, {W[6]}, w26")
    s_sigma1("w26", W[4]); pre_out.append(f"add w26, {W[6]}, w26")
    pre_out.append(f"add {W[6]}, w26, #256"); ld_k("w25", EIDX["P2_K22_256"]); pre_out.append("add w25, w25, w26")
    s_round(st); st = rot(st)
    pre_out.append(f"add {W[7]}, {W[7]}, {W[0]}")
    s_sigma1("w26", W[5]); pre_out.append(f"add w26, {W[7]}, w26")
    ld_k("w25", EIDX["SIGMA0_80"]); pre_out.append(f"add {W[7]}, w26, w25")
    ld_k("w25", EIDX["P2_K23_S0"]); pre_out.append("add w25, w25, w26"); s_round(st); st = rot(st)
    s_sigma1("w26", W[6]); pre_out.append(f"add w26, {W[1]}, w26")
    ld_k("w25", EIDX["BIT31"]); pre_out.append(f"add {W[8]}, w26, w25")
    ld_k("w25", EIDX["P2_K24_80"]); pre_out.append("add w25, w25, w26"); s_round(st); st = rot(st)
    for r in range(25, 30):
        s = r & 15
        s_sigma1("w26", W[s - 2]); pre_out.append(f"add {W[s]}, {W[s - 7]}, w26")
        ld_k("w25", r); pre_out.append(f"add w25, w25, {W[s]}"); s_round(st); st = rot(st)
    s_sigma1("w26", W[12]); pre_out.append(f"add w26, {W[7]}, w26")
    ld_k("w25", EIDX["SIGMA0_256"]); pre_out.append(f"add {W[14]}, w26, w25")
    ld_k("w25", EIDX["P2_K30_S0"]); pre_out.append("add w25, w25, w26"); s_round(st); st = rot(st)
    s_sigma0("w26", W[0]); pre_out.append(f"add {W[15]}, {W[8]}, w26")
    s_sigma1("w26", W[13]); pre_out.append(f"add w26, {W[15]}, w26")
    pre_out.append(f"add {W[15]}, w26, #256"); ld_k("w25", EIDX["P2_K31_256"]); pre_out.append("add w25, w25, w26")
    s_round(st); st = rot(st)
    assert st == ["w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7"]
    assert bcx_st[0] == "w27"

    W3, ld_k3, s_round3, _, _, s_w_step3 = _scalar_helpers(post_out, bcx_st)
    s_w_step3(8); ld_k3("w25", 56); post_out.append(f"add w25, w25, {W3[8]}")
    s_round3(st); st = rot(st)
    for r in range(57, 61):
        s = r & 15
        s_w_step3(s); ld_k3("w25", EIDX["P2_K60_H7"] if r == 60 else r)
        post_out.append(f"add w25, w25, {W3[s]}")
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
        "rev w25, w7", "ldr w26, [sp, #204]", "ldr w27, [sp, #216]",
        "cmp w25, w26", "orr w25, w27, #2", "csel w27, w25, w27, ls",
        "str w27, [sp, #216]",
    ])
    return pre_out, post_out


NEON_CHECK_GP = [
    "fmov w25, s24",
    "ldr w26, [sp, #204]",
    "ldr w27, [sp, #216]",
    "cmp w25, w26",
    "orr w25, w27, #1",
    "csel w27, w25, w27, ls",
    "str w27, [sp, #216]",
]


def emit_n4_func(fn_name):
    """4-way zero-spill software-pipelined NEON scan (~19.1 KiB)."""
    body = [
        "ldr q25, [sp, #160]", "ldr q26, [sp, #176]",
        "add v26.4s, v25.4s, v26.4s", "str q26, [sp, #160]",
        f"rev32 {W_N[3]}.16b, v25.16b",
        ld_vctx("q24", "r3_a_base"), ld_vctx("q25", "r3_e_base"),
        f"add v4.4s, v24.4s, {W_N[3]}.4s", f"add v0.4s, v25.4s, {W_N[3]}.4s",
        ld_vctx("q5", "s3_0"), ld_vctx("q6", "s3_1"), ld_vctx("q7", "s3_2"),
        ld_vctx("q1", "s3_4"), ld_vctx("q2", "s3_5"), "movi v3.4s, #0",
    ]
    ins, st = emit_neon_range_p1(4, 64, ["v4", "v5", "v6", "v7", "v0", "v1", "v2", "v3"],
                                 fast_lat=True, prime_first=True, prep_next=False)
    body += ins
    for i in range(8):
        body += [ld_vctx("q24", f"mid{i}"), f"add {W_N[i]}.4s, v24.4s, {st[i]}.4s"]
    body += [
        ld_vk("q24", EIDX["P2_R0_A"]), ld_vk("q25", EIDX["P2_R0_E"]),
        f"add v7.4s, v24.4s, {W_N[0]}.4s", f"add v3.4s, v25.4s, {W_N[0]}.4s",
        ld_vk("q0", EIDX["H0"]), ld_vk("q1", EIDX["H1"]), ld_vk("q2", EIDX["H2"]),
        ld_vk("q4", EIDX["H4"]), ld_vk("q5", EIDX["H5"]), "movi v6.4s, #0",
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


def emit_h13_func(fn_name, batch_k=8):
    """13-way (8 NEON + 5 scalar, batch_k=8 macro-batch) hybrid scan (~44.6 KiB)."""
    n_blk_ins, st_after = emit_neon_rel9()
    s_mid24 = emit_scalar_mid24_stack()
    blk_ins = interleave(n_blk_ins, s_mid24)

    sp2_pre, sp2_post = emit_scalar_p2_split()
    s2_p1_pre, s2_p1_post = emit_scalar_p1_split(200, 208)

    n_seg1 = [
        "ldr q25, [sp, #160]", "ldr q26, [sp, #176]",
        "add v26.4s, v25.4s, v26.4s", "str q26, [sp, #160]",
        f"rev32 {W_N[3]}.16b, v25.16b",
        ld_vctx("q24", "r3_a_base"), ld_vctx("q25", "r3_e_base"),
        f"add v4.4s, v24.4s, {W_N[3]}.4s", f"add v0.4s, v25.4s, {W_N[3]}.4s",
        ld_vctx("q5", "s3_0"), ld_vctx("q6", "s3_1"), ld_vctx("q7", "s3_2"),
        ld_vctx("q1", "s3_4"), ld_vctx("q2", "s3_5"), "movi v3.4s, #0",
    ]
    ins, st = emit_neon_range_p1(4, 48, ["v4", "v5", "v6", "v7", "v0", "v1", "v2", "v3"],
                                 prime_first=True, prep_next=True)
    n_seg1 += ins
    assert st == ["v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7"]
    seg1_ins = interleave(n_seg1, emit_scalar_p1(192, 208) + sp2_pre)

    n_seg2, st = emit_neon_range_p1(57, 64, st_after, prime_first=False, prep_next=False)
    assert st == ["v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7"]
    for i in range(8):
        n_seg2 += [ld_vctx("q24", f"mid{i}"), f"add {W_N[i]}.4s, v24.4s, {st[i]}.4s"]
    n_seg2 += [
        ld_vk("q24", EIDX["P2_R0_A"]), ld_vk("q25", EIDX["P2_R0_E"]),
        f"add v7.4s, v24.4s, {W_N[0]}.4s", f"add v3.4s, v25.4s, {W_N[0]}.4s",
        ld_vk("q0", EIDX["H0"]), ld_vk("q1", EIDX["H1"]), ld_vk("q2", EIDX["H2"]),
        ld_vk("q4", EIDX["H4"]), ld_vk("q5", EIDX["H5"]), "movi v6.4s, #0",
    ]
    ins, st = emit_neon_range_p2(1, 32, ["v7", "v0", "v1", "v2", "v3", "v4", "v5", "v6"],
                                 prime_first=True, prep_next=True)
    n_seg2 += ins
    assert st == ["v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7"]
    seg2_ins = interleave(n_seg2, sp2_post + emit_scalar_p1(196, 208) + sp2_pre)

    n_seg3, st_mid = emit_neon_range_p2(41, 43, st_after, prime_first=False, prep_next=True)
    seg3_ins = interleave(n_seg3, sp2_post)

    n_pre3, st48 = emit_neon_range_p2(43, 48, st_mid, prime_first=False, prep_next=True)
    assert st48 == ["v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7"]
    pre3_p0 = interleave(n_pre3, s2_p1_pre)
    pre3_p1 = interleave(n_pre3, sp2_pre)

    n_post3, st61 = emit_neon_range_p2(57, 61, st_after, prime_first=False, prep_next=False)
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
        "    sub sp, sp, #1152",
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
    for i in range(24):
        lines += [f"    ldr w10, [x29, #{(32 + i) * 16}]", f"    str w10, [sp, #{1056 + i * 4}]"]

    lines += [
        "    add w10, w1, w2", "    add w11, w10, w2", "    add w12, w11, w2",
        "    stp w1, w10, [sp, #160]", "    stp w11, w12, [sp, #168]",
        "    add w13, w12, w2", "    add w14, w13, w2", "    add w15, w14, w2", "    add w16, w15, w2",
        "    str w13, [sp, #768]", "    str w14, [sp, #772]", "    str w15, [sp, #776]", "    str w16, [sp, #780]",
        "    add w17, w16, w2", "    add w18, w17, w2", "    add w19, w18, w2", "    add w20, w19, w2", "    add w21, w20, w2",
        "    str w17, [sp, #192]", "    str w18, [sp, #196]", "    str w19, [sp, #200]",
        "    str w20, [sp, #784]", "    str w21, [sp, #788]",
        "    mov w14, #13", "    mul w14, w2, w14", "    str w14, [sp, #208]",
        "    dup v24.4s, w14", "    str q24, [sp, #176]",
        "    str w3, [sp, #212]", "    str w4, [sp, #204]", "    str w3, [sp, #220]",
        "    str x5, [sp, #224]", "    str wzr, [sp, #216]",
        f"    cbz w3, .Ldone_{fn_name}",

        ".align 6", f".Lmacro_{fn_name}:",
        "    ldr w10, [sp, #212]", f"    mov w11, #{batch_k}",
        "    cmp w10, w11", "    csel w10, w10, w11, lo",
        "    str w10, [sp, #232]", "    str wzr, [sp, #236]", "    str wzr, [sp, #792]",

        ".align 6", f".Lpass_{fn_name}:",
    ]
    for ins in seg1_ins:
        lines.append("    " + ins)
    lines += ["    add x29, x29, #256", f"    bl .Lblk_{fn_name}", "    sub x29, x29, #256", "    add x30, sp, #240"]
    for ins in seg2_ins:
        lines.append("    " + ins)
    lines += [f"    bl .Lblk_{fn_name}", "    add x30, sp, #240"]
    for ins in seg3_ins:
        lines.append("    " + ins)
    lines += ["    ldr w25, [sp, #792]", f"    cbnz w25, .Lpre1_{fn_name}"]
    for ins in pre3_p0:
        lines.append("    " + ins)
    lines += [
        f"    b .Lcall3_{fn_name}",
        ".align 6", f".Lpre1_{fn_name}:",
        "    ldr w25, [sp, #236]", "    add x26, sp, #800", "    add x26, x26, x25, lsl #5",
        "    ldp w8,  w9,  [x26, #0]",  "    ldp w10, w11, [x26, #8]",
        "    ldp w12, w13, [x26, #16]", "    ldp w14, w15, [x26, #24]",
    ]
    for ins in pre3_p1:
        lines.append("    " + ins)
    lines += [
        f".Lcall3_{fn_name}:",
        "    add x29, x29, #256", f"    bl .Lblk_{fn_name}", "    sub x29, x29, #256", "    add x30, sp, #240",
        "    ldr w25, [sp, #792]", f"    cbnz w25, .Lpost1_{fn_name}",
    ]
    for ins in post3_p0:
        lines.append("    " + ins)
    lines += [
        "    ldr w25, [sp, #236]", "    add x26, sp, #800", "    add x26, x26, x25, lsl #5",
        "    stp w8,  w9,  [x26, #0]",  "    stp w10, w11, [x26, #8]",
        "    stp w12, w13, [x26, #16]", "    stp w14, w15, [x26, #24]",
        "    add w25, w25, #1", "    str w25, [sp, #236]",
        "    ldr w26, [sp, #232]", "    cmp w25, w26", f"    blo .Lpass_{fn_name}",
        "    ldr q24, [sp, #160]", "    ldr q25, [sp, #768]", "    str q25, [sp, #160]", "    str q24, [sp, #768]",
        "    ldp w10, w11, [sp, #192]", "    ldr w12, [sp, #784]", "    ldr w13, [sp, #788]",
        "    stp w12, w13, [sp, #192]", "    str w10, [sp, #784]", "    str w11, [sp, #788]",
        "    str wzr, [sp, #236]", "    mov w10, #1", "    str w10, [sp, #792]",
        f"    b .Lpass_{fn_name}",

        ".align 6", f".Lpost1_{fn_name}:",
    ]
    for ins in post3_p1:
        lines.append("    " + ins)
    lines += [
        "    ldr w25, [sp, #236]", "    add w25, w25, #1", "    str w25, [sp, #236]",
        "    ldr w26, [sp, #232]", "    cmp w25, w26", f"    blo .Lpass_{fn_name}",
        "    ldr q24, [sp, #160]", "    ldr q25, [sp, #768]", "    str q25, [sp, #160]", "    str q24, [sp, #768]",
        "    ldp w10, w11, [sp, #192]", "    ldr w12, [sp, #784]", "    ldr w13, [sp, #788]",
        "    stp w12, w13, [sp, #192]", "    str w10, [sp, #784]", "    str w11, [sp, #788]",
        "    ldr w10, [sp, #212]", "    ldr w11, [sp, #232]", "    sub w10, w10, w11", "    str w10, [sp, #212]",
        "    ldr w27, [sp, #216]", f"    cbnz w27, .Lhit_{fn_name}", f"    cbnz w10, .Lmacro_{fn_name}",

        f".Ldone_{fn_name}:",
        "    ldr w10, [sp, #220]", "    ldr x5, [sp, #224]", "    str w10, [x5]", "    mov w0, #0", f"    b .Lexit_{fn_name}",
        f".Lhit_{fn_name}:",
        "    ldr w11, [sp, #220]", "    sub w11, w11, w10", "    ldr x5, [sp, #224]", "    str w11, [x5]", "    mov w0, w27",
        f".Lexit_{fn_name}:",
        "    ldp d8, d9, [sp, #96]",    "    ldp d10, d11, [sp, #112]",
        "    ldp d12, d13, [sp, #128]", "    ldp d14, d15, [sp, #144]",
        "    ldp x19, x20, [sp, #0]",   "    ldp x21, x22, [sp, #16]",
        "    ldp x23, x24, [sp, #32]",  "    ldp x25, x26, [sp, #48]",
        "    ldp x27, x28, [sp, #64]",  "    ldp x29, x30, [sp, #80]",
        "    add sp, sp, #1152", "    ret",

        ".align 6", f".Lblk_{fn_name}:",
    ]
    for ins in blk_ins:
        lines.append("    " + ins)
    lines += [
        "    ret",
        f".size {fn_name}, .-{fn_name}",
    ]
    return lines


def main():
    out = [
        "/* Generated by native/gen_aarch64_asm.py — do not edit by hand. */",
        ".text",
        "",
    ]
    out += emit_n4_func("sha256d_n4_chunk_aarch64")
    out.append("")
    out += emit_h13_func("sha256d_h13_chunk_aarch64", batch_k=8)
    out += [
        "",
        ".align 4",
        ".Lvk_sha256d:",
    ]
    for v in K:
        out.append(f"    .word 0x{v:08x}, 0x{v:08x}, 0x{v:08x}, 0x{v:08x}")
    for _, v in EXTRAS:
        out.append(f"    .word 0x{v:08x}, 0x{v:08x}, 0x{v:08x}, 0x{v:08x}")
    out += [
        "",
        ".section .note.GNU-stack,\"\",%progbits",
        "",
    ]
    dst = Path(__file__).resolve().parent / "sha256d_aarch64.S"
    dst.write_text("\n".join(out), encoding="utf-8", newline="\n")
    print(f"Wrote {dst} ({len(out)} lines)")


if __name__ == "__main__":
    main()
