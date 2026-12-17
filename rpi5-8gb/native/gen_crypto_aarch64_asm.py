#!/usr/bin/env python3
"""Generate hand-scheduled AArch64 ARMv8 SHA2 scan kernels for Cortex-A76 (Raspberry Pi 5).

Outputs native/sha256d_crypto_aarch64.S containing:
  - sha256d_c3_r60_chunk_aarch64     : 3-way software-pipelined ARMv8 SHA2 scanner
                                       (98 V0 crypto ops/nonce, Pass 2 round-60 early exit)
  - sha256d_c3_r55_chunk_aarch64     : 3-way software-pipelined ARMv8 SHA2 scanner
                                       (95 V0 crypto ops/nonce, Pass 2 round-55 early exit)
  - sha256d_c3_s31_r60_chunk_aarch64 : 3-way software-pipelined ARMv8 SHA2 scanner with
                                       pipelined Pass 1 W[18..31] scalar schedule
                                       (95 V0 crypto ops/nonce, zero Pass 1 INS, ~2.96 IPC)
  - sha256d_c3_s35_r60_chunk_aarch64 : 3-way software-pipelined ARMv8 SHA2 scanner with
                                       pipelined Pass 1 W[18..35] scalar schedule
                                       (93 V0 crypto ops/nonce, zero Pass 1 INS, ~3.39 IPC)
  - sha256d_c3_s36_r60_chunk_aarch64 : 3-way software-pipelined ARMv8 SHA2 scanner with
                                       pipelined Pass 1 W[18..35] + su0(W[36..39]) scalar schedule
                                       (92 V0 crypto ops/nonce, zero Pass 1 INS, ~3.62 IPC)
  - sha256d_c3_s40_r60_chunk_aarch64 : 3-way software-pipelined ARMv8 SHA2 scanner with
                                       pipelined Pass 1 W[18..35] + su0(W[36..43]) scalar schedule
                                       (91 V0 crypto ops/nonce, zero Pass 1 INS, ~3.85 IPC)
  - sha256d_c3_v2_r60_chunk_aarch64  : 3-way ARMv8 SHA2 scanner with NEON V1-offloaded SHA256SU0,
                                       early K loads, hoisted R60 saves, zero-gap P1->P2
                                       (96 V0 crypto ops/nonce, zero P1_BUF, ~2.58 IPC)
  - sha256d_c3_s31_v2_r60_chunk_aarch64 : s31 + 2.0/nonce NEON V1-offloaded SHA256SU0
                                       (93 V0 crypto ops/nonce, ~3.20 IPC)
  - sha256d_c3_s35_v2_r60_chunk_aarch64 : s35 + 2.0/nonce NEON V1-offloaded SHA256SU0
                                       (91 V0 crypto ops/nonce, ~3.63 IPC)
  - sha256d_c3_s35_v3_r60_chunk_aarch64 : s35 + 3.0/nonce NEON V1-offloaded SHA256SU0
                                       (90 V0 crypto ops/nonce, ~3.76 IPC)
  - sha256d_c3_v4_r60_chunk_aarch64  : zero-P1_BUF + 4.0/nonce V1-su0 + zero-bubble scheduling
                                       (94 V0 crypto ops/nonce, ~2.83 IPC)
  - sha256d_c3_s31_v4_r60_chunk_aarch64 : s31 + 4.0/nonce V1-su0 + zero-bubble scheduling
                                       (91 V0 crypto ops/nonce, ~3.47 IPC)
  - sha256d_c3_s35_v3x_r60_chunk_aarch64 : s35 + 3.0/nonce V1-su0 (no 3-in-a-row V1) + zero-bubble
                                       (90 V0 crypto ops/nonce, ~3.78 IPC)
  - sha256d_c3_s35_v4_r60_chunk_aarch64 : s35 + 4.0/nonce V1-su0 + zero-bubble scheduling
                                       (89 V0 crypto ops/nonce, ~3.91 IPC)

Cortex-A76 scheduling principles applied:
  - SHA256H / SHA256H2: V0 only, 4-cycle latency, 1/cycle throughput.
    Ordered h0, h2_0, h1, h2_1, h2, h2_2 so lane 0 finishes at t+4/t+5 before
    its next quad at t+6 (zero latency stalls even in schedule-free tail rounds).
  - SHA256SU0 / SHA256SU1: V0 only, 2-cycle latency, 1/cycle throughput.
    Ordered su0_0, su0_1, su0_2, su1_0, su1_1, su1_2 (3-cycle spacing > 2-cycle
    latency, zero stalls).
  - Vector ADD (w+k) and MOV (saved abcd) issued 2+ V0 cycles early onto V1 /
    rename so they never stall SHA256H/H2 or steal V0 slots.
  - All 18 lane state vectors + 5 scratch vectors + 9 constants fit in v0..v31
    with zero vector spills inside the inner loop.
  - Pass 2 W[28..31] SHA256SU0(pad2_w3, w0) is replaced by scalar
    256 + sigma0(W[16]) + lane-3 INS (20+ cycles before use), saving 1 V0 op/nonce.
  - Software-pipelined early-exit check evaluates group g-1 in pure GPRs
    interleaved evenly across the GPR-free Pass 1/Pass 2 crypto rounds of group g,
    eliminating compiler SLP auto-vectorization and ROB starvation at loop end.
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

IV = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]

SIGMA0_256 = 0x00400022
K60_H7 = (K[60] + IV[7]) & 0xFFFFFFFF

# Lane vector register assignments: (abcd, efgh, w0, w1, w2, w3)
LANES = [
    (0, 1, 2, 3, 4, 5),
    (6, 7, 8, 9, 10, 11),
    (12, 13, 14, 15, 16, 17),
]

# Scratch vector registers
KA = 18
KB = 19
SAVED = 20
WKA = 21
WKB = 22

# Loop-invariant constant vector registers
V_MID_ABCD = 23
V_MID_EFGH = 24
V_INIT2_ABCD = 25
V_INIT2_EFGH = 26
V_PAD_W1 = 27
V_PAD1_W3 = 28
V_PAD2_W3 = 29
V_P1_SU0_W3 = 30
V_P2_SU0_W3_BASE = 31

# Pipelined Pass 1 schedule kernels (s31/s35) repurpose v28/v30 for k_p1_wk4/wk8
V_P1_WK4 = 28
V_P1_WK8 = 30

# Constant table offsets (in bytes, relative to x6 = .Lcrypto_k)
OFF_K0 = 0
OFF_K4 = 16
OFF_P2_WK8 = 32
OFF_P2_WK12 = 48
OFF_K16 = 64
OFF_K20 = 80
OFF_K24 = 96
OFF_K28 = 112
OFF_K32 = 128
OFF_K36 = 144
OFF_K40 = 160
OFF_K44 = 176
OFF_K48 = 192
OFF_K52 = 208
OFF_K56 = 224
OFF_K60 = 240
OFF_P1_WK4 = 256
OFF_P1_WK8 = 272
OFF_P1_WK12 = 288
OFF_INIT2_ABCD = 304
OFF_INIT2_EFGH = 320
OFF_PAD_W1 = 336
OFF_PAD1_W3 = 352
OFF_PAD2_W3 = 368
OFF_P2_SU0_W3_BASE = 384

V0_OPS = ("sha256h", "sha256h2", "sha256su0", "sha256su1")


def is_v0_op(insn: str) -> bool:
    s = insn.lstrip()
    if not s or s.startswith("//") or s.startswith("."):
        return False
    op = s.split()[0]
    return op in V0_OPS


def emit_const_table() -> list[str]:
    words = []
    # 0..15: K[0..3], K[4..7]
    words += K[0:8]
    # 32..47: k_p2_wk8
    words += [(K[8] + 0x80000000) & 0xFFFFFFFF, K[9], K[10], K[11]]
    # 48..63: k_p2_wk12
    words += [K[12], K[13], K[14], (K[15] + 256) & 0xFFFFFFFF]
    # 64..255: K[16..63]
    words += K[16:64]
    # 256..271: k_p1_wk4
    words += [(K[4] + 0x80000000) & 0xFFFFFFFF, K[5], K[6], K[7]]
    # 272..287: k_p1_wk8
    words += K[8:12]
    # 288..303: k_p1_wk12
    words += [K[12], K[13], K[14], (K[15] + 640) & 0xFFFFFFFF]
    # 304..335: init2_abcd, init2_efgh
    words += IV[0:8]
    # 336..351: pad_w1
    words += [0x80000000, 0, 0, 0]
    # 352..367: pad1_w3
    words += [0, 0, 0, 640]
    # 368..383: pad2_w3
    words += [0, 0, 0, 256]
    # 384..399: p2_su0_w3_base
    words += [0, 0, SIGMA0_256, 0]

    lines = [
        "\t.section .rodata",
        "\t.p2align 6",
        ".Lcrypto_k:",
    ]
    for i in range(0, len(words), 4):
        chunk = ", ".join(f"0x{w:08x}" for w in words[i:i + 4])
        lines.append(f"\t.word {chunk}  // +{i * 4}")
    return lines


def interleave_scalar(crypto_insns: list[str], scalar_insns: list[str]) -> list[str]:
    """Spread scalar_insns evenly across the V0 crypto instructions in crypto_insns."""
    if not scalar_insns:
        return list(crypto_insns)
    v0_indices = [i for i, insn in enumerate(crypto_insns) if is_v0_op(insn)]
    assert v0_indices, "No V0 instructions to interleave with"
    n_v0 = len(v0_indices)
    n_sc = len(scalar_insns)

    out = []
    sc_pos = 0
    v0_seen = 0
    v0_set = set(v0_indices)
    for idx, insn in enumerate(crypto_insns):
        out.append(insn)
        if idx in v0_set:
            v0_seen += 1
            target_sc = (v0_seen * n_sc) // n_v0
            while sc_pos < target_sc:
                out.append(scalar_insns[sc_pos])
                sc_pos += 1
    while sc_pos < n_sc:
        out.append(scalar_insns[sc_pos])
        sc_pos += 1
    return out


def emit_rounds3_const(kreg: int, preload_next=None) -> list[str]:
    """3-way rounds with constant pre-summed wk vector (no vector ADD)."""
    insns = []
    for li in range(3):
        a, e = LANES[li][0], LANES[li][1]
        insns.append(f"\tmov v{SAVED}.16b, v{a}.16b")
        insns.append(f"\tsha256h q{a}, q{e}, v{kreg}.4s")
        insns.append(f"\tsha256h2 q{e}, q{SAVED}, v{kreg}.4s")
    if preload_next:
        insns.extend(preload_next)
    return insns


def emit_rounds3_var(w_slot: int, kreg: int, load_pair=None,
                     post_sched=None, next_w_slot=None, next_kreg=None,
                     wk0_preloaded: bool = False) -> list[str]:
    """3-way rounds with variable W[w_slot] + kreg, interleaved with schedule & preloads.

    w_slot is 0..3 (selecting w0..w3 in LANES[li][2 + w_slot]).
    """
    insns = []
    w0 = LANES[0][2 + w_slot]
    w1 = LANES[1][2 + w_slot]
    w2 = LANES[2][2 + w_slot]
    a0, e0 = LANES[0][0], LANES[0][1]
    a1, e1 = LANES[1][0], LANES[1][1]
    a2, e2 = LANES[2][0], LANES[2][1]

    if not wk0_preloaded:
        insns.append(f"\tadd v{WKA}.4s, v{w0}.4s, v{kreg}.4s")
    insns.append(f"\tmov v{SAVED}.16b, v{a0}.16b")
    insns.append(f"\tadd v{WKB}.4s, v{w1}.4s, v{kreg}.4s")
    insns.append(f"\tsha256h q{a0}, q{e0}, v{WKA}.4s")
    insns.append(f"\tsha256h2 q{e0}, q{SAVED}, v{WKA}.4s")

    insns.append(f"\tmov v{SAVED}.16b, v{a1}.16b")
    insns.append(f"\tadd v{WKA}.4s, v{w2}.4s, v{kreg}.4s")
    insns.append(f"\tsha256h q{a1}, q{e1}, v{WKB}.4s")
    insns.append(f"\tsha256h2 q{e1}, q{SAVED}, v{WKB}.4s")

    insns.append(f"\tmov v{SAVED}.16b, v{a2}.16b")
    if load_pair is not None:
        insns.append(load_pair)
    insns.append(f"\tsha256h q{a2}, q{e2}, v{WKA}.4s")
    insns.append(f"\tsha256h2 q{e2}, q{SAVED}, v{WKA}.4s")

    if post_sched is not None:
        s0, s1, s2, s3 = post_sched
        for li in range(3):
            insns.append(f"\tsha256su0 v{LANES[li][2 + s0]}.4s, v{LANES[li][2 + s1]}.4s")
        for li in range(3):
            if li == 2 and next_w_slot is not None and next_kreg is not None:
                # Preload next quad's lane 0 wk right before final su1
                nw0 = LANES[0][2 + next_w_slot]
                insns.append(f"\tadd v{WKA}.4s, v{nw0}.4s, v{next_kreg}.4s")
            insns.append(
                f"\tsha256su1 v{LANES[li][2 + s0]}.4s, "
                f"v{LANES[li][2 + s2]}.4s, v{LANES[li][2 + s3]}.4s"
            )
    elif next_w_slot is not None and next_kreg is not None:
        nw0 = LANES[0][2 + next_w_slot]
        insns.append(f"\tadd v{WKA}.4s, v{nw0}.4s, v{next_kreg}.4s")

    return insns


def emit_pass1_prep_and_early() -> list[str]:
    """Pass 1 nonce preparation interleaved with rounds 4..15 (uses w8..w12)."""
    insns = [
        "\tldp q0, q1, [x0]",             # abcd4_base, efgh4_base
        f"\tldp q{KA}, q{KB}, [x6, #{OFF_P1_WK4}]",  # k_p1_wk4, k_p1_wk8
        "\trev w8, w1",                   # w3_0
        "\tadd w9, w1, w2",               # nonce1 = nonce + stride
        "\tadd w10, w1, w23",             # nonce2 = nonce + stride2
        "\tmov v6.16b, v0.16b",
        "\tmov v12.16b, v0.16b",
        "\tmov v7.16b, v1.16b",
        "\tmov v13.16b, v1.16b",
        # Insert lane 0 a4/e4 earliest to hide 5-cycle INS latency
        "\tadd w11, w8, w19",
        "\tadd w12, w8, w20",
        "\tmov v0.s[0], w11",
        "\tmov v1.s[0], w12",
        "\trev w9, w9",                   # w3_1
        "\trev w10, w10",                 # w3_2
        "\tadd w11, w9, w19",
        "\tadd w12, w9, w20",
        "\tmov v6.s[0], w11",
        "\tmov v7.s[0], w12",
        "\tadd w11, w10, w19",
        "\tadd w12, w10, w20",
        "\tmov v12.s[0], w11",
        "\tmov v13.s[0], w12",
        "\tldr q2, [x0, #32]",            # w16_19_base
        "\tmov v8.16b, v2.16b",
        "\tmov v14.16b, v2.16b",
        # Rounds 4..7 (k_p1_wk4 in KA) interleaved with w18/w19 prep for w0_0..2
        # Lane 0 rounds 4..7 + lane 0 w18/w19
        f"\tmov v{SAVED}.16b, v0.16b",
        "\tror w11, w8, #7",
        "\teor w11, w11, w8, ror #18",
        "\teor w11, w11, w8, lsr #3",
        f"\tsha256h q0, q1, v{KA}.4s",
        "\tadd w11, w11, w21",
        "\tadd w12, w8, w22",
        "\torr x11, x11, x12, lsl #32",
        "\tmov v2.d[1], x11",
        f"\tsha256h2 q1, q{SAVED}, v{KA}.4s",
        # Lane 1 rounds 4..7 + lane 1 w18/w19
        f"\tmov v{SAVED}.16b, v6.16b",
        "\tror w11, w9, #7",
        "\teor w11, w11, w9, ror #18",
        "\teor w11, w11, w9, lsr #3",
        f"\tsha256h q6, q7, v{KA}.4s",
        "\tadd w11, w11, w21",
        "\tadd w12, w9, w22",
        "\torr x11, x11, x12, lsl #32",
        "\tmov v8.d[1], x11",
        f"\tsha256h2 q7, q{SAVED}, v{KA}.4s",
        # Lane 2 rounds 4..7 + lane 2 w18/w19
        f"\tmov v{SAVED}.16b, v12.16b",
        "\tror w11, w10, #7",
        "\teor w11, w11, w10, ror #18",
        "\teor w11, w11, w10, lsr #3",
        "\tadd w11, w11, w21",
        "\tadd w12, w10, w22",
        "\torr x11, x11, x12, lsl #32",
        "\tmov v14.d[1], x11",
        f"\tsha256h q12, q13, v{KA}.4s",
        f"\tsha256h2 q13, q{SAVED}, v{KA}.4s",
    ]

    # W[20..23] via sha256su1(pad_w1, pad1_w3, w0)
    for li in range(3):
        insns.append(f"\tmov v{LANES[li][3]}.16b, v{V_PAD_W1}.16b")
    for li in range(3):
        insns.append(
            f"\tsha256su1 v{LANES[li][3]}.4s, v{V_PAD1_W3}.4s, v{LANES[li][2]}.4s"
        )

    # Pass 1 rounds 8..11 (k_p1_wk8 in KB) + W[24..27] via sha256su1(0, w0, w1)
    insns += emit_rounds3_const(
        KB, preload_next=[f"\tldr q{KA}, [x6, #{OFF_P1_WK12}]"]
    )
    for li in range(3):
        insns.append(f"\tmovi v{LANES[li][4]}.2d, #0")
    for li in range(3):
        insns.append(
            f"\tsha256su1 v{LANES[li][4]}.4s, v{LANES[li][2]}.4s, v{LANES[li][3]}.4s"
        )

    # Pass 1 rounds 12..15 (k_p1_wk12 in KA) + W[28..31] via sha256su1(p1_su0_w3, w1, w2)
    insns += emit_rounds3_const(
        KA, preload_next=[f"\tldp q{KA}, q{KB}, [x6, #{OFF_K16}]"]
    )
    for li in range(3):
        insns.append(f"\tmov v{LANES[li][5]}.16b, v{V_P1_SU0_W3}.16b")
    for li in range(3):
        if li == 2:
            insns.append(f"\tadd v{WKA}.4s, v{LANES[0][2]}.4s, v{KA}.4s")
        insns.append(
            f"\tsha256su1 v{LANES[li][5]}.4s, v{LANES[li][3]}.4s, v{LANES[li][4]}.4s"
        )
    return insns


def emit_pass1_main() -> list[str]:
    """Pass 1 rounds 16..63 + midstate feed-forward (ZERO GPR usage!)."""
    insns = []
    # Rounds 16..47 (8 quads with schedule)
    # KA=K16, KB=K20 already loaded; WKA already holds w0_0 + K16
    quads_16_47 = [
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K24}]", (1, 2, 3, 0), 2, KA),
        (2, KA, None, (2, 3, 0, 1), 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K32}]", (3, 0, 1, 2), 0, KA),
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K40}]", (1, 2, 3, 0), 2, KA),
        (2, KA, None, (2, 3, 0, 1), 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K48}]", (3, 0, 1, 2), 0, KA),
    ]
    for w_slot, kreg, ld, sched, nw, nk in quads_16_47:
        insns += emit_rounds3_var(
            w_slot, kreg, load_pair=ld, post_sched=sched,
            next_w_slot=nw, next_kreg=nk, wk0_preloaded=True
        )

    # Rounds 48..63 (4 quads, no schedule)
    quads_48_63 = [
        (0, KA, None, 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K56}]", 2, KA),
        (2, KA, None, 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K0}]", None, None),
    ]
    for w_slot, kreg, ld, nw, nk in quads_48_63:
        insns += emit_rounds3_var(
            w_slot, kreg, load_pair=ld, post_sched=None,
            next_w_slot=nw, next_kreg=nk, wk0_preloaded=True
        )

    # Feed Pass 1 digests into Pass 2 W[0..7] and load Pass 2 IV
    for li in range(3):
        a, e, w0, w1 = LANES[li][0], LANES[li][1], LANES[li][2], LANES[li][3]
        insns.append(f"\tadd v{w0}.4s, v{a}.4s, v{V_MID_ABCD}.4s")
        insns.append(f"\tadd v{w1}.4s, v{e}.4s, v{V_MID_EFGH}.4s")
        insns.append(f"\tmov v{a}.16b, v{V_INIT2_ABCD}.16b")
        insns.append(f"\tmov v{e}.16b, v{V_INIT2_EFGH}.16b")

    return insns


def emit_pass2_early() -> list[str]:
    """Pass 2 rounds 0..15 with scalar W[28..31] su0 (uses w8, w9 transiently)."""
    insns = []
    # Quad 0: rounds 0..3 (KA=K0, KB=K4 already loaded) + W[16..19]
    insns += emit_rounds3_var(0, KA, wk0_preloaded=False)
    for li in range(3):
        insns.append(f"\tsha256su0 v{LANES[li][2]}.4s, v{LANES[li][3]}.4s")
    for li in range(3):
        if li == 2:
            insns.append(f"\tadd v{WKA}.4s, v{LANES[0][3]}.4s, v{KB}.4s")
        insns.append(
            f"\tsha256su1 v{LANES[li][2]}.4s, v{V_PAD_W1}.4s, v{V_PAD2_W3}.4s"
        )

    # Quad 1: rounds 4..7 (KB=K4) + W[20..23]
    # Also compute scalar su0(pad2_w3, w0) = {0, 0, SIGMA0(256), 256 + sigma0(W[16])}
    # into w3_L (v5, v11, v17), 20+ cycles before Quad 3's sha256su1 needs it!
    insns += emit_rounds3_var(
        1, KB, load_pair=f"\tldp q{KA}, q{KB}, [x6, #{OFF_P2_WK8}]", wk0_preloaded=True
    )
    for li in range(3):
        insns.append(f"\tsha256su0 v{LANES[li][3]}.4s, v{V_PAD_W1}.4s")
    for li in range(3):
        w0_reg = LANES[li][2]
        w3_reg = LANES[li][5]
        # Extract W[16] (lane 0 of w0) via fmov (2-cycle V1 op), compute 256 + sigma0(W[16])
        insns.append(f"\tfmov w8, s{w0_reg}")
        insns.append(f"\tmov v{w3_reg}.16b, v{V_P2_SU0_W3_BASE}.16b")
        insns.append("\tror w9, w8, #7")
        insns.append("\teor w9, w9, w8, ror #18")
        insns.append("\teor w9, w9, w8, lsr #3")
        insns.append("\tadd w9, w9, #256")
        insns.append(
            f"\tsha256su1 v{LANES[li][3]}.4s, v{V_PAD2_W3}.4s, v{w0_reg}.4s"
        )
        insns.append(f"\tmov v{w3_reg}.s[3], w9")

    # Quad 2: rounds 8..11 (KA=k_p2_wk8) + W[24..27] via sha256su1(pad_w1, w0, w1)
    insns += emit_rounds3_const(KA)
    for li in range(3):
        insns.append(f"\tmov v{LANES[li][4]}.16b, v{V_PAD_W1}.16b")
    for li in range(3):
        insns.append(
            f"\tsha256su1 v{LANES[li][4]}.4s, v{LANES[li][2]}.4s, v{LANES[li][3]}.4s"
        )

    # Quad 3: rounds 12..15 (KB=k_p2_wk12) + W[28..31] via sha256su1(w3_su0, w1, w2)
    # Skips sha256su0 (already computed in scalar above)!
    insns += emit_rounds3_const(
        KB, preload_next=[f"\tldp q{KA}, q{KB}, [x6, #{OFF_K16}]"]
    )
    for li in range(3):
        if li == 2:
            insns.append(f"\tadd v{WKA}.4s, v{LANES[0][2]}.4s, v{KA}.4s")
        insns.append(
            f"\tsha256su1 v{LANES[li][5]}.4s, v{LANES[li][3]}.4s, v{LANES[li][4]}.4s"
        )
    return insns


def emit_pass2_main(deep_r55: bool) -> list[str]:
    """Pass 2 rounds 16..55 (deep_r55=True) or 16..59h2 (deep_r55=False). ZERO GPR usage!"""
    insns = []
    # Rounds 16..39 (6 quads, always with schedule -> produces W[32..55])
    quads_16_39 = [
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K24}]", (1, 2, 3, 0), 2, KA),
        (2, KA, None, (2, 3, 0, 1), 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K32}]", (3, 0, 1, 2), 0, KA),
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K40}]", (1, 2, 3, 0), 2, KA),
    ]
    for w_slot, kreg, ld, sched, nw, nk in quads_16_39:
        insns += emit_rounds3_var(
            w_slot, kreg, load_pair=ld, post_sched=sched,
            next_w_slot=nw, next_kreg=nk, wk0_preloaded=True
        )

    if deep_r55:
        # Round 40..43: skip W[56..59] schedule!
        insns += emit_rounds3_var(
            2, KA, load_pair=None, post_sched=None,
            next_w_slot=3, next_kreg=KB, wk0_preloaded=True
        )
        insns += emit_rounds3_var(
            3, KB, load_pair=f"\tldp q{KA}, q{KB}, [x6, #{OFF_K48}]", post_sched=None,
            next_w_slot=0, next_kreg=KA, wk0_preloaded=True
        )
        insns += emit_rounds3_var(
            0, KA, load_pair=None, post_sched=None,
            next_w_slot=1, next_kreg=KB, wk0_preloaded=True
        )
        insns += emit_rounds3_var(
            1, KB, load_pair=None, post_sched=None,
            next_w_slot=None, next_kreg=None, wk0_preloaded=True
        )
    else:
        # Round 40..43: compute W[56..59] into w2
        insns += emit_rounds3_var(
            2, KA, load_pair=None, post_sched=(2, 3, 0, 1),
            next_w_slot=3, next_kreg=KB, wk0_preloaded=True
        )
        # Round 44..47: skip W[60..63] schedule!
        insns += emit_rounds3_var(
            3, KB, load_pair=f"\tldp q{KA}, q{KB}, [x6, #{OFF_K48}]", post_sched=None,
            next_w_slot=0, next_kreg=KA, wk0_preloaded=True
        )
        insns += emit_rounds3_var(
            0, KA, load_pair=None, post_sched=None,
            next_w_slot=1, next_kreg=KB, wk0_preloaded=True
        )
        insns += emit_rounds3_var(
            1, KB, load_pair=f"\tldr q{KA}, [x6, #{OFF_K56}]", post_sched=None,
            next_w_slot=2, next_kreg=KA, wk0_preloaded=True
        )
        # Round 56..59: sha256h2 ONLY (produces efgh_60; abcd stays at abcd_56!)
        w2_1 = LANES[1][4]
        w2_2 = LANES[2][4]
        insns.append(f"\tadd v{WKB}.4s, v{w2_1}.4s, v{KA}.4s")
        insns.append(f"\tsha256h2 q{LANES[0][1]}, q{LANES[0][0]}, v{WKA}.4s")
        insns.append(f"\tadd v{WKA}.4s, v{w2_2}.4s, v{KA}.4s")
        insns.append(f"\tsha256h2 q{LANES[1][1]}, q{LANES[1][0]}, v{WKB}.4s")
        insns.append(f"\tsha256h2 q{LANES[2][1]}, q{LANES[2][0]}, v{WKA}.4s")

    return insns


def emit_save_state_r60() -> list[str]:
    """Save 3 lanes' round-60 check state into [sp + 0..191] (64 B/lane)."""
    insns = []
    for li in range(3):
        base = li * 64
        a, e, _, w1, w2, w3 = LANES[li]
        insns.append(f"\tstp q{a}, q{e}, [sp, #{base}]")
        insns.append(f"\tstr q{w2}, [sp, #{base + 32}]")
        insns.append(f"\tstp d{w3}, d{w1}, [sp, #{base + 48}]")
    return insns


def emit_scalar_check_r60_lane(li: int) -> list[str]:
    """Pure-GPR evaluator for one lane of Pass 2 round-60 state in [sp + li*64]."""
    base = li * 64
    return [
        f"\tldp w8, w9, [sp, #{base + 48}]",      # w8=W44, w9=W45
        f"\tldr w10, [sp, #{base + 60}]",         # w10=W53
        f"\tldr w11, [sp, #{base + 40}]",         # w11=W58
        "\tror w12, w9, #7",
        "\teor w12, w12, w9, ror #18",
        "\teor w12, w12, w9, lsr #3",             # s0(W45)
        "\tadd w8, w8, w10",                      # W44 + W53
        "\tror w13, w11, #17",
        "\teor w13, w13, w11, ror #19",
        "\teor w13, w13, w11, lsr #10",           # s1(W58)
        "\tadd w8, w8, w12",
        "\tadd w8, w8, w13",
        "\tadd w8, w8, w25",                      # w8 = W60 + K60 + H7
        # d60_base = Sum0(a56) + Maj(a56, b56, c56) - d56
        f"\tldp w9, w10, [sp, #{base + 0}]",      # w9=a56, w10=b56
        f"\tldp w11, w12, [sp, #{base + 8}]",     # w11=c56, w12=d56
        "\tror w13, w9, #2",
        "\teor w13, w13, w9, ror #13",
        "\teor w13, w13, w9, ror #22",            # Sum0(a56)
        "\torr w14, w10, w11",
        "\tand w15, w10, w11",
        "\tand w14, w14, w9",
        "\torr w14, w14, w15",                    # Maj(a56, b56, c56)
        "\tadd w8, w8, w13",
        "\tadd w8, w8, w14",
        "\tsub w8, w8, w12",                      # w8 = W60+K60+H7 + d60_base
        # state7 = w8 + 2*h60 + Sum1(e60) + Ch(e60, f60, g60)
        f"\tldp w9, w10, [sp, #{base + 16}]",     # w9=e60, w10=f60
        f"\tldp w11, w12, [sp, #{base + 24}]",    # w11=g60, w12=h60
        "\tror w13, w9, #6",
        "\teor w13, w13, w9, ror #11",
        "\teor w13, w13, w9, ror #25",            # Sum1(e60)
        "\tand w14, w9, w10",
        "\tbic w15, w11, w9",
        "\torr w14, w14, w15",                    # Ch(e60, f60, g60)
        "\tadd w8, w8, w12, lsl #1",
        "\tadd w8, w8, w13",
        "\tadd w8, w8, w14",                      # w8 = state[7]
        "\trev w8, w8",
        "\tcmp w8, w4",
        "\tcset w9, ls",
        f"\torr w26, w26, w9, lsl #{li}",
    ]


def emit_scalar_check_r60_parts() -> tuple[list[str], list[str]]:
    """Return (lanes 0..1, lane 2) so only w26 is live across Pass 2 early."""
    part1 = ["\tmov w26, wzr"] + emit_scalar_check_r60_lane(0) + emit_scalar_check_r60_lane(1)
    part2 = emit_scalar_check_r60_lane(2)
    return part1, part2


def emit_save_state_r55() -> list[str]:
    """Save 3 lanes' round-55 state into [sp + 0..287] (96 B/lane)."""
    insns = []
    for li in range(3):
        base = li * 96
        a, e, w0, w1, w2, w3 = LANES[li]
        insns.append(f"\tstp q{a}, q{e}, [sp, #{base}]")
        insns.append(f"\tstp q{w2}, q{w3}, [sp, #{base + 32}]")
        insns.append(f"\tstp q{w0}, q{w1}, [sp, #{base + 64}]")
    return insns


def emit_scalar_check_r55_lane(li: int) -> list[str]:
    """Pure-GPR evaluator for one lane of Pass 2 round-55 state in [sp + li*96]."""
    base = li * 96
    insns = []
    if base == 0:
        insns.append("\tmov x30, sp")
    else:
        insns.append(f"\tadd x30, sp, #{base}")

    insns += [
        # Phase 1: W[56..60] -> w13..w17, folding K[56..59] and K60_H7 once raw W is no longer needed
        "\tldp w8, w9, [x30, #32]",               # w8=W40, w9=W41
        "\tldr w10, [x30, #68]",                  # w10=W49
        "\tldp w11, w12, [x30, #88]",             # w11=W54, w12=W55
        "\tror w27, w9, #7",
        "\teor w27, w27, w9, ror #18",
        "\teor w27, w27, w9, lsr #3",             # s0(W41)
        "\tadd w13, w8, w10",                     # W40 + W49
        "\tror w28, w11, #17",
        "\teor w28, w28, w11, ror #19",
        "\teor w28, w28, w11, lsr #10",           # s1(W54)
        "\tadd w13, w13, w27",
        "\tadd w13, w13, w28",                    # w13 = W56

        # W[57] = W41(w9) + s0(W42) + W50 + s1(W55=w12)
        "\tldp w8, w10, [x30, #40]",              # w8=W42, w10=W43
        "\tldp w11, w27, [x30, #72]",             # w11=W50, w27=W51
        "\tror w28, w8, #7",
        "\teor w28, w28, w8, ror #18",
        "\teor w28, w28, w8, lsr #3",             # s0(W42)
        "\tadd w14, w9, w11",                     # W41 + W50
        "\tror w9, w12, #17",
        "\teor w9, w9, w12, ror #19",
        "\teor w9, w9, w12, lsr #10",             # s1(W55)
        "\tadd w14, w14, w28",
        "\tadd w14, w14, w9",                     # w14 = W57

        # W[58] = W42(w8) + s0(W43=w10) + W51(w27) + s1(W56=w13)
        "\tror w28, w10, #7",
        "\teor w28, w28, w10, ror #18",
        "\teor w28, w28, w10, lsr #3",            # s0(W43)
        "\tadd w15, w8, w27",                     # W42 + W51
        "\tror w9, w13, #17",
        "\teor w9, w9, w13, ror #19",
        "\teor w9, w9, w13, lsr #10",             # s1(W56)
        "\tadd w15, w15, w28",
        "\tadd w15, w15, w9",                     # w15 = W58

        # W[59] = W43(w10) + s0(W44) + W52 + s1(W57=w14)
        "\tldp w8, w11, [x30, #48]",              # w8=W44, w11=W45
        "\tldp w12, w27, [x30, #80]",             # w12=W52, w27=W53
        "\tror w28, w8, #7",
        "\teor w28, w28, w8, ror #18",
        "\teor w28, w28, w8, lsr #3",             # s0(W44)
        "\tadd w16, w10, w12",                    # W43 + W52
        "\tror w9, w14, #17",
        "\teor w9, w9, w14, ror #19",
        "\teor w9, w9, w14, lsr #10",             # s1(W57)
        "\tadd w16, w16, w28",
        "\tadd w16, w16, w9",                     # w16 = W59

        # W[60] + K60_H7 = W44(w8) + s0(W45=w11) + W53(w27) + s1(W58=w15) + w25
        "\tror w28, w11, #7",
        "\teor w28, w28, w11, ror #18",
        "\teor w28, w28, w11, lsr #3",            # s0(W45)
        "\tadd w17, w8, w27",                     # W44 + W53
        "\tror w9, w15, #17",
        "\teor w9, w9, w15, ror #19",
        "\teor w9, w9, w15, lsr #10",             # s1(W58)
        "\tadd w17, w17, w28",
        "\tadd w17, w17, w9",
        "\tadd w17, w17, w25",                    # w17 = W60 + K60 + H7

        # Fold K[56..59] into w13..w16 now that raw W56..W58 are consumed
        f"\tldp w8, w9, [x6, #{OFF_K56}]",        # K56, K57
        f"\tldp w10, w11, [x6, #{OFF_K56 + 8}]",  # K58, K59
        "\tadd w13, w13, w8",                     # w13 = W56 + K56
        "\tadd w14, w14, w9",                     # w14 = W57 + K57
        "\tadd w15, w15, w10",                    # w15 = W58 + K58
        "\tadd w16, w16, w11",                    # w16 = W59 + K59

        # Phase 2: Rounds 56..60
        "\tldp w8, w9, [x30, #16]",
        "\tldp w10, w11, [x30, #24]",

        # Round 56:
        "\tror w12, w8, #6",
        "\teor w12, w12, w8, ror #11",
        "\teor w12, w12, w8, ror #25",            # Sum1(e56)
        "\tand w27, w8, w9",
        "\tbic w28, w10, w8",
        "\torr w27, w27, w28",                    # Ch(e56, f56, g56)
        "\tadd w13, w13, w11",
        "\tadd w13, w13, w12",
        "\tadd w13, w13, w27",                    # w13 = t1_56

        # Load abcd_56: w11=a56, w12=b56, w27=c56, w28=d56
        "\tldp w11, w12, [x30, #0]",
        "\tldp w27, w28, [x30, #8]",
        "\tadd w28, w28, w13",                    # w28 = e57 = d56 + t1_56
        "\tror w30, w11, #2",
        "\teor w30, w30, w11, ror #13",
        "\teor w30, w30, w11, ror #22",           # Sum0(a56)
        "\tadd w13, w13, w30",                    # t1_56 + Sum0(a56)
        "\torr w30, w12, w27",
        "\tand w30, w30, w11",
        "\tand w11, w12, w27",
        "\torr w30, w30, w11",                    # Maj(a56, b56, c56)
        "\tadd w13, w13, w30",                    # w13 = a57

        # Round 57 (partial):
        "\tror w11, w28, #6",
        "\teor w11, w11, w28, ror #11",
        "\teor w11, w11, w28, ror #25",           # Sum1(e57)
        "\tand w12, w28, w8",
        "\tbic w30, w9, w28",
        "\torr w12, w12, w30",                    # Ch(e57, e56, f56)
        "\tadd w10, w10, w14",                    # g56 + WK57
        "\tadd w10, w10, w27",                    # + c56
        "\tadd w10, w10, w11",
        "\tadd w10, w10, w12",                    # w10 = e58

        # Round 58 (partial):
        f"\tldp w27, w14, [sp, #{base + 0}]",     # w27=a56, w14=b56
        "\tror w11, w10, #6",
        "\teor w11, w11, w10, ror #11",
        "\teor w11, w11, w10, ror #25",           # Sum1(e58)
        "\tand w12, w10, w28",
        "\tbic w30, w8, w10",
        "\torr w12, w12, w30",                    # Ch(e58, e57, e56)
        "\tadd w9, w9, w15",                      # f56 + WK58
        "\tadd w9, w9, w14",                      # + b56
        "\tadd w9, w9, w11",
        "\tadd w9, w9, w12",                      # w9 = e59

        # Round 59 (partial):
        "\tror w11, w9, #6",
        "\teor w11, w11, w9, ror #11",
        "\teor w11, w11, w9, ror #25",            # Sum1(e59)
        "\tand w12, w9, w10",
        "\tbic w30, w28, w9",
        "\torr w12, w12, w30",                    # Ch(e59, e58, e57)
        "\tadd w8, w8, w16",                      # e56 + WK59
        "\tadd w8, w8, w27",                      # + a56
        "\tadd w8, w8, w11",
        "\tadd w8, w8, w12",                      # w8 = e60

        # Round 60 (partial):
        "\tror w11, w8, #6",
        "\teor w11, w11, w8, ror #11",
        "\teor w11, w11, w8, ror #25",            # Sum1(e60)
        "\tand w12, w8, w9",
        "\tbic w30, w10, w8",
        "\torr w12, w12, w30",                    # Ch(e60, e59, e58)
        "\tadd w13, w13, w28",                    # a57 + e57
        "\tadd w13, w13, w17",                    # + W60 + K60 + H7
        "\tadd w13, w13, w11",
        "\tadd w13, w13, w12",                    # w13 = state[7]
        "\trev w13, w13",
        "\tcmp w13, w4",
        "\tcset w11, ls",
        f"\torr w26, w26, w11, lsl #{li}",
    ]
    return insns


def emit_scalar_check_r55_parts() -> tuple[list[str], list[str]]:
    """Return (lanes 0..1, lane 2) so only w26 is live across Pass 2 early."""
    part1 = ["\tmov w26, wzr"] + emit_scalar_check_r55_lane(0) + emit_scalar_check_r55_lane(1)
    part2 = emit_scalar_check_r55_lane(2)
    return part1, part2


def emit_chunk_function(name: str, deep_r55: bool) -> tuple[list[str], dict]:
    buf_bytes = 288 if deep_r55 else 192
    # Stack frame:
    #   [0 .. buf_bytes-1]   : software-pipeline scratch buffer for previous group
    #   [buf_bytes .. +143]  : saved x19..x28, x30 (11 regs -> 96 B) + d8..d15 (64 B) = 160 B
    # Total frame = buf_bytes + 160 (16-byte aligned!)
    save_off = buf_bytes
    frame_size = buf_bytes + 160

    lbl_loop = f".L{name}_loop"
    lbl_hit_prev = f".L{name}_hit_prev"
    lbl_done = f".L{name}_done"
    lbl_empty = f".L{name}_empty"

    p1_early = emit_pass1_prep_and_early()
    p1_main = emit_pass1_main()
    p2_early = emit_pass2_early()
    p2_main = emit_pass2_main(deep_r55=deep_r55)
    save_state = emit_save_state_r55() if deep_r55 else emit_save_state_r60()
    sc_part1, sc_part2 = (
        emit_scalar_check_r55_parts() if deep_r55 else emit_scalar_check_r60_parts()
    )
    scalar_check = sc_part1 + sc_part2

    # Interleave lanes 0..1 across p1_main and lane 2 across p2_main so only w26
    # is live across p2_early (which uses w8, w9 for scalar W[28..31] su0).
    p1_main_sched = interleave_scalar(p1_main, sc_part1)
    p2_main_sched = interleave_scalar(p2_main, sc_part2)

    loop_body = (
        p1_early
        + p1_main_sched
        + p2_early
        + p2_main_sched
        + [
            "\tcmp w7, #0",
            "\tcsel w26, wzr, w26, eq",
            f"\tcbnz w26, {lbl_hit_prev}",
        ]
        + save_state
        + [
            "\tadd w1, w1, w24",
            "\tadd w7, w7, #1",
            "\tcmp w7, w3",
            f"\tb.ne {lbl_loop}",
        ]
    )

    # Zero-init scratch buffer once in prologue (16 bytes per stp)
    zero_buf = [f"\tstp xzr, xzr, [sp, #{off}]" for off in range(0, buf_bytes, 16)]

    lines = [
        "\t.text",
        f"\t.hidden {name}",
        f"\t.globl {name}",
        "\t.p2align 6",
        f"\t.type {name}, %function",
        f"{name}:",
        "\t.cfi_startproc",
        f"\tcbz w3, {lbl_empty}",
        f"\tsub sp, sp, #{frame_size}",
        f"\t.cfi_def_cfa_offset {frame_size}",
        f"\tstp x19, x20, [sp, #{save_off + 0}]",
        f"\tstp x21, x22, [sp, #{save_off + 16}]",
        f"\tstp x23, x24, [sp, #{save_off + 32}]",
        f"\tstp x25, x26, [sp, #{save_off + 48}]",
        f"\tstp x27, x28, [sp, #{save_off + 64}]",
        f"\tstr x30, [sp, #{save_off + 80}]",
        f"\tstp d8, d9, [sp, #{save_off + 96}]",
        f"\tstp d10, d11, [sp, #{save_off + 112}]",
        f"\tstp d12, d13, [sp, #{save_off + 128}]",
        f"\tstp d14, d15, [sp, #{save_off + 144}]",
        # Load constant table pointer and loop-invariant constants
        "\tadrp x6, .Lcrypto_k",
        "\tadd x6, x6, :lo12:.Lcrypto_k",
        "\tldp w19, w20, [x0, #96]",       # r3_a_base, r3_e_base
        "\tldp w21, w22, [x0, #104]",      # w18_base, w19_base
        "\tlsl w23, w2, #1",               # stride2
        "\tadd w24, w23, w2",              # stride3
        f"\tmovz w25, #0x{K60_H7 & 0xFFFF:04x}",
        f"\tmovk w25, #0x{(K60_H7 >> 16) & 0xFFFF:04x}, lsl #16",
        f"\tldp q{V_MID_ABCD}, q{V_MID_EFGH}, [x0, #64]",
        f"\tldr q{V_P1_SU0_W3}, [x0, #48]",
        f"\tldp q{V_INIT2_ABCD}, q{V_INIT2_EFGH}, [x6, #{OFF_INIT2_ABCD}]",
        f"\tldp q{V_PAD_W1}, q{V_PAD1_W3}, [x6, #{OFF_PAD_W1}]",
        f"\tldp q{V_PAD2_W3}, q{V_P2_SU0_W3_BASE}, [x6, #{OFF_PAD2_W3}]",
        *zero_buf,
        "\tmov w7, wzr",
        "\t.p2align 6",
        f"{lbl_loop}:",
        *loop_body,
        # Epilogue: evaluate the final group (groups - 1) sitting in [sp]
        *scalar_check,
        "\tcbz w26, 1f",
        "\tsub w7, w3, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"\tb {lbl_done}",
        "1:",
        "\tstr w3, [x5]",
        "\tmov w0, wzr",
        f"\tb {lbl_done}",
        f"{lbl_hit_prev}:",
        "\tsub w7, w7, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"{lbl_done}:",
        f"\tldp d14, d15, [sp, #{save_off + 144}]",
        f"\tldp d12, d13, [sp, #{save_off + 128}]",
        f"\tldp d10, d11, [sp, #{save_off + 112}]",
        f"\tldp d8, d9, [sp, #{save_off + 96}]",
        f"\tldr x30, [sp, #{save_off + 80}]",
        f"\tldp x27, x28, [sp, #{save_off + 64}]",
        f"\tldp x25, x26, [sp, #{save_off + 48}]",
        f"\tldp x23, x24, [sp, #{save_off + 32}]",
        f"\tldp x21, x22, [sp, #{save_off + 16}]",
        f"\tldp x19, x20, [sp, #{save_off + 0}]",
        f"\tadd sp, sp, #{frame_size}",
        "\t.cfi_def_cfa_offset 0",
        "\tret",
        f"{lbl_empty}:",
        "\tstr wzr, [x5]",
        "\tmov w0, wzr",
        "\tret",
        "\t.cfi_endproc",
        f"\t.size {name}, .-{name}",
        "",
    ]

    # Collect static metrics on the inner loop body
    real_insns = [
        s.strip() for s in loop_body
        if s.strip() and not s.strip().startswith("//") and not s.strip().startswith(".")
    ]
    v0_count = sum(1 for s in real_insns if is_v0_op(s))
    load_count = sum(1 for s in real_insns if s.split()[0] in ("ldr", "ldp"))
    store_count = sum(1 for s in real_insns if s.split()[0] in ("str", "stp"))
    v0_pos = [i for i, s in enumerate(real_insns) if is_v0_op(s)]
    max_gap = 0
    if v0_pos:
        for a, b in zip(v0_pos, v0_pos[1:]):
            max_gap = max(max_gap, b - a - 1)
        wrap_gap = (len(real_insns) - 1 - v0_pos[-1]) + v0_pos[0]
        max_gap = max(max_gap, wrap_gap)
    stats = {
        "loop_insns": len(real_insns),
        "insns_per_nonce": len(real_insns) / 3.0,
        "v0_ops": v0_count,
        "v0_per_nonce": v0_count / 3.0,
        "loads_per_nonce": load_count / 3.0,
        "stores_per_nonce": store_count / 3.0,
        "ipc_at_v0": len(real_insns) / float(v0_count),
        "max_non_v0_gap": max_gap,
    }
    return lines, stats


def emit_scalar_check_r60_lanes() -> list[list[str]]:
    """Return [lane0, lane1, lane2] for compact round-60 check (cset w26 on lane 0)."""
    l0 = emit_scalar_check_r60_lane(0)
    assert l0[-2] == "\tcset w9, ls" and l0[-1] == "\torr w26, w26, w9, lsl #0"
    l0 = l0[:-2] + ["\tcset w26, ls"]
    return [l0, emit_scalar_check_r60_lane(1), emit_scalar_check_r60_lane(2)]


def emit_scalar_check_r60_compact() -> list[str]:
    """Compact 3-lane round-60 check (cset w26 directly on lane 0, saving 2 insns)."""
    lanes = emit_scalar_check_r60_lanes()
    return lanes[0] + lanes[1] + lanes[2]


def _emit_str_w(reg: str, off: int) -> str:
    assert -256 <= off <= 255
    if off < 0:
        return f"\tstur {reg}, [x29, #{off}]"
    return f"\tstr {reg}, [x29, #{off}]"


def _emit_stp_w(r1: str, r2: str, off: int) -> str:
    assert -256 <= off <= 252 and off % 4 == 0
    return f"\tstp {r1}, {r2}, [x29, #{off}]"


def emit_p1_prep_lane_chunks(li: int, rel_base: int, level: int) -> list[list[str]]:
    """Compute Pass 1 a4, e4, and schedule words into [x29 + rel_base] as atomic chunks.

    level:
      0 = s31 : W[18..31]
      1 = s35 : W[18..35]
      2 = s36 : W[18..35] + su0(W[20..23], W[24..27])
      3 = s40 : W[18..35] + su0(W[20..23], W[24..27]) + su0(W[24..27], W[28..31])

    Loop-invariant inputs:
      x0  = prep pointer
      w1  = nonce for the target group (already advanced before lane 0 in the loop)
      w2  = stride, w23 = stride2
      w5  = w32_base (used when level >= 1)
      w19 = r3_a_base, w20 = r3_e_base, w21 = w18_base, w22 = w19_base
      x29 = centered P1_BUF pointer

    Invariant: scratch registers w27 and w30 are ALWAYS dead at every chunk boundary
    so p2_early's scalar su0 (which touches ONLY w27, w30) can safely interleave
    between chunks without any register conflict.
    """
    chunks: list[list[str]] = []

    if li == 0:
        chunks.append(["\trev w8, w1"])
    elif li == 1:
        chunks.append(["\tadd w8, w1, w2", "\trev w8, w8"])
    else:
        chunks.append(["\tadd w8, w1, w23", "\trev w8, w8"])

    # a4, e4
    chunks.append([
        "\tadd w9, w8, w19",
        "\tadd w10, w8, w20",
        _emit_str_w("w9", rel_base + 0),
        _emit_str_w("w10", rel_base + 16),
    ])
    # W[18] = w18_base + s0(w3), W[19] = w19_base + w3
    chunks.append([
        "\tror w9, w8, #7",
        "\teor w9, w9, w8, ror #18",
        "\teor w9, w9, w8, lsr #3",
        "\tadd w9, w9, w21",
    ])
    chunks.append([
        "\tadd w10, w8, w22",
        _emit_stp_w("w9", "w10", rel_base + 40),
    ])
    # W[20] = 0x80000000 ^ s1(W[18]), W[21] = s1(W[19])
    chunks.append([
        "\tror w11, w9, #17",
        "\teor w11, w11, w9, ror #19",
        "\teor w11, w11, w9, lsr #10",
        "\teor w11, w11, #0x80000000",
    ])
    chunks.append([
        "\tror w12, w10, #17",
        "\teor w12, w12, w10, ror #19",
        "\teor w12, w12, w10, lsr #10",
        _emit_stp_w("w11", "w12", rel_base + 48),
    ])
    # W[22] = 640 + s1(W[20])
    chunks.append([
        "\tror w13, w11, #17",
        "\teor w13, w13, w11, ror #19",
        "\teor w13, w13, w11, lsr #10",
        "\tadd w13, w13, #640",
    ])
    # W[23] = w16 + s1(W[21]) (atomic across w27 load/use; w28 = w17 stays live)
    chunks.append([
        "\tldp w27, w28, [x0, #32]",
        "\tror w14, w12, #17",
        "\teor w14, w14, w12, ror #19",
        "\teor w14, w14, w12, lsr #10",
        "\tadd w14, w14, w27",
        _emit_stp_w("w13", "w14", rel_base + 56),
    ])
    # W[24] = w17 + s1(W[22])
    chunks.append([
        "\tror w15, w13, #17",
        "\teor w15, w15, w13, ror #19",
        "\teor w15, w15, w13, lsr #10",
        "\tadd w15, w15, w28",
    ])
    if level >= 2:
        # su0_36 = sha256su0(W[20..23], W[24..27]) while W[20..24] are live in w11..w15
        chunks.append([
            "\tror w27, w12, #7",
            "\teor w27, w27, w12, ror #18",
            "\teor w27, w27, w12, lsr #3",
            "\tadd w16, w11, w27",
        ])
        chunks.append([
            "\tror w27, w13, #7",
            "\teor w27, w27, w13, ror #18",
            "\teor w27, w27, w13, lsr #3",
            "\tadd w17, w12, w27",
            _emit_stp_w("w16", "w17", rel_base + 112),
        ])
        chunks.append([
            "\tror w27, w14, #7",
            "\teor w27, w27, w14, ror #18",
            "\teor w27, w27, w14, lsr #3",
            "\tadd w16, w13, w27",
        ])
        chunks.append([
            "\tror w27, w15, #7",
            "\teor w27, w27, w15, ror #18",
            "\teor w27, w27, w15, lsr #3",
            "\tadd w17, w14, w27",
            _emit_stp_w("w16", "w17", rel_base + 120),
        ])
    # W[25] = W[18] + s1(W[23])
    chunks.append([
        "\tror w16, w14, #17",
        "\teor w16, w16, w14, ror #19",
        "\teor w16, w16, w14, lsr #10",
        "\tadd w16, w16, w9",
        _emit_stp_w("w15", "w16", rel_base + 64),
    ])
    # W[26] = W[19] + s1(W[24]), W[27] = W[20] + s1(W[25])
    chunks.append([
        "\tror w17, w15, #17",
        "\teor w17, w17, w15, ror #19",
        "\teor w17, w17, w15, lsr #10",
        "\tadd w17, w17, w10",
    ])
    chunks.append([
        "\tror w8, w16, #17",
        "\teor w8, w8, w16, ror #19",
        "\teor w8, w8, w16, lsr #10",
        "\tadd w8, w8, w11",
        _emit_stp_w("w17", "w8", rel_base + 72),
    ])
    # W[28] = W[21] + s1(W[26]), W[29] = W[22] + s1(W[27])
    chunks.append([
        "\tror w27, w17, #17",
        "\teor w27, w27, w17, ror #19",
        "\teor w27, w27, w17, lsr #10",
        "\tadd w12, w12, w27",
    ])
    chunks.append([
        "\tror w27, w8, #17",
        "\teor w27, w27, w8, ror #19",
        "\teor w27, w27, w8, lsr #10",
        "\tadd w13, w13, w27",
        _emit_stp_w("w12", "w13", rel_base + 80),
    ])
    if level >= 3:
        # su0_40 = sha256su0(W[24..27], W[28..31]) while W[24..28] live in w15,w16,w17,w8,w12
        chunks.append([
            "\tror w30, w16, #7",
            "\teor w30, w30, w16, ror #18",
            "\teor w30, w30, w16, lsr #3",
            "\tadd w30, w15, w30",
            "\tror w27, w17, #7",
            "\teor w27, w27, w17, ror #18",
            "\teor w27, w27, w17, lsr #3",
            "\tadd w27, w16, w27",
            _emit_stp_w("w30", "w27", rel_base + 128),
        ])
        chunks.append([
            "\tror w30, w8, #7",
            "\teor w30, w30, w8, ror #18",
            "\teor w30, w30, w8, lsr #3",
            "\tadd w30, w17, w30",
            "\tror w27, w12, #7",
            "\teor w27, w27, w12, ror #18",
            "\teor w27, w27, w12, lsr #3",
            "\tadd w27, w8, w27",
            _emit_stp_w("w30", "w27", rel_base + 136),
        ])
    # W[30] = SIGMA0_640 + W[23] + s1(W[28]), W[31] = w31_base + W[24] + s1(W[29])
    # Keep ldp w27,w30 through W[31] add in one chunk so w30 is dead at boundary
    chunks.append([
        "\tldp w27, w30, [x0, #56]",
        "\tadd w14, w14, w27",
        "\tror w27, w12, #17",
        "\teor w27, w27, w12, ror #19",
        "\teor w27, w27, w12, lsr #10",
        "\tadd w14, w14, w27",
        "\tadd w15, w15, w30",
    ])
    chunks.append([
        "\tror w27, w13, #17",
        "\teor w27, w27, w13, ror #19",
        "\teor w27, w27, w13, lsr #10",
        "\tadd w15, w15, w27",
        _emit_stp_w("w14", "w15", rel_base + 88),
    ])
    if level >= 1:
        # W[32] = w32_base(w5) + W[25] + s1(W[30])
        chunks.append([
            "\tadd w16, w16, w5",
            "\tror w27, w14, #17",
            "\teor w27, w27, w14, ror #19",
            "\teor w27, w27, w14, lsr #10",
            "\tadd w16, w16, w27",
        ])
        if level >= 4:
            # su0_44 = sha256su0(W[28..31], W[32..35]) while W[28..32] live in w12..w16
            chunks.append([
                "\tror w30, w13, #7",
                "\teor w30, w30, w13, ror #18",
                "\teor w30, w30, w13, lsr #3",
                "\tadd w30, w12, w30",
                "\tror w27, w14, #7",
                "\teor w27, w27, w14, ror #18",
                "\teor w27, w27, w14, lsr #3",
                "\tadd w27, w13, w27",
                _emit_stp_w("w30", "w27", rel_base + 144),
            ])
            chunks.append([
                "\tror w30, w15, #7",
                "\teor w30, w30, w15, ror #18",
                "\teor w30, w30, w15, lsr #3",
                "\tadd w30, w14, w30",
                "\tror w27, w16, #7",
                "\teor w27, w27, w16, ror #18",
                "\teor w27, w27, w16, lsr #3",
                "\tadd w27, w15, w27",
                _emit_stp_w("w30", "w27", rel_base + 152),
            ])
        # W[33] = w17 + s0(W[18]) + W[26] + s1(W[31])
        chunks.append([
            "\tror w27, w9, #7",
            "\teor w27, w27, w9, ror #18",
            "\teor w27, w27, w9, lsr #3",
            "\tadd w17, w17, w28",
            "\tadd w17, w17, w27",
        ])
        chunks.append([
            "\tror w30, w15, #17",
            "\teor w30, w30, w15, ror #19",
            "\teor w30, w30, w15, lsr #10",
            "\tadd w17, w17, w30",
            _emit_stp_w("w16", "w17", rel_base + 96),
        ])
        # W[34] = W[18] + s0(W[19]) + W[27] + s1(W[32])
        chunks.append([
            "\tror w27, w10, #7",
            "\teor w27, w27, w10, ror #18",
            "\teor w27, w27, w10, lsr #3",
            "\tadd w8, w8, w9",
            "\tadd w8, w8, w27",
        ])
        chunks.append([
            "\tror w30, w16, #17",
            "\teor w30, w30, w16, ror #19",
            "\teor w30, w30, w16, lsr #10",
            "\tadd w8, w8, w30",
        ])
        # W[35] = W[19] + s0(W[20]) + W[28] + s1(W[33])
        chunks.append([
            "\tror w27, w11, #7",
            "\teor w27, w27, w11, ror #18",
            "\teor w27, w27, w11, lsr #3",
            "\tadd w12, w12, w10",
            "\tadd w12, w12, w27",
        ])
        chunks.append([
            "\tror w30, w17, #17",
            "\teor w30, w30, w17, ror #19",
            "\teor w30, w30, w17, lsr #10",
            "\tadd w12, w12, w30",
            _emit_stp_w("w8", "w12", rel_base + 104),
        ])
    return chunks


def emit_pass1_pipelined(p1_off: int, lane_stride: int,
                         level: int) -> tuple[list[str], list[str]]:
    """Return (p1_read_part, p1_rest_part) for software-pipelined Pass 1 schedule.

    All reads from P1_BUF complete inside p1_read_part so p1_prep for group g+1
    can safely overwrite P1_BUF inside p1_rest_part.
    ZERO GPR usage in both parts!
    """
    p1_read = [
        f"\tldp q0, q1, [sp, #{p1_off + 0 * lane_stride}]",
        f"\tldp q6, q7, [sp, #{p1_off + 1 * lane_stride}]",
        f"\tldp q12, q13, [sp, #{p1_off + 2 * lane_stride}]",
    ]
    # Rounds 4..7 (V_P1_WK4) interleaved with W[16..23] loads from P1_BUF
    for li in range(3):
        a, e, w0, w1 = LANES[li][0], LANES[li][1], LANES[li][2], LANES[li][3]
        p1_read.append(f"\tmov v{SAVED}.16b, v{a}.16b")
        p1_read.append(f"\tldp q{w0}, q{w1}, [sp, #{p1_off + li * lane_stride + 32}]")
        p1_read.append(f"\tsha256h q{a}, q{e}, v{V_P1_WK4}.4s")
        p1_read.append(f"\tsha256h2 q{e}, q{SAVED}, v{V_P1_WK4}.4s")

    # Rounds 8..11 (V_P1_WK8) interleaved with W[24..31] loads + k_p1_wk12 load
    for li in range(3):
        a, e, w2, w3 = LANES[li][0], LANES[li][1], LANES[li][4], LANES[li][5]
        p1_read.append(f"\tmov v{SAVED}.16b, v{a}.16b")
        p1_read.append(f"\tldp q{w2}, q{w3}, [sp, #{p1_off + li * lane_stride + 64}]")
        p1_read.append(f"\tsha256h q{a}, q{e}, v{V_P1_WK8}.4s")
        if li == 2:
            p1_read.append(f"\tldr q{KA}, [x6, #{OFF_P1_WK12}]")
        p1_read.append(f"\tsha256h2 q{e}, q{SAVED}, v{V_P1_WK8}.4s")

    # Rounds 12..15 (KA = k_p1_wk12) + preload K16/K20 and lane 0 W[16..19]+K16
    p1_read += emit_rounds3_const(
        KA, preload_next=[
            f"\tldp q{KA}, q{KB}, [x6, #{OFF_K16}]",
            f"\tadd v{WKA}.4s, v{LANES[0][2]}.4s, v{KA}.4s",
        ]
    )

    p1_rest: list[str] = []
    a0, e0, w0_0, w1_0, w2_0, w3_0 = LANES[0]
    a1, e1, w0_1, w1_1, w2_1, w3_1 = LANES[1]
    a2, e2, w0_2, w1_2, w2_2, w3_2 = LANES[2]

    if level >= 1:
        # Quad 16..19: load precomputed W[32..35] from P1_BUF after each w0 is consumed
        p1_read += [
            f"\tmov v{SAVED}.16b, v{a0}.16b",
            f"\tadd v{WKB}.4s, v{w0_1}.4s, v{KA}.4s",
            f"\tsha256h q{a0}, q{e0}, v{WKA}.4s",
            f"\tldr q{w0_0}, [sp, #{p1_off + 0 * lane_stride + 96}]",
            f"\tsha256h2 q{e0}, q{SAVED}, v{WKA}.4s",

            f"\tmov v{SAVED}.16b, v{a1}.16b",
            f"\tadd v{WKA}.4s, v{w0_2}.4s, v{KA}.4s",
            f"\tsha256h q{a1}, q{e1}, v{WKB}.4s",
            f"\tldr q{w0_1}, [sp, #{p1_off + 1 * lane_stride + 96}]",
            f"\tldr q{w0_2}, [sp, #{p1_off + 2 * lane_stride + 96}]",
            f"\tsha256h2 q{e1}, q{SAVED}, v{WKB}.4s",

            f"\tmov v{SAVED}.16b, v{a2}.16b",
            f"\tsha256h q{a2}, q{e2}, v{WKA}.4s",
            f"\tsha256h2 q{e2}, q{SAVED}, v{WKA}.4s",
            f"\tadd v{WKA}.4s, v{w1_0}.4s, v{KB}.4s",
        ]

    if level >= 2:
        # Quad 20..23: load precomputed su0_36 from P1_BUF instead of sha256su0(w1, w2)
        p1_read += [
            f"\tmov v{SAVED}.16b, v{a0}.16b",
            f"\tadd v{WKB}.4s, v{w1_1}.4s, v{KB}.4s",
            f"\tsha256h q{a0}, q{e0}, v{WKA}.4s",
            f"\tldr q{w1_0}, [sp, #{p1_off + 0 * lane_stride + 112}]",
            f"\tsha256h2 q{e0}, q{SAVED}, v{WKA}.4s",

            f"\tmov v{SAVED}.16b, v{a1}.16b",
            f"\tadd v{WKA}.4s, v{w1_2}.4s, v{KB}.4s",
            f"\tsha256h q{a1}, q{e1}, v{WKB}.4s",
            f"\tldr q{w1_1}, [sp, #{p1_off + 1 * lane_stride + 112}]",
            f"\tldr q{w1_2}, [sp, #{p1_off + 2 * lane_stride + 112}]",
            f"\tsha256h2 q{e1}, q{SAVED}, v{WKB}.4s",

            f"\tmov v{SAVED}.16b, v{a2}.16b",
            f"\tldp q{KA}, q{KB}, [x6, #{OFF_K24}]",
            f"\tsha256h q{a2}, q{e2}, v{WKA}.4s",
            f"\tsha256h2 q{e2}, q{SAVED}, v{WKA}.4s",
        ]
        q20_su1 = [
            f"\tsha256su1 v{w1_0}.4s, v{w3_0}.4s, v{w0_0}.4s",
            f"\tsha256su1 v{w1_1}.4s, v{w3_1}.4s, v{w0_1}.4s",
            f"\tadd v{WKA}.4s, v{w2_0}.4s, v{KA}.4s",
            f"\tsha256su1 v{w1_2}.4s, v{w3_2}.4s, v{w0_2}.4s",
        ]
        if level == 2:
            p1_rest += q20_su1
        else:
            p1_read += q20_su1

    if level >= 3:
        # Quad 24..27: load precomputed su0_40 from P1_BUF instead of sha256su0(w2, w3)
        p1_read += [
            f"\tmov v{SAVED}.16b, v{a0}.16b",
            f"\tadd v{WKB}.4s, v{w2_1}.4s, v{KA}.4s",
            f"\tsha256h q{a0}, q{e0}, v{WKA}.4s",
            f"\tldr q{w2_0}, [sp, #{p1_off + 0 * lane_stride + 128}]",
            f"\tsha256h2 q{e0}, q{SAVED}, v{WKA}.4s",

            f"\tmov v{SAVED}.16b, v{a1}.16b",
            f"\tadd v{WKA}.4s, v{w2_2}.4s, v{KA}.4s",
            f"\tsha256h q{a1}, q{e1}, v{WKB}.4s",
            f"\tldr q{w2_1}, [sp, #{p1_off + 1 * lane_stride + 128}]",
            f"\tldr q{w2_2}, [sp, #{p1_off + 2 * lane_stride + 128}]",
            f"\tsha256h2 q{e1}, q{SAVED}, v{WKB}.4s",

            f"\tmov v{SAVED}.16b, v{a2}.16b",
            f"\tsha256h q{a2}, q{e2}, v{WKA}.4s",
            f"\tsha256h2 q{e2}, q{SAVED}, v{WKA}.4s",
        ]
        p1_rest += [
            f"\tsha256su1 v{w2_0}.4s, v{w0_0}.4s, v{w1_0}.4s",
            f"\tsha256su1 v{w2_1}.4s, v{w0_1}.4s, v{w1_1}.4s",
            f"\tadd v{WKA}.4s, v{w3_0}.4s, v{KB}.4s",
            f"\tsha256su1 v{w2_2}.4s, v{w0_2}.4s, v{w1_2}.4s",
        ]

    all_quads_16_47 = [
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K24}]", (1, 2, 3, 0), 2, KA),
        (2, KA, None, (2, 3, 0, 1), 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K32}]", (3, 0, 1, 2), 0, KA),
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K40}]", (1, 2, 3, 0), 2, KA),
        (2, KA, None, (2, 3, 0, 1), 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K48}]", (3, 0, 1, 2), 0, KA),
    ]
    quads_rest = all_quads_16_47[level:]

    for w_slot, kreg, ld, sched, nw, nk in quads_rest:
        p1_rest += emit_rounds3_var(
            w_slot, kreg, load_pair=ld, post_sched=sched,
            next_w_slot=nw, next_kreg=nk, wk0_preloaded=True
        )

    quads_48_63 = [
        (0, KA, None, 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K56}]", 2, KA),
        (2, KA, None, 3, KB),
    ]
    for w_slot, kreg, ld, nw, nk in quads_48_63:
        p1_rest += emit_rounds3_var(
            w_slot, kreg, load_pair=ld, post_sched=None,
            next_w_slot=nw, next_kreg=nk, wk0_preloaded=True
        )

    # Quad 60..63 (w3) interleaved with lane 0 feed-forward to hide 4-cycle
    # sha256h/h2 -> add(midstate) -> add(K0) latency into Pass 2 Quad 0.
    p1_rest += [
        f"\tmov v{SAVED}.16b, v{a0}.16b",
        f"\tadd v{WKB}.4s, v{w3_1}.4s, v{KB}.4s",
        f"\tsha256h q{a0}, q{e0}, v{WKA}.4s",
        f"\tsha256h2 q{e0}, q{SAVED}, v{WKA}.4s",

        f"\tmov v{SAVED}.16b, v{a1}.16b",
        f"\tadd v{WKA}.4s, v{w3_2}.4s, v{KB}.4s",
        f"\tsha256h q{a1}, q{e1}, v{WKB}.4s",
        f"\tsha256h2 q{e1}, q{SAVED}, v{WKB}.4s",

        f"\tadd v{w0_0}.4s, v{a0}.4s, v{V_MID_ABCD}.4s",
        f"\tadd v{w1_0}.4s, v{e0}.4s, v{V_MID_EFGH}.4s",
        f"\tmov v{a0}.16b, v{V_INIT2_ABCD}.16b",
        f"\tmov v{e0}.16b, v{V_INIT2_EFGH}.16b",

        f"\tmov v{SAVED}.16b, v{a2}.16b",
        f"\tldp q{KA}, q{KB}, [x6, #{OFF_K0}]",
        f"\tsha256h q{a2}, q{e2}, v{WKA}.4s",
        f"\tsha256h2 q{e2}, q{SAVED}, v{WKA}.4s",

        f"\tadd v{w0_1}.4s, v{a1}.4s, v{V_MID_ABCD}.4s",
        f"\tadd v{w1_1}.4s, v{e1}.4s, v{V_MID_EFGH}.4s",
        f"\tmov v{a1}.16b, v{V_INIT2_ABCD}.16b",
        f"\tmov v{e1}.16b, v{V_INIT2_EFGH}.16b",

        f"\tadd v{w0_2}.4s, v{a2}.4s, v{V_MID_ABCD}.4s",
        f"\tadd v{w1_2}.4s, v{e2}.4s, v{V_MID_EFGH}.4s",
        f"\tmov v{a2}.16b, v{V_INIT2_ABCD}.16b",
        f"\tmov v{e2}.16b, v{V_INIT2_EFGH}.16b",
    ]

    return p1_read, p1_rest


def emit_pass2_early_v2() -> tuple[list[str], set[int]]:
    """Pass 2 rounds 0..15 using ONLY w27/w30 for scalar W[28..31] su0.

    Returns (insns, blocked_v0_indices) where blocked_v0_indices marks V0 ops
    inside which w27 or w30 is live, so atomic p1_prep chunks can safely
    interleave at every other V0 slot across Pass 2 rounds 0..15.
    """
    insns: list[str] = []
    blocked: set[int] = set()

    def add_line(line: str, lock: bool = False) -> None:
        idx = len(insns)
        insns.append(line)
        if lock and is_v0_op(line):
            blocked.add(idx)

    # Quad 0: rounds 0..3 + W[16..19] (ZERO GPR usage)
    for line in emit_rounds3_var(0, KA, wk0_preloaded=False):
        add_line(line)
    for li in range(3):
        add_line(f"\tsha256su0 v{LANES[li][2]}.4s, v{LANES[li][3]}.4s")
    for li in range(3):
        if li == 2:
            add_line(f"\tadd v{WKA}.4s, v{LANES[0][3]}.4s, v{KB}.4s")
        add_line(f"\tsha256su1 v{LANES[li][2]}.4s, v{V_PAD_W1}.4s, v{V_PAD2_W3}.4s")

    # Quad 1: rounds 4..7 (ZERO GPR usage) + W[20..23] + lane 0 scalar W[28..31] su0
    for line in emit_rounds3_var(
        1, KB, load_pair=f"\tldp q{KA}, q{KB}, [x6, #{OFF_P2_WK8}]", wk0_preloaded=True
    ):
        add_line(line)

    # Lane 0 W[28..31] su0 using w27, w30 (w27 live across 5 V0 ops, dead at end)
    add_line(f"\tfmov w27, s{LANES[0][2]}")
    add_line(f"\tsha256su0 v{LANES[0][3]}.4s, v{V_PAD_W1}.4s", lock=True)
    add_line(f"\tmov v{LANES[0][5]}.16b, v{V_P2_SU0_W3_BASE}.16b")
    add_line(f"\tsha256su0 v{LANES[1][3]}.4s, v{V_PAD_W1}.4s", lock=True)
    add_line(f"\tmov v{LANES[1][5]}.16b, v{V_P2_SU0_W3_BASE}.16b")
    add_line(f"\tsha256su0 v{LANES[2][3]}.4s, v{V_PAD_W1}.4s", lock=True)
    add_line("\tror w30, w27, #7")
    add_line("\teor w30, w30, w27, ror #18")
    add_line(f"\tsha256su1 v{LANES[0][3]}.4s, v{V_PAD2_W3}.4s, v{LANES[0][2]}.4s", lock=True)
    add_line("\teor w30, w30, w27, lsr #3")
    add_line("\tadd w30, w30, #256")
    add_line(f"\tsha256su1 v{LANES[1][3]}.4s, v{V_PAD2_W3}.4s, v{LANES[1][2]}.4s", lock=True)
    add_line(f"\tmov v{LANES[0][5]}.s[3], w30")  # w27, w30 now DEAD
    add_line(f"\tsha256su1 v{LANES[2][3]}.4s, v{V_PAD2_W3}.4s, v{LANES[2][2]}.4s")

    # Quad 2: rounds 8..11 + lane 1 & lane 2 scalar W[28..31] su0 + W[24..27]
    a0, e0 = LANES[0][0], LANES[0][1]
    a1, e1 = LANES[1][0], LANES[1][1]
    a2, e2 = LANES[2][0], LANES[2][1]
    add_line(f"\tmov v{SAVED}.16b, v{a0}.16b")
    add_line(f"\tfmov w27, s{LANES[1][2]}")
    add_line(f"\tsha256h q{a0}, q{e0}, v{KA}.4s", lock=True)
    add_line(f"\tsha256h2 q{e0}, q{SAVED}, v{KA}.4s", lock=True)
    add_line(f"\tmov v{SAVED}.16b, v{a1}.16b")
    add_line("\tror w30, w27, #7")
    add_line("\teor w30, w30, w27, ror #18")
    add_line(f"\tsha256h q{a1}, q{e1}, v{KA}.4s", lock=True)
    add_line("\teor w30, w30, w27, lsr #3")
    add_line("\tadd w30, w30, #256")
    add_line(f"\tsha256h2 q{e1}, q{SAVED}, v{KA}.4s", lock=True)
    add_line(f"\tmov v{LANES[1][5]}.s[3], w30")  # w27, w30 now DEAD
    add_line(f"\tmov v{SAVED}.16b, v{a2}.16b")
    add_line(f"\tfmov w27, s{LANES[2][2]}")
    add_line(f"\tmov v{LANES[2][5]}.16b, v{V_P2_SU0_W3_BASE}.16b")
    add_line(f"\tsha256h q{a2}, q{e2}, v{KA}.4s", lock=True)
    add_line(f"\tmov v{LANES[0][4]}.16b, v{V_PAD_W1}.16b")
    add_line(f"\tsha256h2 q{e2}, q{SAVED}, v{KA}.4s", lock=True)
    add_line(f"\tmov v{LANES[1][4]}.16b, v{V_PAD_W1}.16b")
    add_line("\tror w30, w27, #7")
    add_line("\teor w30, w30, w27, ror #18")
    add_line(f"\tsha256su1 v{LANES[0][4]}.4s, v{LANES[0][2]}.4s, v{LANES[0][3]}.4s", lock=True)
    add_line(f"\tmov v{LANES[2][4]}.16b, v{V_PAD_W1}.16b")
    add_line("\teor w30, w30, w27, lsr #3")
    add_line("\tadd w30, w30, #256")
    add_line(f"\tsha256su1 v{LANES[1][4]}.4s, v{LANES[1][2]}.4s, v{LANES[1][3]}.4s", lock=True)
    add_line(f"\tmov v{LANES[2][5]}.s[3], w30")  # w27, w30 now DEAD
    add_line(f"\tsha256su1 v{LANES[2][4]}.4s, v{LANES[2][2]}.4s, v{LANES[2][3]}.4s")

    # Quad 3: rounds 12..15 + W[28..31] (ZERO GPR usage)
    for line in emit_rounds3_const(
        KB, preload_next=[f"\tldp q{KA}, q{KB}, [x6, #{OFF_K16}]"]
    ):
        add_line(line)
    for li in range(3):
        if li == 2:
            add_line(f"\tadd v{WKA}.4s, v{LANES[0][2]}.4s, v{KA}.4s")
        add_line(f"\tsha256su1 v{LANES[li][5]}.4s, v{LANES[li][3]}.4s, v{LANES[li][4]}.4s")

    return insns, blocked


def emit_pass2_main_r60_hoisted() -> tuple[list[str], list[str]]:
    """Pass 2 rounds 16..59h2 with lane 0..1 w2/w3/w1 stores hoisted into rounds 44..55.

    Returns (p2_head, p2_tail):
      p2_head covers rounds 16..55 (with lane 0 w2/w3/w1 stored in Quad 44..47 and
      lane 1 w2/w3/w1 stored in Quad 52..55 once r60_check has finished reading them).
      p2_tail covers rounds 56..59h2 with lane 2 w2/w3/w1 and all three abcd/efgh saves.
    """
    p2_head: list[str] = []
    quads_16_43 = [
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K24}]", (1, 2, 3, 0), 2, KA),
        (2, KA, None, (2, 3, 0, 1), 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K32}]", (3, 0, 1, 2), 0, KA),
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K40}]", (1, 2, 3, 0), 2, KA),
        (2, KA, None, (2, 3, 0, 1), 3, KB),
    ]
    for w_slot, kreg, ld, sched, nw, nk in quads_16_43:
        p2_head += emit_rounds3_var(
            w_slot, kreg, load_pair=ld, post_sched=sched,
            next_w_slot=nw, next_kreg=nk, wk0_preloaded=True
        )

    a0, e0, _, w1_0, w2_0, w3_0 = LANES[0]
    a1, e1, _, w1_1, w2_1, w3_1 = LANES[1]
    a2, e2, _, w1_2, w2_2, w3_2 = LANES[2]

    # Quad 44..47: save lane 0 w2/w3/w1 into R60_BUF[0] (r60_check lane 0 already done)
    p2_head += emit_rounds3_var(
        3, KB, load_pair=f"\tldp q{KA}, q{KB}, [x6, #{OFF_K48}]", post_sched=None,
        next_w_slot=0, next_kreg=KA, wk0_preloaded=True
    )
    p2_head += [
        f"\tstr q{w2_0}, [sp, #32]",
        f"\tstp d{w3_0}, d{w1_0}, [sp, #48]",
    ]
    # Quad 48..51
    p2_head += emit_rounds3_var(
        0, KA, load_pair=None, post_sched=None,
        next_w_slot=1, next_kreg=KB, wk0_preloaded=True
    )
    # Quad 52..55: save lane 1 w2/w3/w1 into R60_BUF[1] (r60_check lane 1 already done)
    p2_head += emit_rounds3_var(
        1, KB, load_pair=f"\tldr q{KA}, [x6, #{OFF_K56}]", post_sched=None,
        next_w_slot=2, next_kreg=KA, wk0_preloaded=True
    )
    p2_head += [
        f"\tstr q{w2_1}, [sp, #96]",
        f"\tstp d{w3_1}, d{w1_1}, [sp, #112]",
    ]

    # Quad 56..59: sha256h2 only + lane 2 w2/w3/w1 + compact abcd/efgh saves
    p2_tail = [
        f"\tadd v{WKB}.4s, v{w2_1}.4s, v{KA}.4s",
        f"\tstr q{w2_2}, [sp, #160]",
        f"\tsha256h2 q{e0}, q{a0}, v{WKA}.4s",
        f"\tadd v{WKA}.4s, v{w2_2}.4s, v{KA}.4s",
        f"\tstp d{w3_2}, d{w1_2}, [sp, #176]",
        "\tcmp w7, w3",
        f"\tsha256h2 q{e1}, q{a1}, v{WKB}.4s",
        "\tcsel w26, wzr, w26, eq",
        f"\tstp q{a0}, q{e0}, [sp, #0]",
        f"\tsha256h2 q{e2}, q{a2}, v{WKA}.4s",
        f"\tstp q{a1}, q{e1}, [sp, #64]",
        f"\tstp q{a2}, q{e2}, [sp, #128]",
    ]
    return p2_head, p2_tail


def interleave_chunks(crypto_insns: list[str], scalar_chunks: list[list[str]],
                      blocked_v0: set[int]) -> list[str]:
    """Spread atomic scalar_chunks across open V0 ops weighted by spare decode capacity.

    Schedule quads (~1.58 crypto insns/V0) have ~2.4 spare decode slots per cycle
    on Cortex-A76's 4-wide frontend, whereas schedule-free quads and Pass 1->2
    feed-forward (~2.2-2.5 crypto insns/V0) have less spare decode capacity.
    Weighting each open V0 slot by its local spare decode capacity flattens the
    sliding-window IPC below 4.0 across the entire loop.
    """
    if not scalar_chunks:
        return list(crypto_insns)
    all_v0 = [i for i, insn in enumerate(crypto_insns) if is_v0_op(insn)]
    open_v0 = [i for i in all_v0 if i not in blocked_v0]
    assert open_v0, "No open V0 slots for interleaving"

    total_sc = sum(len(ch) for ch in scalar_chunks)
    target_ipc = (len(crypto_insns) + total_sc) / float(len(all_v0))
    # Compute smoothed local crypto density (6-V0-slot window) for each V0 slot
    slot_cost = [
        all_v0[k] - (all_v0[k - 1] if k > 0 else -1)
        for k in range(len(all_v0))
    ]
    v0_pos_to_k = {idx: k for k, idx in enumerate(all_v0)}
    weights: dict[int, float] = {}
    total_weight = 0.0
    for i in open_v0:
        k = v0_pos_to_k[i]
        lo = max(0, k - 3)
        hi = min(len(all_v0), k + 3)
        avg_crypto = sum(slot_cost[lo:hi]) / float(hi - lo)
        w = max(0.0, target_ipc - avg_crypto)
        weights[i] = w
        total_weight += w

    out: list[str] = []
    chunk_idx = 0
    sc_emitted = 0
    cum_weight = 0.0
    for idx, insn in enumerate(crypto_insns):
        out.append(insn)
        w = weights.get(idx)
        if w is not None:
            cum_weight += w
            target_sc = int((cum_weight * total_sc) / total_weight + 0.5)
            while chunk_idx < len(scalar_chunks) and sc_emitted < target_sc:
                ch = scalar_chunks[chunk_idx]
                out.extend(ch)
                sc_emitted += len(ch)
                chunk_idx += 1
    while chunk_idx < len(scalar_chunks):
        out.extend(scalar_chunks[chunk_idx])
        chunk_idx += 1
    return out


def _verify_pipelined_loop(name: str, loop_body: list[str], p1_off: int,
                           lane_stride: int, center_off: int) -> tuple[int, int]:
    """Static verification of buffer ordering, w27/w30 safety, and store-load gaps.

    Returns (min_r60_wrap_gap, min_p1_wrap_gap) in instructions.
    """
    real = [
        s.strip() for s in loop_body
        if s.strip() and not s.strip().startswith("//") and not s.strip().startswith(".")
    ]
    n = len(real)

    r60_reads: dict[int, list[int]] = {0: [], 1: [], 2: []}
    r60_writes: dict[int, list[int]] = {0: [], 1: [], 2: []}
    r60_sub_reads: dict[tuple[int, int], list[int]] = {(l, s): [] for l in range(3) for s in (0, 1)}
    r60_sub_writes: dict[tuple[int, int], list[int]] = {(l, s): [] for l in range(3) for s in (0, 1)}
    p1_reads: dict[int, list[int]] = {0: [], 1: [], 2: []}
    p1_writes: dict[int, list[int]] = {0: [], 1: [], 2: []}

    for i, insn in enumerate(real):
        op = insn.split()[0]
        if "[sp" in insn:
            off_str = insn.split("#")[1].split("]")[0] if "#" in insn else "0"
            off = int(off_str)
            if 0 <= off < p1_off:
                li = off // 64
                sub = 0 if (off % 64) < 32 else 1  # 0: abcd/efgh, 1: w2/w3/w1
                if op in ("ldr", "ldp", "ldur"):
                    r60_reads[li].append(i)
                    r60_sub_reads[(li, sub)].append(i)
                elif op in ("str", "stp", "stur"):
                    r60_writes[li].append(i)
                    r60_sub_writes[(li, sub)].append(i)
            elif off >= p1_off:
                li = (off - p1_off) // lane_stride
                if op in ("ldr", "ldp", "ldur"):
                    p1_reads[li].append(i)
                elif op in ("str", "stp", "stur"):
                    p1_writes[li].append(i)
        elif "[x29" in insn:
            off_str = insn.split("#")[1].split("]")[0] if "#" in insn else "0"
            abs_off = center_off + int(off_str)
            li = abs_off // lane_stride
            assert 0 <= li < 3, f"{name}: x29 offset out of range at {insn}"
            if op in ("str", "stp", "stur"):
                p1_writes[li].append(i)

    # 1. Intra-iteration anti-dependence: all reads of R60_BUF[li] finish before any write
    for li in range(3):
        assert r60_reads[li] and r60_writes[li], f"{name}: missing R60_BUF[{li}] accesses"
        assert max(r60_reads[li]) < min(r60_writes[li]), (
            f"{name}: R60_BUF[{li}] write at {min(r60_writes[li])} before last read at {max(r60_reads[li])}"
        )
        assert p1_reads[li] and p1_writes[li], f"{name}: missing P1_BUF[{li}] accesses"
        assert max(p1_reads[li]) < min(p1_writes[li]), (
            f"{name}: P1_BUF[{li}] write at {min(p1_writes[li])} before last read at {max(p1_reads[li])}"
        )

    # 2. Wrap-around store->load distances (prev iteration's matching write -> next iter's read)
    min_r60_gap = min(
        (n - max(r60_sub_writes[(li, sub)])) + min(r60_sub_reads[(li, sub)])
        for li in range(3) for sub in (0, 1)
    )
    min_p1_gap = min((n - max(p1_writes[li])) + min(p1_reads[li]) for li in range(3))
    assert min_r60_gap >= 80, f"{name}: R60_BUF store->load wrap gap too small ({min_r60_gap})"
    assert min_p1_gap >= 100, f"{name}: P1_BUF store->load wrap gap too small ({min_p1_gap})"
    return min_r60_gap, min_p1_gap


def emit_chunk_function_pipelined(name: str, level: int) -> tuple[list[str], dict]:
    """Emit 3-way SHA2 chunk scanner with hazard-free software-pipelined Pass 1 schedule."""
    r60_bytes = 192
    lane_strides = {0: 96, 1: 112, 2: 128, 3: 144}
    center_offs = {0: 96, 1: 112, 2: 128, 3: 192}
    lane_stride = lane_strides[level]
    center_off = center_offs[level]
    p1_off = r60_bytes
    p1_bytes = 3 * lane_stride
    save_off = p1_off + p1_bytes
    # 12 GPRs (x19..x30 = 96B) + 8 FPRs (d8..d15 = 64B) + saved x5 (16B) = 176B
    frame_size = save_off + 176
    assert frame_size % 16 == 0

    lbl_loop = f".L{name}_loop"
    lbl_hit_prev = f".L{name}_hit_prev"
    lbl_done = f".L{name}_done"
    lbl_empty = f".L{name}_empty"

    p1_read, p1_rest = emit_pass1_pipelined(p1_off, lane_stride, level)
    p2_early, p2e_blocked = emit_pass2_early_v2()
    p2_head, p2_tail = emit_pass2_main_r60_hoisted()

    r60_lanes = emit_scalar_check_r60_lanes()
    r60_all = r60_lanes[0] + r60_lanes[1] + r60_lanes[2]

    prep_chunks = (
        [["\tadd w1, w1, w24"]]
        + emit_p1_prep_lane_chunks(0, 0 * lane_stride - center_off, level)
        + emit_p1_prep_lane_chunks(1, 1 * lane_stride - center_off, level)
        + emit_p1_prep_lane_chunks(2, 2 * lane_stride - center_off, level)
    )

    if level == 3:
        # For s40 (91 V0 ops/nonce), p1_read spans 39 V0 ops (Quads 4..27):
        # keep first 22 V0 ops clean so R60_BUF drains, then run r60_check
        # lane 0 in the last 17 V0 ops to keep unified region < 4.0 IPC.
        v0_seen = 0
        split_idx = 0
        for idx, insn in enumerate(p1_read):
            if is_v0_op(insn):
                v0_seen += 1
                if v0_seen == 22:
                    split_idx = idx + 1
                    break
        p1_read_head = p1_read[:split_idx]
        p1_read_tail = p1_read[split_idx:]
        p1_read_sched = p1_read_head + interleave_scalar(p1_read_tail, r60_lanes[0])
        r60_unified_chunks = [[s] for s in (r60_lanes[1] + r60_lanes[2])]
    else:
        p1_read_sched = p1_read
        r60_unified_chunks = [[s] for s in r60_all]

    # Unified hazard-free crypto region: p1_rest_head + p2_early + p2_head
    # Keep final 8 feed-forward insns of p1_rest un-interleaved for minimal P1->P2 gap.
    p1_rest_head = p1_rest[:-8]
    p1_rest_tail = p1_rest[-8:]
    unified_crypto = p1_rest_head + p1_rest_tail + p2_early + p2_head
    p2e_offset = len(p1_rest_head) + len(p1_rest_tail)
    unified_blocked = {p2e_offset + idx for idx in p2e_blocked}
    # Avoid placing a scalar chunk immediately before the 8 Pass 1->2 feed-forward ops
    unified_blocked.add(len(p1_rest_head) - 1)
    # Do not insert scalar instructions inside p1_rest_tail (0 V0 ops anyway)
    # Schedule all 3 p1_prep lanes FIRST (draining P1_BUF >150-340 insns before next
    # p1_read), then r60_check SECOND (starting >600 insns after prev R60_BUF write).
    unified_sched = interleave_chunks(
        unified_crypto, prep_chunks + r60_unified_chunks, unified_blocked
    )

    loop_body = (
        p1_read_sched
        + unified_sched
        + p2_tail
        + [
            f"\tcbnz w26, {lbl_hit_prev}",
            "\tsubs w7, w7, #1",
            f"\tb.ne {lbl_loop}",
        ]
    )

    min_r60_gap, min_p1_gap = _verify_pipelined_loop(
        name, loop_body, p1_off, lane_stride, center_off
    )

    zero_r60 = [f"\tstp xzr, xzr, [sp, #{off}]" for off in range(0, r60_bytes, 16)]
    init_p1_templates = [
        "\tldp q0, q1, [x0]",
        "\tldr q2, [x0, #32]",
    ]
    for li in range(3):
        b = p1_off + li * lane_stride
        init_p1_templates.append(f"\tstp q0, q1, [sp, #{b}]")
        init_p1_templates.append(f"\tstr q2, [sp, #{b + 32}]")
    init_group0: list[str] = []
    for li in range(3):
        for ch in emit_p1_prep_lane_chunks(li, li * lane_stride - center_off, level):
            init_group0.extend(ch)

    lines = [
        "\t.text",
        f"\t.hidden {name}",
        f"\t.globl {name}",
        "\t.p2align 6",
        f"\t.type {name}, %function",
        f"{name}:",
        "\t.cfi_startproc",
        f"\tcbz w3, {lbl_empty}",
        f"\tsub sp, sp, #{frame_size}",
        f"\t.cfi_def_cfa_offset {frame_size}",
        f"\tadd x9, sp, #{save_off}",
        "\tstp x19, x20, [x9, #0]",
        "\tstp x21, x22, [x9, #16]",
        "\tstp x23, x24, [x9, #32]",
        "\tstp x25, x26, [x9, #48]",
        "\tstp x27, x28, [x9, #64]",
        "\tstp x29, x30, [x9, #80]",
        "\tstp d8, d9, [x9, #96]",
        "\tstp d10, d11, [x9, #112]",
        "\tstp d12, d13, [x9, #128]",
        "\tstp d14, d15, [x9, #144]",
        "\tstr x5, [x9, #160]",
        # Load constant table pointer and loop-invariant constants
        "\tadrp x6, .Lcrypto_k",
        "\tadd x6, x6, :lo12:.Lcrypto_k",
        "\tldp w19, w20, [x0, #96]",       # r3_a_base, r3_e_base
        "\tldp w21, w22, [x0, #104]",      # w18_base, w19_base
        "\tldr w5, [x0, #112]",            # w32_base
        "\tlsl w23, w2, #1",               # stride2
        "\tadd w24, w23, w2",              # stride3
        f"\tmovz w25, #0x{K60_H7 & 0xFFFF:04x}",
        f"\tmovk w25, #0x{(K60_H7 >> 16) & 0xFFFF:04x}, lsl #16",
        f"\tadd x29, sp, #{p1_off + center_off}",
        f"\tldp q{V_MID_ABCD}, q{V_MID_EFGH}, [x0, #64]",
        f"\tldp q{V_INIT2_ABCD}, q{V_INIT2_EFGH}, [x6, #{OFF_INIT2_ABCD}]",
        f"\tldr q{V_PAD_W1}, [x6, #{OFF_PAD_W1}]",
        f"\tldp q{V_P1_WK4}, q{V_P1_WK8}, [x6, #{OFF_P1_WK4}]",
        f"\tldp q{V_PAD2_W3}, q{V_P2_SU0_W3_BASE}, [x6, #{OFF_PAD2_W3}]",
        *zero_r60,
        *init_p1_templates,
        *init_group0,
        "\tmov w7, w3",
        "\t.p2align 6",
        f"{lbl_loop}:",
        *loop_body,
        # Epilogue: evaluate the final group (groups - 1) sitting in R60_BUF [sp]
        *r60_all,
        f"\tldr x5, [sp, #{save_off + 160}]",
        "\tcbz w26, 1f",
        "\tsub w7, w3, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"\tb {lbl_done}",
        "1:",
        "\tstr w3, [x5]",
        "\tmov w0, wzr",
        f"\tb {lbl_done}",
        f"{lbl_hit_prev}:",
        f"\tldr x5, [sp, #{save_off + 160}]",
        "\tsub w7, w3, w7",
        "\tsub w7, w7, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"{lbl_done}:",
        f"\tadd x9, sp, #{save_off}",
        "\tldp d14, d15, [x9, #144]",
        "\tldp d12, d13, [x9, #128]",
        "\tldp d10, d11, [x9, #112]",
        "\tldp d8, d9, [x9, #96]",
        "\tldp x29, x30, [x9, #80]",
        "\tldp x27, x28, [x9, #64]",
        "\tldp x25, x26, [x9, #48]",
        "\tldp x23, x24, [x9, #32]",
        "\tldp x21, x22, [x9, #16]",
        "\tldp x19, x20, [x9, #0]",
        f"\tadd sp, sp, #{frame_size}",
        "\t.cfi_def_cfa_offset 0",
        "\tret",
        f"{lbl_empty}:",
        "\tstr wzr, [x5]",
        "\tmov w0, wzr",
        "\tret",
        "\t.cfi_endproc",
        f"\t.size {name}, .-{name}",
        "",
    ]

    real_insns = [
        s.strip() for s in loop_body
        if s.strip() and not s.strip().startswith("//") and not s.strip().startswith(".")
    ]
    v0_count = sum(1 for s in real_insns if is_v0_op(s))
    load_count = sum(1 for s in real_insns if s.split()[0] in ("ldr", "ldp", "ldur"))
    store_count = sum(1 for s in real_insns if s.split()[0] in ("str", "stp", "stur"))
    v0_pos = [i for i, s in enumerate(real_insns) if is_v0_op(s)]
    max_gap = 0
    if v0_pos:
        for a, b in zip(v0_pos, v0_pos[1:]):
            max_gap = max(max_gap, b - a - 1)
        wrap_gap = (len(real_insns) - 1 - v0_pos[-1]) + v0_pos[0]
        max_gap = max(max_gap, wrap_gap)
    stats = {
        "loop_insns": len(real_insns),
        "insns_per_nonce": len(real_insns) / 3.0,
        "v0_ops": v0_count,
        "v0_per_nonce": v0_count / 3.0,
        "loads_per_nonce": load_count / 3.0,
        "stores_per_nonce": store_count / 3.0,
        "ipc_at_v0": len(real_insns) / float(v0_count),
        "max_non_v0_gap": max_gap,
        "min_r60_gap": min_r60_gap,
        "min_p1_gap": min_p1_gap,
    }
    return lines, stats


# ---------------------------------------------------------------------------
# Round 2: NEON V1-offloaded SHA256SU0 + early K loads + zero-gap Pass 1->2
# ---------------------------------------------------------------------------

VSIG = 27  # V_PAD_W1 repurposed as V1 sigma0 result during P1 Q16..47 & P2 Q12..59
VT1 = 29   # V_PAD2_W3 repurposed as V1 scratch
VT2 = 31   # V_P2_SU0_W3_BASE repurposed as V1 scratch

V1_OPS = ("add", "mov", "movi", "ext", "ushr", "sli", "eor", "fmov")


def is_vec_non_v0_op(insn: str) -> bool:
    s = insn.lstrip()
    if not s or s.startswith("//") or s.startswith("."):
        return False
    parts = s.split()
    op = parts[0]
    if op not in V1_OPS:
        return False
    if op == "fmov":
        return True
    # Distinguish vector add/mov/eor from scalar GPR add/mov/eor
    return len(parts) > 1 and (parts[1].startswith("v") or parts[1].startswith("q"))


def emit_v1_sigma0(li: int, s0: int, s1: int) -> list[str]:
    """Compute v27 = sigma0(ext(LANES[li][2+s0], LANES[li][2+s1], #4)) on ASIMD V1."""
    r0 = LANES[li][2 + s0]
    r1 = LANES[li][2 + s1]
    return [
        f"\text v{VT1}.16b, v{r0}.16b, v{r1}.16b, #4",
        f"\tushr v{VSIG}.4s, v{VT1}.4s, #7",
        f"\tushr v{VT2}.4s, v{VT1}.4s, #18",
        f"\tsli v{VSIG}.4s, v{VT1}.4s, #25",
        f"\tsli v{VT2}.4s, v{VT1}.4s, #14",
        f"\tushr v{VT1}.4s, v{VT1}.4s, #3",
        f"\teor v{VSIG}.16b, v{VSIG}.16b, v{VT2}.16b",
        f"\teor v{VSIG}.16b, v{VSIG}.16b, v{VT1}.16b",
    ]


def emit_rounds3_var_v1(
    w_slot: int,
    kreg: int,
    load_pair=None,
    early_loads=None,
    post_sched=None,
    next_w_slot=None,
    next_kreg=None,
    wk0_preloaded: bool = False,
    v1_su0_lane=None,
    prep_next_v1=None,
) -> list[str]:
    """3-way rounds with optional early K/const loads, per-lane V1-su0, and next-quad V1 prep."""
    insns: list[str] = []
    w0 = LANES[0][2 + w_slot]
    w1 = LANES[1][2 + w_slot]
    w2 = LANES[2][2 + w_slot]
    a0, e0 = LANES[0][0], LANES[0][1]
    a1, e1 = LANES[1][0], LANES[1][1]
    a2, e2 = LANES[2][0], LANES[2][1]

    if not wk0_preloaded:
        insns.append(f"\tadd v{WKA}.4s, v{w0}.4s, v{kreg}.4s")
    insns.append(f"\tmov v{SAVED}.16b, v{a0}.16b")
    insns.append(f"\tadd v{WKB}.4s, v{w1}.4s, v{kreg}.4s")
    if early_loads:
        insns.extend(early_loads)
    insns.append(f"\tsha256h q{a0}, q{e0}, v{WKA}.4s")
    if v1_su0_lane == 0:
        insns.append(f"\tadd v{w0}.4s, v{w0}.4s, v{VSIG}.4s")
    elif v1_su0_lane == 1:
        insns.append(f"\tadd v{w1}.4s, v{w1}.4s, v{VSIG}.4s")
    insns.append(f"\tsha256h2 q{e0}, q{SAVED}, v{WKA}.4s")

    insns.append(f"\tmov v{SAVED}.16b, v{a1}.16b")
    insns.append(f"\tadd v{WKA}.4s, v{w2}.4s, v{kreg}.4s")
    insns.append(f"\tsha256h q{a1}, q{e1}, v{WKB}.4s")
    if v1_su0_lane == 2:
        insns.append(f"\tadd v{w2}.4s, v{w2}.4s, v{VSIG}.4s")
    insns.append(f"\tsha256h2 q{e1}, q{SAVED}, v{WKB}.4s")

    insns.append(f"\tmov v{SAVED}.16b, v{a2}.16b")
    if load_pair is not None:
        insns.append(load_pair)
    insns.append(f"\tsha256h q{a2}, q{e2}, v{WKA}.4s")
    insns.append(f"\tsha256h2 q{e2}, q{SAVED}, v{WKA}.4s")

    if post_sched is not None:
        s0, s1, s2, s3 = post_sched
        assert s0 == w_slot
        sched_insns: list[str] = []
        if v1_su0_lane is not None:
            others = [j for j in range(3) if j != v1_su0_lane]
            su0_lanes = others
            su1_lanes = [v1_su0_lane, others[0], others[1]]
        else:
            su0_lanes = [0, 1, 2]
            su1_lanes = [0, 1, 2]
        for li in su0_lanes:
            sched_insns.append(f"\tsha256su0 v{LANES[li][2 + s0]}.4s, v{LANES[li][2 + s1]}.4s")
        for idx_l, li in enumerate(su1_lanes):
            if idx_l == 2 and next_w_slot is not None and next_kreg is not None:
                nw0 = LANES[0][2 + next_w_slot]
                sched_insns.append(f"\tadd v{WKA}.4s, v{nw0}.4s, v{next_kreg}.4s")
            sched_insns.append(
                f"\tsha256su1 v{LANES[li][2 + s0]}.4s, "
                f"v{LANES[li][2 + s2]}.4s, v{LANES[li][2 + s3]}.4s"
            )
        if prep_next_v1 is not None:
            n_li, n_s0, n_s1 = prep_next_v1
            assert n_s0 != s0 and n_s1 != s0, "prep_next_v1 must not read slot written by post_sched"
            sched_insns = interleave_scalar(sched_insns, emit_v1_sigma0(n_li, n_s0, n_s1))
        insns.extend(sched_insns)
    else:
        assert v1_su0_lane is None and prep_next_v1 is None
        if next_w_slot is not None and next_kreg is not None:
            nw0 = LANES[0][2 + next_w_slot]
            insns.append(f"\tadd v{WKA}.4s, v{nw0}.4s, v{next_kreg}.4s")

    return insns


def emit_p1_q60_and_p2_early_v1(p2_q16_v1_lane=None) -> tuple[list[str], set[int]]:
    """Pass 1 Quad 60..63 flowing seamlessly into Pass 2 rounds 0..15.

    - Early-loads K0/K4 before Pass 1 lane 1 finishes (hiding 7-cycle ldp latency).
    - Eliminates 3x mov vSAVED in Pass 2 Quad 0 by passing qV_INIT2_ABCD directly.
    - Interleaves Pass 1 lane 1/2 feed-forward with Pass 2 Quad 0 so V0 never idles.
    - Uses only w27/w30 for Pass 2 W[28..31] scalar su0 (tracked in blocked_v0).
    - Optionally preps Pass 2 Q16..19 V1-su0 during Q12..15 after V_PAD* are dead.
    """
    insns: list[str] = []
    blocked: set[int] = set()

    def add_line(line: str, lock: bool = False) -> None:
        idx = len(insns)
        insns.append(line)
        if lock and is_v0_op(line):
            blocked.add(idx)

    a0, e0, w0_0, w1_0, _, w3_0 = LANES[0]
    a1, e1, w0_1, w1_1, _, w3_1 = LANES[1]
    a2, e2, w0_2, w1_2, _, w3_2 = LANES[2]

    # Pass 1 Quad 60..63 (KB = K60, WKA = w3_0 + K60 preloaded)
    add_line(f"\tmov v{SAVED}.16b, v{a0}.16b")
    add_line(f"\tadd v{WKB}.4s, v{w3_1}.4s, v{KB}.4s")
    add_line(f"\tsha256h q{a0}, q{e0}, v{WKA}.4s")
    add_line(f"\tsha256h2 q{e0}, q{SAVED}, v{WKA}.4s")

    add_line(f"\tmov v{SAVED}.16b, v{a1}.16b")
    add_line(f"\tadd v{WKA}.4s, v{w3_2}.4s, v{KB}.4s")
    add_line(f"\tldp q{KA}, q{KB}, [x6, #{OFF_K0}]")  # K0, K4 loaded 5+ V0 cycles early
    add_line(f"\tsha256h q{a1}, q{e1}, v{WKB}.4s")
    add_line(f"\tsha256h2 q{e1}, q{SAVED}, v{WKB}.4s")

    add_line(f"\tmov v{SAVED}.16b, v{a2}.16b")
    add_line(f"\tadd v{w0_0}.4s, v{a0}.4s, v{V_MID_ABCD}.4s")
    add_line(f"\tadd v{w1_0}.4s, v{e0}.4s, v{V_MID_EFGH}.4s")
    add_line(f"\tsha256h q{a2}, q{e2}, v{WKA}.4s")
    add_line(f"\tmov v{a0}.16b, v{V_INIT2_ABCD}.16b")
    add_line(f"\tmov v{e0}.16b, v{V_INIT2_EFGH}.16b")
    add_line(f"\tsha256h2 q{e2}, q{SAVED}, v{WKA}.4s")

    # Zero-gap Pass 2 Quad 0..3 (qV_INIT2_ABCD passed directly to sha256h2!)
    add_line(f"\tadd v{WKA}.4s, v{w0_0}.4s, v{KA}.4s")
    add_line(f"\tadd v{w0_1}.4s, v{a1}.4s, v{V_MID_ABCD}.4s")
    add_line(f"\tadd v{w1_1}.4s, v{e1}.4s, v{V_MID_EFGH}.4s")
    add_line(f"\tmov v{a1}.16b, v{V_INIT2_ABCD}.16b")
    add_line(f"\tmov v{e1}.16b, v{V_INIT2_EFGH}.16b")
    add_line(f"\tsha256h q{a0}, q{e0}, v{WKA}.4s")
    add_line(f"\tadd v{WKB}.4s, v{w0_1}.4s, v{KA}.4s")
    add_line(f"\tsha256h2 q{e0}, q{V_INIT2_ABCD}, v{WKA}.4s")

    add_line(f"\tadd v{w0_2}.4s, v{a2}.4s, v{V_MID_ABCD}.4s")
    add_line(f"\tadd v{w1_2}.4s, v{e2}.4s, v{V_MID_EFGH}.4s")
    add_line(f"\tsha256h q{a1}, q{e1}, v{WKB}.4s")
    add_line(f"\tmov v{a2}.16b, v{V_INIT2_ABCD}.16b")
    add_line(f"\tmov v{e2}.16b, v{V_INIT2_EFGH}.16b")
    add_line(f"\tsha256h2 q{e1}, q{V_INIT2_ABCD}, v{WKB}.4s")

    add_line(f"\tadd v{WKA}.4s, v{w0_2}.4s, v{KA}.4s")
    add_line(f"\tsha256h q{a2}, q{e2}, v{WKA}.4s")
    add_line(f"\tsha256h2 q{e2}, q{V_INIT2_ABCD}, v{WKA}.4s")

    # Pass 2 Quad 0..3 schedule: W[16..19]
    for li in range(3):
        add_line(f"\tsha256su0 v{LANES[li][2]}.4s, v{LANES[li][3]}.4s")
    for li in range(3):
        if li == 2:
            add_line(f"\tadd v{WKA}.4s, v{LANES[0][3]}.4s, v{KB}.4s")
        add_line(f"\tsha256su1 v{LANES[li][2]}.4s, v{V_PAD_W1}.4s, v{V_PAD2_W3}.4s")

    # Pass 2 Quad 1 (rounds 4..7) + W[20..23] + lane 0 scalar W[28..31] su0
    for line in emit_rounds3_var(
        1, KB, load_pair=f"\tldp q{KA}, q{KB}, [x6, #{OFF_P2_WK8}]", wk0_preloaded=True
    ):
        add_line(line)

    add_line(f"\tfmov w27, s{LANES[0][2]}")
    add_line(f"\tsha256su0 v{LANES[0][3]}.4s, v{V_PAD_W1}.4s", lock=True)
    add_line(f"\tmov v{LANES[0][5]}.16b, v{V_P2_SU0_W3_BASE}.16b")
    add_line(f"\tsha256su0 v{LANES[1][3]}.4s, v{V_PAD_W1}.4s", lock=True)
    add_line(f"\tmov v{LANES[1][5]}.16b, v{V_P2_SU0_W3_BASE}.16b")
    add_line(f"\tsha256su0 v{LANES[2][3]}.4s, v{V_PAD_W1}.4s", lock=True)
    add_line("\tror w30, w27, #7")
    add_line("\teor w30, w30, w27, ror #18")
    add_line(f"\tsha256su1 v{LANES[0][3]}.4s, v{V_PAD2_W3}.4s, v{LANES[0][2]}.4s", lock=True)
    add_line("\teor w30, w30, w27, lsr #3")
    add_line("\tadd w30, w30, #256")
    add_line(f"\tsha256su1 v{LANES[1][3]}.4s, v{V_PAD2_W3}.4s, v{LANES[1][2]}.4s", lock=True)
    add_line(f"\tmov v{LANES[0][5]}.s[3], w30")
    add_line(f"\tsha256su1 v{LANES[2][3]}.4s, v{V_PAD2_W3}.4s, v{LANES[2][2]}.4s")

    # Pass 2 Quad 2 (rounds 8..11) + lane 1 & 2 scalar W[28..31] su0 + W[24..27]
    add_line(f"\tmov v{SAVED}.16b, v{a0}.16b")
    add_line(f"\tfmov w27, s{LANES[1][2]}")
    add_line(f"\tsha256h q{a0}, q{e0}, v{KA}.4s", lock=True)
    add_line(f"\tsha256h2 q{e0}, q{SAVED}, v{KA}.4s", lock=True)
    add_line(f"\tmov v{SAVED}.16b, v{a1}.16b")
    add_line("\tror w30, w27, #7")
    add_line("\teor w30, w30, w27, ror #18")
    add_line(f"\tsha256h q{a1}, q{e1}, v{KA}.4s", lock=True)
    add_line("\teor w30, w30, w27, lsr #3")
    add_line("\tadd w30, w30, #256")
    add_line(f"\tsha256h2 q{e1}, q{SAVED}, v{KA}.4s", lock=True)
    add_line(f"\tmov v{LANES[1][5]}.s[3], w30")
    add_line(f"\tmov v{SAVED}.16b, v{a2}.16b")
    add_line(f"\tfmov w27, s{LANES[2][2]}")
    add_line(f"\tmov v{LANES[2][5]}.16b, v{V_P2_SU0_W3_BASE}.16b")
    add_line(f"\tsha256h q{a2}, q{e2}, v{KA}.4s", lock=True)
    add_line(f"\tmov v{LANES[0][4]}.16b, v{V_PAD_W1}.16b")
    add_line(f"\tsha256h2 q{e2}, q{SAVED}, v{KA}.4s", lock=True)
    add_line(f"\tmov v{LANES[1][4]}.16b, v{V_PAD_W1}.16b")
    add_line("\tror w30, w27, #7")
    add_line("\teor w30, w30, w27, ror #18")
    add_line(f"\tsha256su1 v{LANES[0][4]}.4s, v{LANES[0][2]}.4s, v{LANES[0][3]}.4s", lock=True)
    add_line(f"\tmov v{LANES[2][4]}.16b, v{V_PAD_W1}.16b")
    add_line("\teor w30, w30, w27, lsr #3")
    add_line("\tadd w30, w30, #256")
    add_line(f"\tsha256su1 v{LANES[1][4]}.4s, v{LANES[1][2]}.4s, v{LANES[1][3]}.4s", lock=True)
    add_line(f"\tmov v{LANES[2][5]}.s[3], w30")
    add_line(f"\tsha256su1 v{LANES[2][4]}.4s, v{LANES[2][2]}.4s, v{LANES[2][3]}.4s")
    # V_PAD_W1 (v27), V_PAD2_W3 (v29), V_P2_SU0_W3_BASE (v31) are now DEAD!

    # Pass 2 Quad 3 (rounds 12..15) + W[28..31] + optional V1-su0 prep for Pass 2 Q16..19
    q3_insns = emit_rounds3_const(
        KB, preload_next=[f"\tldp q{KA}, q{KB}, [x6, #{OFF_K16}]"]
    )
    for li in range(3):
        if li == 2:
            q3_insns.append(f"\tadd v{WKA}.4s, v{LANES[0][2]}.4s, v{KA}.4s")
        q3_insns.append(f"\tsha256su1 v{LANES[li][5]}.4s, v{LANES[li][3]}.4s, v{LANES[li][4]}.4s")
    if p2_q16_v1_lane is not None:
        q3_insns = interleave_scalar(q3_insns, emit_v1_sigma0(p2_q16_v1_lane, 0, 1))
    for line in q3_insns:
        add_line(line)

    return insns, blocked


def emit_pass1_pipelined_v1(
    p1_off: int,
    lane_stride: int,
    level: int,
    p1_v1_map: dict[int, int],
) -> tuple[list[str], list[str]]:
    """Pass 1 rounds 4..59 for pipelined V1-su0 kernels (ends at Q56..59; Q60..63 is in p2_early_v1).

    p1_v1_map maps quad index in all_quads_16_47 (0..7) -> lane index (0..2) offloaded to V1.
    """
    assert level in (0, 1)
    p1_read = [
        f"\tldp q0, q1, [sp, #{p1_off + 0 * lane_stride}]",
        f"\tldp q6, q7, [sp, #{p1_off + 1 * lane_stride}]",
        f"\tldp q12, q13, [sp, #{p1_off + 2 * lane_stride}]",
    ]
    # Rounds 4..7 (V_P1_WK4) + W[16..23] loads + early loads of k_p1_wk12 (into KB) and K16 (into KA)
    for li in range(3):
        a, e, w0, w1 = LANES[li][0], LANES[li][1], LANES[li][2], LANES[li][3]
        p1_read.append(f"\tmov v{SAVED}.16b, v{a}.16b")
        p1_read.append(f"\tldp q{w0}, q{w1}, [sp, #{p1_off + li * lane_stride + 32}]")
        p1_read.append(f"\tsha256h q{a}, q{e}, v{V_P1_WK4}.4s")
        if li == 0:
            p1_read.append(f"\tldr q{KB}, [x6, #{OFF_P1_WK12}]")
        elif li == 1:
            p1_read.append(f"\tldr q{KA}, [x6, #{OFF_K16}]")
        p1_read.append(f"\tsha256h2 q{e}, q{SAVED}, v{V_P1_WK4}.4s")

    # Rounds 8..11 (V_P1_WK8) + W[24..31] loads
    for li in range(3):
        a, e, w2, w3 = LANES[li][0], LANES[li][1], LANES[li][4], LANES[li][5]
        p1_read.append(f"\tmov v{SAVED}.16b, v{a}.16b")
        p1_read.append(f"\tldp q{w2}, q{w3}, [sp, #{p1_off + li * lane_stride + 64}]")
        p1_read.append(f"\tsha256h q{a}, q{e}, v{V_P1_WK8}.4s")
        p1_read.append(f"\tsha256h2 q{e}, q{SAVED}, v{V_P1_WK8}.4s")

    # Rounds 12..15 (KB = k_p1_wk12) + early load of K20 into KB + preload Q16..19 lane 0 wk
    q12_insns = emit_rounds3_const(
        KB, preload_next=[
            f"\tldr q{KB}, [x6, #{OFF_K20}]",
            f"\tadd v{WKA}.4s, v{LANES[0][2]}.4s, v{KA}.4s",
        ]
    )
    if level == 1 and 1 in p1_v1_map:
        # w1 (W[20..23]) and w2 (W[24..27]) are already loaded; prep Q20..23 V1-su0 here!
        q12_insns = interleave_scalar(q12_insns, emit_v1_sigma0(p1_v1_map[1], 1, 2))
    p1_read.extend(q12_insns)

    a0, e0, w0_0, w1_0, w2_0, w3_0 = LANES[0]
    a1, e1, w0_1, w1_1, w2_1, w3_1 = LANES[1]
    a2, e2, w0_2, w1_2, w2_2, w3_2 = LANES[2]

    if level == 1:
        p1_read += [
            f"\tmov v{SAVED}.16b, v{a0}.16b",
            f"\tadd v{WKB}.4s, v{w0_1}.4s, v{KA}.4s",
            f"\tsha256h q{a0}, q{e0}, v{WKA}.4s",
            f"\tldr q{w0_0}, [sp, #{p1_off + 0 * lane_stride + 96}]",
            f"\tsha256h2 q{e0}, q{SAVED}, v{WKA}.4s",

            f"\tmov v{SAVED}.16b, v{a1}.16b",
            f"\tadd v{WKA}.4s, v{w0_2}.4s, v{KA}.4s",
            f"\tsha256h q{a1}, q{e1}, v{WKB}.4s",
            f"\tldr q{w0_1}, [sp, #{p1_off + 1 * lane_stride + 96}]",
            f"\tldr q{w0_2}, [sp, #{p1_off + 2 * lane_stride + 96}]",
            f"\tsha256h2 q{e1}, q{SAVED}, v{WKB}.4s",

            f"\tmov v{SAVED}.16b, v{a2}.16b",
            f"\tsha256h q{a2}, q{e2}, v{WKA}.4s",
            f"\tsha256h2 q{e2}, q{SAVED}, v{WKA}.4s",
            f"\tadd v{WKA}.4s, v{w1_0}.4s, v{KB}.4s",
        ]

    all_quads_16_47 = [
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K24}]", (1, 2, 3, 0), 2, KA),
        (2, KA, None, (2, 3, 0, 1), 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K32}]", (3, 0, 1, 2), 0, KA),
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K40}]", (1, 2, 3, 0), 2, KA),
        (2, KA, None, (2, 3, 0, 1), 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K48}]", (3, 0, 1, 2), 0, KA),
    ]

    p1_rest: list[str] = []
    for q_idx in range(level, 8):
        w_slot, kreg, ld, sched, nw, nk = all_quads_16_47[q_idx]
        v1_lane = p1_v1_map.get(q_idx)
        prep_next = None
        if (q_idx + 1) in p1_v1_map:
            nxt_slot = all_quads_16_47[q_idx + 1][0]
            prep_next = (p1_v1_map[q_idx + 1], nxt_slot, (nxt_slot + 1) & 3)
        p1_rest += emit_rounds3_var_v1(
            w_slot, kreg, load_pair=ld, post_sched=sched,
            next_w_slot=nw, next_kreg=nk, wk0_preloaded=True,
            v1_su0_lane=v1_lane, prep_next_v1=prep_next,
        )

    # Pass 1 rounds 48..59 (schedule-free): split K56/K60 into early ldr q + reload Pass 2 consts
    p1_rest += emit_rounds3_var_v1(
        0, KA, early_loads=[f"\tldr q{V_PAD_W1}, [x6, #{OFF_PAD_W1}]"],
        next_w_slot=1, next_kreg=KB, wk0_preloaded=True,
    )
    p1_rest += emit_rounds3_var_v1(
        1, KB, early_loads=[
            f"\tldr q{KA}, [x6, #{OFF_K56}]",
            f"\tldp q{V_PAD2_W3}, q{V_P2_SU0_W3_BASE}, [x6, #{OFF_PAD2_W3}]",
        ],
        next_w_slot=2, next_kreg=KA, wk0_preloaded=True,
    )
    p1_rest += emit_rounds3_var_v1(
        2, KA, early_loads=[f"\tldr q{KB}, [x6, #{OFF_K60}]"],
        next_w_slot=3, next_kreg=KB, wk0_preloaded=True,
    )

    return p1_read, p1_rest


def emit_pass2_main_r60_hoisted_v1(
    p2_v1_map: dict[int, int],
    reload_pad_w1: bool = False,
) -> tuple[list[str], list[str]]:
    """Pass 2 rounds 16..59h2 with V1-su0, early K loads, and hoisted R60_BUF saves."""
    quads_16_43 = [
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K24}]", (1, 2, 3, 0), 2, KA),
        (2, KA, None, (2, 3, 0, 1), 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K32}]", (3, 0, 1, 2), 0, KA),
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K40}]", (1, 2, 3, 0), 2, KA),
        (2, KA, None, (2, 3, 0, 1), 3, KB),
    ]
    p2_head: list[str] = []
    for q_idx, (w_slot, kreg, ld, sched, nw, nk) in enumerate(quads_16_43):
        v1_lane = p2_v1_map.get(q_idx)
        prep_next = None
        if (q_idx + 1) in p2_v1_map:
            nxt_slot = quads_16_43[q_idx + 1][0]
            prep_next = (p2_v1_map[q_idx + 1], nxt_slot, (nxt_slot + 1) & 3)
        p2_head += emit_rounds3_var_v1(
            w_slot, kreg, load_pair=ld, post_sched=sched,
            next_w_slot=nw, next_kreg=nk, wk0_preloaded=True,
            v1_su0_lane=v1_lane, prep_next_v1=prep_next,
        )

    a0, e0, _, w1_0, w2_0, w3_0 = LANES[0]
    a1, e1, _, w1_1, w2_1, w3_1 = LANES[1]
    a2, e2, _, w1_2, w2_2, w3_2 = LANES[2]

    # Quad 44..47 (KB = K44): early-load K48 into KA, save lane 0 w2/w3/w1
    p2_head += emit_rounds3_var_v1(
        3, KB, early_loads=[f"\tldr q{KA}, [x6, #{OFF_K48}]"],
        next_w_slot=0, next_kreg=KA, wk0_preloaded=True,
    )
    p2_head += [
        f"\tstr q{w2_0}, [sp, #32]",
        f"\tstp d{w3_0}, d{w1_0}, [sp, #48]",
    ]

    # Quad 48..51 (KA = K48): early-load K52 into KB (+ V_PAD_W1 if non-pipelined P1 needs it)
    q48_loads = [f"\tldr q{KB}, [x6, #{OFF_K52}]"]
    if reload_pad_w1:
        q48_loads.append(f"\tldr q{V_PAD_W1}, [x6, #{OFF_PAD_W1}]")
    p2_head += emit_rounds3_var_v1(
        0, KA, early_loads=q48_loads,
        next_w_slot=1, next_kreg=KB, wk0_preloaded=True,
    )

    # Quad 52..55 (KB = K52): early-load K56 into KA, save lane 1 w2/w3/w1
    p2_head += emit_rounds3_var_v1(
        1, KB, early_loads=[f"\tldr q{KA}, [x6, #{OFF_K56}]"],
        next_w_slot=2, next_kreg=KA, wk0_preloaded=True,
    )
    p2_head += [
        f"\tstr q{w2_1}, [sp, #96]",
        f"\tstp d{w3_1}, d{w1_1}, [sp, #112]",
    ]

    p2_tail = [
        f"\tadd v{WKB}.4s, v{w2_1}.4s, v{KA}.4s",
        f"\tstr q{w2_2}, [sp, #160]",
        f"\tsha256h2 q{e0}, q{a0}, v{WKA}.4s",
        f"\tadd v{WKA}.4s, v{w2_2}.4s, v{KA}.4s",
        f"\tstp d{w3_2}, d{w1_2}, [sp, #176]",
        "\tcmp w7, w3",
        f"\tsha256h2 q{e1}, q{a1}, v{WKB}.4s",
        "\tcsel w26, wzr, w26, eq",
        f"\tstp q{a0}, q{e0}, [sp, #0]",
        f"\tsha256h2 q{e2}, q{a2}, v{WKA}.4s",
        f"\tstp q{a1}, q{e1}, [sp, #64]",
        f"\tstp q{a2}, q{e2}, [sp, #128]",
    ]
    return p2_head, p2_tail


def _collect_loop_stats(loop_body: list[str], extra: dict | None = None) -> dict:
    real_insns = [
        s.strip() for s in loop_body
        if s.strip() and not s.strip().startswith("//") and not s.strip().startswith(".")
    ]
    v0_count = sum(1 for s in real_insns if is_v0_op(s))
    v1_count = sum(1 for s in real_insns if is_vec_non_v0_op(s))
    load_count = sum(1 for s in real_insns if s.split()[0] in ("ldr", "ldp", "ldur"))
    store_count = sum(1 for s in real_insns if s.split()[0] in ("str", "stp", "stur"))
    v0_pos = [i for i, s in enumerate(real_insns) if is_v0_op(s)]
    max_gap = 0
    if v0_pos:
        for a, b in zip(v0_pos, v0_pos[1:]):
            max_gap = max(max_gap, b - a - 1)
        wrap_gap = (len(real_insns) - 1 - v0_pos[-1]) + v0_pos[0]
        max_gap = max(max_gap, wrap_gap)
    # Sliding 30-V0-cycle peak IPC
    max_win_ipc = 0.0
    if len(v0_pos) >= 30:
        doubled = v0_pos + [p + len(real_insns) for p in v0_pos]
        for k in range(len(v0_pos)):
            span = doubled[k + 30] - doubled[k]
            max_win_ipc = max(max_win_ipc, span / 30.0)
    stats = {
        "loop_insns": len(real_insns),
        "insns_per_nonce": len(real_insns) / 3.0,
        "v0_ops": v0_count,
        "v0_per_nonce": v0_count / 3.0,
        "v1_per_nonce": v1_count / 3.0,
        "loads_per_nonce": load_count / 3.0,
        "stores_per_nonce": store_count / 3.0,
        "ipc_at_v0": len(real_insns) / float(v0_count),
        "max_win_ipc": max_win_ipc,
        "max_non_v0_gap": max_gap,
    }
    if extra:
        stats.update(extra)
    return stats


def emit_chunk_function_v2(name: str) -> tuple[list[str], dict]:
    """Emit non-P1_BUF 3-way SHA2 scanner with V1-su0, early K loads, and hoisted R60 saves."""
    buf_bytes = 192
    save_off = buf_bytes
    frame_size = buf_bytes + 160

    lbl_loop = f".L{name}_loop"
    lbl_hit_prev = f".L{name}_hit_prev"
    lbl_done = f".L{name}_done"
    lbl_empty = f".L{name}_empty"

    p1_early = emit_pass1_prep_and_early()
    # Pass 1 rounds 16..59 with 3 lanes of V1-su0 (Q20..23, Q32..35, Q44..47)
    p1_v1_map = {1: 0, 4: 1, 7: 2}
    all_quads_16_47 = [
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K24}]", (1, 2, 3, 0), 2, KA),
        (2, KA, None, (2, 3, 0, 1), 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K32}]", (3, 0, 1, 2), 0, KA),
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K40}]", (1, 2, 3, 0), 2, KA),
        (2, KA, None, (2, 3, 0, 1), 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K48}]", (3, 0, 1, 2), 0, KA),
    ]
    p1_main: list[str] = []
    for q_idx, (w_slot, kreg, ld, sched, nw, nk) in enumerate(all_quads_16_47):
        v1_lane = p1_v1_map.get(q_idx)
        prep_next = None
        if (q_idx + 1) in p1_v1_map:
            nxt_slot = all_quads_16_47[q_idx + 1][0]
            prep_next = (p1_v1_map[q_idx + 1], nxt_slot, (nxt_slot + 1) & 3)
        p1_main += emit_rounds3_var_v1(
            w_slot, kreg, load_pair=ld, post_sched=sched,
            next_w_slot=nw, next_kreg=nk, wk0_preloaded=True,
            v1_su0_lane=v1_lane, prep_next_v1=prep_next,
        )
    p1_main += emit_rounds3_var_v1(
        0, KA, early_loads=[f"\tldr q{V_PAD_W1}, [x6, #{OFF_PAD_W1}]"],
        next_w_slot=1, next_kreg=KB, wk0_preloaded=True,
    )
    p1_main += emit_rounds3_var_v1(
        1, KB, early_loads=[
            f"\tldr q{KA}, [x6, #{OFF_K56}]",
            f"\tldp q{V_PAD2_W3}, q{V_P2_SU0_W3_BASE}, [x6, #{OFF_PAD2_W3}]",
        ],
        next_w_slot=2, next_kreg=KA, wk0_preloaded=True,
    )
    p1_main += emit_rounds3_var_v1(
        2, KA, early_loads=[f"\tldr q{KB}, [x6, #{OFF_K60}]"],
        next_w_slot=3, next_kreg=KB, wk0_preloaded=True,
    )

    p2_v1_map = {0: 0, 3: 1, 6: 2}
    p1q60_p2e, p2e_blocked = emit_p1_q60_and_p2_early_v1(p2_q16_v1_lane=p2_v1_map.get(0))
    p2_head, p2_tail = emit_pass2_main_r60_hoisted_v1(p2_v1_map, reload_pad_w1=True)

    r60_lanes = emit_scalar_check_r60_lanes()
    r60_all = r60_lanes[0] + r60_lanes[1] + r60_lanes[2]

    # Advance nonce inside p1_main (after p1_early finishes reading w1), then run r60_check
    # across p1_main[mid:] + p1q60_p2e + p2_head_pre44 so R60_BUF drains >200 insns after
    # loop wrap AND finishes strictly before Q44..47 hoisted R60_BUF stores!
    # Find index of first hoisted store in p2_head ("str q4, [sp, #32]").
    hoist_idx = next(i for i, s in enumerate(p2_head) if "[sp, #32]" in s)
    p2_head_pre = p2_head[:hoist_idx]
    p2_head_post = p2_head[hoist_idx:]

    # Skip first 24 V0 ops of p1_main so R60_BUF wrap gap is >220 instructions.
    v0_seen = 0
    split_p1 = 0
    for idx, insn in enumerate(p1_main):
        if is_v0_op(insn):
            v0_seen += 1
            if v0_seen == 24:
                split_p1 = idx + 1
                break
    p1_main_head = p1_main[:split_p1]
    p1_main_tail = p1_main[split_p1:]

    # r60_check touches only w8..w15, w25, w26, w4 (never w27/w30), so zero conflict with p2_early!
    r60_region = p1_main_tail + p1q60_p2e + p2_head_pre
    r60_chunks = [["\tadd w1, w1, w24"]] + [[s] for s in r60_all]
    r60_sched = interleave_chunks(r60_region, r60_chunks, set())

    loop_body = (
        p1_early
        + p1_main_head
        + r60_sched
        + p2_head_post
        + p2_tail
        + [
            f"\tcbnz w26, {lbl_hit_prev}",
            "\tsubs w7, w7, #1",
            f"\tb.ne {lbl_loop}",
        ]
    )

    # Verify R60_BUF ordering and store->load wrap gap
    real = [
        s.strip() for s in loop_body
        if s.strip() and not s.strip().startswith("//") and not s.strip().startswith(".")
    ]
    r60_reads: dict[int, list[int]] = {0: [], 1: [], 2: []}
    r60_writes: dict[int, list[int]] = {0: [], 1: [], 2: []}
    for i, insn in enumerate(real):
        op = insn.split()[0]
        if "[sp" in insn:
            off_str = insn.split("#")[1].split("]")[0] if "#" in insn else "0"
            off = int(off_str)
            if 0 <= off < 192:
                li = off // 64
                if op in ("ldr", "ldp", "ldur"):
                    r60_reads[li].append(i)
                elif op in ("str", "stp", "stur"):
                    r60_writes[li].append(i)
    for li in range(3):
        assert max(r60_reads[li]) < min(r60_writes[li]), f"{name}: R60_BUF[{li}] anti-dep violation"
    min_r60_gap = min((len(real) - max(r60_writes[li])) + min(r60_reads[li]) for li in range(3))
    assert min_r60_gap >= 150, f"{name}: R60_BUF wrap gap too small ({min_r60_gap})"

    zero_buf = [f"\tstp xzr, xzr, [sp, #{off}]" for off in range(0, buf_bytes, 16)]

    lines = [
        "\t.text",
        f"\t.hidden {name}",
        f"\t.globl {name}",
        "\t.p2align 6",
        f"\t.type {name}, %function",
        f"{name}:",
        "\t.cfi_startproc",
        f"\tcbz w3, {lbl_empty}",
        f"\tsub sp, sp, #{frame_size}",
        f"\t.cfi_def_cfa_offset {frame_size}",
        f"\tstp x19, x20, [sp, #{save_off + 0}]",
        f"\tstp x21, x22, [sp, #{save_off + 16}]",
        f"\tstp x23, x24, [sp, #{save_off + 32}]",
        f"\tstp x25, x26, [sp, #{save_off + 48}]",
        f"\tstp x27, x28, [sp, #{save_off + 64}]",
        f"\tstr x30, [sp, #{save_off + 80}]",
        f"\tstp d8, d9, [sp, #{save_off + 96}]",
        f"\tstp d10, d11, [sp, #{save_off + 112}]",
        f"\tstp d12, d13, [sp, #{save_off + 128}]",
        f"\tstp d14, d15, [sp, #{save_off + 144}]",
        "\tadrp x6, .Lcrypto_k",
        "\tadd x6, x6, :lo12:.Lcrypto_k",
        "\tldp w19, w20, [x0, #96]",
        "\tldp w21, w22, [x0, #104]",
        "\tlsl w23, w2, #1",
        "\tadd w24, w23, w2",
        f"\tmovz w25, #0x{K60_H7 & 0xFFFF:04x}",
        f"\tmovk w25, #0x{(K60_H7 >> 16) & 0xFFFF:04x}, lsl #16",
        f"\tldp q{V_MID_ABCD}, q{V_MID_EFGH}, [x0, #64]",
        f"\tldr q{V_P1_SU0_W3}, [x0, #48]",
        f"\tldp q{V_INIT2_ABCD}, q{V_INIT2_EFGH}, [x6, #{OFF_INIT2_ABCD}]",
        f"\tldp q{V_PAD_W1}, q{V_PAD1_W3}, [x6, #{OFF_PAD_W1}]",
        *zero_buf,
        "\tmov w7, w3",
        "\t.p2align 6",
        f"{lbl_loop}:",
        *loop_body,
        *r60_all,
        "\tcbz w26, 1f",
        "\tsub w7, w3, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"\tb {lbl_done}",
        "1:",
        "\tstr w3, [x5]",
        "\tmov w0, wzr",
        f"\tb {lbl_done}",
        f"{lbl_hit_prev}:",
        "\tsub w7, w3, w7",
        "\tsub w7, w7, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"{lbl_done}:",
        f"\tldp d14, d15, [sp, #{save_off + 144}]",
        f"\tldp d12, d13, [sp, #{save_off + 128}]",
        f"\tldp d10, d11, [sp, #{save_off + 112}]",
        f"\tldp d8, d9, [sp, #{save_off + 96}]",
        f"\tldr x30, [sp, #{save_off + 80}]",
        f"\tldp x27, x28, [sp, #{save_off + 64}]",
        f"\tldp x25, x26, [sp, #{save_off + 48}]",
        f"\tldp x23, x24, [sp, #{save_off + 32}]",
        f"\tldp x21, x22, [sp, #{save_off + 16}]",
        f"\tldp x19, x20, [sp, #{save_off + 0}]",
        f"\tadd sp, sp, #{frame_size}",
        "\t.cfi_def_cfa_offset 0",
        "\tret",
        f"{lbl_empty}:",
        "\tstr wzr, [x5]",
        "\tmov w0, wzr",
        "\tret",
        "\t.cfi_endproc",
        f"\t.size {name}, .-{name}",
        "",
    ]
    return lines, _collect_loop_stats(loop_body, {"min_r60_gap": min_r60_gap})


def emit_chunk_function_pipelined_v1(
    name: str,
    level: int,
    p1_v1_map: dict[int, int],
    p2_v1_map: dict[int, int],
) -> tuple[list[str], dict]:
    """Emit pipelined Pass-1 + NEON V1-su0 + early-K-load + zero-gap Pass 1->2 kernel."""
    assert level in (0, 1)
    r60_bytes = 192
    lane_strides = {0: 96, 1: 112}
    center_offs = {0: 96, 1: 112}
    lane_stride = lane_strides[level]
    center_off = center_offs[level]
    p1_off = r60_bytes
    p1_bytes = 3 * lane_stride
    save_off = p1_off + p1_bytes
    frame_size = save_off + 176
    assert frame_size % 16 == 0

    lbl_loop = f".L{name}_loop"
    lbl_hit_prev = f".L{name}_hit_prev"
    lbl_done = f".L{name}_done"
    lbl_empty = f".L{name}_empty"

    p1_read, p1_rest = emit_pass1_pipelined_v1(p1_off, lane_stride, level, p1_v1_map)
    p1q60_p2e, p2e_blocked = emit_p1_q60_and_p2_early_v1(p2_q16_v1_lane=p2_v1_map.get(0))
    p2_head, p2_tail = emit_pass2_main_r60_hoisted_v1(p2_v1_map, reload_pad_w1=False)

    r60_lanes = emit_scalar_check_r60_lanes()
    r60_all = r60_lanes[0] + r60_lanes[1] + r60_lanes[2]

    prep_chunks = (
        [["\tadd w1, w1, w24"]]
        + emit_p1_prep_lane_chunks(0, 0 * lane_stride - center_off, level)
        + emit_p1_prep_lane_chunks(1, 1 * lane_stride - center_off, level)
        + emit_p1_prep_lane_chunks(2, 2 * lane_stride - center_off, level)
    )
    r60_chunks = [[s] for s in r60_all]

    unified_crypto = p1_rest + p1q60_p2e + p2_head
    p2e_offset = len(p1_rest)
    unified_blocked = {p2e_offset + idx for idx in p2e_blocked}

    unified_sched = interleave_chunks(
        unified_crypto, prep_chunks + r60_chunks, unified_blocked
    )

    loop_body = (
        p1_read
        + unified_sched
        + p2_tail
        + [
            f"\tcbnz w26, {lbl_hit_prev}",
            "\tsubs w7, w7, #1",
            f"\tb.ne {lbl_loop}",
        ]
    )

    min_r60_gap, min_p1_gap = _verify_pipelined_loop(
        name, loop_body, p1_off, lane_stride, center_off
    )

    zero_r60 = [f"\tstp xzr, xzr, [sp, #{off}]" for off in range(0, r60_bytes, 16)]
    init_p1_templates = [
        "\tldp q0, q1, [x0]",
        "\tldr q2, [x0, #32]",
    ]
    for li in range(3):
        b = p1_off + li * lane_stride
        init_p1_templates.append(f"\tstp q0, q1, [sp, #{b}]")
        init_p1_templates.append(f"\tstr q2, [sp, #{b + 32}]")
    init_group0: list[str] = []
    for li in range(3):
        for ch in emit_p1_prep_lane_chunks(li, li * lane_stride - center_off, level):
            init_group0.extend(ch)

    lines = [
        "\t.text",
        f"\t.hidden {name}",
        f"\t.globl {name}",
        "\t.p2align 6",
        f"\t.type {name}, %function",
        f"{name}:",
        "\t.cfi_startproc",
        f"\tcbz w3, {lbl_empty}",
        f"\tsub sp, sp, #{frame_size}",
        f"\t.cfi_def_cfa_offset {frame_size}",
        f"\tadd x9, sp, #{save_off}",
        "\tstp x19, x20, [x9, #0]",
        "\tstp x21, x22, [x9, #16]",
        "\tstp x23, x24, [x9, #32]",
        "\tstp x25, x26, [x9, #48]",
        "\tstp x27, x28, [x9, #64]",
        "\tstp x29, x30, [x9, #80]",
        "\tstp d8, d9, [x9, #96]",
        "\tstp d10, d11, [x9, #112]",
        "\tstp d12, d13, [x9, #128]",
        "\tstp d14, d15, [x9, #144]",
        "\tstr x5, [x9, #160]",
        "\tadrp x6, .Lcrypto_k",
        "\tadd x6, x6, :lo12:.Lcrypto_k",
        "\tldp w19, w20, [x0, #96]",
        "\tldp w21, w22, [x0, #104]",
        "\tldr w5, [x0, #112]",
        "\tlsl w23, w2, #1",
        "\tadd w24, w23, w2",
        f"\tmovz w25, #0x{K60_H7 & 0xFFFF:04x}",
        f"\tmovk w25, #0x{(K60_H7 >> 16) & 0xFFFF:04x}, lsl #16",
        f"\tadd x29, sp, #{p1_off + center_off}",
        f"\tldp q{V_MID_ABCD}, q{V_MID_EFGH}, [x0, #64]",
        f"\tldp q{V_INIT2_ABCD}, q{V_INIT2_EFGH}, [x6, #{OFF_INIT2_ABCD}]",
        f"\tldp q{V_P1_WK4}, q{V_P1_WK8}, [x6, #{OFF_P1_WK4}]",
        *zero_r60,
        *init_p1_templates,
        *init_group0,
        "\tmov w7, w3",
        "\t.p2align 6",
        f"{lbl_loop}:",
        *loop_body,
        *r60_all,
        f"\tldr x5, [sp, #{save_off + 160}]",
        "\tcbz w26, 1f",
        "\tsub w7, w3, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"\tb {lbl_done}",
        "1:",
        "\tstr w3, [x5]",
        "\tmov w0, wzr",
        f"\tb {lbl_done}",
        f"{lbl_hit_prev}:",
        f"\tldr x5, [sp, #{save_off + 160}]",
        "\tsub w7, w3, w7",
        "\tsub w7, w7, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"{lbl_done}:",
        f"\tadd x9, sp, #{save_off}",
        "\tldp d14, d15, [x9, #144]",
        "\tldp d12, d13, [x9, #128]",
        "\tldp d10, d11, [x9, #112]",
        "\tldp d8, d9, [x9, #96]",
        "\tldp x29, x30, [x9, #80]",
        "\tldp x27, x28, [x9, #64]",
        "\tldp x25, x26, [x9, #48]",
        "\tldp x23, x24, [x9, #32]",
        "\tldp x21, x22, [x9, #16]",
        "\tldp x19, x20, [x9, #0]",
        f"\tadd sp, sp, #{frame_size}",
        "\t.cfi_def_cfa_offset 0",
        "\tret",
        f"{lbl_empty}:",
        "\tstr wzr, [x5]",
        "\tmov w0, wzr",
        "\tret",
        "\t.cfi_endproc",
        f"\t.size {name}, .-{name}",
        "",
    ]
    return lines, _collect_loop_stats(
        loop_body, {"min_r60_gap": min_r60_gap, "min_p1_gap": min_p1_gap}
    )


# ---------------------------------------------------------------------------
# Round 3: Zero-bubble scheduling (alternating WKA/WKB, midstate_abcd_k0,
# hoisted ldp/add, full-quad spread V1-su0, precomputed Q56..59 w2+K56)
# ---------------------------------------------------------------------------

PREP_OFF_MIDSTATE_ABCD_K0 = 128


def emit_rounds3_var_r3(
    w_slot: int,
    kreg: int,
    load_pair=None,
    early_loads=None,
    post_w2_loads=None,
    post_sched=None,
    next_w_slot=None,
    next_kreg=None,
    wk_parity: int = 0,
    v1_su0_lane=None,
    prep_next_v1=None,
    precompute_q56_k56: bool = False,
) -> list[str]:
    """Zero-bubble 3-way rounds with alternating WKA/WKB, hoisted loads, and spread V1-su0.

    When post_sched is None and next_w_slot is not None, lane 0 of the next quad is
    preloaded into the dead alternate scratch register (wk1) at t=4 so the next quad
    enters with wk_parity ^ 1 and zero 1-cycle RAW bubbles.
    When prep_next_v1 is set, the 8 V1-su0 instructions are spread across cycles 0..9
    so vVSIG is ready at t=11 with zero V1 issue bursts or dependency stalls.
    """
    insns: list[str] = []
    w0 = LANES[0][2 + w_slot]
    w1 = LANES[1][2 + w_slot]
    w2 = LANES[2][2 + w_slot]
    a0, e0 = LANES[0][0], LANES[0][1]
    a1, e1 = LANES[1][0], LANES[1][1]
    a2, e2 = LANES[2][0], LANES[2][1]
    wk0 = WKA if wk_parity == 0 else WKB
    wk1 = WKB if wk_parity == 0 else WKA

    v1_ops = None
    if prep_next_v1 is not None:
        n_li, n_s0, n_s1 = prep_next_v1
        assert post_sched is None or (n_s0 != post_sched[0] and n_s1 != post_sched[0])
        nr0 = LANES[n_li][2 + n_s0]
        nr1 = LANES[n_li][2 + n_s1]
        v1_ops = [
            f"\text v{VT1}.16b, v{nr0}.16b, v{nr1}.16b, #4",        # 0: t=0 -> ready t=2
            f"\tushr v{VT2}.4s, v{VT1}.4s, #18",                     # 1: t=2 -> ready t=4
            f"\tushr v{VSIG}.4s, v{VT1}.4s, #7",                     # 2: t=3 -> ready t=5 (after old VSIG dead)
            f"\tsli v{VT2}.4s, v{VT1}.4s, #14",                      # 3: t=4 -> ready t=6
            f"\tsli v{VSIG}.4s, v{VT1}.4s, #25",                     # 4: t=5 -> ready t=7
            f"\tushr v{VT1}.4s, v{VT1}.4s, #3",                      # 5: t=6 -> ready t=8
            f"\teor v{VSIG}.16b, v{VSIG}.16b, v{VT2}.16b",           # 6: t=7 -> ready t=9
            f"\teor v{VSIG}.16b, v{VSIG}.16b, v{VT1}.16b",           # 7: t=9 -> ready t=11
        ]

    # t=0: lane 0 sha256h (wk0 already preloaded)
    insns.append(f"\tmov v{SAVED}.16b, v{a0}.16b")
    insns.append(f"\tadd v{wk1}.4s, v{w1}.4s, v{kreg}.4s")
    if early_loads:
        insns.extend(early_loads)
    if v1_ops is not None:
        insns.append(v1_ops[0])
    if precompute_q56_k56:
        insns.append(f"\tadd v{VT2}.4s, v{LANES[0][4]}.4s, v{VT1}.4s")
    insns.append(f"\tsha256h q{a0}, q{e0}, v{wk0}.4s")

    # t=1: lane 0 sha256h2 (+ consume VSIG for lane 0/1)
    if v1_su0_lane == 0:
        insns.append(f"\tadd v{w0}.4s, v{w0}.4s, v{VSIG}.4s")
    elif v1_su0_lane == 1:
        insns.append(f"\tadd v{w1}.4s, v{w1}.4s, v{VSIG}.4s")
    insns.append(f"\tsha256h2 q{e0}, q{SAVED}, v{wk0}.4s")

    # t=2: lane 1 sha256h (kreg dead right after add wk0, w2, kreg -> hoist ldp/post_w2_loads here!)
    insns.append(f"\tmov v{SAVED}.16b, v{a1}.16b")
    insns.append(f"\tadd v{wk0}.4s, v{w2}.4s, v{kreg}.4s")
    if load_pair is not None:
        insns.append(load_pair)
    if post_w2_loads:
        insns.extend(post_w2_loads)
    if v1_ops is not None:
        insns.append(v1_ops[1])
    if precompute_q56_k56:
        insns.append(f"\tadd v{KA}.4s, v{LANES[1][4]}.4s, v{VT1}.4s")
    insns.append(f"\tsha256h q{a1}, q{e1}, v{wk1}.4s")

    # t=3: lane 1 sha256h2 (+ consume VSIG for lane 2, then VSIG is guaranteed dead!)
    if v1_su0_lane == 2:
        insns.append(f"\tadd v{w2}.4s, v{w2}.4s, v{VSIG}.4s")
    if v1_ops is not None:
        insns.append(v1_ops[2])
    insns.append(f"\tsha256h2 q{e1}, q{SAVED}, v{wk1}.4s")

    # t=4: lane 2 sha256h (wk1 is dead -> preload next quad's lane 0 into wk1 if schedule-free!)
    insns.append(f"\tmov v{SAVED}.16b, v{a2}.16b")
    if post_sched is None and next_w_slot is not None and next_kreg is not None:
        nw0 = LANES[0][2 + next_w_slot]
        insns.append(f"\tadd v{wk1}.4s, v{nw0}.4s, v{next_kreg}.4s")
    if v1_ops is not None:
        insns.append(v1_ops[3])
    if precompute_q56_k56:
        insns.append(f"\tadd v{VT1}.4s, v{LANES[2][4]}.4s, v{VT1}.4s")
    insns.append(f"\tsha256h q{a2}, q{e2}, v{wk0}.4s")

    # t=5: lane 2 sha256h2
    if v1_ops is not None:
        insns.append(v1_ops[4])
    insns.append(f"\tsha256h2 q{e2}, q{SAVED}, v{wk0}.4s")

    if post_sched is not None:
        assert wk_parity == 0
        s0, s1, s2, s3 = post_sched
        assert s0 == w_slot
        if v1_su0_lane is not None:
            others = [j for j in range(3) if j != v1_su0_lane]
            su0_lanes = others
            su1_lanes = [v1_su0_lane, others[0], others[1]]
        else:
            su0_lanes = [0, 1, 2]
            su1_lanes = [0, 1, 2]

        for idx_0, li in enumerate(su0_lanes):
            if v1_ops is not None and idx_0 == 0:
                insns.append(v1_ops[5])
            elif v1_ops is not None and idx_0 == 1:
                insns.append(v1_ops[6])
            insns.append(f"\tsha256su0 v{LANES[li][2 + s0]}.4s, v{LANES[li][2 + s1]}.4s")

        for idx_1, li in enumerate(su1_lanes):
            if idx_1 == 1:
                if v1_ops is not None:
                    insns.append(v1_ops[7])
                if next_w_slot is not None and next_kreg is not None:
                    nw0 = LANES[0][2 + next_w_slot]
                    insns.append(f"\tadd v{WKA}.4s, v{nw0}.4s, v{next_kreg}.4s")
            insns.append(
                f"\tsha256su1 v{LANES[li][2 + s0]}.4s, "
                f"v{LANES[li][2 + s2]}.4s, v{LANES[li][2 + s3]}.4s"
            )
    else:
        assert v1_su0_lane is None and prep_next_v1 is None

    return insns


def emit_p1_q60_and_p2_early_r3(p2_q16_v1_lane=None) -> tuple[list[str], set[int]]:
    """Zero-bubble Pass 1 Quad 60..63 -> Pass 2 rounds 0..15 using prep->midstate_abcd_k0.

    On entry:
      KB = K60, KA = prep->midstate_abcd_k0 (both preloaded in Q52..59)
      WKB = w3_0 + K60 (preloaded at t=4 of Q56..59, wk_parity = 1)
    """
    insns: list[str] = []
    blocked: set[int] = set()

    def add_line(line: str, lock: bool = False) -> None:
        idx = len(insns)
        insns.append(line)
        if lock and is_v0_op(line):
            blocked.add(idx)

    a0, e0, w0_0, w1_0, _, w3_0 = LANES[0]
    a1, e1, w0_1, w1_1, _, w3_1 = LANES[1]
    a2, e2, w0_2, w1_2, _, w3_2 = LANES[2]

    # Pass 1 Quad 60..63 (parity=1: lane0=WKB, lane1=WKA, lane2=WKB)
    # t=0..1: lane 0
    add_line(f"\tmov v{SAVED}.16b, v{a0}.16b")
    add_line(f"\tadd v{WKA}.4s, v{w3_1}.4s, v{KB}.4s")
    add_line(f"\tsha256h q{a0}, q{e0}, v{WKB}.4s")
    add_line(f"\tsha256h2 q{e0}, q{SAVED}, v{WKB}.4s")

    # t=2..3: lane 1 (KB dead after add WKB, w3_2, KB -> early-load K4 into KB)
    add_line(f"\tmov v{SAVED}.16b, v{a1}.16b")
    add_line(f"\tadd v{WKB}.4s, v{w3_2}.4s, v{KB}.4s")
    add_line(f"\tldr q{KB}, [x6, #{OFF_K4}]")
    add_line(f"\tsha256h q{a1}, q{e1}, v{WKA}.4s")
    add_line(f"\tsha256h2 q{e1}, q{SAVED}, v{WKA}.4s")

    # t=4..5: lane 2 + lane 0 single-add WKA = a0 + (midstate_abcd + K0) -> ready at t=6!
    add_line(f"\tmov v{SAVED}.16b, v{a2}.16b")
    add_line(f"\tadd v{WKA}.4s, v{a0}.4s, v{KA}.4s")
    add_line(f"\tadd v{w0_0}.4s, v{a0}.4s, v{V_MID_ABCD}.4s")
    add_line(f"\tsha256h q{a2}, q{e2}, v{WKB}.4s")
    add_line(f"\tadd v{w1_0}.4s, v{e0}.4s, v{V_MID_EFGH}.4s")
    add_line(f"\tmov v{a0}.16b, v{V_INIT2_ABCD}.16b")
    add_line(f"\tmov v{e0}.16b, v{V_INIT2_EFGH}.16b")
    add_line(f"\tsha256h2 q{e2}, q{SAVED}, v{WKB}.4s")

    # t=6..11: Zero-bubble Pass 2 Quad 0..3 (qV_INIT2_ABCD passed directly to sha256h2!)
    add_line(f"\tadd v{WKB}.4s, v{a1}.4s, v{KA}.4s")
    add_line(f"\tadd v{w0_1}.4s, v{a1}.4s, v{V_MID_ABCD}.4s")
    add_line(f"\tsha256h q{a0}, q{e0}, v{WKA}.4s")
    add_line(f"\tadd v{w1_1}.4s, v{e1}.4s, v{V_MID_EFGH}.4s")
    add_line(f"\tmov v{a1}.16b, v{V_INIT2_ABCD}.16b")
    add_line(f"\tmov v{e1}.16b, v{V_INIT2_EFGH}.16b")
    add_line(f"\tsha256h2 q{e0}, q{V_INIT2_ABCD}, v{WKA}.4s")

    add_line(f"\tadd v{WKA}.4s, v{a2}.4s, v{KA}.4s")
    add_line(f"\tadd v{w0_2}.4s, v{a2}.4s, v{V_MID_ABCD}.4s")
    add_line(f"\tsha256h q{a1}, q{e1}, v{WKB}.4s")
    add_line(f"\tadd v{w1_2}.4s, v{e2}.4s, v{V_MID_EFGH}.4s")
    add_line(f"\tmov v{a2}.16b, v{V_INIT2_ABCD}.16b")
    add_line(f"\tmov v{e2}.16b, v{V_INIT2_EFGH}.16b")
    add_line(f"\tsha256h2 q{e1}, q{V_INIT2_ABCD}, v{WKB}.4s")

    add_line(f"\tsha256h q{a2}, q{e2}, v{WKA}.4s")
    add_line(f"\tsha256h2 q{e2}, q{V_INIT2_ABCD}, v{WKA}.4s")

    # Pass 2 Quad 0..3 schedule: W[16..19] (preload WKA = w1_0 + K4 before su1[1])
    for li in range(3):
        add_line(f"\tsha256su0 v{LANES[li][2]}.4s, v{LANES[li][3]}.4s")
    for li in range(3):
        if li == 1:
            add_line(f"\tadd v{WKA}.4s, v{LANES[0][3]}.4s, v{KB}.4s")
        add_line(f"\tsha256su1 v{LANES[li][2]}.4s, v{V_PAD_W1}.4s, v{V_PAD2_W3}.4s")

    # Pass 2 Quad 1 (rounds 4..7) with hoisted ldp P2_WK8/WK12 at t=2 + W[20..23] + lane 0 scalar su0
    for line in emit_rounds3_var_r3(
        1, KB, load_pair=f"\tldp q{KA}, q{KB}, [x6, #{OFF_P2_WK8}]", wk_parity=0
    ):
        add_line(line)

    add_line(f"\tfmov w27, s{LANES[0][2]}")
    add_line(f"\tsha256su0 v{LANES[0][3]}.4s, v{V_PAD_W1}.4s", lock=True)
    add_line(f"\tmov v{LANES[0][5]}.16b, v{V_P2_SU0_W3_BASE}.16b")
    add_line(f"\tsha256su0 v{LANES[1][3]}.4s, v{V_PAD_W1}.4s", lock=True)
    add_line(f"\tmov v{LANES[1][5]}.16b, v{V_P2_SU0_W3_BASE}.16b")
    add_line(f"\tsha256su0 v{LANES[2][3]}.4s, v{V_PAD_W1}.4s", lock=True)
    add_line("\tror w30, w27, #7")
    add_line("\teor w30, w30, w27, ror #18")
    add_line(f"\tsha256su1 v{LANES[0][3]}.4s, v{V_PAD2_W3}.4s, v{LANES[0][2]}.4s", lock=True)
    add_line("\teor w30, w30, w27, lsr #3")
    add_line("\tadd w30, w30, #256")
    add_line(f"\tsha256su1 v{LANES[1][3]}.4s, v{V_PAD2_W3}.4s, v{LANES[1][2]}.4s", lock=True)
    add_line(f"\tmov v{LANES[0][5]}.s[3], w30")
    add_line(f"\tsha256su1 v{LANES[2][3]}.4s, v{V_PAD2_W3}.4s, v{LANES[2][2]}.4s")

    # Pass 2 Quad 2 (rounds 8..11) + lane 1 & 2 scalar W[28..31] su0 + W[24..27]
    add_line(f"\tmov v{SAVED}.16b, v{a0}.16b")
    add_line(f"\tfmov w27, s{LANES[1][2]}")
    add_line(f"\tsha256h q{a0}, q{e0}, v{KA}.4s", lock=True)
    add_line(f"\tsha256h2 q{e0}, q{SAVED}, v{KA}.4s", lock=True)
    add_line(f"\tmov v{SAVED}.16b, v{a1}.16b")
    add_line("\tror w30, w27, #7")
    add_line("\teor w30, w30, w27, ror #18")
    add_line(f"\tsha256h q{a1}, q{e1}, v{KA}.4s", lock=True)
    add_line("\teor w30, w30, w27, lsr #3")
    add_line("\tadd w30, w30, #256")
    add_line(f"\tsha256h2 q{e1}, q{SAVED}, v{KA}.4s", lock=True)
    add_line(f"\tmov v{LANES[1][5]}.s[3], w30")
    add_line(f"\tmov v{SAVED}.16b, v{a2}.16b")
    add_line(f"\tfmov w27, s{LANES[2][2]}")
    add_line(f"\tmov v{LANES[2][5]}.16b, v{V_P2_SU0_W3_BASE}.16b")
    add_line(f"\tsha256h q{a2}, q{e2}, v{KA}.4s", lock=True)
    add_line(f"\tmov v{LANES[0][4]}.16b, v{V_PAD_W1}.16b")
    add_line(f"\tsha256h2 q{e2}, q{SAVED}, v{KA}.4s", lock=True)
    # KA (k_p2_wk8) is now DEAD -> load K16 early into KA!
    add_line(f"\tldr q{KA}, [x6, #{OFF_K16}]")
    add_line(f"\tmov v{LANES[1][4]}.16b, v{V_PAD_W1}.16b")
    add_line("\tror w30, w27, #7")
    add_line("\teor w30, w30, w27, ror #18")
    add_line(f"\tsha256su1 v{LANES[0][4]}.4s, v{LANES[0][2]}.4s, v{LANES[0][3]}.4s", lock=True)
    add_line(f"\tmov v{LANES[2][4]}.16b, v{V_PAD_W1}.16b")
    add_line("\teor w30, w30, w27, lsr #3")
    add_line("\tadd w30, w30, #256")
    add_line(f"\tsha256su1 v{LANES[1][4]}.4s, v{LANES[1][2]}.4s, v{LANES[1][3]}.4s", lock=True)
    add_line(f"\tmov v{LANES[2][5]}.s[3], w30")
    add_line(f"\tsha256su1 v{LANES[2][4]}.4s, v{LANES[2][2]}.4s, v{LANES[2][3]}.4s")
    # V_PAD_W1 (v27), V_PAD2_W3 (v29), V_P2_SU0_W3_BASE (v31) are now DEAD!

    # Pass 2 Quad 3 (rounds 12..15) + W[28..31] + early K20 load + optional spread V1-su0 for Q16..19
    q3_insns = emit_rounds3_const(
        KB, preload_next=[f"\tldr q{KB}, [x6, #{OFF_K20}]"]
    )
    for li in range(3):
        if li == 1:
            q3_insns.append(f"\tadd v{WKA}.4s, v{LANES[0][2]}.4s, v{KA}.4s")
        q3_insns.append(f"\tsha256su1 v{LANES[li][5]}.4s, v{LANES[li][3]}.4s, v{LANES[li][4]}.4s")
    if p2_q16_v1_lane is not None:
        q3_insns = interleave_scalar(q3_insns, emit_v1_sigma0(p2_q16_v1_lane, 0, 1))
    for line in q3_insns:
        add_line(line)

    return insns, blocked


def emit_pass1_pipelined_r3(
    p1_off: int,
    lane_stride: int,
    level: int,
    p1_v1_map: dict[int, int],
) -> tuple[list[str], list[str]]:
    """Zero-bubble Pass 1 rounds 4..59 for Round 3 pipelined V1-su0 kernels."""
    assert level in (0, 1)
    p1_read = [
        f"\tldp q0, q1, [sp, #{p1_off + 0 * lane_stride}]",
        f"\tldp q6, q7, [sp, #{p1_off + 1 * lane_stride}]",
        f"\tldp q12, q13, [sp, #{p1_off + 2 * lane_stride}]",
    ]
    # Rounds 4..7 (V_P1_WK4) + W[16..23] loads + early loads of k_p1_wk12 (KB) and K16 (KA)
    for li in range(3):
        a, e, w0, w1 = LANES[li][0], LANES[li][1], LANES[li][2], LANES[li][3]
        p1_read.append(f"\tmov v{SAVED}.16b, v{a}.16b")
        p1_read.append(f"\tldp q{w0}, q{w1}, [sp, #{p1_off + li * lane_stride + 32}]")
        p1_read.append(f"\tsha256h q{a}, q{e}, v{V_P1_WK4}.4s")
        if li == 0:
            p1_read.append(f"\tldr q{KB}, [x6, #{OFF_P1_WK12}]")
        elif li == 1:
            p1_read.append(f"\tldr q{KA}, [x6, #{OFF_K16}]")
        p1_read.append(f"\tsha256h2 q{e}, q{SAVED}, v{V_P1_WK4}.4s")

    # Rounds 8..11 (V_P1_WK8) + W[24..31] loads
    for li in range(3):
        a, e, w2, w3 = LANES[li][0], LANES[li][1], LANES[li][4], LANES[li][5]
        p1_read.append(f"\tmov v{SAVED}.16b, v{a}.16b")
        p1_read.append(f"\tldp q{w2}, q{w3}, [sp, #{p1_off + li * lane_stride + 64}]")
        p1_read.append(f"\tsha256h q{a}, q{e}, v{V_P1_WK8}.4s")
        p1_read.append(f"\tsha256h2 q{e}, q{SAVED}, v{V_P1_WK8}.4s")

    # Rounds 12..15 (KB = k_p1_wk12): preload Q16..19 lane 0 wk EARLY (before lane 2 sha256h!)
    # For level=1 (s35), Q16..19 is schedule-free with wk_parity=1 (lane0=WKB, lane1=WKA, lane2=WKB)
    # so Q16..19 can preload Q20..23 lane 0 into WKA at t=4 with zero bubble!
    q16_wk0 = WKB if level == 1 else WKA
    q12_insns = [
        f"\tmov v{SAVED}.16b, v{LANES[0][0]}.16b",
        f"\tsha256h q{LANES[0][0]}, q{LANES[0][1]}, v{KB}.4s",
        f"\tsha256h2 q{LANES[0][1]}, q{SAVED}, v{KB}.4s",
        f"\tmov v{SAVED}.16b, v{LANES[1][0]}.16b",
        f"\tsha256h q{LANES[1][0]}, q{LANES[1][1]}, v{KB}.4s",
        f"\tadd v{q16_wk0}.4s, v{LANES[0][2]}.4s, v{KA}.4s",  # 2+ V0 cycles early -> zero stall!
        f"\tsha256h2 q{LANES[1][1]}, q{SAVED}, v{KB}.4s",
        f"\tmov v{SAVED}.16b, v{LANES[2][0]}.16b",
        f"\tsha256h q{LANES[2][0]}, q{LANES[2][1]}, v{KB}.4s",
        f"\tsha256h2 q{LANES[2][1]}, q{SAVED}, v{KB}.4s",
        f"\tldr q{KB}, [x6, #{OFF_K20}]",
    ]
    if level == 0 and 0 in p1_v1_map:
        q12_insns = interleave_scalar(q12_insns, emit_v1_sigma0(p1_v1_map[0], 0, 1))
    elif level == 1 and 1 in p1_v1_map:
        q12_insns = interleave_scalar(q12_insns, emit_v1_sigma0(p1_v1_map[1], 1, 2))
    p1_read.extend(q12_insns)

    a0, e0, w0_0, w1_0, w2_0, w3_0 = LANES[0]
    a1, e1, w0_1, w1_1, w2_1, w3_1 = LANES[1]
    a2, e2, w0_2, w1_2, w2_2, w3_2 = LANES[2]

    if level == 1:
        # Q16..19 with wk_parity=1 (lane0=WKB, lane1=WKA, lane2=WKB):
        # WKA dies at t=3 -> preload Q20..23 lane 0 into WKA at t=4 (zero bubble!)
        p1_read += [
            f"\tmov v{SAVED}.16b, v{a0}.16b",
            f"\tadd v{WKA}.4s, v{w0_1}.4s, v{KA}.4s",
            f"\tsha256h q{a0}, q{e0}, v{WKB}.4s",
            f"\tldr q{w0_0}, [sp, #{p1_off + 0 * lane_stride + 96}]",
            f"\tsha256h2 q{e0}, q{SAVED}, v{WKB}.4s",

            f"\tmov v{SAVED}.16b, v{a1}.16b",
            f"\tadd v{WKB}.4s, v{w0_2}.4s, v{KA}.4s",
            f"\tsha256h q{a1}, q{e1}, v{WKA}.4s",
            f"\tldr q{w0_1}, [sp, #{p1_off + 1 * lane_stride + 96}]",
            f"\tldr q{w0_2}, [sp, #{p1_off + 2 * lane_stride + 96}]",
            f"\tsha256h2 q{e1}, q{SAVED}, v{WKA}.4s",

            f"\tmov v{SAVED}.16b, v{a2}.16b",
            f"\tadd v{WKA}.4s, v{w1_0}.4s, v{KB}.4s",
            f"\tsha256h q{a2}, q{e2}, v{WKB}.4s",
            f"\tsha256h2 q{e2}, q{SAVED}, v{WKB}.4s",
        ]

    all_quads_16_47 = [
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K24}]", (1, 2, 3, 0), 2, KA),
        (2, KA, None, (2, 3, 0, 1), 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K32}]", (3, 0, 1, 2), 0, KA),
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K40}]", (1, 2, 3, 0), 2, KA),
        (2, KA, None, (2, 3, 0, 1), 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K48}]", (3, 0, 1, 2), 0, KA),
    ]

    p1_rest: list[str] = []
    for q_idx in range(level, 8):
        w_slot, kreg, ld, sched, nw, nk = all_quads_16_47[q_idx]
        v1_lane = p1_v1_map.get(q_idx)
        prep_next = None
        if (q_idx + 1) in p1_v1_map:
            nxt_slot = all_quads_16_47[q_idx + 1][0]
            prep_next = (p1_v1_map[q_idx + 1], nxt_slot, (nxt_slot + 1) & 3)
        p1_rest += emit_rounds3_var_r3(
            w_slot, kreg, load_pair=ld, post_sched=sched,
            next_w_slot=nw, next_kreg=nk, wk_parity=0,
            v1_su0_lane=v1_lane, prep_next_v1=prep_next,
        )

    # Pass 1 rounds 48..59 (schedule-free, alternating WKA/WKB parity 0 -> 1 -> 0 -> 1 into Q60):
    # Each K load fires at t=2 (8 full cycles before use!) and Pass 2 constants reload early.
    p1_rest += emit_rounds3_var_r3(
        0, KA,
        early_loads=[f"\tldr q{V_PAD_W1}, [x6, #{OFF_PAD_W1}]"],
        post_w2_loads=[f"\tldr q{KA}, [x6, #{OFF_K56}]"],
        next_w_slot=1, next_kreg=KB, wk_parity=0,
    )
    p1_rest += emit_rounds3_var_r3(
        1, KB,
        early_loads=[f"\tldp q{V_PAD2_W3}, q{V_P2_SU0_W3_BASE}, [x6, #{OFF_PAD2_W3}]"],
        post_w2_loads=[f"\tldr q{KB}, [x6, #{OFF_K60}]"],
        next_w_slot=2, next_kreg=KA, wk_parity=1,
    )
    p1_rest += emit_rounds3_var_r3(
        2, KA,
        post_w2_loads=[f"\tldr q{KA}, [x0, #{PREP_OFF_MIDSTATE_ABCD_K0}]"],
        next_w_slot=3, next_kreg=KB, wk_parity=0,
    )

    return p1_read, p1_rest


def emit_pass2_main_r60_hoisted_r3(
    p2_v1_map: dict[int, int],
    reload_pad_w1: bool = False,
) -> tuple[list[str], list[str]]:
    """Zero-bubble Pass 2 rounds 16..59h2 with spread V1-su0, alternating WKA/WKB, and precomputed Q56."""
    quads_16_43 = [
        (0, KA, None, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K24}]", None, (1, 2, 3, 0), 2, KA),
        (2, KA, None, None, (2, 3, 0, 1), 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K32}]", None, (3, 0, 1, 2), 0, KA),
        (0, KA, None, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K40}]", None, (1, 2, 3, 0), 2, KA),
        # Q40..43 (kreg=KA=K40): KA dies at t=2 -> early-load K48 into KA 10+ cycles before Q44!
        (2, KA, None, [f"\tldr q{KA}, [x6, #{OFF_K48}]"], (2, 3, 0, 1), 3, KB),
    ]
    p2_head: list[str] = []
    for q_idx, (w_slot, kreg, ld, pw2, sched, nw, nk) in enumerate(quads_16_43):
        v1_lane = p2_v1_map.get(q_idx)
        prep_next = None
        if (q_idx + 1) in p2_v1_map:
            nxt_slot = quads_16_43[q_idx + 1][0]
            prep_next = (p2_v1_map[q_idx + 1], nxt_slot, (nxt_slot + 1) & 3)
        p2_head += emit_rounds3_var_r3(
            w_slot, kreg, load_pair=ld, post_w2_loads=pw2, post_sched=sched,
            next_w_slot=nw, next_kreg=nk, wk_parity=0,
            v1_su0_lane=v1_lane, prep_next_v1=prep_next,
        )

    a0, e0, _, w1_0, w2_0, w3_0 = LANES[0]
    a1, e1, _, w1_1, w2_1, w3_1 = LANES[1]
    a2, e2, _, w1_2, w2_2, w3_2 = LANES[2]

    # Quad 44..47 (KB = K44, KA = K48 ready, parity=0 -> preloads WKB for Q48):
    # KB dies at t=2 -> early-load K52 into KB!
    p2_head += emit_rounds3_var_r3(
        3, KB,
        post_w2_loads=[f"\tldr q{KB}, [x6, #{OFF_K52}]"],
        next_w_slot=0, next_kreg=KA, wk_parity=0,
    )
    p2_head += [
        f"\tstr q{w2_0}, [sp, #32]",
        f"\tstp d{w3_0}, d{w1_0}, [sp, #48]",
    ]

    # Quad 48..51 (KA = K48, KB = K52 ready, parity=1 -> preloads WKA for Q52):
    # Load K56 into VT1 (v29, dead after Q40) 6+ cycles before Q52!
    q48_loads = [f"\tldr q{VT1}, [x6, #{OFF_K56}]"]
    if reload_pad_w1:
        q48_loads.append(f"\tldr q{V_PAD_W1}, [x6, #{OFF_PAD_W1}]")
    p2_head += emit_rounds3_var_r3(
        0, KA,
        early_loads=q48_loads,
        next_w_slot=1, next_kreg=KB, wk_parity=1,
    )

    # Quad 52..55 (KB = K52, KA dead, VT1 = K56, parity=0):
    # Precompute all 3 lanes' w2 + K56 into VT2 (v31), KA (v18), VT1 (v29)!
    p2_head += emit_rounds3_var_r3(
        1, KB,
        wk_parity=0,
        precompute_q56_k56=True,
    )
    p2_head += [
        f"\tstr q{w2_1}, [sp, #96]",
        f"\tstp d{w3_1}, d{w1_1}, [sp, #112]",
    ]

    # Quad 56..59: zero-add sha256h2 using precomputed VT2/KA/VT1 + compact R60 saves
    p2_tail = [
        f"\tstr q{w2_2}, [sp, #160]",
        f"\tstp d{w3_2}, d{w1_2}, [sp, #176]",
        f"\tsha256h2 q{e0}, q{a0}, v{VT2}.4s",
        "\tcmp w7, w3",
        "\tcsel w26, wzr, w26, eq",
        f"\tsha256h2 q{e1}, q{a1}, v{KA}.4s",
        f"\tstp q{a0}, q{e0}, [sp, #0]",
        f"\tsha256h2 q{e2}, q{a2}, v{VT1}.4s",
        f"\tstp q{a1}, q{e1}, [sp, #64]",
        f"\tstp q{a2}, q{e2}, [sp, #128]",
    ]
    return p2_head, p2_tail


def emit_chunk_function_v4(
    name: str,
    p1_v1_map: dict[int, int],
    p2_v1_map: dict[int, int],
) -> tuple[list[str], dict]:
    """Zero-P1_BUF 3-way SHA2 scanner with 12 V1-su0 lanes and full Round 3 zero-bubble scheduling."""
    buf_bytes = 192
    save_off = buf_bytes
    frame_size = buf_bytes + 160

    lbl_loop = f".L{name}_loop"
    lbl_hit_prev = f".L{name}_hit_prev"
    lbl_done = f".L{name}_done"
    lbl_empty = f".L{name}_empty"

    p1_early = emit_pass1_prep_and_early()
    if 0 in p1_v1_map:
        # In emit_pass1_prep_and_early, Q8..11 ends with "ldr q18, [x6, #288]" followed by
        # 3 movi + 3 su1 (6 insns), then Q12..15 begins. V_PAD_W1 (v27), v29, v31 are dead
        # after Q4..7 and w0/w1 are ready after Q4..7.
        q12_marker = next(i for i, s in enumerate(p1_early) if f"#{OFF_P1_WK12}" in s)
        q12_start = q12_marker + 1 + 6
        p1_early = (
            p1_early[:q12_start]
            + interleave_scalar(p1_early[q12_start:], emit_v1_sigma0(p1_v1_map[0], 0, 1))
        )

    all_quads_16_47 = [
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K24}]", (1, 2, 3, 0), 2, KA),
        (2, KA, None, (2, 3, 0, 1), 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K32}]", (3, 0, 1, 2), 0, KA),
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K40}]", (1, 2, 3, 0), 2, KA),
        (2, KA, None, (2, 3, 0, 1), 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K48}]", (3, 0, 1, 2), 0, KA),
    ]
    p1_main: list[str] = []
    for q_idx, (w_slot, kreg, ld, sched, nw, nk) in enumerate(all_quads_16_47):
        v1_lane = p1_v1_map.get(q_idx)
        prep_next = None
        if (q_idx + 1) in p1_v1_map:
            nxt_slot = all_quads_16_47[q_idx + 1][0]
            prep_next = (p1_v1_map[q_idx + 1], nxt_slot, (nxt_slot + 1) & 3)
        p1_main += emit_rounds3_var_r3(
            w_slot, kreg, load_pair=ld, post_sched=sched,
            next_w_slot=nw, next_kreg=nk, wk_parity=0,
            v1_su0_lane=v1_lane, prep_next_v1=prep_next,
        )
    p1_main += emit_rounds3_var_r3(
        0, KA,
        early_loads=[f"\tldr q{V_PAD_W1}, [x6, #{OFF_PAD_W1}]"],
        post_w2_loads=[f"\tldr q{KA}, [x6, #{OFF_K56}]"],
        next_w_slot=1, next_kreg=KB, wk_parity=0,
    )
    p1_main += emit_rounds3_var_r3(
        1, KB,
        early_loads=[f"\tldp q{V_PAD2_W3}, q{V_P2_SU0_W3_BASE}, [x6, #{OFF_PAD2_W3}]"],
        post_w2_loads=[f"\tldr q{KB}, [x6, #{OFF_K60}]"],
        next_w_slot=2, next_kreg=KA, wk_parity=1,
    )
    p1_main += emit_rounds3_var_r3(
        2, KA,
        post_w2_loads=[f"\tldr q{KA}, [x0, #{PREP_OFF_MIDSTATE_ABCD_K0}]"],
        next_w_slot=3, next_kreg=KB, wk_parity=0,
    )

    p1q60_p2e, _ = emit_p1_q60_and_p2_early_r3(p2_q16_v1_lane=p2_v1_map.get(0))
    p2_head, p2_tail = emit_pass2_main_r60_hoisted_r3(p2_v1_map, reload_pad_w1=True)

    r60_lanes = emit_scalar_check_r60_lanes()
    r60_all = r60_lanes[0] + r60_lanes[1] + r60_lanes[2]

    hoist_idx = next(i for i, s in enumerate(p2_head) if "[sp, #32]" in s)
    p2_head_pre = p2_head[:hoist_idx]
    p2_head_post = p2_head[hoist_idx:]

    v0_seen = 0
    split_p1 = 0
    for idx, insn in enumerate(p1_main):
        if is_v0_op(insn):
            v0_seen += 1
            if v0_seen == 24:
                split_p1 = idx + 1
                break
    p1_main_head = p1_main[:split_p1]
    p1_main_tail = p1_main[split_p1:]

    r60_region = p1_main_tail + p1q60_p2e + p2_head_pre
    r60_chunks = [["\tadd w1, w1, w24"]] + [[s] for s in r60_all]
    r60_sched = interleave_chunks(r60_region, r60_chunks, set())

    loop_body = (
        p1_early
        + p1_main_head
        + r60_sched
        + p2_head_post
        + p2_tail
        + [
            f"\tcbnz w26, {lbl_hit_prev}",
            "\tsubs w7, w7, #1",
            f"\tb.ne {lbl_loop}",
        ]
    )

    real = [
        s.strip() for s in loop_body
        if s.strip() and not s.strip().startswith("//") and not s.strip().startswith(".")
    ]
    r60_reads: dict[int, list[int]] = {0: [], 1: [], 2: []}
    r60_writes: dict[int, list[int]] = {0: [], 1: [], 2: []}
    for i, insn in enumerate(real):
        op = insn.split()[0]
        if "[sp" in insn:
            off_str = insn.split("#")[1].split("]")[0] if "#" in insn else "0"
            off = int(off_str)
            if 0 <= off < 192:
                li = off // 64
                if op in ("ldr", "ldp", "ldur"):
                    r60_reads[li].append(i)
                elif op in ("str", "stp", "stur"):
                    r60_writes[li].append(i)
    for li in range(3):
        assert max(r60_reads[li]) < min(r60_writes[li]), f"{name}: R60_BUF[{li}] anti-dep violation"
    min_r60_gap = min((len(real) - max(r60_writes[li])) + min(r60_reads[li]) for li in range(3))
    assert min_r60_gap >= 150, f"{name}: R60_BUF wrap gap too small ({min_r60_gap})"

    zero_buf = [f"\tstp xzr, xzr, [sp, #{off}]" for off in range(0, buf_bytes, 16)]

    lines = [
        "\t.text",
        f"\t.hidden {name}",
        f"\t.globl {name}",
        "\t.p2align 6",
        f"\t.type {name}, %function",
        f"{name}:",
        "\t.cfi_startproc",
        f"\tcbz w3, {lbl_empty}",
        f"\tsub sp, sp, #{frame_size}",
        f"\t.cfi_def_cfa_offset {frame_size}",
        f"\tstp x19, x20, [sp, #{save_off + 0}]",
        f"\tstp x21, x22, [sp, #{save_off + 16}]",
        f"\tstp x23, x24, [sp, #{save_off + 32}]",
        f"\tstp x25, x26, [sp, #{save_off + 48}]",
        f"\tstp x27, x28, [sp, #{save_off + 64}]",
        f"\tstr x30, [sp, #{save_off + 80}]",
        f"\tstp d8, d9, [sp, #{save_off + 96}]",
        f"\tstp d10, d11, [sp, #{save_off + 112}]",
        f"\tstp d12, d13, [sp, #{save_off + 128}]",
        f"\tstp d14, d15, [sp, #{save_off + 144}]",
        "\tadrp x6, .Lcrypto_k",
        "\tadd x6, x6, :lo12:.Lcrypto_k",
        "\tldp w19, w20, [x0, #96]",
        "\tldp w21, w22, [x0, #104]",
        "\tlsl w23, w2, #1",
        "\tadd w24, w23, w2",
        f"\tmovz w25, #0x{K60_H7 & 0xFFFF:04x}",
        f"\tmovk w25, #0x{(K60_H7 >> 16) & 0xFFFF:04x}, lsl #16",
        f"\tldp q{V_MID_ABCD}, q{V_MID_EFGH}, [x0, #64]",
        f"\tldr q{V_P1_SU0_W3}, [x0, #48]",
        f"\tldp q{V_INIT2_ABCD}, q{V_INIT2_EFGH}, [x6, #{OFF_INIT2_ABCD}]",
        f"\tldp q{V_PAD_W1}, q{V_PAD1_W3}, [x6, #{OFF_PAD_W1}]",
        *zero_buf,
        "\tmov w7, w3",
        "\t.p2align 6",
        f"{lbl_loop}:",
        *loop_body,
        *r60_all,
        "\tcbz w26, 1f",
        "\tsub w7, w3, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"\tb {lbl_done}",
        "1:",
        "\tstr w3, [x5]",
        "\tmov w0, wzr",
        f"\tb {lbl_done}",
        f"{lbl_hit_prev}:",
        "\tsub w7, w3, w7",
        "\tsub w7, w7, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"{lbl_done}:",
        f"\tldp d14, d15, [sp, #{save_off + 144}]",
        f"\tldp d12, d13, [sp, #{save_off + 128}]",
        f"\tldp d10, d11, [sp, #{save_off + 112}]",
        f"\tldp d8, d9, [sp, #{save_off + 96}]",
        f"\tldr x30, [sp, #{save_off + 80}]",
        f"\tldp x27, x28, [sp, #{save_off + 64}]",
        f"\tldp x25, x26, [sp, #{save_off + 48}]",
        f"\tldp x23, x24, [sp, #{save_off + 32}]",
        f"\tldp x21, x22, [sp, #{save_off + 16}]",
        f"\tldp x19, x20, [sp, #{save_off + 0}]",
        f"\tadd sp, sp, #{frame_size}",
        "\t.cfi_def_cfa_offset 0",
        "\tret",
        f"{lbl_empty}:",
        "\tstr wzr, [x5]",
        "\tmov w0, wzr",
        "\tret",
        "\t.cfi_endproc",
        f"\t.size {name}, .-{name}",
        "",
    ]
    return lines, _collect_loop_stats(loop_body, {"min_r60_gap": min_r60_gap})


def emit_chunk_function_pipelined_r3(
    name: str,
    level: int,
    p1_v1_map: dict[int, int],
    p2_v1_map: dict[int, int],
) -> tuple[list[str], dict]:
    """Emit pipelined Pass-1 + spread V1-su0 + full Round 3 zero-bubble scheduling kernel."""
    assert level in (0, 1)
    r60_bytes = 192
    lane_strides = {0: 96, 1: 112}
    center_offs = {0: 96, 1: 112}
    lane_stride = lane_strides[level]
    center_off = center_offs[level]
    p1_off = r60_bytes
    p1_bytes = 3 * lane_stride
    save_off = p1_off + p1_bytes
    frame_size = save_off + 176
    assert frame_size % 16 == 0

    lbl_loop = f".L{name}_loop"
    lbl_hit_prev = f".L{name}_hit_prev"
    lbl_done = f".L{name}_done"
    lbl_empty = f".L{name}_empty"

    p1_read, p1_rest = emit_pass1_pipelined_r3(p1_off, lane_stride, level, p1_v1_map)
    p1q60_p2e, p2e_blocked = emit_p1_q60_and_p2_early_r3(p2_q16_v1_lane=p2_v1_map.get(0))
    p2_head, p2_tail = emit_pass2_main_r60_hoisted_r3(p2_v1_map, reload_pad_w1=False)

    r60_lanes = emit_scalar_check_r60_lanes()
    r60_all = r60_lanes[0] + r60_lanes[1] + r60_lanes[2]

    prep_chunks = (
        [["\tadd w1, w1, w24"]]
        + emit_p1_prep_lane_chunks(0, 0 * lane_stride - center_off, level)
        + emit_p1_prep_lane_chunks(1, 1 * lane_stride - center_off, level)
        + emit_p1_prep_lane_chunks(2, 2 * lane_stride - center_off, level)
    )
    r60_chunks = [[s] for s in r60_all]

    unified_crypto = p1_rest + p1q60_p2e + p2_head
    p2e_offset = len(p1_rest)
    unified_blocked = {p2e_offset + idx for idx in p2e_blocked}

    unified_sched = interleave_chunks(
        unified_crypto, prep_chunks + r60_chunks, unified_blocked
    )

    loop_body = (
        p1_read
        + unified_sched
        + p2_tail
        + [
            f"\tcbnz w26, {lbl_hit_prev}",
            "\tsubs w7, w7, #1",
            f"\tb.ne {lbl_loop}",
        ]
    )

    min_r60_gap, min_p1_gap = _verify_pipelined_loop(
        name, loop_body, p1_off, lane_stride, center_off
    )

    zero_r60 = [f"\tstp xzr, xzr, [sp, #{off}]" for off in range(0, r60_bytes, 16)]
    init_p1_templates = [
        "\tldp q0, q1, [x0]",
        "\tldr q2, [x0, #32]",
    ]
    for li in range(3):
        b = p1_off + li * lane_stride
        init_p1_templates.append(f"\tstp q0, q1, [sp, #{b}]")
        init_p1_templates.append(f"\tstr q2, [sp, #{b + 32}]")
    init_group0: list[str] = []
    for li in range(3):
        for ch in emit_p1_prep_lane_chunks(li, li * lane_stride - center_off, level):
            init_group0.extend(ch)

    lines = [
        "\t.text",
        f"\t.hidden {name}",
        f"\t.globl {name}",
        "\t.p2align 6",
        f"\t.type {name}, %function",
        f"{name}:",
        "\t.cfi_startproc",
        f"\tcbz w3, {lbl_empty}",
        f"\tsub sp, sp, #{frame_size}",
        f"\t.cfi_def_cfa_offset {frame_size}",
        f"\tadd x9, sp, #{save_off}",
        "\tstp x19, x20, [x9, #0]",
        "\tstp x21, x22, [x9, #16]",
        "\tstp x23, x24, [x9, #32]",
        "\tstp x25, x26, [x9, #48]",
        "\tstp x27, x28, [x9, #64]",
        "\tstp x29, x30, [x9, #80]",
        "\tstp d8, d9, [x9, #96]",
        "\tstp d10, d11, [x9, #112]",
        "\tstp d12, d13, [x9, #128]",
        "\tstp d14, d15, [x9, #144]",
        "\tstr x5, [x9, #160]",
        "\tadrp x6, .Lcrypto_k",
        "\tadd x6, x6, :lo12:.Lcrypto_k",
        "\tldp w19, w20, [x0, #96]",
        "\tldp w21, w22, [x0, #104]",
        "\tldr w5, [x0, #112]",
        "\tlsl w23, w2, #1",
        "\tadd w24, w23, w2",
        f"\tmovz w25, #0x{K60_H7 & 0xFFFF:04x}",
        f"\tmovk w25, #0x{(K60_H7 >> 16) & 0xFFFF:04x}, lsl #16",
        f"\tadd x29, sp, #{p1_off + center_off}",
        f"\tldp q{V_MID_ABCD}, q{V_MID_EFGH}, [x0, #64]",
        f"\tldp q{V_INIT2_ABCD}, q{V_INIT2_EFGH}, [x6, #{OFF_INIT2_ABCD}]",
        f"\tldp q{V_P1_WK4}, q{V_P1_WK8}, [x6, #{OFF_P1_WK4}]",
        *zero_r60,
        *init_p1_templates,
        *init_group0,
        "\tmov w7, w3",
        "\t.p2align 6",
        f"{lbl_loop}:",
        *loop_body,
        *r60_all,
        f"\tldr x5, [sp, #{save_off + 160}]",
        "\tcbz w26, 1f",
        "\tsub w7, w3, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"\tb {lbl_done}",
        "1:",
        "\tstr w3, [x5]",
        "\tmov w0, wzr",
        f"\tb {lbl_done}",
        f"{lbl_hit_prev}:",
        f"\tldr x5, [sp, #{save_off + 160}]",
        "\tsub w7, w3, w7",
        "\tsub w7, w7, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"{lbl_done}:",
        f"\tadd x9, sp, #{save_off}",
        "\tldp d14, d15, [x9, #144]",
        "\tldp d12, d13, [x9, #128]",
        "\tldp d10, d11, [x9, #112]",
        "\tldp d8, d9, [x9, #96]",
        "\tldp x29, x30, [x9, #80]",
        "\tldp x27, x28, [x9, #64]",
        "\tldp x25, x26, [x9, #48]",
        "\tldp x23, x24, [x9, #32]",
        "\tldp x21, x22, [x9, #16]",
        "\tldp x19, x20, [x9, #0]",
        f"\tadd sp, sp, #{frame_size}",
        "\t.cfi_def_cfa_offset 0",
        "\tret",
        f"{lbl_empty}:",
        "\tstr wzr, [x5]",
        "\tmov w0, wzr",
        "\tret",
        "\t.cfi_endproc",
        f"\t.size {name}, .-{name}",
        "",
    ]
    return lines, _collect_loop_stats(
        loop_body, {"min_r60_gap": min_r60_gap, "min_p1_gap": min_p1_gap}
    )


# ---------------------------------------------------------------------------
# Round 4 (Real Pi 5 silicon): Zero-bubble scheduling without V1-su0 shifts
# (On Cortex-A76, ASIMD USHR/SLI execute on V0, competing with SHA256*.)
# Keeps V_PAD_W1/V_PAD2_W3/V_P2_SU0_W3_BASE permanently live by reusing dead
# w0_0..2 (v2, v8, v14) for Q56..59 precomputation, and extends scalar Pass 1
# offloading through s44 (90 V0 ops/nonce).
# ---------------------------------------------------------------------------


def emit_pass1_pipelined_zb(
    p1_off: int,
    lane_stride: int,
    level: int,
) -> tuple[list[str], list[str]]:
    """Zero-bubble Pass 1 rounds 4..59 for pure scalar-offload kernels (level 0..4)."""
    assert level in (0, 1, 2, 3, 4)
    p1_read = [
        f"\tldp q0, q1, [sp, #{p1_off + 0 * lane_stride}]",
        f"\tldp q6, q7, [sp, #{p1_off + 1 * lane_stride}]",
        f"\tldp q12, q13, [sp, #{p1_off + 2 * lane_stride}]",
    ]
    # Rounds 4..7 (V_P1_WK4) + W[16..23] loads + early loads of k_p1_wk12 (KB) and K16 (KA)
    for li in range(3):
        a, e, w0, w1 = LANES[li][0], LANES[li][1], LANES[li][2], LANES[li][3]
        p1_read.append(f"\tmov v{SAVED}.16b, v{a}.16b")
        p1_read.append(f"\tldp q{w0}, q{w1}, [sp, #{p1_off + li * lane_stride + 32}]")
        p1_read.append(f"\tsha256h q{a}, q{e}, v{V_P1_WK4}.4s")
        if li == 0:
            p1_read.append(f"\tldr q{KB}, [x6, #{OFF_P1_WK12}]")
        elif li == 1:
            p1_read.append(f"\tldr q{KA}, [x6, #{OFF_K16}]")
        p1_read.append(f"\tsha256h2 q{e}, q{SAVED}, v{V_P1_WK4}.4s")

    # Rounds 8..11 (V_P1_WK8) + W[24..31] loads
    for li in range(3):
        a, e, w2, w3 = LANES[li][0], LANES[li][1], LANES[li][4], LANES[li][5]
        p1_read.append(f"\tmov v{SAVED}.16b, v{a}.16b")
        p1_read.append(f"\tldp q{w2}, q{w3}, [sp, #{p1_off + li * lane_stride + 64}]")
        p1_read.append(f"\tsha256h q{a}, q{e}, v{V_P1_WK8}.4s")
        p1_read.append(f"\tsha256h2 q{e}, q{SAVED}, v{V_P1_WK8}.4s")

    # Rounds 12..15 (KB = k_p1_wk12): preload Q16..19 lane 0 wk early + load K20 into KB
    q16_wk0 = WKB if level >= 1 else WKA
    p1_read += [
        f"\tmov v{SAVED}.16b, v{LANES[0][0]}.16b",
        f"\tsha256h q{LANES[0][0]}, q{LANES[0][1]}, v{KB}.4s",
        f"\tsha256h2 q{LANES[0][1]}, q{SAVED}, v{KB}.4s",
        f"\tmov v{SAVED}.16b, v{LANES[1][0]}.16b",
        f"\tsha256h q{LANES[1][0]}, q{LANES[1][1]}, v{KB}.4s",
        f"\tadd v{q16_wk0}.4s, v{LANES[0][2]}.4s, v{KA}.4s",
        f"\tsha256h2 q{LANES[1][1]}, q{SAVED}, v{KB}.4s",
        f"\tmov v{SAVED}.16b, v{LANES[2][0]}.16b",
        f"\tsha256h q{LANES[2][0]}, q{LANES[2][1]}, v{KB}.4s",
        f"\tsha256h2 q{LANES[2][1]}, q{SAVED}, v{KB}.4s",
        f"\tldr q{KB}, [x6, #{OFF_K20}]",
    ]

    p1_rest: list[str] = []
    a0, e0, w0_0, w1_0, w2_0, w3_0 = LANES[0]
    a1, e1, w0_1, w1_1, w2_1, w3_1 = LANES[1]
    a2, e2, w0_2, w1_2, w2_2, w3_2 = LANES[2]

    if level >= 1:
        # Q16..19 (wk_parity=1): load W[32..35] from P1_BUF, preload Q20..23 lane 0 into WKA at t=4
        p1_read += [
            f"\tmov v{SAVED}.16b, v{a0}.16b",
            f"\tadd v{WKA}.4s, v{w0_1}.4s, v{KA}.4s",
            f"\tsha256h q{a0}, q{e0}, v{WKB}.4s",
            f"\tldr q{w0_0}, [sp, #{p1_off + 0 * lane_stride + 96}]",
            f"\tsha256h2 q{e0}, q{SAVED}, v{WKB}.4s",

            f"\tmov v{SAVED}.16b, v{a1}.16b",
            f"\tadd v{WKB}.4s, v{w0_2}.4s, v{KA}.4s",
            f"\tsha256h q{a1}, q{e1}, v{WKA}.4s",
            f"\tldr q{w0_1}, [sp, #{p1_off + 1 * lane_stride + 96}]",
            f"\tldr q{w0_2}, [sp, #{p1_off + 2 * lane_stride + 96}]",
            f"\tsha256h2 q{e1}, q{SAVED}, v{WKA}.4s",

            f"\tmov v{SAVED}.16b, v{a2}.16b",
            f"\tadd v{WKA}.4s, v{w1_0}.4s, v{KB}.4s",
            f"\tsha256h q{a2}, q{e2}, v{WKB}.4s",
            f"\tsha256h2 q{e2}, q{SAVED}, v{WKB}.4s",
        ]

    if level >= 2:
        # Q20..23 (KB=K20, KA=K16 dead): early-load K24 into KA at t=0 and K28 into KB at t=2
        # so single 5-cycle ldr q finishes well before add WKA, w2_0, KA at t=7!
        p1_read += [
            f"\tmov v{SAVED}.16b, v{a0}.16b",
            f"\tadd v{WKB}.4s, v{w1_1}.4s, v{KB}.4s",
            f"\tldr q{KA}, [x6, #{OFF_K24}]",
            f"\tsha256h q{a0}, q{e0}, v{WKA}.4s",
            f"\tldr q{w1_0}, [sp, #{p1_off + 0 * lane_stride + 112}]",
            f"\tsha256h2 q{e0}, q{SAVED}, v{WKA}.4s",

            f"\tmov v{SAVED}.16b, v{a1}.16b",
            f"\tadd v{WKA}.4s, v{w1_2}.4s, v{KB}.4s",
            f"\tldr q{KB}, [x6, #{OFF_K28}]",
            f"\tsha256h q{a1}, q{e1}, v{WKB}.4s",
            f"\tldr q{w1_1}, [sp, #{p1_off + 1 * lane_stride + 112}]",
            f"\tldr q{w1_2}, [sp, #{p1_off + 2 * lane_stride + 112}]",
            f"\tsha256h2 q{e1}, q{SAVED}, v{WKB}.4s",

            f"\tmov v{SAVED}.16b, v{a2}.16b",
            f"\tsha256h q{a2}, q{e2}, v{WKA}.4s",
            f"\tsha256h2 q{e2}, q{SAVED}, v{WKA}.4s",
        ]
        q20_su1 = [
            f"\tsha256su1 v{w1_0}.4s, v{w3_0}.4s, v{w0_0}.4s",
            f"\tadd v{WKA}.4s, v{w2_0}.4s, v{KA}.4s",
            f"\tsha256su1 v{w1_1}.4s, v{w3_1}.4s, v{w0_1}.4s",
            f"\tsha256su1 v{w1_2}.4s, v{w3_2}.4s, v{w0_2}.4s",
        ]
        if level == 2:
            p1_rest += q20_su1
        else:
            p1_read += q20_su1

    if level >= 3:
        # Q24..27 (KA=K24, KB=K28): load precomputed su0_40 from P1_BUF + 128.
        # For level >= 4, also early-load K32 into KA at t=2 (ready 5 cycles later, before Q28 su1).
        q24_k32 = [f"\tldr q{KA}, [x6, #{OFF_K32}]"] if level >= 4 else []
        p1_read += [
            f"\tmov v{SAVED}.16b, v{a0}.16b",
            f"\tadd v{WKB}.4s, v{w2_1}.4s, v{KA}.4s",
            f"\tsha256h q{a0}, q{e0}, v{WKA}.4s",
            f"\tldr q{w2_0}, [sp, #{p1_off + 0 * lane_stride + 128}]",
            f"\tsha256h2 q{e0}, q{SAVED}, v{WKA}.4s",

            f"\tmov v{SAVED}.16b, v{a1}.16b",
            f"\tadd v{WKA}.4s, v{w2_2}.4s, v{KA}.4s",
            *q24_k32,
            f"\tsha256h q{a1}, q{e1}, v{WKB}.4s",
            f"\tldr q{w2_1}, [sp, #{p1_off + 1 * lane_stride + 128}]",
            f"\tldr q{w2_2}, [sp, #{p1_off + 2 * lane_stride + 128}]",
            f"\tsha256h2 q{e1}, q{SAVED}, v{WKB}.4s",

            f"\tmov v{SAVED}.16b, v{a2}.16b",
            f"\tsha256h q{a2}, q{e2}, v{WKA}.4s",
            f"\tsha256h2 q{e2}, q{SAVED}, v{WKA}.4s",
        ]
        q24_su1 = [
            f"\tsha256su1 v{w2_0}.4s, v{w0_0}.4s, v{w1_0}.4s",
            f"\tadd v{WKA}.4s, v{w3_0}.4s, v{KB}.4s",
            f"\tsha256su1 v{w2_1}.4s, v{w0_1}.4s, v{w1_1}.4s",
            f"\tsha256su1 v{w2_2}.4s, v{w0_2}.4s, v{w1_2}.4s",
        ]
        if level == 3:
            p1_rest += q24_su1
        else:
            p1_read += q24_su1

    if level >= 4:
        # Q28..31 (KA=K32 already loaded, KB=K28): load precomputed su0_44 from P1_BUF + 144,
        # early-load K36 into KB at t=2 (ready before Q36).
        p1_read += [
            f"\tmov v{SAVED}.16b, v{a0}.16b",
            f"\tadd v{WKB}.4s, v{w3_1}.4s, v{KB}.4s",
            f"\tsha256h q{a0}, q{e0}, v{WKA}.4s",
            f"\tldr q{w3_0}, [sp, #{p1_off + 0 * lane_stride + 144}]",
            f"\tsha256h2 q{e0}, q{SAVED}, v{WKA}.4s",

            f"\tmov v{SAVED}.16b, v{a1}.16b",
            f"\tadd v{WKA}.4s, v{w3_2}.4s, v{KB}.4s",
            f"\tldr q{KB}, [x6, #{OFF_K36}]",
            f"\tsha256h q{a1}, q{e1}, v{WKB}.4s",
            f"\tldr q{w3_1}, [sp, #{p1_off + 1 * lane_stride + 144}]",
            f"\tldr q{w3_2}, [sp, #{p1_off + 2 * lane_stride + 144}]",
            f"\tsha256h2 q{e1}, q{SAVED}, v{WKB}.4s",

            f"\tmov v{SAVED}.16b, v{a2}.16b",
            f"\tsha256h q{a2}, q{e2}, v{WKA}.4s",
            f"\tsha256h2 q{e2}, q{SAVED}, v{WKA}.4s",
        ]
        p1_rest += [
            f"\tsha256su1 v{w3_0}.4s, v{w1_0}.4s, v{w2_0}.4s",
            f"\tadd v{WKA}.4s, v{w0_0}.4s, v{KA}.4s",
            f"\tsha256su1 v{w3_1}.4s, v{w1_1}.4s, v{w2_1}.4s",
            f"\tsha256su1 v{w3_2}.4s, v{w1_2}.4s, v{w2_2}.4s",
        ]

    all_quads_16_47 = [
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K24}]", (1, 2, 3, 0), 2, KA),
        (2, KA, None, (2, 3, 0, 1), 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K32}]", (3, 0, 1, 2), 0, KA),
        (0, KA, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K40}]", (1, 2, 3, 0), 2, KA),
        (2, KA, None, (2, 3, 0, 1), 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K48}]", (3, 0, 1, 2), 0, KA),
    ]
    for w_slot, kreg, ld, sched, nw, nk in all_quads_16_47[level:]:
        p1_rest += emit_rounds3_var_r3(
            w_slot, kreg, load_pair=ld, post_sched=sched,
            next_w_slot=nw, next_kreg=nk, wk_parity=0,
        )

    # Pass 1 rounds 48..59 (schedule-free, alternating parity 0 -> 1 -> 0 -> 1 into Q60):
    # V_PAD_W1/V_PAD2_W3/V_P2_SU0_W3_BASE stay live across the loop — zero constant reloads!
    p1_rest += emit_rounds3_var_r3(
        0, KA,
        post_w2_loads=[f"\tldr q{KA}, [x6, #{OFF_K56}]"],
        next_w_slot=1, next_kreg=KB, wk_parity=0,
    )
    p1_rest += emit_rounds3_var_r3(
        1, KB,
        post_w2_loads=[f"\tldr q{KB}, [x6, #{OFF_K60}]"],
        next_w_slot=2, next_kreg=KA, wk_parity=1,
    )
    p1_rest += emit_rounds3_var_r3(
        2, KA,
        post_w2_loads=[f"\tldr q{KA}, [x0, #{PREP_OFF_MIDSTATE_ABCD_K0}]"],
        next_w_slot=3, next_kreg=KB, wk_parity=0,
    )

    return p1_read, p1_rest


def emit_pass2_main_r60_hoisted_zb() -> tuple[list[str], list[str]]:
    """Zero-bubble Pass 2 rounds 16..59h2 reusing dead w0_0..2 for Q56 precomputation.

    Preserves V_PAD_W1 (v27), V_PAD2_W3 (v29), and V_P2_SU0_W3_BASE (v31) across the loop!
    """
    quads_16_43 = [
        (0, KA, None, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K24}]", None, (1, 2, 3, 0), 2, KA),
        (2, KA, None, None, (2, 3, 0, 1), 3, KB),
        (3, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K32}]", None, (3, 0, 1, 2), 0, KA),
        (0, KA, None, None, (0, 1, 2, 3), 1, KB),
        (1, KB, f"\tldp q{KA}, q{KB}, [x6, #{OFF_K40}]", None, (1, 2, 3, 0), 2, KA),
        (2, KA, None, [f"\tldr q{KA}, [x6, #{OFF_K48}]"], (2, 3, 0, 1), 3, KB),
    ]
    p2_head: list[str] = []
    for w_slot, kreg, ld, pw2, sched, nw, nk in quads_16_43:
        p2_head += emit_rounds3_var_r3(
            w_slot, kreg, load_pair=ld, post_w2_loads=pw2, post_sched=sched,
            next_w_slot=nw, next_kreg=nk, wk_parity=0,
        )

    a0, e0, w0_0, w1_0, w2_0, w3_0 = LANES[0]
    a1, e1, w0_1, w1_1, w2_1, w3_1 = LANES[1]
    a2, e2, w0_2, w1_2, w2_2, w3_2 = LANES[2]

    # Q44..47 (KB=K44, KA=K48 ready, parity=0 -> preloads WKB = w0_0 + K48 at t=4)
    p2_head += emit_rounds3_var_r3(
        3, KB,
        post_w2_loads=[f"\tldr q{KB}, [x6, #{OFF_K52}]"],
        next_w_slot=0, next_kreg=KA, wk_parity=0,
    )
    p2_head += [
        f"\tstr q{w2_0}, [sp, #32]",
        f"\tstp d{w3_0}, d{w1_0}, [sp, #48]",
    ]

    # Q48..51 (KA=K48, KB=K52 ready, parity=1 -> preloads WKA = w1_0 + K52 at t=4):
    # w0_0 (v2) was already consumed at t=4 of Q44..47 -> load K56 directly into v2!
    p2_head += emit_rounds3_var_r3(
        0, KA,
        early_loads=[f"\tldr q{w0_0}, [x6, #{OFF_K56}]"],
        next_w_slot=1, next_kreg=KB, wk_parity=1,
    )

    # Q52..55 (KB=K52, w0_0=K56, w0_1/w0_2 dead, parity=0):
    # Precompute w2_0+K56 -> w0_1 (v8), w2_1+K56 -> w0_2 (v14), w2_2+K56 -> w0_0 (v2)!
    p2_head += [
        f"\tmov v{SAVED}.16b, v{a0}.16b",
        f"\tadd v{WKB}.4s, v{w1_1}.4s, v{KB}.4s",
        f"\tadd v{w0_1}.4s, v{w2_0}.4s, v{w0_0}.4s",
        f"\tsha256h q{a0}, q{e0}, v{WKA}.4s",
        f"\tsha256h2 q{e0}, q{SAVED}, v{WKA}.4s",

        f"\tmov v{SAVED}.16b, v{a1}.16b",
        f"\tadd v{WKA}.4s, v{w1_2}.4s, v{KB}.4s",
        f"\tadd v{w0_2}.4s, v{w2_1}.4s, v{w0_0}.4s",
        f"\tsha256h q{a1}, q{e1}, v{WKB}.4s",
        f"\tsha256h2 q{e1}, q{SAVED}, v{WKB}.4s",

        f"\tmov v{SAVED}.16b, v{a2}.16b",
        f"\tadd v{w0_0}.4s, v{w2_2}.4s, v{w0_0}.4s",
        f"\tsha256h q{a2}, q{e2}, v{WKA}.4s",
        f"\tsha256h2 q{e2}, q{SAVED}, v{WKA}.4s",

        f"\tstr q{w2_1}, [sp, #96]",
        f"\tstp d{w3_1}, d{w1_1}, [sp, #112]",
    ]

    p2_tail = [
        f"\tstr q{w2_2}, [sp, #160]",
        f"\tstp d{w3_2}, d{w1_2}, [sp, #176]",
        f"\tsha256h2 q{e0}, q{a0}, v{w0_1}.4s",
        "\tcmp w7, w3",
        "\tcsel w26, wzr, w26, eq",
        f"\tsha256h2 q{e1}, q{a1}, v{w0_2}.4s",
        f"\tstp q{a0}, q{e0}, [sp, #0]",
        f"\tsha256h2 q{e2}, q{a2}, v{w0_0}.4s",
        f"\tstp q{a1}, q{e1}, [sp, #64]",
        f"\tstp q{a2}, q{e2}, [sp, #128]",
    ]
    return p2_head, p2_tail


def emit_chunk_function_pipelined_zb(name: str, level: int) -> tuple[list[str], dict]:
    """Emit zero-bubble pure-scalar-offload 3-way SHA2 chunk scanner (level 0..4)."""
    assert level in (0, 1, 2, 3, 4)
    r60_bytes = 192
    lane_strides = {0: 96, 1: 112, 2: 128, 3: 144, 4: 160}
    center_offs = {0: 96, 1: 112, 2: 128, 3: 192, 4: 224}
    lane_stride = lane_strides[level]
    center_off = center_offs[level]
    p1_off = r60_bytes
    p1_bytes = 3 * lane_stride
    save_off = p1_off + p1_bytes
    frame_size = save_off + 176
    assert frame_size % 16 == 0

    lbl_loop = f".L{name}_loop"
    lbl_hit_prev = f".L{name}_hit_prev"
    lbl_done = f".L{name}_done"
    lbl_empty = f".L{name}_empty"

    p1_read, p1_rest = emit_pass1_pipelined_zb(p1_off, lane_stride, level)
    p1q60_p2e, p2e_blocked = emit_p1_q60_and_p2_early_r3(p2_q16_v1_lane=None)
    p2_head, p2_tail = emit_pass2_main_r60_hoisted_zb()

    r60_lanes = emit_scalar_check_r60_lanes()
    r60_all = r60_lanes[0] + r60_lanes[1] + r60_lanes[2]

    prep_chunks = (
        [["\tadd w1, w1, w24"]]
        + emit_p1_prep_lane_chunks(0, 0 * lane_stride - center_off, level)
        + emit_p1_prep_lane_chunks(1, 1 * lane_stride - center_off, level)
        + emit_p1_prep_lane_chunks(2, 2 * lane_stride - center_off, level)
    )

    p1_read_sched = p1_read
    r60_chunks = [[s] for s in r60_all]

    unified_crypto = p1_rest + p1q60_p2e + p2_head
    p2e_offset = len(p1_rest)
    unified_blocked = {p2e_offset + idx for idx in p2e_blocked}

    unified_sched = interleave_chunks(
        unified_crypto, prep_chunks + r60_chunks, unified_blocked
    )

    loop_body = (
        p1_read_sched
        + unified_sched
        + p2_tail
        + [
            f"\tcbnz w26, {lbl_hit_prev}",
            "\tsubs w7, w7, #1",
            f"\tb.ne {lbl_loop}",
        ]
    )

    min_r60_gap, min_p1_gap = _verify_pipelined_loop(
        name, loop_body, p1_off, lane_stride, center_off
    )

    zero_r60 = [f"\tstp xzr, xzr, [sp, #{off}]" for off in range(0, r60_bytes, 16)]
    init_p1_templates = [
        "\tldp q0, q1, [x0]",
        "\tldr q2, [x0, #32]",
    ]
    for li in range(3):
        b = p1_off + li * lane_stride
        init_p1_templates.append(f"\tstp q0, q1, [sp, #{b}]")
        init_p1_templates.append(f"\tstr q2, [sp, #{b + 32}]")
    init_group0: list[str] = []
    for li in range(3):
        for ch in emit_p1_prep_lane_chunks(li, li * lane_stride - center_off, level):
            init_group0.extend(ch)

    lines = [
        "\t.text",
        f"\t.hidden {name}",
        f"\t.globl {name}",
        "\t.p2align 6",
        f"\t.type {name}, %function",
        f"{name}:",
        "\t.cfi_startproc",
        f"\tcbz w3, {lbl_empty}",
        f"\tsub sp, sp, #{frame_size}",
        f"\t.cfi_def_cfa_offset {frame_size}",
        f"\tadd x9, sp, #{save_off}",
        "\tstp x19, x20, [x9, #0]",
        "\tstp x21, x22, [x9, #16]",
        "\tstp x23, x24, [x9, #32]",
        "\tstp x25, x26, [x9, #48]",
        "\tstp x27, x28, [x9, #64]",
        "\tstp x29, x30, [x9, #80]",
        "\tstp d8, d9, [x9, #96]",
        "\tstp d10, d11, [x9, #112]",
        "\tstp d12, d13, [x9, #128]",
        "\tstp d14, d15, [x9, #144]",
        "\tstr x5, [x9, #160]",
        "\tadrp x6, .Lcrypto_k",
        "\tadd x6, x6, :lo12:.Lcrypto_k",
        "\tldp w19, w20, [x0, #96]",
        "\tldp w21, w22, [x0, #104]",
        "\tldr w5, [x0, #112]",
        "\tlsl w23, w2, #1",
        "\tadd w24, w23, w2",
        f"\tmovz w25, #0x{K60_H7 & 0xFFFF:04x}",
        f"\tmovk w25, #0x{(K60_H7 >> 16) & 0xFFFF:04x}, lsl #16",
        f"\tadd x29, sp, #{p1_off + center_off}",
        f"\tldp q{V_MID_ABCD}, q{V_MID_EFGH}, [x0, #64]",
        f"\tldp q{V_INIT2_ABCD}, q{V_INIT2_EFGH}, [x6, #{OFF_INIT2_ABCD}]",
        f"\tldr q{V_PAD_W1}, [x6, #{OFF_PAD_W1}]",
        f"\tldp q{V_P1_WK4}, q{V_P1_WK8}, [x6, #{OFF_P1_WK4}]",
        f"\tldp q{V_PAD2_W3}, q{V_P2_SU0_W3_BASE}, [x6, #{OFF_PAD2_W3}]",
        *zero_r60,
        *init_p1_templates,
        *init_group0,
        "\tmov w7, w3",
        "\t.p2align 6",
        f"{lbl_loop}:",
        *loop_body,
        *r60_all,
        f"\tldr x5, [sp, #{save_off + 160}]",
        "\tcbz w26, 1f",
        "\tsub w7, w3, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"\tb {lbl_done}",
        "1:",
        "\tstr w3, [x5]",
        "\tmov w0, wzr",
        f"\tb {lbl_done}",
        f"{lbl_hit_prev}:",
        f"\tldr x5, [sp, #{save_off + 160}]",
        "\tsub w7, w3, w7",
        "\tsub w7, w7, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"{lbl_done}:",
        f"\tadd x9, sp, #{save_off}",
        "\tldp d14, d15, [x9, #144]",
        "\tldp d12, d13, [x9, #128]",
        "\tldp d10, d11, [x9, #112]",
        "\tldp d8, d9, [x9, #96]",
        "\tldp x29, x30, [x9, #80]",
        "\tldp x27, x28, [x9, #64]",
        "\tldp x25, x26, [x9, #48]",
        "\tldp x23, x24, [x9, #32]",
        "\tldp x21, x22, [x9, #16]",
        "\tldp x19, x20, [x9, #0]",
        f"\tadd sp, sp, #{frame_size}",
        "\t.cfi_def_cfa_offset 0",
        "\tret",
        f"{lbl_empty}:",
        "\tstr wzr, [x5]",
        "\tmov w0, wzr",
        "\tret",
        "\t.cfi_endproc",
        f"\t.size {name}, .-{name}",
        "",
    ]
    return lines, _collect_loop_stats(
        loop_body, {"min_r60_gap": min_r60_gap, "min_p1_gap": min_p1_gap}
    )


# ---------------------------------------------------------------------------
# Round 5 (Real Pi 5 silicon): 4-way zero-bubble ping-pong P1_BUF kernels
#
# Silicon findings on Cortex-A76 (Raspberry Pi 5):
#   1. In 3-way kernels, schedule-free quads repeat a lane every 6 V0 cycles,
#      matching the 6-cycle mov+sha256h2 chain with zero slack and leaking
#      +0.50 cycles/quad (13.00 cycles per 2 quads instead of 12.00).
#      In 4-way kernels, lanes repeat every 8 V0 cycles -> exact 1.000 V0
#      utilization on both schedule and schedule-free quads (16.00/16).
#   2. FMOV Wd, Sn and MOV Vd.S[i], Wn both compete for V0 on Cortex-A76
#      (+3.69 cycles per 3 lanes). Using stack-backed scalar su0 for Pass 2
#      W[28..31] (str s -> ldr w -> s0+256 -> str w -> ldr q 16+ cycles later)
#      eliminates all FMOV/INS V0 contention while keeping 1 V0 op/nonce saved.
#   3. Swapping (a,e) <-> (w0,w1) register roles across Pass 1 -> Pass 2 lets
#      INIT2_ABCD/EFGH load via ldp q during P1 Q56..59 (0 V0/V1 ops) and
#      eliminates all 8 mov instructions in the P1 -> P2 transition.
#   4. Ping-pong P1_BUF (x28=read_ptr, x29=write_ptr) removes the P1_BUF
#      anti-dependence so p1_prep and r60_check spread across 100% of the loop,
#      flattening sliding-window IPC below 4.0 even at s40 (91 V0 ops/nonce).
# ---------------------------------------------------------------------------

LANES4 = [
    (0, 1, 2, 3, 4, 5),
    (6, 7, 8, 9, 10, 11),
    (12, 13, 14, 15, 16, 17),
    (18, 19, 20, 21, 22, 23),
]

# Pass 2 swaps (a, e) <-> (w0, w1) so Pass 2 INIT2 loads into dead P1 w0/w1
# while Pass 1 final (a64, e64) stay in place to become Pass 2 (w0, w1).
P2_LANES4 = [
    (2, 3, 0, 1, 4, 5),
    (8, 9, 6, 7, 10, 11),
    (14, 15, 12, 13, 16, 17),
    (20, 21, 18, 19, 22, 23),
]

SAVED4 = 24
WKA4 = 25
WKB4 = 26
KA4 = 27
KB4 = 28
V4_MID_ABCD = 29
V4_MID_EFGH = 30
V4_PAD_W1 = 31


def emit_p1_prep_lane_chunks_4way(li: int, lane_stride: int, level: int) -> list[list[str]]:
    """Compute Pass 1 a4, e4, and schedule words into [x29 + 0..159] for 4-way ping-pong.

    Never modifies x28 (p1_read_ptr) or w26 (r60 hit mask).
    Keeps w27 and w30 dead at every chunk boundary so p2_su0 can safely interleave.
    For lanes 0..2, appends `add x29, x29, #lane_stride` at the end of the lane.
    """
    chunks: list[list[str]] = []

    if li == 0:
        chunks.append(["\trev w8, w1"])
    elif li == 1:
        chunks.append(["\tadd w8, w1, w2", "\trev w8, w8"])
    elif li == 2:
        chunks.append(["\tadd w8, w1, w23", "\trev w8, w8"])
    else:
        chunks.append(["\tadd w8, w1, w24", "\trev w8, w8"])

    # a4, e4
    chunks.append([
        "\tadd w9, w8, w19",
        "\tadd w10, w8, w20",
        "\tstr w9, [x29, #0]",
        "\tstr w10, [x29, #16]",
    ])
    # W[18] = w18_base + s0(w3), W[19] = w19_base + w3
    chunks.append([
        "\tror w9, w8, #7",
        "\teor w9, w9, w8, ror #18",
        "\teor w9, w9, w8, lsr #3",
        "\tadd w9, w9, w21",
    ])
    chunks.append([
        "\tadd w10, w8, w22",
        "\tstp w9, w10, [x29, #40]",
    ])
    # W[20] = 0x80000000 ^ s1(W[18]), W[21] = s1(W[19])
    chunks.append([
        "\tror w11, w9, #17",
        "\teor w11, w11, w9, ror #19",
        "\teor w11, w11, w9, lsr #10",
        "\teor w11, w11, #0x80000000",
    ])
    chunks.append([
        "\tror w12, w10, #17",
        "\teor w12, w12, w10, ror #19",
        "\teor w12, w12, w10, lsr #10",
        "\tstp w11, w12, [x29, #48]",
    ])
    # W[22] = 640 + s1(W[20])
    chunks.append([
        "\tror w13, w11, #17",
        "\teor w13, w13, w11, ror #19",
        "\teor w13, w13, w11, lsr #10",
        "\tadd w13, w13, #640",
    ])
    # W[23] = w16 + s1(W[21])
    chunks.append([
        "\tldr w27, [x0, #32]",
        "\tror w14, w12, #17",
        "\teor w14, w14, w12, ror #19",
        "\teor w14, w14, w12, lsr #10",
        "\tadd w14, w14, w27",
        "\tstp w13, w14, [x29, #56]",
    ])
    # W[24] = w17 + s1(W[22])
    chunks.append([
        "\tldr w27, [x0, #36]",
        "\tror w15, w13, #17",
        "\teor w15, w15, w13, ror #19",
        "\teor w15, w15, w13, lsr #10",
        "\tadd w15, w15, w27",
    ])
    if level >= 2:
        # su0_36 = sha256su0(W[20..23], W[24..27])
        chunks.append([
            "\tror w27, w12, #7",
            "\teor w27, w27, w12, ror #18",
            "\teor w27, w27, w12, lsr #3",
            "\tadd w16, w11, w27",
        ])
        chunks.append([
            "\tror w27, w13, #7",
            "\teor w27, w27, w13, ror #18",
            "\teor w27, w27, w13, lsr #3",
            "\tadd w17, w12, w27",
            "\tstp w16, w17, [x29, #112]",
        ])
        chunks.append([
            "\tror w27, w14, #7",
            "\teor w27, w27, w14, ror #18",
            "\teor w27, w27, w14, lsr #3",
            "\tadd w16, w13, w27",
        ])
        chunks.append([
            "\tror w27, w15, #7",
            "\teor w27, w27, w15, ror #18",
            "\teor w27, w27, w15, lsr #3",
            "\tadd w17, w14, w27",
            "\tstp w16, w17, [x29, #120]",
        ])
    # W[25] = W[18] + s1(W[23])
    chunks.append([
        "\tror w16, w14, #17",
        "\teor w16, w16, w14, ror #19",
        "\teor w16, w16, w14, lsr #10",
        "\tadd w16, w16, w9",
        "\tstp w15, w16, [x29, #64]",
    ])
    # W[26] = W[19] + s1(W[24]), W[27] = W[20] + s1(W[25])
    chunks.append([
        "\tror w17, w15, #17",
        "\teor w17, w17, w15, ror #19",
        "\teor w17, w17, w15, lsr #10",
        "\tadd w17, w17, w10",
    ])
    chunks.append([
        "\tror w8, w16, #17",
        "\teor w8, w8, w16, ror #19",
        "\teor w8, w8, w16, lsr #10",
        "\tadd w8, w8, w11",
        "\tstp w17, w8, [x29, #72]",
    ])
    # W[28] = W[21] + s1(W[26]), W[29] = W[22] + s1(W[27])
    chunks.append([
        "\tror w27, w17, #17",
        "\teor w27, w27, w17, ror #19",
        "\teor w27, w27, w17, lsr #10",
        "\tadd w12, w12, w27",
    ])
    chunks.append([
        "\tror w27, w8, #17",
        "\teor w27, w27, w8, ror #19",
        "\teor w27, w27, w8, lsr #10",
        "\tadd w13, w13, w27",
        "\tstp w12, w13, [x29, #80]",
    ])
    if level >= 3:
        # su0_40 = sha256su0(W[24..27], W[28..31])
        chunks.append([
            "\tror w30, w16, #7",
            "\teor w30, w30, w16, ror #18",
            "\teor w30, w30, w16, lsr #3",
            "\tadd w30, w15, w30",
            "\tror w27, w17, #7",
            "\teor w27, w27, w17, ror #18",
            "\teor w27, w27, w17, lsr #3",
            "\tadd w27, w16, w27",
            "\tstp w30, w27, [x29, #128]",
        ])
        chunks.append([
            "\tror w30, w8, #7",
            "\teor w30, w30, w8, ror #18",
            "\teor w30, w30, w8, lsr #3",
            "\tadd w30, w17, w30",
            "\tror w27, w12, #7",
            "\teor w27, w27, w12, ror #18",
            "\teor w27, w27, w12, lsr #3",
            "\tadd w27, w8, w27",
            "\tstp w30, w27, [x29, #136]",
        ])
    # W[30] = SIGMA0_640 + W[23] + s1(W[28]), W[31] = w31_base + W[24] + s1(W[29])
    chunks.append([
        "\tldp w27, w30, [x0, #56]",
        "\tadd w14, w14, w27",
        "\tror w27, w12, #17",
        "\teor w27, w27, w12, ror #19",
        "\teor w27, w27, w12, lsr #10",
        "\tadd w14, w14, w27",
        "\tadd w15, w15, w30",
    ])
    chunks.append([
        "\tror w27, w13, #17",
        "\teor w27, w27, w13, ror #19",
        "\teor w27, w27, w13, lsr #10",
        "\tadd w15, w15, w27",
        "\tstp w14, w15, [x29, #88]",
    ])
    if level >= 1:
        # W[32] = w32_base(w5) + W[25] + s1(W[30])
        chunks.append([
            "\tadd w16, w16, w5",
            "\tror w27, w14, #17",
            "\teor w27, w27, w14, ror #19",
            "\teor w27, w27, w14, lsr #10",
            "\tadd w16, w16, w27",
        ])
        if level >= 4:
            # su0_44 = sha256su0(W[28..31], W[32..35])
            chunks.append([
                "\tror w30, w13, #7",
                "\teor w30, w30, w13, ror #18",
                "\teor w30, w30, w13, lsr #3",
                "\tadd w30, w12, w30",
                "\tror w27, w14, #7",
                "\teor w27, w27, w14, ror #18",
                "\teor w27, w27, w14, lsr #3",
                "\tadd w27, w13, w27",
                "\tstp w30, w27, [x29, #144]",
            ])
            chunks.append([
                "\tror w30, w15, #7",
                "\teor w30, w30, w15, ror #18",
                "\teor w30, w30, w15, lsr #3",
                "\tadd w30, w14, w30",
                "\tror w27, w16, #7",
                "\teor w27, w27, w16, ror #18",
                "\teor w27, w27, w16, lsr #3",
                "\tadd w27, w15, w27",
                "\tstp w30, w27, [x29, #152]",
            ])
        # W[33] = w17 + s0(W[18]) + W[26] + s1(W[31])
        chunks.append([
            "\tldr w30, [x0, #36]",
            "\tror w27, w9, #7",
            "\teor w27, w27, w9, ror #18",
            "\teor w27, w27, w9, lsr #3",
            "\tadd w17, w17, w30",
            "\tadd w17, w17, w27",
        ])
        chunks.append([
            "\tror w30, w15, #17",
            "\teor w30, w30, w15, ror #19",
            "\teor w30, w30, w15, lsr #10",
            "\tadd w17, w17, w30",
            "\tstp w16, w17, [x29, #96]",
        ])
        # W[34] = W[18] + s0(W[19]) + W[27] + s1(W[32])
        chunks.append([
            "\tror w27, w10, #7",
            "\teor w27, w27, w10, ror #18",
            "\teor w27, w27, w10, lsr #3",
            "\tadd w8, w8, w9",
            "\tadd w8, w8, w27",
        ])
        chunks.append([
            "\tror w30, w16, #17",
            "\teor w30, w30, w16, ror #19",
            "\teor w30, w30, w16, lsr #10",
            "\tadd w8, w8, w30",
        ])
        # W[35] = W[19] + s0(W[20]) + W[28] + s1(W[33])
        chunks.append([
            "\tror w27, w11, #7",
            "\teor w27, w27, w11, ror #18",
            "\teor w27, w27, w11, lsr #3",
            "\tadd w12, w12, w10",
            "\tadd w12, w12, w27",
        ])
        chunks.append([
            "\tror w30, w17, #17",
            "\teor w30, w30, w17, ror #19",
            "\teor w30, w30, w17, lsr #10",
            "\tadd w12, w12, w30",
            "\tstp w8, w12, [x29, #104]",
        ])

    if li < 3:
        chunks[-1].append(f"\tadd x29, x29, #{lane_stride}")
    return chunks


def emit_scalar_check_r60_lanes4() -> list[list[str]]:
    """Return [lane0, lane1, lane2, lane3] for 4-way compact round-60 check."""
    l0 = emit_scalar_check_r60_lane(0)
    assert l0[-2] == "\tcset w9, ls" and l0[-1] == "\torr w26, w26, w9, lsl #0"
    l0 = l0[:-2] + ["\tcset w26, ls"]
    return [
        l0,
        emit_scalar_check_r60_lane(1),
        emit_scalar_check_r60_lane(2),
        emit_scalar_check_r60_lane(3),
    ]


def emit_rounds4_var_zb(
    lanes: list[tuple[int, int, int, int, int, int]],
    w_slot: int,
    kreg: int,
    load_pair=None,
    early_loads=None,
    post_w3_loads=None,
    post_sched=None,
    next_w_slot=None,
    next_kreg=None,
    wk_parity: int = 0,
) -> list[str]:
    """Zero-bubble 4-way rounds with alternating WKA4/WKB4 and hoisted K loads.

    In 4-way, lane 0 repeats every 8 V0 cycles (> 6-cycle mov+sha256h2 chain),
    delivering 1.000 V0 utilization even on schedule-free quads.
    Note: on 4 lanes with alternating wk0/wk1:
      lane 0 uses wk0 (preloaded), preloads lane 1 into wk1
      lane 1 uses wk1, preloads lane 2 into wk0
      lane 2 uses wk0, preloads lane 3 into wk1 (kreg is dead after lane 3's add!)
      lane 3 uses wk1; when post_sched is None, preloads next quad lane 0 into wk0
      -> next quad enters with the SAME wk_parity!
    """
    insns: list[str] = []
    wk0 = WKA4 if wk_parity == 0 else WKB4
    wk1 = WKB4 if wk_parity == 0 else WKA4
    a0, e0 = lanes[0][0], lanes[0][1]
    a1, e1 = lanes[1][0], lanes[1][1]
    a2, e2 = lanes[2][0], lanes[2][1]
    a3, e3 = lanes[3][0], lanes[3][1]
    w1 = lanes[1][2 + w_slot]
    w2 = lanes[2][2 + w_slot]
    w3 = lanes[3][2 + w_slot]

    # t=0..1: lane 0
    insns.append(f"\tmov v{SAVED4}.16b, v{a0}.16b")
    insns.append(f"\tadd v{wk1}.4s, v{w1}.4s, v{kreg}.4s")
    if early_loads:
        insns.extend(early_loads)
    insns.append(f"\tsha256h q{a0}, q{e0}, v{wk0}.4s")
    insns.append(f"\tsha256h2 q{e0}, q{SAVED4}, v{wk0}.4s")

    # t=2..3: lane 1
    insns.append(f"\tmov v{SAVED4}.16b, v{a1}.16b")
    insns.append(f"\tadd v{wk0}.4s, v{w2}.4s, v{kreg}.4s")
    insns.append(f"\tsha256h q{a1}, q{e1}, v{wk1}.4s")
    insns.append(f"\tsha256h2 q{e1}, q{SAVED4}, v{wk1}.4s")

    # t=4..5: lane 2 (kreg dead right after add wk1, w3, kreg -> hoist K loads here!)
    insns.append(f"\tmov v{SAVED4}.16b, v{a2}.16b")
    insns.append(f"\tadd v{wk1}.4s, v{w3}.4s, v{kreg}.4s")
    if load_pair is not None:
        insns.append(load_pair)
    if post_w3_loads:
        insns.extend(post_w3_loads)
    insns.append(f"\tsha256h q{a2}, q{e2}, v{wk0}.4s")
    insns.append(f"\tsha256h2 q{e2}, q{SAVED4}, v{wk0}.4s")

    # t=6..7: lane 3 (wk0 is dead -> preload next quad lane 0 into wk0 when schedule-free!)
    insns.append(f"\tmov v{SAVED4}.16b, v{a3}.16b")
    if post_sched is None and next_w_slot is not None and next_kreg is not None:
        nw0 = lanes[0][2 + next_w_slot]
        insns.append(f"\tadd v{wk0}.4s, v{nw0}.4s, v{next_kreg}.4s")
    insns.append(f"\tsha256h q{a3}, q{e3}, v{wk1}.4s")
    insns.append(f"\tsha256h2 q{e3}, q{SAVED4}, v{wk1}.4s")

    if post_sched is not None:
        s0, s1, s2, s3 = post_sched
        assert s0 == w_slot
        for li in range(4):
            insns.append(
                f"\tsha256su0 v{lanes[li][2 + s0]}.4s, v{lanes[li][2 + s1]}.4s"
            )
        for li in range(4):
            if li == 2 and next_w_slot is not None and next_kreg is not None:
                nw0 = lanes[0][2 + next_w_slot]
                insns.append(f"\tadd v{wk0}.4s, v{nw0}.4s, v{next_kreg}.4s")
            insns.append(
                f"\tsha256su1 v{lanes[li][2 + s0]}.4s, "
                f"v{lanes[li][2 + s2]}.4s, v{lanes[li][2 + s3]}.4s"
            )
    return insns


def emit_pass1_4way_pp(lane_stride: int, level: int) -> list[str]:
    """Zero-bubble 4-way Pass 1 rounds 4..59 reading from [x28] (ping-pong P1_BUF)."""
    assert level in (0, 1, 2, 3, 4)
    insns: list[str] = [
        f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_P1_WK4}]",
        f"\tldp q{LANES4[0][0]}, q{LANES4[0][1]}, [x28, #{0 * lane_stride}]",
        f"\tldp q{LANES4[1][0]}, q{LANES4[1][1]}, [x28, #{1 * lane_stride}]",
        f"\tldp q{LANES4[2][0]}, q{LANES4[2][1]}, [x28, #{2 * lane_stride}]",
        f"\tldp q{LANES4[3][0]}, q{LANES4[3][1]}, [x28, #{3 * lane_stride}]",
    ]

    # Rounds 4..7 (KA4 = P1_WK4) + W[16..23] loads
    for li in range(4):
        a, e, w0, w1 = LANES4[li][0], LANES4[li][1], LANES4[li][2], LANES4[li][3]
        insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
        insns.append(f"\tldp q{w0}, q{w1}, [x28, #{li * lane_stride + 32}]")
        insns.append(f"\tsha256h q{a}, q{e}, v{KA4}.4s")
        insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{KA4}.4s")

    # Rounds 8..11 (KB4 = P1_WK8, KA4 dead -> load P1_WK12 into KA4) + W[24..31] loads
    for li in range(4):
        a, e, w2, w3 = LANES4[li][0], LANES4[li][1], LANES4[li][4], LANES4[li][5]
        insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
        insns.append(f"\tldp q{w2}, q{w3}, [x28, #{li * lane_stride + 64}]")
        if li == 0:
            insns.append(f"\tldr q{KA4}, [x6, #{OFF_P1_WK12}]")
        insns.append(f"\tsha256h q{a}, q{e}, v{KB4}.4s")
        insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{KB4}.4s")

    # Rounds 12..15 (KA4 = P1_WK12, KB4 dead -> load K16 into KB4 early, then K20 into KA4)
    # Note: after Q12..15, KA4 = K16 and KB4 = K20!
    # Wait: load K16 into KB4 at li=0 (ready at t=5), add WKA4 = w0_0 + KB4 at li=3 (t=6 -> ready t=8)!
    # Better: load K16 into KA4 after li=3? No, KA4 is used at li=3!
    # So load K16 into KB4 at li=0, then after li=3 swap roles: Q16 uses KB4 (=K16) and loads K20 into KA4!
    # Check: if Q16 uses KA4=K16, just load K16 into KB4 at li=0 and K20 into KA4 at li=3!
    # Let's keep standard convention (KA4=K16, KB4=K20) by loading P1_WK12 into KB4 at Q8? No, KB4 is P1_WK8!
    # Even simpler: Q8..11 uses KB4 -> load K16 into KA4 at Q8 li=0... no, we need P1_WK12 too!
    # Just put P1_WK12 in WKA4 at Q8 li=0 (WKA4 is unused in Q4..11!), load K16 into KA4 at Q8 li=2,
    # load K20 into KB4 at Q12 li=0, and preload WKA4? Use WKB4 for P1_WK12 so WKA4 is free for Q16 preload!
    insns = [
        f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_P1_WK4}]",
        f"\tldp q{LANES4[0][0]}, q{LANES4[0][1]}, [x28, #{0 * lane_stride}]",
        f"\tldp q{LANES4[1][0]}, q{LANES4[1][1]}, [x28, #{1 * lane_stride}]",
        f"\tldp q{LANES4[2][0]}, q{LANES4[2][1]}, [x28, #{2 * lane_stride}]",
        f"\tldp q{LANES4[3][0]}, q{LANES4[3][1]}, [x28, #{3 * lane_stride}]",
    ]
    for li in range(4):
        a, e, w0, w1 = LANES4[li][0], LANES4[li][1], LANES4[li][2], LANES4[li][3]
        insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
        insns.append(f"\tldp q{w0}, q{w1}, [x28, #{li * lane_stride + 32}]")
        if li == 0:
            insns.append(f"\tldr q{WKB4}, [x6, #{OFF_P1_WK12}]")
        insns.append(f"\tsha256h q{a}, q{e}, v{KA4}.4s")
        insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{KA4}.4s")

    for li in range(4):
        a, e, w2, w3 = LANES4[li][0], LANES4[li][1], LANES4[li][4], LANES4[li][5]
        insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
        insns.append(f"\tldp q{w2}, q{w3}, [x28, #{li * lane_stride + 64}]")
        if li == 0:
            insns.append(f"\tldr q{KA4}, [x6, #{OFF_K16}]")
        insns.append(f"\tsha256h q{a}, q{e}, v{KB4}.4s")
        insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{KB4}.4s")

    # Rounds 12..15 (WKB4 = P1_WK12, KA4 = K16 ready, KB4 dead -> load K20 into KB4 at li=0,
    # preload WKA4 = w0_0 + K16 at li=2 -> ready 4 V0 cycles before Q16..19!)
    for li in range(4):
        a, e = LANES4[li][0], LANES4[li][1]
        insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
        if li == 0:
            insns.append(f"\tldr q{KB4}, [x6, #{OFF_K20}]")
        elif li == 2:
            insns.append(f"\tadd v{WKA4}.4s, v{LANES4[0][2]}.4s, v{KA4}.4s")
        insns.append(f"\tsha256h q{a}, q{e}, v{WKB4}.4s")
        insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{WKB4}.4s")

    # Optional precomputed Pass 1 schedule quads (level 1..4)
    if level >= 1:
        # Q16..19 (KA4=K16, KB4=K20, WKA4=w0_0+K16 ready): load precomputed W[32..35] from [x28 + li*S + 96]
        for li in range(4):
            a, e, w0 = LANES4[li][0], LANES4[li][1], LANES4[li][2]
            wk_cur = WKA4 if (li & 1) == 0 else WKB4
            wk_nxt = WKB4 if (li & 1) == 0 else WKA4
            insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
            if li < 3:
                insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[li + 1][2]}.4s, v{KA4}.4s")
            else:
                insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[0][3]}.4s, v{KB4}.4s")
            insns.append(f"\tsha256h q{a}, q{e}, v{wk_cur}.4s")
            insns.append(f"\tldr q{w0}, [x28, #{li * lane_stride + 96}]")
            insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{wk_cur}.4s")

    if level >= 2:
        # Q20..23 (KB4=K20, KA4 dead -> early-load K24 into KA4 at li=0, K28 into KB4 at li=2):
        # Load precomputed su0_36 from [x28 + li*S + 112], then 4x sha256su1.
        for li in range(4):
            a, e, w1 = LANES4[li][0], LANES4[li][1], LANES4[li][3]
            wk_cur = WKA4 if (li & 1) == 0 else WKB4
            wk_nxt = WKB4 if (li & 1) == 0 else WKA4
            insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
            if li < 3:
                insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[li + 1][3]}.4s, v{KB4}.4s")
            if li == 0:
                insns.append(f"\tldr q{KA4}, [x6, #{OFF_K24}]")
            elif li == 2:
                insns.append(f"\tldr q{KB4}, [x6, #{OFF_K28}]")
            insns.append(f"\tsha256h q{a}, q{e}, v{wk_cur}.4s")
            insns.append(f"\tldr q{w1}, [x28, #{li * lane_stride + 112}]")
            insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{wk_cur}.4s")
        for li in range(4):
            if li == 2:
                insns.append(f"\tadd v{WKA4}.4s, v{LANES4[0][4]}.4s, v{KA4}.4s")
            insns.append(
                f"\tsha256su1 v{LANES4[li][3]}.4s, v{LANES4[li][5]}.4s, v{LANES4[li][2]}.4s"
            )

    if level >= 3:
        # Q24..27 (KA4=K24, KB4=K28): load precomputed su0_40 from [x28 + li*S + 128], then 4x sha256su1.
        for li in range(4):
            a, e, w2 = LANES4[li][0], LANES4[li][1], LANES4[li][4]
            wk_cur = WKA4 if (li & 1) == 0 else WKB4
            wk_nxt = WKB4 if (li & 1) == 0 else WKA4
            insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
            if li < 3:
                insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[li + 1][4]}.4s, v{KA4}.4s")
            if level >= 4 and li == 2:
                insns.append(f"\tldr q{KA4}, [x6, #{OFF_K32}]")
            insns.append(f"\tsha256h q{a}, q{e}, v{wk_cur}.4s")
            insns.append(f"\tldr q{w2}, [x28, #{li * lane_stride + 128}]")
            insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{wk_cur}.4s")
        for li in range(4):
            if li == 2:
                insns.append(f"\tadd v{WKA4}.4s, v{LANES4[0][5]}.4s, v{KB4}.4s")
            insns.append(
                f"\tsha256su1 v{LANES4[li][4]}.4s, v{LANES4[li][2]}.4s, v{LANES4[li][3]}.4s"
            )

    if level >= 4:
        # Q28..31 (KA4=K32 already loaded, KB4=K28): load precomputed su0_44 from [x28 + li*S + 144],
        # early-load K36 into KB4 at li=2.
        for li in range(4):
            a, e, w3 = LANES4[li][0], LANES4[li][1], LANES4[li][5]
            wk_cur = WKA4 if (li & 1) == 0 else WKB4
            wk_nxt = WKB4 if (li & 1) == 0 else WKA4
            insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
            if li < 3:
                insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[li + 1][5]}.4s, v{KB4}.4s")
            if li == 2:
                insns.append(f"\tldr q{KB4}, [x6, #{OFF_K36}]")
            insns.append(f"\tsha256h q{a}, q{e}, v{wk_cur}.4s")
            insns.append(f"\tldr q{w3}, [x28, #{li * lane_stride + 144}]")
            insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{wk_cur}.4s")
        for li in range(4):
            if li == 2:
                insns.append(f"\tadd v{WKA4}.4s, v{LANES4[0][2]}.4s, v{KA4}.4s")
            insns.append(
                f"\tsha256su1 v{LANES4[li][5]}.4s, v{LANES4[li][3]}.4s, v{LANES4[li][4]}.4s"
            )

    all_quads_16_47 = [
        (0, KA4, None, (0, 1, 2, 3), 1, KB4),
        (1, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K24}]", (1, 2, 3, 0), 2, KA4),
        (2, KA4, None, (2, 3, 0, 1), 3, KB4),
        (3, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K32}]", (3, 0, 1, 2), 0, KA4),
        (0, KA4, None, (0, 1, 2, 3), 1, KB4),
        (1, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K40}]", (1, 2, 3, 0), 2, KA4),
        (2, KA4, None, (2, 3, 0, 1), 3, KB4),
        (3, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K48}]", (3, 0, 1, 2), 0, KA4),
    ]
    for w_slot, kreg, ld, sched, nw, nk in all_quads_16_47[level:]:
        insns += emit_rounds4_var_zb(
            LANES4, w_slot, kreg, load_pair=ld, post_sched=sched,
            next_w_slot=nw, next_kreg=nk, wk_parity=0,
        )

    # Pass 1 rounds 48..59 (schedule-free, wk_parity stays 0 across 4-lane quads!):
    # During Q56..59, dead w0_0..3 and w1_0..3 are loaded with INIT2_ABCD/EFGH
    # so Pass 2 enters with (a,e) = (w0,w1) and ZERO mov instructions!
    insns += emit_rounds4_var_zb(
        LANES4, 0, KA4,
        post_w3_loads=[f"\tldr q{KA4}, [x6, #{OFF_K56}]"],
        next_w_slot=1, next_kreg=KB4, wk_parity=0,
    )
    insns += emit_rounds4_var_zb(
        LANES4, 1, KB4,
        post_w3_loads=[f"\tldr q{KB4}, [x6, #{OFF_K60}]"],
        next_w_slot=2, next_kreg=KA4, wk_parity=0,
    )
    # Q56..59: load Pass 2 INIT2_ABCD/EFGH into dead P1 (w0_i, w1_i) on load pipes!
    init2_loads = [
        f"\tldp q{LANES4[0][2]}, q{LANES4[0][3]}, [x6, #{OFF_INIT2_ABCD}]",
        f"\tldp q{LANES4[1][2]}, q{LANES4[1][3]}, [x6, #{OFF_INIT2_ABCD}]",
    ]
    init2_loads_late = [
        f"\tldp q{LANES4[2][2]}, q{LANES4[2][3]}, [x6, #{OFF_INIT2_ABCD}]",
        f"\tldp q{LANES4[3][2]}, q{LANES4[3][3]}, [x6, #{OFF_INIT2_ABCD}]",
        f"\tldr q{KA4}, [x0, #{PREP_OFF_MIDSTATE_ABCD_K0}]",
    ]
    insns += emit_rounds4_var_zb(
        LANES4, 2, KA4,
        early_loads=init2_loads,
        post_w3_loads=init2_loads_late,
        next_w_slot=3, next_kreg=KB4, wk_parity=0,
    )
    return insns


def emit_p1_q60_and_p2_early_4way(p2_su0_off: int) -> tuple[list[str], set[int]]:
    """Zero-bubble 4-way Pass 1 Q60..63 -> Pass 2 Q0..15 with register-role swap & stack su0.

    On entry:
      KB4 = K60, KA4 = prep->midstate_abcd_k0, WKA4 = w3_0 + K60
      P2 (a_i, e_i) = LANES4[li][2..3] ALREADY hold (INIT2_ABCD, INIT2_EFGH)!
      LANES4[li][4] (w2_0..3) are all DEAD -> reuse w2_0=v4 for INIT2_ABCD, w2_1=v10 for PAD2_W3.
    """
    insns: list[str] = []
    blocked: set[int] = set()

    def add_line(line: str, lock: bool = False) -> None:
        idx = len(insns)
        insns.append(line)
        if lock and is_v0_op(line):
            blocked.add(idx)

    v_init2_abcd = LANES4[0][4]  # v4 (dead until P2 Q8..11)
    v_pad2_w3 = LANES4[1][4]     # v10 (dead until P2 Q8..11)

    a0, e0, p2a0, p2e0, _, w3_0 = LANES4[0]
    a1, e1, p2a1, p2e1, _, w3_1 = LANES4[1]
    a2, e2, p2a2, p2e2, _, w3_2 = LANES4[2]
    a3, e3, p2a3, p2e3, _, w3_3 = LANES4[3]

    # Pass 1 Q60..63 (t=0..7):
    # t=0..1: lane 0
    add_line(f"\tmov v{SAVED4}.16b, v{a0}.16b")
    add_line(f"\tadd v{WKB4}.4s, v{w3_1}.4s, v{KB4}.4s")
    add_line(f"\tldr q{v_init2_abcd}, [x6, #{OFF_INIT2_ABCD}]")
    add_line(f"\tsha256h q{a0}, q{e0}, v{WKA4}.4s")
    add_line(f"\tldr q{v_pad2_w3}, [x6, #{OFF_PAD2_W3}]")
    add_line(f"\tsha256h2 q{e0}, q{SAVED4}, v{WKA4}.4s")

    # t=2..3: lane 1
    add_line(f"\tmov v{SAVED4}.16b, v{a1}.16b")
    add_line(f"\tadd v{WKA4}.4s, v{w3_2}.4s, v{KB4}.4s")
    add_line(f"\tsha256h q{a1}, q{e1}, v{WKB4}.4s")
    add_line(f"\tsha256h2 q{e1}, q{SAVED4}, v{WKB4}.4s")

    # t=4..5: lane 2 (a0 ready at t=4, e0 ready at t=5; KB4 dead after w3_3+KB4 -> early-load K4)
    add_line(f"\tmov v{SAVED4}.16b, v{a2}.16b")
    add_line(f"\tadd v{WKB4}.4s, v{w3_3}.4s, v{KB4}.4s")
    add_line(f"\tldr q{KB4}, [x6, #{OFF_K4}]")
    add_line(f"\tsha256h q{a2}, q{e2}, v{WKA4}.4s")
    add_line(f"\tadd v{e0}.4s, v{e0}.4s, v{V4_MID_EFGH}.4s")
    add_line(f"\tsha256h2 q{e2}, q{SAVED4}, v{WKA4}.4s")

    # t=6..7: lane 3 (WKA4 now dead -> compute WKA4 = a0+KA4 before overwriting a0 with a0+MID_ABCD!)
    add_line(f"\tmov v{SAVED4}.16b, v{a3}.16b")
    add_line(f"\tadd v{WKA4}.4s, v{a0}.4s, v{KA4}.4s")
    add_line(f"\tsha256h q{a3}, q{e3}, v{WKB4}.4s")
    add_line(f"\tadd v{a0}.4s, v{a0}.4s, v{V4_MID_ABCD}.4s")
    add_line(f"\tsha256h2 q{e3}, q{SAVED4}, v{WKB4}.4s")

    # Pass 2 Q0..3 (t=8..15): ZERO mov! Exactly 1 non-V0 ASIMD op per V0 cycle!
    # t=8..9: lane 0 (WKA4 ready at t=6; WKB4 = a1+KA4 at t=8 -> ready t=10!)
    add_line(f"\tadd v{WKB4}.4s, v{a1}.4s, v{KA4}.4s")
    add_line(f"\tsha256h q{p2a0}, q{p2e0}, v{WKA4}.4s")
    add_line(f"\tadd v{a1}.4s, v{a1}.4s, v{V4_MID_ABCD}.4s")
    add_line(f"\tsha256h2 q{p2e0}, q{v_init2_abcd}, v{WKA4}.4s")

    # t=10..11: lane 1 (a2 ready at t=8 -> WKA4 = a2+KA4 at t=10 -> ready t=12!)
    add_line(f"\tadd v{WKA4}.4s, v{a2}.4s, v{KA4}.4s")
    add_line(f"\tsha256h q{p2a1}, q{p2e1}, v{WKB4}.4s")
    add_line(f"\tadd v{e1}.4s, v{e1}.4s, v{V4_MID_EFGH}.4s")
    add_line(f"\tsha256h2 q{p2e1}, q{v_init2_abcd}, v{WKB4}.4s")

    # t=12..13: lane 2 (a3 ready at t=10 -> WKB4 = a3+KA4 at t=12 -> ready t=14!)
    add_line(f"\tadd v{WKB4}.4s, v{a3}.4s, v{KA4}.4s")
    add_line(f"\tsha256h q{p2a2}, q{p2e2}, v{WKA4}.4s")
    add_line(f"\tadd v{a2}.4s, v{a2}.4s, v{V4_MID_ABCD}.4s")
    add_line(f"\tsha256h2 q{p2e2}, q{v_init2_abcd}, v{WKA4}.4s")

    # t=14..15: lane 3
    add_line(f"\tadd v{e2}.4s, v{e2}.4s, v{V4_MID_EFGH}.4s")
    add_line(f"\tsha256h q{p2a3}, q{p2e3}, v{WKB4}.4s")
    add_line(f"\tadd v{a3}.4s, v{a3}.4s, v{V4_MID_ABCD}.4s")
    add_line(f"\tsha256h2 q{p2e3}, q{v_init2_abcd}, v{WKB4}.4s")

    # Pass 2 Q0..3 schedule: W[16..19] into p2_w0 (a0..3)
    # Note: e3 = e3 + MID_EFGH placed at t=16 (3 V0 cycles before sha256su0(a3, e3) at t=19!)
    add_line(f"\tadd v{e3}.4s, v{e3}.4s, v{V4_MID_EFGH}.4s")
    for li in range(4):
        add_line(f"\tsha256su0 v{P2_LANES4[li][2]}.4s, v{P2_LANES4[li][3]}.4s")
    for li in range(4):
        if li == 2:
            add_line(f"\tadd v{WKA4}.4s, v{P2_LANES4[0][3]}.4s, v{KB4}.4s")
        add_line(
            f"\tsha256su1 v{P2_LANES4[li][2]}.4s, v{V4_PAD_W1}.4s, v{v_pad2_w3}.4s"
        )
        # Store W[16] (lane 0 word of W[16..19]) to stack for zero-V0 scalar su0 of W[28..31]
        add_line(f"\tstr s{P2_LANES4[li][2]}, [sp, #{p2_su0_off + li * 16 + 12}]")

    # Pass 2 Q4..7 (KB4 = K4) + hoisted ldp P2_WK8/WK12 + W[20..23] schedule + stack scalar su0
    q4_insns = emit_rounds4_var_zb(
        P2_LANES4, 1, KB4, load_pair=f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_P2_WK8}]", wk_parity=0
    )
    for li in range(4):
        q4_insns.append(f"\tsha256su0 v{P2_LANES4[li][3]}.4s, v{V4_PAD_W1}.4s")
    for li in range(4):
        q4_insns.append(
            f"\tsha256su1 v{P2_LANES4[li][3]}.4s, v{v_pad2_w3}.4s, v{P2_LANES4[li][2]}.4s"
        )

    # Inject 4 lanes of stack scalar su0 (using ONLY w27, w30) starting after 4th V0 op of Q4..7
    # (6+ V0 cycles after str s, and completing 16+ V0 cycles before ldr q at Q12..15!).
    p2_su0_lanes = []
    for li in range(4):
        off = p2_su0_off + li * 16 + 12
        p2_su0_lanes.append([
            f"\tldr w27, [sp, #{off}]",
            "\tror w30, w27, #7",
            "\teor w30, w30, w27, ror #18",
            "\teor w30, w30, w27, lsr #3",
            "\tadd w30, w30, #256",
            f"\tstr w30, [sp, #{off}]",
        ])

    # Place lane li's 6 scalar ops across V0 slots (4 + li*3 .. 4 + li*3 + 2) of q4_insns,
    # locking those V0 slots against outer prep/r60 interleaving.
    v0_seen = 0
    for line in q4_insns:
        if is_v0_op(line):
            # Emit scalar ops right before locked V0 ops
            if 4 <= v0_seen < 16:
                li = (v0_seen - 4) // 3
                sub = (v0_seen - 4) % 3
                add_line(p2_su0_lanes[li][sub * 2])
                add_line(p2_su0_lanes[li][sub * 2 + 1])
                add_line(line, lock=(sub < 2))
            else:
                add_line(line)
            v0_seen += 1
        else:
            add_line(line)

    # Pass 2 Q8..11 (KA4 = P2_WK8; v_init2_abcd and v_pad2_w3 are now DEAD!) + W[24..27]
    for li in range(4):
        a, e = P2_LANES4[li][0], P2_LANES4[li][1]
        add_line(f"\tmov v{SAVED4}.16b, v{a}.16b")
        add_line(f"\tmov v{P2_LANES4[li][4]}.16b, v{V4_PAD_W1}.16b")
        add_line(f"\tsha256h q{a}, q{e}, v{KA4}.4s")
        add_line(f"\tsha256h2 q{e}, q{SAVED4}, v{KA4}.4s")
    add_line(f"\tldr q{KA4}, [x6, #{OFF_K16}]")
    for li in range(4):
        add_line(
            f"\tsha256su1 v{P2_LANES4[li][4]}.4s, v{P2_LANES4[li][2]}.4s, v{P2_LANES4[li][3]}.4s"
        )

    # Pass 2 Q12..15 (KB4 = P2_WK12) + load precomputed su0_28 from P2_SU0_BUF + W[28..31]
    for li in range(4):
        a, e = P2_LANES4[li][0], P2_LANES4[li][1]
        add_line(f"\tmov v{SAVED4}.16b, v{a}.16b")
        add_line(f"\tldr q{P2_LANES4[li][5]}, [sp, #{p2_su0_off + li * 16}]")
        add_line(f"\tsha256h q{a}, q{e}, v{KB4}.4s")
        add_line(f"\tsha256h2 q{e}, q{SAVED4}, v{KB4}.4s")
    add_line(f"\tldr q{KB4}, [x6, #{OFF_K20}]")
    for li in range(4):
        if li == 2:
            add_line(f"\tadd v{WKA4}.4s, v{P2_LANES4[0][2]}.4s, v{KA4}.4s")
        add_line(
            f"\tsha256su1 v{P2_LANES4[li][5]}.4s, v{P2_LANES4[li][3]}.4s, v{P2_LANES4[li][4]}.4s"
        )

    return insns, blocked


def emit_pass2_main_4way_zb() -> tuple[list[str], list[str]]:
    """Zero-bubble 4-way Pass 2 rounds 16..59h2 with hoisted R60 saves and Q56 precompute."""
    quads_16_43 = [
        (0, KA4, None, None, (0, 1, 2, 3), 1, KB4),
        (1, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K24}]", None, (1, 2, 3, 0), 2, KA4),
        (2, KA4, None, None, (2, 3, 0, 1), 3, KB4),
        (3, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K32}]", None, (3, 0, 1, 2), 0, KA4),
        (0, KA4, None, None, (0, 1, 2, 3), 1, KB4),
        (1, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K40}]", None, (1, 2, 3, 0), 2, KA4),
        (2, KA4, None, [f"\tldr q{KA4}, [x6, #{OFF_K48}]"], (2, 3, 0, 1), 3, KB4),
    ]
    p2_head: list[str] = []
    for w_slot, kreg, ld, pw3, sched, nw, nk in quads_16_43:
        p2_head += emit_rounds4_var_zb(
            P2_LANES4, w_slot, kreg, load_pair=ld, post_w3_loads=pw3,
            post_sched=sched, next_w_slot=nw, next_kreg=nk, wk_parity=0,
        )

    a0, e0, w0_0, w1_0, w2_0, w3_0 = P2_LANES4[0]
    a1, e1, w0_1, w1_1, w2_1, w3_1 = P2_LANES4[1]
    a2, e2, w0_2, w1_2, w2_2, w3_2 = P2_LANES4[2]
    a3, e3, w0_3, w1_3, w2_3, w3_3 = P2_LANES4[3]

    # Q44..47 (KB4=K44, KA4=K48 ready) + hoist R60_BUF[0..1] w2/w3/w1 saves
    p2_head += emit_rounds4_var_zb(
        P2_LANES4, 3, KB4,
        post_w3_loads=[f"\tldr q{KB4}, [x6, #{OFF_K52}]"],
        next_w_slot=0, next_kreg=KA4, wk_parity=0,
    )
    p2_head += [
        f"\tstr q{w2_0}, [sp, #32]",
        f"\tstp d{w3_0}, d{w1_0}, [sp, #48]",
        f"\tstr q{w2_1}, [sp, #96]",
        f"\tstp d{w3_1}, d{w1_1}, [sp, #112]",
    ]

    # Q48..51 (KA4=K48, KB4=K52 ready): load K56 into dead w0_0 after lane 0 consumes it!
    p2_head += emit_rounds4_var_zb(
        P2_LANES4, 0, KA4,
        early_loads=[f"\tldr q{w0_0}, [x6, #{OFF_K56}]"],
        next_w_slot=1, next_kreg=KB4, wk_parity=0,
    )

    # Q52..55 (KB4=K52, w0_0=K56, w0_1..3 dead):
    # Precompute w2_0+K56 -> w0_1, w2_1+K56 -> w0_2, w2_2+K56 -> w0_3, w2_3+K56 -> w0_0!
    p2_head += [
        f"\tmov v{SAVED4}.16b, v{a0}.16b",
        f"\tadd v{WKB4}.4s, v{w1_1}.4s, v{KB4}.4s",
        f"\tsha256h q{a0}, q{e0}, v{WKA4}.4s",
        f"\tadd v{w0_1}.4s, v{w2_0}.4s, v{w0_0}.4s",
        f"\tsha256h2 q{e0}, q{SAVED4}, v{WKA4}.4s",

        f"\tmov v{SAVED4}.16b, v{a1}.16b",
        f"\tadd v{WKA4}.4s, v{w1_2}.4s, v{KB4}.4s",
        f"\tsha256h q{a1}, q{e1}, v{WKB4}.4s",
        f"\tadd v{w0_2}.4s, v{w2_1}.4s, v{w0_0}.4s",
        f"\tsha256h2 q{e1}, q{SAVED4}, v{WKB4}.4s",

        f"\tmov v{SAVED4}.16b, v{a2}.16b",
        f"\tadd v{WKB4}.4s, v{w1_3}.4s, v{KB4}.4s",
        f"\tsha256h q{a2}, q{e2}, v{WKA4}.4s",
        f"\tadd v{w0_3}.4s, v{w2_2}.4s, v{w0_0}.4s",
        f"\tsha256h2 q{e2}, q{SAVED4}, v{WKA4}.4s",

        f"\tmov v{SAVED4}.16b, v{a3}.16b",
        f"\tadd v{w0_0}.4s, v{w2_3}.4s, v{w0_0}.4s",
        f"\tsha256h q{a3}, q{e3}, v{WKB4}.4s",
        f"\tsha256h2 q{e3}, q{SAVED4}, v{WKB4}.4s",

        f"\tstr q{w2_2}, [sp, #160]",
        f"\tstp d{w3_2}, d{w1_2}, [sp, #176]",
    ]

    p2_tail = [
        f"\tstr q{w2_3}, [sp, #224]",
        f"\tstp d{w3_3}, d{w1_3}, [sp, #240]",
        f"\tsha256h2 q{e0}, q{a0}, v{w0_1}.4s",
        "\tcmp w7, w3",
        "\tcsel w26, wzr, w26, eq",
        f"\tsha256h2 q{e1}, q{a1}, v{w0_2}.4s",
        f"\tstp q{a0}, q{e0}, [sp, #0]",
        f"\tsha256h2 q{e2}, q{a2}, v{w0_3}.4s",
        f"\tstp q{a1}, q{e1}, [sp, #64]",
        f"\tsha256h2 q{e3}, q{a3}, v{w0_0}.4s",
        f"\tstp q{a2}, q{e2}, [sp, #128]",
        f"\tstp q{a3}, q{e3}, [sp, #192]",
    ]
    return p2_head, p2_tail


def _verify_4way_pp_loop(name: str, loop_body: list[str], p2_su0_off: int) -> int:
    """Verify R60_BUF and P2_SU0_BUF ordering and safety margins in 4-way ping-pong loop."""
    real = [
        s.strip() for s in loop_body
        if s.strip() and not s.strip().startswith("//") and not s.strip().startswith(".")
    ]
    r60_reads: dict[int, list[int]] = {0: [], 1: [], 2: [], 3: []}
    r60_writes: dict[int, list[int]] = {0: [], 1: [], 2: [], 3: []}
    p2_su0_w: dict[int, list[int]] = {0: [], 1: [], 2: [], 3: []}
    p2_su0_q: dict[int, list[int]] = {0: [], 1: [], 2: [], 3: []}
    for i, insn in enumerate(real):
        op = insn.split()[0]
        if "[sp" in insn:
            off_str = insn.split("#")[1].split("]")[0] if "#" in insn else "0"
            off = int(off_str)
            if 0 <= off < 256:
                li = off // 64
                if op in ("ldr", "ldp", "ldur"):
                    r60_reads[li].append(i)
                elif op in ("str", "stp", "stur"):
                    r60_writes[li].append(i)
            elif p2_su0_off <= off < p2_su0_off + 64:
                li = (off - p2_su0_off) // 16
                if op == "str" and "w30" in insn:
                    p2_su0_w[li].append(i)
                elif op == "ldr" and " q" in insn:
                    p2_su0_q[li].append(i)
    for li in range(4):
        assert r60_reads[li] and r60_writes[li], f"{name}: missing R60_BUF[{li}] access"
        assert max(r60_reads[li]) < min(r60_writes[li]), (
            f"{name}: R60_BUF[{li}] anti-dep: read@{max(r60_reads[li])} >= write@{min(r60_writes[li])}"
        )
        assert p2_su0_w[li] and p2_su0_q[li], f"{name}: missing P2_SU0_BUF[{li}]"
        assert max(p2_su0_w[li]) < min(p2_su0_q[li]), f"{name}: P2_SU0_BUF[{li}] order error"
    min_r60_gap = min(
        (len(real) - max(r60_writes[li])) + min(r60_reads[li]) for li in range(4)
    )
    assert min_r60_gap >= 120, f"{name}: R60_BUF wrap gap too small ({min_r60_gap})"
    return min_r60_gap


def emit_chunk_function_4way_pp(name: str, level: int) -> tuple[list[str], dict]:
    """Emit 4-way zero-bubble ping-pong P1_BUF SHA2 chunk scanner (level 0..4)."""
    assert level in (0, 1, 2, 3, 4)
    r60_bytes = 256
    p2_su0_off = r60_bytes
    p2_su0_bytes = 64
    lane_strides = {0: 96, 1: 112, 2: 128, 3: 144, 4: 160}
    lane_stride = lane_strides[level]
    p1_off = p2_su0_off + p2_su0_bytes
    p1_bytes = 4 * lane_stride
    save_off = p1_off + 2 * p1_bytes
    frame_size = save_off + 176
    assert frame_size % 16 == 0 and frame_size < 4096

    lbl_loop = f".L{name}_loop"
    lbl_hit_prev = f".L{name}_hit_prev"
    lbl_done = f".L{name}_done"
    lbl_empty = f".L{name}_empty"

    p1_all = emit_pass1_4way_pp(lane_stride, level)
    p1q60_p2e, p2e_blocked = emit_p1_q60_and_p2_early_4way(p2_su0_off)
    p2_head, p2_tail = emit_pass2_main_4way_zb()

    r60_lanes = emit_scalar_check_r60_lanes4()
    r60_all = r60_lanes[0] + r60_lanes[1] + r60_lanes[2] + r60_lanes[3]
    r60_chunks = [[s] for s in r60_all]

    prep_l0 = [["\tadd w1, w1, w2, lsl #2"]] + emit_p1_prep_lane_chunks_4way(0, lane_stride, level)
    prep_l1 = emit_p1_prep_lane_chunks_4way(1, lane_stride, level)
    prep_l2 = emit_p1_prep_lane_chunks_4way(2, lane_stride, level)
    prep_l3 = emit_p1_prep_lane_chunks_4way(3, lane_stride, level)

    # Ordering: prep_l0 first (gives 60+ V0-cycle wrap gap before r60 reads R60_BUF),
    # then all 4 r60 lanes (completes well before P2 Q44..47 overwrites R60_BUF),
    # then prep_l1..3 (completes before p2_tail; ping-pong P1_BUF gives zero anti-dep!).
    scalar_chunks = prep_l0 + r60_chunks + prep_l1 + prep_l2 + prep_l3

    unified_crypto = p1_all + p1q60_p2e + p2_head
    p2e_offset = len(p1_all)
    unified_blocked = {p2e_offset + idx for idx in p2e_blocked}

    unified_sched = interleave_chunks(unified_crypto, scalar_chunks, unified_blocked)

    loop_body = (
        unified_sched
        + p2_tail
        + [
            f"\tcbnz w26, {lbl_hit_prev}",
            f"\tsub x8, x29, #{3 * lane_stride}",
            "\tmov x29, x28",
            "\tmov x28, x8",
            "\tsubs w7, w7, #1",
            f"\tb.ne {lbl_loop}",
        ]
    )

    min_r60_gap = _verify_4way_pp_loop(name, loop_body, p2_su0_off)

    zero_r60 = [f"\tstp xzr, xzr, [sp, #{off}]" for off in range(0, r60_bytes, 16)]
    init_p2_su0 = [
        f"\tldr q0, [x6, #{OFF_P2_SU0_W3_BASE}]",
        f"\tstp q0, q0, [sp, #{p2_su0_off}]",
        f"\tstp q0, q0, [sp, #{p2_su0_off + 32}]",
    ]
    init_p1_templates = [
        "\tldp q0, q1, [x0]",
        "\tldr q2, [x0, #32]",
    ]
    for buf_idx in range(2):
        buf_base = p1_off + buf_idx * p1_bytes
        init_p1_templates.append(f"\tadd x9, sp, #{buf_base}")
        for li in range(4):
            off = li * lane_stride
            init_p1_templates.append(f"\tstp q0, q1, [x9, #{off}]")
            init_p1_templates.append(f"\tstr q2, [x9, #{off + 32}]")

    init_group0: list[str] = [f"\tadd x29, sp, #{p1_off}"]
    for li in range(4):
        for ch in emit_p1_prep_lane_chunks_4way(li, lane_stride, level):
            init_group0.extend(ch)

    lines = [
        "\t.text",
        f"\t.hidden {name}",
        f"\t.globl {name}",
        "\t.p2align 6",
        f"\t.type {name}, %function",
        f"{name}:",
        "\t.cfi_startproc",
        f"\tcbz w3, {lbl_empty}",
        f"\tsub sp, sp, #{frame_size}",
        f"\t.cfi_def_cfa_offset {frame_size}",
        f"\tadd x9, sp, #{save_off}",
        "\tstp x19, x20, [x9, #0]",
        "\tstp x21, x22, [x9, #16]",
        "\tstp x23, x24, [x9, #32]",
        "\tstp x25, x26, [x9, #48]",
        "\tstp x27, x28, [x9, #64]",
        "\tstp x29, x30, [x9, #80]",
        "\tstp d8, d9, [x9, #96]",
        "\tstp d10, d11, [x9, #112]",
        "\tstp d12, d13, [x9, #128]",
        "\tstp d14, d15, [x9, #144]",
        "\tstr x5, [x9, #160]",
        "\tadrp x6, .Lcrypto_k",
        "\tadd x6, x6, :lo12:.Lcrypto_k",
        "\tldp w19, w20, [x0, #96]",
        "\tldp w21, w22, [x0, #104]",
        "\tldr w5, [x0, #112]",
        "\tlsl w23, w2, #1",
        "\tadd w24, w23, w2",
        f"\tmovz w25, #0x{K60_H7 & 0xFFFF:04x}",
        f"\tmovk w25, #0x{(K60_H7 >> 16) & 0xFFFF:04x}, lsl #16",
        f"\tldp q{V4_MID_ABCD}, q{V4_MID_EFGH}, [x0, #64]",
        f"\tldr q{V4_PAD_W1}, [x6, #{OFF_PAD_W1}]",
        *zero_r60,
        *init_p2_su0,
        *init_p1_templates,
        *init_group0,
        f"\tadd x28, sp, #{p1_off}",
        f"\tadd x29, sp, #{p1_off + p1_bytes}",
        "\tmov w7, w3",
        "\t.p2align 6",
        f"{lbl_loop}:",
        *loop_body,
        *r60_all,
        f"\tadd x9, sp, #{save_off}",
        "\tldr x5, [x9, #160]",
        "\tcbz w26, 1f",
        "\tsub w7, w3, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"\tb {lbl_done}",
        "1:",
        "\tstr w3, [x5]",
        "\tmov w0, wzr",
        f"\tb {lbl_done}",
        f"{lbl_hit_prev}:",
        f"\tadd x9, sp, #{save_off}",
        "\tldr x5, [x9, #160]",
        "\tsub w7, w3, w7",
        "\tsub w7, w7, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"{lbl_done}:",
        f"\tadd x9, sp, #{save_off}",
        "\tldp d14, d15, [x9, #144]",
        "\tldp d12, d13, [x9, #128]",
        "\tldp d10, d11, [x9, #112]",
        "\tldp d8, d9, [x9, #96]",
        "\tldp x29, x30, [x9, #80]",
        "\tldp x27, x28, [x9, #64]",
        "\tldp x25, x26, [x9, #48]",
        "\tldp x23, x24, [x9, #32]",
        "\tldp x21, x22, [x9, #16]",
        "\tldp x19, x20, [x9, #0]",
        f"\tadd sp, sp, #{frame_size}",
        "\t.cfi_def_cfa_offset 0",
        "\tret",
        f"{lbl_empty}:",
        "\tstr wzr, [x5]",
        "\tmov w0, wzr",
        "\tret",
        "\t.cfi_endproc",
        f"\t.size {name}, .-{name}",
        "",
    ]
    stats = _collect_loop_stats(loop_body, {"min_r60_gap": min_r60_gap})
    # Override per-nonce stats for 4 lanes (instead of 3)
    stats["insns_per_nonce"] = stats["loop_insns"] / 4.0
    stats["v0_per_nonce"] = stats["v0_ops"] / 4.0
    stats["loads_per_nonce"] = (stats["loads_per_nonce"] * 3.0) / 4.0
    stats["stores_per_nonce"] = (stats["stores_per_nonce"] * 3.0) / 4.0
    return lines, stats


# ---------------------------------------------------------------------------
# Round 6 (Real Pi 5 silicon): 4-way store-balanced ping-pong P1_BUF kernels
#
# Silicon bisection of 4way-asm-*-pp showed:
#   - p1_all:      176.00 / 176 V0 (+0.00 cycles!)
#   - p1q60_p2e:    66.00 /  64 V0 (+2.00 cycles from P1->P2 ASIMD burst)
#   - p2_main:     146.25 / 140 V0 (+6.25 cycles from 10x16B store burst at
#                                    p2_tail + Q52..55 ASIMD burst)
# Fixes:
#   1. Keep w17 in w23 (replace `add w8, w1, w23` with `add w8, w1, w2, lsl #1`),
#      saving 8 loads/group (2.0 insns/nonce) across all levels.
#   2. Spread P1->P2 MID_ABCD/EFGH adds evenly across t=7..17 (<=1 V1 op/V0)
#      and use ldr q for PAD_W1 in P2 Q8..11.
#   3. Hoist ALL 4 lanes' R60_BUF w2/w3/w1 stores into P2 Q44..51, split a56
#      stores (str q{a_i}) into Q52..59, spread Q56 w2+K56 precomputes across
#      Q48..59, leaving only 4x str q{e_i} at loop end (0 store-pipe stall).
#   4. Support fractional su0_44 offload (e.g. s41 = 1 of 4 lanes -> 90.75 V0/n)
#      to sit right on the V0 == 4-wide-decode optimum.
# ---------------------------------------------------------------------------


def emit_p1_prep_lane_chunks_4way_v2(
    li: int, lane_stride: int, level: int, do_su0_44: bool
) -> list[list[str]]:
    """4-way ping-pong Pass 1 prep keeping w17 in w23 (saves 2 ldr/lane)."""
    chunks: list[list[str]] = []

    if li == 0:
        chunks.append(["\trev w8, w1"])
    elif li == 1:
        chunks.append(["\tadd w8, w1, w2", "\trev w8, w8"])
    elif li == 2:
        chunks.append(["\tadd w8, w1, w2, lsl #1", "\trev w8, w8"])
    else:
        chunks.append(["\tadd w8, w1, w24", "\trev w8, w8"])

    # a4, e4
    chunks.append([
        "\tadd w9, w8, w19",
        "\tadd w10, w8, w20",
        "\tstr w9, [x29, #0]",
        "\tstr w10, [x29, #16]",
    ])
    # W[18] = w18_base + s0(w3), W[19] = w19_base + w3
    chunks.append([
        "\tror w9, w8, #7",
        "\teor w9, w9, w8, ror #18",
        "\teor w9, w9, w8, lsr #3",
        "\tadd w9, w9, w21",
    ])
    chunks.append([
        "\tadd w10, w8, w22",
        "\tstp w9, w10, [x29, #40]",
    ])
    # W[20] = 0x80000000 ^ s1(W[18]), W[21] = s1(W[19])
    chunks.append([
        "\tror w11, w9, #17",
        "\teor w11, w11, w9, ror #19",
        "\teor w11, w11, w9, lsr #10",
        "\teor w11, w11, #0x80000000",
    ])
    chunks.append([
        "\tror w12, w10, #17",
        "\teor w12, w12, w10, ror #19",
        "\teor w12, w12, w10, lsr #10",
        "\tstp w11, w12, [x29, #48]",
    ])
    # W[22] = 640 + s1(W[20])
    chunks.append([
        "\tror w13, w11, #17",
        "\teor w13, w13, w11, ror #19",
        "\teor w13, w13, w11, lsr #10",
        "\tadd w13, w13, #640",
    ])
    # W[23] = w16 + s1(W[21])
    chunks.append([
        "\tldr w27, [x0, #32]",
        "\tror w14, w12, #17",
        "\teor w14, w14, w12, ror #19",
        "\teor w14, w14, w12, lsr #10",
        "\tadd w14, w14, w27",
        "\tstp w13, w14, [x29, #56]",
    ])
    # W[24] = w17(w23) + s1(W[22])
    chunks.append([
        "\tror w15, w13, #17",
        "\teor w15, w15, w13, ror #19",
        "\teor w15, w15, w13, lsr #10",
        "\tadd w15, w15, w23",
    ])
    if level >= 2:
        # su0_36 = sha256su0(W[20..23], W[24..27])
        chunks.append([
            "\tror w27, w12, #7",
            "\teor w27, w27, w12, ror #18",
            "\teor w27, w27, w12, lsr #3",
            "\tadd w16, w11, w27",
        ])
        chunks.append([
            "\tror w27, w13, #7",
            "\teor w27, w27, w13, ror #18",
            "\teor w27, w27, w13, lsr #3",
            "\tadd w17, w12, w27",
            "\tstp w16, w17, [x29, #112]",
        ])
        chunks.append([
            "\tror w27, w14, #7",
            "\teor w27, w27, w14, ror #18",
            "\teor w27, w27, w14, lsr #3",
            "\tadd w16, w13, w27",
        ])
        chunks.append([
            "\tror w27, w15, #7",
            "\teor w27, w27, w15, ror #18",
            "\teor w27, w27, w15, lsr #3",
            "\tadd w17, w14, w27",
            "\tstp w16, w17, [x29, #120]",
        ])
    # W[25] = W[18] + s1(W[23])
    chunks.append([
        "\tror w16, w14, #17",
        "\teor w16, w16, w14, ror #19",
        "\teor w16, w16, w14, lsr #10",
        "\tadd w16, w16, w9",
        "\tstp w15, w16, [x29, #64]",
    ])
    # W[26] = W[19] + s1(W[24]), W[27] = W[20] + s1(W[25])
    chunks.append([
        "\tror w17, w15, #17",
        "\teor w17, w17, w15, ror #19",
        "\teor w17, w17, w15, lsr #10",
        "\tadd w17, w17, w10",
    ])
    chunks.append([
        "\tror w8, w16, #17",
        "\teor w8, w8, w16, ror #19",
        "\teor w8, w8, w16, lsr #10",
        "\tadd w8, w8, w11",
        "\tstp w17, w8, [x29, #72]",
    ])
    # W[28] = W[21] + s1(W[26]), W[29] = W[22] + s1(W[27])
    chunks.append([
        "\tror w27, w17, #17",
        "\teor w27, w27, w17, ror #19",
        "\teor w27, w27, w17, lsr #10",
        "\tadd w12, w12, w27",
    ])
    chunks.append([
        "\tror w27, w8, #17",
        "\teor w27, w27, w8, ror #19",
        "\teor w27, w27, w8, lsr #10",
        "\tadd w13, w13, w27",
        "\tstp w12, w13, [x29, #80]",
    ])
    if level >= 3:
        # su0_40 = sha256su0(W[24..27], W[28..31])
        chunks.append([
            "\tror w30, w16, #7",
            "\teor w30, w30, w16, ror #18",
            "\teor w30, w30, w16, lsr #3",
            "\tadd w30, w15, w30",
            "\tror w27, w17, #7",
            "\teor w27, w27, w17, ror #18",
            "\teor w27, w27, w17, lsr #3",
            "\tadd w27, w16, w27",
            "\tstp w30, w27, [x29, #128]",
        ])
        chunks.append([
            "\tror w30, w8, #7",
            "\teor w30, w30, w8, ror #18",
            "\teor w30, w30, w8, lsr #3",
            "\tadd w30, w17, w30",
            "\tror w27, w12, #7",
            "\teor w27, w27, w12, ror #18",
            "\teor w27, w27, w12, lsr #3",
            "\tadd w27, w8, w27",
            "\tstp w30, w27, [x29, #136]",
        ])
    # W[30] = SIGMA0_640 + W[23] + s1(W[28]), W[31] = w31_base + W[24] + s1(W[29])
    chunks.append([
        "\tldp w27, w30, [x0, #56]",
        "\tadd w14, w14, w27",
        "\tror w27, w12, #17",
        "\teor w27, w27, w12, ror #19",
        "\teor w27, w27, w12, lsr #10",
        "\tadd w14, w14, w27",
        "\tadd w15, w15, w30",
    ])
    chunks.append([
        "\tror w27, w13, #17",
        "\teor w27, w27, w13, ror #19",
        "\teor w27, w27, w13, lsr #10",
        "\tadd w15, w15, w27",
        "\tstp w14, w15, [x29, #88]",
    ])
    if level >= 1:
        # W[32] = w32_base(w5) + W[25] + s1(W[30])
        chunks.append([
            "\tadd w16, w16, w5",
            "\tror w27, w14, #17",
            "\teor w27, w27, w14, ror #19",
            "\teor w27, w27, w14, lsr #10",
            "\tadd w16, w16, w27",
        ])
        if do_su0_44:
            # su0_44 = sha256su0(W[28..31], W[32..35])
            chunks.append([
                "\tror w30, w13, #7",
                "\teor w30, w30, w13, ror #18",
                "\teor w30, w30, w13, lsr #3",
                "\tadd w30, w12, w30",
                "\tror w27, w14, #7",
                "\teor w27, w27, w14, ror #18",
                "\teor w27, w27, w14, lsr #3",
                "\tadd w27, w13, w27",
                "\tstp w30, w27, [x29, #144]",
            ])
            chunks.append([
                "\tror w30, w15, #7",
                "\teor w30, w30, w15, ror #18",
                "\teor w30, w30, w15, lsr #3",
                "\tadd w30, w14, w30",
                "\tror w27, w16, #7",
                "\teor w27, w27, w16, ror #18",
                "\teor w27, w27, w16, lsr #3",
                "\tadd w27, w15, w27",
                "\tstp w30, w27, [x29, #152]",
            ])
        # W[33] = w17(w23) + s0(W[18]) + W[26] + s1(W[31])
        chunks.append([
            "\tror w27, w9, #7",
            "\teor w27, w27, w9, ror #18",
            "\teor w27, w27, w9, lsr #3",
            "\tadd w17, w17, w23",
            "\tadd w17, w17, w27",
        ])
        chunks.append([
            "\tror w30, w15, #17",
            "\teor w30, w30, w15, ror #19",
            "\teor w30, w30, w15, lsr #10",
            "\tadd w17, w17, w30",
            "\tstp w16, w17, [x29, #96]",
        ])
        # W[34] = W[18] + s0(W[19]) + W[27] + s1(W[32])
        chunks.append([
            "\tror w27, w10, #7",
            "\teor w27, w27, w10, ror #18",
            "\teor w27, w27, w10, lsr #3",
            "\tadd w8, w8, w9",
            "\tadd w8, w8, w27",
        ])
        chunks.append([
            "\tror w30, w16, #17",
            "\teor w30, w30, w16, ror #19",
            "\teor w30, w30, w16, lsr #10",
            "\tadd w8, w8, w30",
        ])
        # W[35] = W[19] + s0(W[20]) + W[28] + s1(W[33])
        chunks.append([
            "\tror w27, w11, #7",
            "\teor w27, w27, w11, ror #18",
            "\teor w27, w27, w11, lsr #3",
            "\tadd w12, w12, w10",
            "\tadd w12, w12, w27",
        ])
        chunks.append([
            "\tror w30, w17, #17",
            "\teor w30, w30, w17, ror #19",
            "\teor w30, w30, w17, lsr #10",
            "\tadd w12, w12, w30",
            "\tstp w8, w12, [x29, #104]",
        ])

    if li < 3:
        chunks[-1].append(f"\tadd x29, x29, #{lane_stride}")
    return chunks


def emit_pass1_4way_pp_v2(lane_stride: int, level: int, su0_44_lanes: int) -> list[str]:
    """4-way Pass 1 supporting fractional su0_44_lanes (0..4) when level >= 3."""
    if su0_44_lanes == 0 or su0_44_lanes == 4:
        return emit_pass1_4way_pp(lane_stride, 4 if su0_44_lanes == 4 else level)
    assert level == 3 and 1 <= su0_44_lanes <= 3
    # Start from level=3 Pass 1 up through Q24..27, then handle Q28..31 partially!
    insns: list[str] = [
        f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_P1_WK4}]",
        f"\tldp q{LANES4[0][0]}, q{LANES4[0][1]}, [x28, #{0 * lane_stride}]",
        f"\tldp q{LANES4[1][0]}, q{LANES4[1][1]}, [x28, #{1 * lane_stride}]",
        f"\tldp q{LANES4[2][0]}, q{LANES4[2][1]}, [x28, #{2 * lane_stride}]",
        f"\tldp q{LANES4[3][0]}, q{LANES4[3][1]}, [x28, #{3 * lane_stride}]",
    ]
    for li in range(4):
        a, e, w0, w1 = LANES4[li][0], LANES4[li][1], LANES4[li][2], LANES4[li][3]
        insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
        insns.append(f"\tldp q{w0}, q{w1}, [x28, #{li * lane_stride + 32}]")
        if li == 0:
            insns.append(f"\tldr q{WKB4}, [x6, #{OFF_P1_WK12}]")
        insns.append(f"\tsha256h q{a}, q{e}, v{KA4}.4s")
        insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{KA4}.4s")
    for li in range(4):
        a, e, w2, w3 = LANES4[li][0], LANES4[li][1], LANES4[li][4], LANES4[li][5]
        insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
        insns.append(f"\tldp q{w2}, q{w3}, [x28, #{li * lane_stride + 64}]")
        if li == 0:
            insns.append(f"\tldr q{KA4}, [x6, #{OFF_K16}]")
        insns.append(f"\tsha256h q{a}, q{e}, v{KB4}.4s")
        insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{KB4}.4s")
    for li in range(4):
        a, e = LANES4[li][0], LANES4[li][1]
        insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
        if li == 0:
            insns.append(f"\tldr q{KB4}, [x6, #{OFF_K20}]")
        elif li == 2:
            insns.append(f"\tadd v{WKA4}.4s, v{LANES4[0][2]}.4s, v{KA4}.4s")
        insns.append(f"\tsha256h q{a}, q{e}, v{WKB4}.4s")
        insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{WKB4}.4s")

    # Q16..19
    for li in range(4):
        a, e, w0 = LANES4[li][0], LANES4[li][1], LANES4[li][2]
        wk_cur = WKA4 if (li & 1) == 0 else WKB4
        wk_nxt = WKB4 if (li & 1) == 0 else WKA4
        insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
        if li < 3:
            insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[li + 1][2]}.4s, v{KA4}.4s")
        else:
            insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[0][3]}.4s, v{KB4}.4s")
        insns.append(f"\tsha256h q{a}, q{e}, v{wk_cur}.4s")
        insns.append(f"\tldr q{w0}, [x28, #{li * lane_stride + 96}]")
        insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{wk_cur}.4s")

    # Q20..23
    for li in range(4):
        a, e, w1 = LANES4[li][0], LANES4[li][1], LANES4[li][3]
        wk_cur = WKA4 if (li & 1) == 0 else WKB4
        wk_nxt = WKB4 if (li & 1) == 0 else WKA4
        insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
        if li < 3:
            insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[li + 1][3]}.4s, v{KB4}.4s")
        if li == 0:
            insns.append(f"\tldr q{KA4}, [x6, #{OFF_K24}]")
        elif li == 2:
            insns.append(f"\tldr q{KB4}, [x6, #{OFF_K28}]")
        insns.append(f"\tsha256h q{a}, q{e}, v{wk_cur}.4s")
        insns.append(f"\tldr q{w1}, [x28, #{li * lane_stride + 112}]")
        insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{wk_cur}.4s")
    for li in range(4):
        if li == 2:
            insns.append(f"\tadd v{WKA4}.4s, v{LANES4[0][4]}.4s, v{KA4}.4s")
        insns.append(
            f"\tsha256su1 v{LANES4[li][3]}.4s, v{LANES4[li][5]}.4s, v{LANES4[li][2]}.4s"
        )

    # Q24..27 (early-load K32 into KA4 at li=2)
    for li in range(4):
        a, e, w2 = LANES4[li][0], LANES4[li][1], LANES4[li][4]
        wk_cur = WKA4 if (li & 1) == 0 else WKB4
        wk_nxt = WKB4 if (li & 1) == 0 else WKA4
        insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
        if li < 3:
            insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[li + 1][4]}.4s, v{KA4}.4s")
        if li == 2:
            insns.append(f"\tldr q{KA4}, [x6, #{OFF_K32}]")
        insns.append(f"\tsha256h q{a}, q{e}, v{wk_cur}.4s")
        insns.append(f"\tldr q{w2}, [x28, #{li * lane_stride + 128}]")
        insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{wk_cur}.4s")
    for li in range(4):
        if li == 2:
            insns.append(f"\tadd v{WKA4}.4s, v{LANES4[0][5]}.4s, v{KB4}.4s")
        insns.append(
            f"\tsha256su1 v{LANES4[li][4]}.4s, v{LANES4[li][2]}.4s, v{LANES4[li][3]}.4s"
        )

    # Q28..31: lanes < su0_44_lanes load precomputed su0_44 from P1_BUF; remaining lanes do sha256su0!
    for li in range(4):
        a, e, w3 = LANES4[li][0], LANES4[li][1], LANES4[li][5]
        wk_cur = WKA4 if (li & 1) == 0 else WKB4
        wk_nxt = WKB4 if (li & 1) == 0 else WKA4
        insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
        if li < 3:
            insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[li + 1][5]}.4s, v{KB4}.4s")
        if li == 2:
            insns.append(f"\tldr q{KB4}, [x6, #{OFF_K36}]")
        insns.append(f"\tsha256h q{a}, q{e}, v{wk_cur}.4s")
        if li < su0_44_lanes:
            insns.append(f"\tldr q{w3}, [x28, #{li * lane_stride + 144}]")
        insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{wk_cur}.4s")
    # Schedule: sha256su0 only for lanes >= su0_44_lanes, then sha256su1 for all 4 lanes
    # (put scalar-su0 lanes first in sha256su1 so non-scalar su0 has 2+ cycles latency!)
    for li in range(su0_44_lanes, 4):
        insns.append(f"\tsha256su0 v{LANES4[li][5]}.4s, v{LANES4[li][2]}.4s")
    su1_order = list(range(su0_44_lanes)) + list(range(su0_44_lanes, 4))
    for idx_o, li in enumerate(su1_order):
        if idx_o == 2:
            insns.append(f"\tadd v{WKA4}.4s, v{LANES4[0][2]}.4s, v{KA4}.4s")
        insns.append(
            f"\tsha256su1 v{LANES4[li][5]}.4s, v{LANES4[li][3]}.4s, v{LANES4[li][4]}.4s"
        )

    quads_32_47 = [
        (0, KA4, None, (0, 1, 2, 3), 1, KB4),
        (1, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K40}]", (1, 2, 3, 0), 2, KA4),
        (2, KA4, None, (2, 3, 0, 1), 3, KB4),
        (3, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K48}]", (3, 0, 1, 2), 0, KA4),
    ]
    for w_slot, kreg, ld, sched, nw, nk in quads_32_47:
        insns += emit_rounds4_var_zb(
            LANES4, w_slot, kreg, load_pair=ld, post_sched=sched,
            next_w_slot=nw, next_kreg=nk, wk_parity=0,
        )
    insns += emit_rounds4_var_zb(
        LANES4, 0, KA4,
        post_w3_loads=[f"\tldr q{KA4}, [x6, #{OFF_K56}]"],
        next_w_slot=1, next_kreg=KB4, wk_parity=0,
    )
    insns += emit_rounds4_var_zb(
        LANES4, 1, KB4,
        post_w3_loads=[f"\tldr q{KB4}, [x6, #{OFF_K60}]"],
        next_w_slot=2, next_kreg=KA4, wk_parity=0,
    )
    insns += emit_rounds4_var_zb(
        LANES4, 2, KA4,
        early_loads=[
            f"\tldp q{LANES4[0][2]}, q{LANES4[0][3]}, [x6, #{OFF_INIT2_ABCD}]",
            f"\tldp q{LANES4[1][2]}, q{LANES4[1][3]}, [x6, #{OFF_INIT2_ABCD}]",
        ],
        post_w3_loads=[
            f"\tldp q{LANES4[2][2]}, q{LANES4[2][3]}, [x6, #{OFF_INIT2_ABCD}]",
            f"\tldp q{LANES4[3][2]}, q{LANES4[3][3]}, [x6, #{OFF_INIT2_ABCD}]",
            f"\tldr q{KA4}, [x0, #{PREP_OFF_MIDSTATE_ABCD_K0}]",
        ],
        next_w_slot=3, next_kreg=KB4, wk_parity=0,
    )
    return insns


def emit_p1_q60_and_p2_early_4way_v2(p2_su0_off: int) -> tuple[list[str], set[int]]:
    """Zero-overflow 4-way Pass 1 Q60..63 -> Pass 2 Q0..15 (<= 1 V1 op/V0 everywhere)."""
    insns: list[str] = []
    blocked: set[int] = set()

    def add_line(line: str, lock: bool = False) -> None:
        idx = len(insns)
        insns.append(line)
        if lock and is_v0_op(line):
            blocked.add(idx)

    v_init2_abcd = LANES4[0][4]
    v_pad2_w3 = LANES4[1][4]

    a0, e0, p2a0, p2e0, _, w3_0 = LANES4[0]
    a1, e1, p2a1, p2e1, _, w3_1 = LANES4[1]
    a2, e2, p2a2, p2e2, _, w3_2 = LANES4[2]
    a3, e3, p2a3, p2e3, _, w3_3 = LANES4[3]

    # Pass 1 Q60..63 (t=0..7): strictly <= 2 ASIMD ops/cycle
    add_line(f"\tmov v{SAVED4}.16b, v{a0}.16b")
    add_line(f"\tadd v{WKB4}.4s, v{w3_1}.4s, v{KB4}.4s")
    add_line(f"\tldr q{v_init2_abcd}, [x6, #{OFF_INIT2_ABCD}]")
    add_line(f"\tsha256h q{a0}, q{e0}, v{WKA4}.4s")
    add_line(f"\tldr q{v_pad2_w3}, [x6, #{OFF_PAD2_W3}]")
    add_line(f"\tsha256h2 q{e0}, q{SAVED4}, v{WKA4}.4s")

    add_line(f"\tmov v{SAVED4}.16b, v{a1}.16b")
    add_line(f"\tadd v{WKA4}.4s, v{w3_2}.4s, v{KB4}.4s")
    add_line(f"\tsha256h q{a1}, q{e1}, v{WKB4}.4s")
    add_line(f"\tsha256h2 q{e1}, q{SAVED4}, v{WKB4}.4s")

    add_line(f"\tmov v{SAVED4}.16b, v{a2}.16b")
    add_line(f"\tadd v{WKB4}.4s, v{w3_3}.4s, v{KB4}.4s")
    add_line(f"\tldr q{KB4}, [x6, #{OFF_K4}]")
    add_line(f"\tsha256h q{a2}, q{e2}, v{WKA4}.4s")
    add_line(f"\tsha256h2 q{e2}, q{SAVED4}, v{WKA4}.4s")

    add_line(f"\tmov v{SAVED4}.16b, v{a3}.16b")
    add_line(f"\tadd v{WKA4}.4s, v{a0}.4s, v{KA4}.4s")
    add_line(f"\tsha256h q{a3}, q{e3}, v{WKB4}.4s")
    add_line(f"\tadd v{a0}.4s, v{a0}.4s, v{V4_MID_ABCD}.4s")
    add_line(f"\tsha256h2 q{e3}, q{SAVED4}, v{WKB4}.4s")

    # Pass 2 Q0..3 (t=8..15): 1 V1 op per V0 cycle!
    add_line(f"\tadd v{WKB4}.4s, v{a1}.4s, v{KA4}.4s")
    add_line(f"\tsha256h q{p2a0}, q{p2e0}, v{WKA4}.4s")
    add_line(f"\tadd v{e0}.4s, v{e0}.4s, v{V4_MID_EFGH}.4s")
    add_line(f"\tsha256h2 q{p2e0}, q{v_init2_abcd}, v{WKA4}.4s")

    add_line(f"\tadd v{WKA4}.4s, v{a2}.4s, v{KA4}.4s")
    add_line(f"\tsha256h q{p2a1}, q{p2e1}, v{WKB4}.4s")
    add_line(f"\tadd v{a1}.4s, v{a1}.4s, v{V4_MID_ABCD}.4s")
    add_line(f"\tsha256h2 q{p2e1}, q{v_init2_abcd}, v{WKB4}.4s")

    add_line(f"\tadd v{WKB4}.4s, v{a3}.4s, v{KA4}.4s")
    add_line(f"\tsha256h q{p2a2}, q{p2e2}, v{WKA4}.4s")
    add_line(f"\tadd v{e1}.4s, v{e1}.4s, v{V4_MID_EFGH}.4s")
    add_line(f"\tsha256h2 q{p2e2}, q{v_init2_abcd}, v{WKA4}.4s")

    add_line(f"\tadd v{a2}.4s, v{a2}.4s, v{V4_MID_ABCD}.4s")
    add_line(f"\tsha256h q{p2a3}, q{p2e3}, v{WKB4}.4s")
    add_line(f"\tadd v{e2}.4s, v{e2}.4s, v{V4_MID_EFGH}.4s")
    add_line(f"\tsha256h2 q{p2e3}, q{v_init2_abcd}, v{WKB4}.4s")

    # Pass 2 Q0..3 schedule (t=16..23): finish a3/e3 adds at t=16,17 (ready at t=18,19 for su0[3] at t=19!)
    add_line(f"\tadd v{a3}.4s, v{a3}.4s, v{V4_MID_ABCD}.4s")
    add_line(f"\tsha256su0 v{P2_LANES4[0][2]}.4s, v{P2_LANES4[0][3]}.4s")
    add_line(f"\tadd v{e3}.4s, v{e3}.4s, v{V4_MID_EFGH}.4s")
    add_line(f"\tsha256su0 v{P2_LANES4[1][2]}.4s, v{P2_LANES4[1][3]}.4s")
    add_line(f"\tsha256su0 v{P2_LANES4[2][2]}.4s, v{P2_LANES4[2][3]}.4s")
    add_line(f"\tsha256su0 v{P2_LANES4[3][2]}.4s, v{P2_LANES4[3][3]}.4s")
    for li in range(4):
        if li == 2:
            add_line(f"\tadd v{WKA4}.4s, v{P2_LANES4[0][3]}.4s, v{KB4}.4s")
        add_line(
            f"\tsha256su1 v{P2_LANES4[li][2]}.4s, v{V4_PAD_W1}.4s, v{v_pad2_w3}.4s"
        )
        add_line(f"\tstr s{P2_LANES4[li][2]}, [sp, #{p2_su0_off + li * 16 + 12}]")

    # Pass 2 Q4..7 + stack scalar su0
    q4_insns = emit_rounds4_var_zb(
        P2_LANES4, 1, KB4, load_pair=f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_P2_WK8}]", wk_parity=0
    )
    for li in range(4):
        q4_insns.append(f"\tsha256su0 v{P2_LANES4[li][3]}.4s, v{V4_PAD_W1}.4s")
    for li in range(4):
        q4_insns.append(
            f"\tsha256su1 v{P2_LANES4[li][3]}.4s, v{v_pad2_w3}.4s, v{P2_LANES4[li][2]}.4s"
        )

    p2_su0_lanes = []
    for li in range(4):
        off = p2_su0_off + li * 16 + 12
        p2_su0_lanes.append([
            f"\tldr w27, [sp, #{off}]",
            "\tror w30, w27, #7",
            "\teor w30, w30, w27, ror #18",
            "\teor w30, w30, w27, lsr #3",
            "\tadd w30, w30, #256",
            f"\tstr w30, [sp, #{off}]",
        ])

    v0_seen = 0
    for line in q4_insns:
        if is_v0_op(line):
            if 4 <= v0_seen < 16:
                li = (v0_seen - 4) // 3
                sub = (v0_seen - 4) % 3
                add_line(p2_su0_lanes[li][sub * 2])
                add_line(p2_su0_lanes[li][sub * 2 + 1])
                add_line(line, lock=(sub < 2))
            else:
                add_line(line)
            v0_seen += 1
        else:
            add_line(line)

    # Pass 2 Q8..11: use ldr q (load pipes, 0 ASIMD ops!) for PAD_W1 into w2_0..3!
    for li in range(4):
        a, e = P2_LANES4[li][0], P2_LANES4[li][1]
        add_line(f"\tmov v{SAVED4}.16b, v{a}.16b")
        add_line(f"\tldr q{P2_LANES4[li][4]}, [x6, #{OFF_PAD_W1}]")
        add_line(f"\tsha256h q{a}, q{e}, v{KA4}.4s")
        add_line(f"\tsha256h2 q{e}, q{SAVED4}, v{KA4}.4s")
    add_line(f"\tldr q{KA4}, [x6, #{OFF_K16}]")
    for li in range(4):
        add_line(
            f"\tsha256su1 v{P2_LANES4[li][4]}.4s, v{P2_LANES4[li][2]}.4s, v{P2_LANES4[li][3]}.4s"
        )

    # Pass 2 Q12..15: load precomputed su0_28 from P2_SU0_BUF + W[28..31]
    for li in range(4):
        a, e = P2_LANES4[li][0], P2_LANES4[li][1]
        add_line(f"\tmov v{SAVED4}.16b, v{a}.16b")
        add_line(f"\tldr q{P2_LANES4[li][5]}, [sp, #{p2_su0_off + li * 16}]")
        add_line(f"\tsha256h q{a}, q{e}, v{KB4}.4s")
        add_line(f"\tsha256h2 q{e}, q{SAVED4}, v{KB4}.4s")
    add_line(f"\tldr q{KB4}, [x6, #{OFF_K20}]")
    for li in range(4):
        if li == 2:
            add_line(f"\tadd v{WKA4}.4s, v{P2_LANES4[0][2]}.4s, v{KA4}.4s")
        add_line(
            f"\tsha256su1 v{P2_LANES4[li][5]}.4s, v{P2_LANES4[li][3]}.4s, v{P2_LANES4[li][4]}.4s"
        )

    return insns, blocked


def emit_pass2_main_4way_zb_v2() -> tuple[list[str], list[str]]:
    """Store-balanced zero-bubble 4-way Pass 2 rounds 16..59h2 (0 store-pipe congestion)."""
    quads_16_43 = [
        (0, KA4, None, None, (0, 1, 2, 3), 1, KB4),
        (1, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K24}]", None, (1, 2, 3, 0), 2, KA4),
        (2, KA4, None, None, (2, 3, 0, 1), 3, KB4),
        (3, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K32}]", None, (3, 0, 1, 2), 0, KA4),
        (0, KA4, None, None, (0, 1, 2, 3), 1, KB4),
        (1, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K40}]", None, (1, 2, 3, 0), 2, KA4),
        (2, KA4, None, [f"\tldr q{KA4}, [x6, #{OFF_K48}]"], (2, 3, 0, 1), 3, KB4),
    ]
    p2_head: list[str] = []
    for w_slot, kreg, ld, pw3, sched, nw, nk in quads_16_43:
        p2_head += emit_rounds4_var_zb(
            P2_LANES4, w_slot, kreg, load_pair=ld, post_w3_loads=pw3,
            post_sched=sched, next_w_slot=nw, next_kreg=nk, wk_parity=0,
        )

    a0, e0, w0_0, w1_0, w2_0, w3_0 = P2_LANES4[0]
    a1, e1, w0_1, w1_1, w2_1, w3_1 = P2_LANES4[1]
    a2, e2, w0_2, w1_2, w2_2, w3_2 = P2_LANES4[2]
    a3, e3, w0_3, w1_3, w2_3, w3_3 = P2_LANES4[3]

    # Q44..47 (KB4=K44, KA4=K48 ready): spread lanes 0..1 w2/w3/w1 stores across 8 V0 cycles!
    p2_head += [
        f"\tmov v{SAVED4}.16b, v{a0}.16b",
        f"\tadd v{WKB4}.4s, v{w3_1}.4s, v{KB4}.4s",
        f"\tstr q{w2_0}, [sp, #32]",
        f"\tsha256h q{a0}, q{e0}, v{WKA4}.4s",
        f"\tsha256h2 q{e0}, q{SAVED4}, v{WKA4}.4s",

        f"\tmov v{SAVED4}.16b, v{a1}.16b",
        f"\tadd v{WKA4}.4s, v{w3_2}.4s, v{KB4}.4s",
        f"\tstp d{w3_0}, d{w1_0}, [sp, #48]",
        f"\tsha256h q{a1}, q{e1}, v{WKB4}.4s",
        f"\tsha256h2 q{e1}, q{SAVED4}, v{WKB4}.4s",

        f"\tmov v{SAVED4}.16b, v{a2}.16b",
        f"\tadd v{WKB4}.4s, v{w3_3}.4s, v{KB4}.4s",
        f"\tldr q{KB4}, [x6, #{OFF_K52}]",
        f"\tstr q{w2_1}, [sp, #96]",
        f"\tsha256h q{a2}, q{e2}, v{WKA4}.4s",
        f"\tsha256h2 q{e2}, q{SAVED4}, v{WKA4}.4s",

        f"\tmov v{SAVED4}.16b, v{a3}.16b",
        f"\tadd v{WKA4}.4s, v{w0_0}.4s, v{KA4}.4s",
        f"\tstp d{w3_1}, d{w1_1}, [sp, #112]",
        f"\tsha256h q{a3}, q{e3}, v{WKB4}.4s",
        f"\tsha256h2 q{e3}, q{SAVED4}, v{WKB4}.4s",
    ]

    # Q48..51 (KA4=K48, KB4=K52 ready): load K56 into dead w0_0 at t=0, spread lanes 2..3
    # w2/w3/w1 stores across t=0..6, and precompute lane 0 Q56 wk at t=7!
    p2_head += [
        f"\tmov v{SAVED4}.16b, v{a0}.16b",
        f"\tadd v{WKB4}.4s, v{w0_1}.4s, v{KA4}.4s",
        f"\tldr q{w0_0}, [x6, #{OFF_K56}]",
        f"\tstr q{w2_2}, [sp, #160]",
        f"\tsha256h q{a0}, q{e0}, v{WKA4}.4s",
        f"\tsha256h2 q{e0}, q{SAVED4}, v{WKA4}.4s",

        f"\tmov v{SAVED4}.16b, v{a1}.16b",
        f"\tadd v{WKA4}.4s, v{w0_2}.4s, v{KA4}.4s",
        f"\tstp d{w3_2}, d{w1_2}, [sp, #176]",
        f"\tsha256h q{a1}, q{e1}, v{WKB4}.4s",
        f"\tsha256h2 q{e1}, q{SAVED4}, v{WKB4}.4s",

        f"\tmov v{SAVED4}.16b, v{a2}.16b",
        f"\tadd v{WKB4}.4s, v{w0_3}.4s, v{KA4}.4s",
        f"\tstr q{w2_3}, [sp, #224]",
        f"\tsha256h q{a2}, q{e2}, v{WKA4}.4s",
        f"\tsha256h2 q{e2}, q{SAVED4}, v{WKA4}.4s",

        f"\tmov v{SAVED4}.16b, v{a3}.16b",
        f"\tadd v{WKA4}.4s, v{w1_0}.4s, v{KB4}.4s",
        f"\tstp d{w3_3}, d{w1_3}, [sp, #240]",
        f"\tsha256h q{a3}, q{e3}, v{WKB4}.4s",
        f"\tadd v{w0_1}.4s, v{w2_0}.4s, v{w0_0}.4s",
        f"\tsha256h2 q{e3}, q{SAVED4}, v{WKB4}.4s",
    ]

    # Q52..55 (KB4=K52, w0_0=K56, w0_1=w2_0+K56): finish Q56 precomputes at t=5,6,7 (1/cycle!)
    # and store a0, a1 as soon as ready (t=5, t=7)!
    p2_head += [
        f"\tmov v{SAVED4}.16b, v{a0}.16b",
        f"\tadd v{WKB4}.4s, v{w1_1}.4s, v{KB4}.4s",
        f"\tsha256h q{a0}, q{e0}, v{WKA4}.4s",
        f"\tadd v{w0_2}.4s, v{w2_1}.4s, v{w0_0}.4s",
        f"\tsha256h2 q{e0}, q{SAVED4}, v{WKA4}.4s",

        f"\tmov v{SAVED4}.16b, v{a1}.16b",
        f"\tadd v{WKA4}.4s, v{w1_2}.4s, v{KB4}.4s",
        f"\tsha256h q{a1}, q{e1}, v{WKB4}.4s",
        f"\tsha256h2 q{e1}, q{SAVED4}, v{WKB4}.4s",

        f"\tmov v{SAVED4}.16b, v{a2}.16b",
        f"\tadd v{WKB4}.4s, v{w1_3}.4s, v{KB4}.4s",
        f"\tsha256h q{a2}, q{e2}, v{WKA4}.4s",
        f"\tstr q{a0}, [sp, #0]",
        f"\tadd v{w0_3}.4s, v{w2_2}.4s, v{w0_0}.4s",
        f"\tsha256h2 q{e2}, q{SAVED4}, v{WKA4}.4s",

        f"\tmov v{SAVED4}.16b, v{a3}.16b",
        f"\tadd v{w0_0}.4s, v{w2_3}.4s, v{w0_0}.4s",
        f"\tsha256h q{a3}, q{e3}, v{WKB4}.4s",
        f"\tstr q{a1}, [sp, #64]",
        f"\tsha256h2 q{e3}, q{SAVED4}, v{WKB4}.4s",
    ]

    # Q56..59 (p2_tail): store a2, a3 during sha256h2, then ONLY 4x str q{e0..3} (1/cycle!)
    p2_tail = [
        f"\tsha256h2 q{e0}, q{a0}, v{w0_1}.4s",
        "\tcmp w7, w3",
        "\tcsel w26, wzr, w26, eq",
        f"\tstr q{a2}, [sp, #128]",
        f"\tsha256h2 q{e1}, q{a1}, v{w0_2}.4s",
        f"\tsha256h2 q{e2}, q{a2}, v{w0_3}.4s",
        f"\tstr q{a3}, [sp, #192]",
        f"\tsha256h2 q{e3}, q{a3}, v{w0_0}.4s",
        f"\tstr q{e0}, [sp, #16]",
        f"\tstr q{e1}, [sp, #80]",
        f"\tstr q{e2}, [sp, #144]",
        f"\tstr q{e3}, [sp, #208]",
    ]
    return p2_head, p2_tail


def emit_chunk_function_4way_pp_v2(
    name: str, level: int, su0_44_lanes: int = 0
) -> tuple[list[str], dict]:
    """Emit store-balanced zero-bubble 4-way ping-pong P1_BUF scanner."""
    assert level in (0, 1, 2, 3, 4)
    if level == 4:
        su0_44_lanes = 4
    r60_bytes = 256
    p2_su0_off = r60_bytes
    p2_su0_bytes = 64
    lane_strides = {0: 96, 1: 112, 2: 128, 3: 144, 4: 160}
    lane_stride = 160 if su0_44_lanes > 0 else lane_strides[level]
    p1_off = p2_su0_off + p2_su0_bytes
    p1_bytes = 4 * lane_stride
    save_off = p1_off + 2 * p1_bytes
    frame_size = save_off + 176
    assert frame_size % 16 == 0 and frame_size < 4096

    lbl_loop = f".L{name}_loop"
    lbl_hit_prev = f".L{name}_hit_prev"
    lbl_done = f".L{name}_done"
    lbl_empty = f".L{name}_empty"

    p1_all = emit_pass1_4way_pp_v2(lane_stride, level, su0_44_lanes)
    p1q60_p2e, p2e_blocked = emit_p1_q60_and_p2_early_4way_v2(p2_su0_off)
    p2_head, p2_tail = emit_pass2_main_4way_zb_v2()

    r60_lanes = emit_scalar_check_r60_lanes4()
    r60_all = r60_lanes[0] + r60_lanes[1] + r60_lanes[2] + r60_lanes[3]
    r60_chunks = [[s] for s in r60_all]

    prep_l0 = [["\tadd w1, w1, w2, lsl #2"]] + emit_p1_prep_lane_chunks_4way_v2(
        0, lane_stride, level, do_su0_44=(0 < su0_44_lanes)
    )
    prep_l1 = emit_p1_prep_lane_chunks_4way_v2(
        1, lane_stride, level, do_su0_44=(1 < su0_44_lanes)
    )
    prep_l2 = emit_p1_prep_lane_chunks_4way_v2(
        2, lane_stride, level, do_su0_44=(2 < su0_44_lanes)
    )
    prep_l3 = emit_p1_prep_lane_chunks_4way_v2(
        3, lane_stride, level, do_su0_44=(3 < su0_44_lanes)
    )

    scalar_chunks = prep_l0 + r60_chunks + prep_l1 + prep_l2 + prep_l3

    unified_crypto = p1_all + p1q60_p2e + p2_head
    p2e_offset = len(p1_all)
    unified_blocked = {p2e_offset + idx for idx in p2e_blocked}

    unified_sched = interleave_chunks(unified_crypto, scalar_chunks, unified_blocked)

    loop_body = (
        unified_sched
        + p2_tail
        + [
            f"\tcbnz w26, {lbl_hit_prev}",
            f"\tsub x8, x29, #{3 * lane_stride}",
            "\tmov x29, x28",
            "\tmov x28, x8",
            "\tsubs w7, w7, #1",
            f"\tb.ne {lbl_loop}",
        ]
    )

    min_r60_gap = _verify_4way_pp_loop(name, loop_body, p2_su0_off)

    zero_r60 = [f"\tstp xzr, xzr, [sp, #{off}]" for off in range(0, r60_bytes, 16)]
    init_p2_su0 = [
        f"\tldr q0, [x6, #{OFF_P2_SU0_W3_BASE}]",
        f"\tstp q0, q0, [sp, #{p2_su0_off}]",
        f"\tstp q0, q0, [sp, #{p2_su0_off + 32}]",
    ]
    init_p1_templates = [
        "\tldp q0, q1, [x0]",
        "\tldr q2, [x0, #32]",
    ]
    for buf_idx in range(2):
        buf_base = p1_off + buf_idx * p1_bytes
        init_p1_templates.append(f"\tadd x9, sp, #{buf_base}")
        for li in range(4):
            off = li * lane_stride
            init_p1_templates.append(f"\tstp q0, q1, [x9, #{off}]")
            init_p1_templates.append(f"\tstr q2, [x9, #{off + 32}]")

    init_group0: list[str] = [f"\tadd x29, sp, #{p1_off}"]
    for li in range(4):
        for ch in emit_p1_prep_lane_chunks_4way_v2(
            li, lane_stride, level, do_su0_44=(li < su0_44_lanes)
        ):
            init_group0.extend(ch)

    lines = [
        "\t.text",
        f"\t.hidden {name}",
        f"\t.globl {name}",
        "\t.p2align 6",
        f"\t.type {name}, %function",
        f"{name}:",
        "\t.cfi_startproc",
        f"\tcbz w3, {lbl_empty}",
        f"\tsub sp, sp, #{frame_size}",
        f"\t.cfi_def_cfa_offset {frame_size}",
        f"\tadd x9, sp, #{save_off}",
        "\tstp x19, x20, [x9, #0]",
        "\tstp x21, x22, [x9, #16]",
        "\tstp x23, x24, [x9, #32]",
        "\tstp x25, x26, [x9, #48]",
        "\tstp x27, x28, [x9, #64]",
        "\tstp x29, x30, [x9, #80]",
        "\tstp d8, d9, [x9, #96]",
        "\tstp d10, d11, [x9, #112]",
        "\tstp d12, d13, [x9, #128]",
        "\tstp d14, d15, [x9, #144]",
        "\tstr x5, [x9, #160]",
        "\tadrp x6, .Lcrypto_k",
        "\tadd x6, x6, :lo12:.Lcrypto_k",
        "\tldp w19, w20, [x0, #96]",
        "\tldp w21, w22, [x0, #104]",
        "\tldr w5, [x0, #112]",
        "\tldr w23, [x0, #36]",
        "\tadd w24, w2, w2, lsl #1",
        f"\tmovz w25, #0x{K60_H7 & 0xFFFF:04x}",
        f"\tmovk w25, #0x{(K60_H7 >> 16) & 0xFFFF:04x}, lsl #16",
        f"\tldp q{V4_MID_ABCD}, q{V4_MID_EFGH}, [x0, #64]",
        f"\tldr q{V4_PAD_W1}, [x6, #{OFF_PAD_W1}]",
        *zero_r60,
        *init_p2_su0,
        *init_p1_templates,
        *init_group0,
        f"\tadd x28, sp, #{p1_off}",
        f"\tadd x29, sp, #{p1_off + p1_bytes}",
        "\tmov w7, w3",
        "\t.p2align 6",
        f"{lbl_loop}:",
        *loop_body,
        *r60_all,
        f"\tadd x9, sp, #{save_off}",
        "\tldr x5, [x9, #160]",
        "\tcbz w26, 1f",
        "\tsub w7, w3, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"\tb {lbl_done}",
        "1:",
        "\tstr w3, [x5]",
        "\tmov w0, wzr",
        f"\tb {lbl_done}",
        f"{lbl_hit_prev}:",
        f"\tadd x9, sp, #{save_off}",
        "\tldr x5, [x9, #160]",
        "\tsub w7, w3, w7",
        "\tsub w7, w7, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"{lbl_done}:",
        f"\tadd x9, sp, #{save_off}",
        "\tldp d14, d15, [x9, #144]",
        "\tldp d12, d13, [x9, #128]",
        "\tldp d10, d11, [x9, #112]",
        "\tldp d8, d9, [x9, #96]",
        "\tldp x29, x30, [x9, #80]",
        "\tldp x27, x28, [x9, #64]",
        "\tldp x25, x26, [x9, #48]",
        "\tldp x23, x24, [x9, #32]",
        "\tldp x21, x22, [x9, #16]",
        "\tldp x19, x20, [x9, #0]",
        f"\tadd sp, sp, #{frame_size}",
        "\t.cfi_def_cfa_offset 0",
        "\tret",
        f"{lbl_empty}:",
        "\tstr wzr, [x5]",
        "\tmov w0, wzr",
        "\tret",
        "\t.cfi_endproc",
        f"\t.size {name}, .-{name}",
        "",
    ]
    stats = _collect_loop_stats(loop_body, {"min_r60_gap": min_r60_gap})
    stats["insns_per_nonce"] = stats["loop_insns"] / 4.0
    stats["v0_per_nonce"] = stats["v0_ops"] / 4.0
    stats["loads_per_nonce"] = (stats["loads_per_nonce"] * 3.0) / 4.0
    stats["stores_per_nonce"] = (stats["stores_per_nonce"] * 3.0) / 4.0
    return lines, stats


# ---------------------------------------------------------------------------
# Round 7 (Real Pi 5 silicon): Zero-V0-contention FP store scheduling (pp3)
#
# Silicon microbenchmarks showed FP/ASIMD store-data ops (STR Qt, STP Dt, STR St)
# execute on V0/V1 on Cortex-A76: +0.000 cycles when V1 is idle, but stealing V0
# cycles whenever V1 is saturated by MOV+ADD in schedule-free quads (Q44..55).
# Fixes:
#   1. Move 4x stp d{w3,w1} into Q40..43 su0 (4 idle V1 slots) and 2x str q{w2}
#      into Q40..43 su1 + 2x str q{w2} into p2_tail (2 idle V1 slots).
#   2. Defer all 8x str q{a56,e60} from loop end into next iteration's p1_read
#      Q4..Q11 (8 idle V1 slots, before W[16..23] overwrites v2/v3/v8/v9/v14/v15/v20/v21),
#      with an 8-store epilogue flush before final-group r60 check.
#   3. Move P2 Q0..3 `add WKA4, w1_0, K4` into su0[3] so all 4x str s in su1[0..3]
#      hit 4/4 idle V1 slots.
# ---------------------------------------------------------------------------


def emit_pass1_4way_pp_v3(lane_stride: int, level: int, su0_44_lanes: int) -> list[str]:
    """4-way Pass 1 with deferred prev-group a56/e60 stores in Q4..Q11 idle V1 slots."""
    assert level in (2, 3, 4)
    if level == 4:
        su0_44_lanes = 4
    insns: list[str] = [
        f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_P1_WK4}]",
        f"\tldp q{LANES4[0][0]}, q{LANES4[0][1]}, [x28, #{0 * lane_stride}]",
        f"\tldp q{LANES4[1][0]}, q{LANES4[1][1]}, [x28, #{1 * lane_stride}]",
        f"\tldp q{LANES4[2][0]}, q{LANES4[2][1]}, [x28, #{2 * lane_stride}]",
        f"\tldp q{LANES4[3][0]}, q{LANES4[3][1]}, [x28, #{3 * lane_stride}]",
    ]
    # Note: on entry, LANES4[li][2..3] = (v2,v3), (v8,v9), (v14,v15), (v20,v21) hold
    # previous group's Pass 2 (a56, e60)! Store them during Q4..Q11 (8 idle V1 slots)
    # before overwriting each lane's (w0, w1) with current group's W[16..23].

    # Q4..7 (KA4 = P1_WK4): store prev group lanes 0..1 (a56, e60) in 4 idle V1 slots
    insns += [
        f"\tmov v{SAVED4}.16b, v{LANES4[0][0]}.16b",
        f"\tldr q{WKB4}, [x6, #{OFF_P1_WK12}]",
        f"\tsha256h q{LANES4[0][0]}, q{LANES4[0][1]}, v{KA4}.4s",
        f"\tstr q{LANES4[0][2]}, [sp, #0]",
        f"\tsha256h2 q{LANES4[0][1]}, q{SAVED4}, v{KA4}.4s",

        f"\tmov v{SAVED4}.16b, v{LANES4[1][0]}.16b",
        f"\tsha256h q{LANES4[1][0]}, q{LANES4[1][1]}, v{KA4}.4s",
        f"\tstr q{LANES4[0][3]}, [sp, #16]",
        f"\tsha256h2 q{LANES4[1][1]}, q{SAVED4}, v{KA4}.4s",

        f"\tmov v{SAVED4}.16b, v{LANES4[2][0]}.16b",
        f"\tldp q{LANES4[0][2]}, q{LANES4[0][3]}, [x28, #{0 * lane_stride + 32}]",
        f"\tsha256h q{LANES4[2][0]}, q{LANES4[2][1]}, v{KA4}.4s",
        f"\tstr q{LANES4[1][2]}, [sp, #64]",
        f"\tsha256h2 q{LANES4[2][1]}, q{SAVED4}, v{KA4}.4s",

        f"\tmov v{SAVED4}.16b, v{LANES4[3][0]}.16b",
        f"\tldp q{LANES4[0][4]}, q{LANES4[0][5]}, [x28, #{0 * lane_stride + 64}]",
        f"\tsha256h q{LANES4[3][0]}, q{LANES4[3][1]}, v{KA4}.4s",
        f"\tstr q{LANES4[1][3]}, [sp, #80]",
        f"\tsha256h2 q{LANES4[3][1]}, q{SAVED4}, v{KA4}.4s",
    ]

    # Q8..11 (KB4 = P1_WK8): store prev group lanes 2..3 (a56, e60) in 4 idle V1 slots,
    # load W[16..31] into freed registers.
    insns += [
        f"\tmov v{SAVED4}.16b, v{LANES4[0][0]}.16b",
        f"\tldr q{KA4}, [x6, #{OFF_K16}]",
        f"\tldp q{LANES4[1][2]}, q{LANES4[1][3]}, [x28, #{1 * lane_stride + 32}]",
        f"\tsha256h q{LANES4[0][0]}, q{LANES4[0][1]}, v{KB4}.4s",
        f"\tstr q{LANES4[2][2]}, [sp, #128]",
        f"\tsha256h2 q{LANES4[0][1]}, q{SAVED4}, v{KB4}.4s",

        f"\tmov v{SAVED4}.16b, v{LANES4[1][0]}.16b",
        f"\tldp q{LANES4[1][4]}, q{LANES4[1][5]}, [x28, #{1 * lane_stride + 64}]",
        f"\tsha256h q{LANES4[1][0]}, q{LANES4[1][1]}, v{KB4}.4s",
        f"\tstr q{LANES4[2][3]}, [sp, #144]",
        f"\tsha256h2 q{LANES4[1][1]}, q{SAVED4}, v{KB4}.4s",

        f"\tmov v{SAVED4}.16b, v{LANES4[2][0]}.16b",
        f"\tldp q{LANES4[2][2]}, q{LANES4[2][3]}, [x28, #{2 * lane_stride + 32}]",
        f"\tsha256h q{LANES4[2][0]}, q{LANES4[2][1]}, v{KB4}.4s",
        f"\tstr q{LANES4[3][2]}, [sp, #192]",
        f"\tsha256h2 q{LANES4[2][1]}, q{SAVED4}, v{KB4}.4s",

        f"\tmov v{SAVED4}.16b, v{LANES4[3][0]}.16b",
        f"\tldp q{LANES4[2][4]}, q{LANES4[2][5]}, [x28, #{2 * lane_stride + 64}]",
        f"\tsha256h q{LANES4[3][0]}, q{LANES4[3][1]}, v{KB4}.4s",
        f"\tstr q{LANES4[3][3]}, [sp, #208]",
        f"\tsha256h2 q{LANES4[3][1]}, q{SAVED4}, v{KB4}.4s",
    ]

    # Q12..15 (WKB4 = P1_WK12): load lane 3 W[16..31], K20, preload WKA4 = w0_0 + K16
    for li in range(4):
        a, e = LANES4[li][0], LANES4[li][1]
        insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
        if li == 0:
            insns.append(f"\tldr q{KB4}, [x6, #{OFF_K20}]")
            insns.append(f"\tldp q{LANES4[3][2]}, q{LANES4[3][3]}, [x28, #{3 * lane_stride + 32}]")
        elif li == 1:
            insns.append(f"\tldp q{LANES4[3][4]}, q{LANES4[3][5]}, [x28, #{3 * lane_stride + 64}]")
        elif li == 2:
            insns.append(f"\tadd v{WKA4}.4s, v{LANES4[0][2]}.4s, v{KA4}.4s")
        insns.append(f"\tsha256h q{a}, q{e}, v{WKB4}.4s")
        insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{WKB4}.4s")

    # Q16..19
    for li in range(4):
        a, e, w0 = LANES4[li][0], LANES4[li][1], LANES4[li][2]
        wk_cur = WKA4 if (li & 1) == 0 else WKB4
        wk_nxt = WKB4 if (li & 1) == 0 else WKA4
        insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
        if li < 3:
            insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[li + 1][2]}.4s, v{KA4}.4s")
        else:
            insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[0][3]}.4s, v{KB4}.4s")
        insns.append(f"\tsha256h q{a}, q{e}, v{wk_cur}.4s")
        insns.append(f"\tldr q{w0}, [x28, #{li * lane_stride + 96}]")
        insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{wk_cur}.4s")

    # Q20..23
    for li in range(4):
        a, e, w1 = LANES4[li][0], LANES4[li][1], LANES4[li][3]
        wk_cur = WKA4 if (li & 1) == 0 else WKB4
        wk_nxt = WKB4 if (li & 1) == 0 else WKA4
        insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
        if li < 3:
            insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[li + 1][3]}.4s, v{KB4}.4s")
        if li == 0:
            insns.append(f"\tldr q{KA4}, [x6, #{OFF_K24}]")
        elif li == 2:
            insns.append(f"\tldr q{KB4}, [x6, #{OFF_K28}]")
        insns.append(f"\tsha256h q{a}, q{e}, v{wk_cur}.4s")
        insns.append(f"\tldr q{w1}, [x28, #{li * lane_stride + 112}]")
        insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{wk_cur}.4s")
    for li in range(4):
        if li == 2:
            insns.append(f"\tadd v{WKA4}.4s, v{LANES4[0][4]}.4s, v{KA4}.4s")
        insns.append(
            f"\tsha256su1 v{LANES4[li][3]}.4s, v{LANES4[li][5]}.4s, v{LANES4[li][2]}.4s"
        )

    if level >= 3:
        # Q24..27
        for li in range(4):
            a, e, w2 = LANES4[li][0], LANES4[li][1], LANES4[li][4]
            wk_cur = WKA4 if (li & 1) == 0 else WKB4
            wk_nxt = WKB4 if (li & 1) == 0 else WKA4
            insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
            if li < 3:
                insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[li + 1][4]}.4s, v{KA4}.4s")
            if su0_44_lanes > 0 and li == 2:
                insns.append(f"\tldr q{KA4}, [x6, #{OFF_K32}]")
            insns.append(f"\tsha256h q{a}, q{e}, v{wk_cur}.4s")
            insns.append(f"\tldr q{w2}, [x28, #{li * lane_stride + 128}]")
            insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{wk_cur}.4s")
        for li in range(4):
            if li == 2:
                insns.append(f"\tadd v{WKA4}.4s, v{LANES4[0][5]}.4s, v{KB4}.4s")
            insns.append(
                f"\tsha256su1 v{LANES4[li][4]}.4s, v{LANES4[li][2]}.4s, v{LANES4[li][3]}.4s"
            )

    if su0_44_lanes > 0:
        for li in range(4):
            a, e, w3 = LANES4[li][0], LANES4[li][1], LANES4[li][5]
            wk_cur = WKA4 if (li & 1) == 0 else WKB4
            wk_nxt = WKB4 if (li & 1) == 0 else WKA4
            insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
            if li < 3:
                insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[li + 1][5]}.4s, v{KB4}.4s")
            if li == 2:
                insns.append(f"\tldr q{KB4}, [x6, #{OFF_K36}]")
            insns.append(f"\tsha256h q{a}, q{e}, v{wk_cur}.4s")
            if li < su0_44_lanes:
                insns.append(f"\tldr q{w3}, [x28, #{li * lane_stride + 144}]")
            insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{wk_cur}.4s")
        for li in range(su0_44_lanes, 4):
            insns.append(f"\tsha256su0 v{LANES4[li][5]}.4s, v{LANES4[li][2]}.4s")
        su1_order = list(range(su0_44_lanes)) + list(range(su0_44_lanes, 4))
        for idx_o, li in enumerate(su1_order):
            if idx_o == 2:
                insns.append(f"\tadd v{WKA4}.4s, v{LANES4[0][2]}.4s, v{KA4}.4s")
            insns.append(
                f"\tsha256su1 v{LANES4[li][5]}.4s, v{LANES4[li][3]}.4s, v{LANES4[li][4]}.4s"
            )

    all_quads_24_47 = [
        (2, KA4, None, (2, 3, 0, 1), 3, KB4),
        (3, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K32}]", (3, 0, 1, 2), 0, KA4),
        (0, KA4, None, (0, 1, 2, 3), 1, KB4),
        (1, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K40}]", (1, 2, 3, 0), 2, KA4),
        (2, KA4, None, (2, 3, 0, 1), 3, KB4),
        (3, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K48}]", (3, 0, 1, 2), 0, KA4),
    ]
    start_idx = 0 if level == 2 else (1 if su0_44_lanes == 0 else 2)
    for w_slot, kreg, ld, sched, nw, nk in all_quads_24_47[start_idx:]:
        insns += emit_rounds4_var_zb(
            LANES4, w_slot, kreg, load_pair=ld, post_sched=sched,
            next_w_slot=nw, next_kreg=nk, wk_parity=0,
        )

    insns += emit_rounds4_var_zb(
        LANES4, 0, KA4,
        post_w3_loads=[f"\tldr q{KA4}, [x6, #{OFF_K56}]"],
        next_w_slot=1, next_kreg=KB4, wk_parity=0,
    )
    insns += emit_rounds4_var_zb(
        LANES4, 1, KB4,
        post_w3_loads=[f"\tldr q{KB4}, [x6, #{OFF_K60}]"],
        next_w_slot=2, next_kreg=KA4, wk_parity=0,
    )
    insns += emit_rounds4_var_zb(
        LANES4, 2, KA4,
        early_loads=[
            f"\tldp q{LANES4[0][2]}, q{LANES4[0][3]}, [x6, #{OFF_INIT2_ABCD}]",
            f"\tldp q{LANES4[1][2]}, q{LANES4[1][3]}, [x6, #{OFF_INIT2_ABCD}]",
        ],
        post_w3_loads=[
            f"\tldp q{LANES4[2][2]}, q{LANES4[2][3]}, [x6, #{OFF_INIT2_ABCD}]",
            f"\tldp q{LANES4[3][2]}, q{LANES4[3][3]}, [x6, #{OFF_INIT2_ABCD}]",
            f"\tldr q{KA4}, [x0, #{PREP_OFF_MIDSTATE_ABCD_K0}]",
        ],
        next_w_slot=3, next_kreg=KB4, wk_parity=0,
    )
    return insns


def emit_p1_q60_and_p2_early_4way_v3(p2_su0_off: int) -> tuple[list[str], set[int]]:
    """Same as v2, but moves `add WKA4, w1_0, K4` into su0[3] so su1[0..3] has 4/4 idle V1 slots for str s."""
    insns, blocked = emit_p1_q60_and_p2_early_4way_v2(p2_su0_off)
    target_add = f"\tadd v{WKA4}.4s, v{P2_LANES4[0][3]}.4s, v{KB4}.4s"
    su0_3 = f"\tsha256su0 v{P2_LANES4[3][2]}.4s, v{P2_LANES4[3][3]}.4s"
    idx_add = insns.index(target_add)
    idx_su0 = insns.index(su0_3)
    assert idx_su0 < idx_add
    # Move add right before su0[3] (adjust blocked indices accordingly)
    insns.pop(idx_add)
    insns.insert(idx_su0, target_add)
    new_blocked = set()
    for b in blocked:
        if idx_su0 <= b < idx_add:
            new_blocked.add(b + 1)
        else:
            new_blocked.add(b)
    return insns, new_blocked


def emit_pass2_main_4way_zb_v3() -> tuple[list[str], list[str]]:
    """Zero-V0-contention 4-way Pass 2 rounds 16..59h2: ALL R60 stores in idle V1 slots."""
    quads_16_39 = [
        (0, KA4, None, (0, 1, 2, 3), 1, KB4),
        (1, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K24}]", (1, 2, 3, 0), 2, KA4),
        (2, KA4, None, (2, 3, 0, 1), 3, KB4),
        (3, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K32}]", (3, 0, 1, 2), 0, KA4),
        (0, KA4, None, (0, 1, 2, 3), 1, KB4),
        (1, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K40}]", (1, 2, 3, 0), 2, KA4),
    ]
    p2_head: list[str] = []
    for w_slot, kreg, ld, sched, nw, nk in quads_16_39:
        p2_head += emit_rounds4_var_zb(
            P2_LANES4, w_slot, kreg, load_pair=ld, post_sched=sched,
            next_w_slot=nw, next_kreg=nk, wk_parity=0,
        )

    a0, e0, w0_0, w1_0, w2_0, w3_0 = P2_LANES4[0]
    a1, e1, w0_1, w1_1, w2_1, w3_1 = P2_LANES4[1]
    a2, e2, w0_2, w1_2, w2_2, w3_2 = P2_LANES4[2]
    a3, e3, w0_3, w1_3, w2_3, w3_3 = P2_LANES4[3]

    # Q40..43: place 4x stp d{w3,w1} during su0[0..3] (4 idle V1 slots) and
    # 2x str q{w2_0..1} during su1[2..3] (2 idle V1 slots; add WKA4 at su1[1])!
    p2_head += emit_rounds4_var_zb(
        P2_LANES4, 2, KA4,
        post_w3_loads=[f"\tldr q{KA4}, [x6, #{OFF_K48}]"],
        post_sched=None, wk_parity=0,
    )
    p2_head += [
        f"\tstp d{w3_0}, d{w1_0}, [sp, #48]",
        f"\tsha256su0 v{w2_0}.4s, v{w3_0}.4s",
        f"\tstp d{w3_1}, d{w1_1}, [sp, #112]",
        f"\tsha256su0 v{w2_1}.4s, v{w3_1}.4s",
        f"\tstp d{w3_2}, d{w1_2}, [sp, #176]",
        f"\tsha256su0 v{w2_2}.4s, v{w3_2}.4s",
        f"\tstp d{w3_3}, d{w1_3}, [sp, #240]",
        f"\tsha256su0 v{w2_3}.4s, v{w3_3}.4s",

        f"\tsha256su1 v{w2_0}.4s, v{w0_0}.4s, v{w1_0}.4s",
        f"\tadd v{WKA4}.4s, v{w3_0}.4s, v{KB4}.4s",
        f"\tsha256su1 v{w2_1}.4s, v{w0_1}.4s, v{w1_1}.4s",
        f"\tstr q{w2_0}, [sp, #32]",
        f"\tsha256su1 v{w2_2}.4s, v{w0_2}.4s, v{w1_2}.4s",
        f"\tstr q{w2_1}, [sp, #96]",
        f"\tsha256su1 v{w2_3}.4s, v{w0_3}.4s, v{w1_3}.4s",
    ]

    # Q44..47: zero stores, zero extra adds!
    p2_head += emit_rounds4_var_zb(
        P2_LANES4, 3, KB4,
        post_w3_loads=[f"\tldr q{KB4}, [x6, #{OFF_K52}]"],
        next_w_slot=0, next_kreg=KA4, wk_parity=0,
    )

    # Q48..51: zero stores, zero extra adds! Load K56 into dead w0_0 at t=0.
    p2_head += emit_rounds4_var_zb(
        P2_LANES4, 0, KA4,
        early_loads=[f"\tldr q{w0_0}, [x6, #{OFF_K56}]"],
        next_w_slot=1, next_kreg=KB4, wk_parity=0,
    )

    # Q52..55: zero stores! Compute w2_0+K56 at t=6 (free V1 slot) and w2_1+K56 at t=7.
    p2_head += [
        f"\tmov v{SAVED4}.16b, v{a0}.16b",
        f"\tadd v{WKB4}.4s, v{w1_1}.4s, v{KB4}.4s",
        f"\tsha256h q{a0}, q{e0}, v{WKA4}.4s",
        f"\tsha256h2 q{e0}, q{SAVED4}, v{WKA4}.4s",

        f"\tmov v{SAVED4}.16b, v{a1}.16b",
        f"\tadd v{WKA4}.4s, v{w1_2}.4s, v{KB4}.4s",
        f"\tsha256h q{a1}, q{e1}, v{WKB4}.4s",
        f"\tsha256h2 q{e1}, q{SAVED4}, v{WKB4}.4s",

        f"\tmov v{SAVED4}.16b, v{a2}.16b",
        f"\tadd v{WKB4}.4s, v{w1_3}.4s, v{KB4}.4s",
        f"\tsha256h q{a2}, q{e2}, v{WKA4}.4s",
        f"\tsha256h2 q{e2}, q{SAVED4}, v{WKA4}.4s",

        f"\tmov v{SAVED4}.16b, v{a3}.16b",
        f"\tadd v{w0_1}.4s, v{w2_0}.4s, v{w0_0}.4s",
        f"\tsha256h q{a3}, q{e3}, v{WKB4}.4s",
        f"\tadd v{w0_2}.4s, v{w2_1}.4s, v{w0_0}.4s",
        f"\tsha256h2 q{e3}, q{SAVED4}, v{WKB4}.4s",
    ]

    # Q56..59 (p2_tail, 4 V0 cycles = 4 idle V1 slots!): 2x add + 2x str q{w2_2..3} = 4/4 EXACT FIT!
    # All 8x str q{a56,e60} are deferred to next iter's p1_read Q4..Q11!
    p2_tail = [
        f"\tadd v{w0_3}.4s, v{w2_2}.4s, v{w0_0}.4s",
        f"\tsha256h2 q{e0}, q{a0}, v{w0_1}.4s",
        "\tcmp w7, w3",
        "\tcsel w26, wzr, w26, eq",
        f"\tadd v{w0_0}.4s, v{w2_3}.4s, v{w0_0}.4s",
        f"\tsha256h2 q{e1}, q{a1}, v{w0_2}.4s",
        f"\tstr q{w2_2}, [sp, #160]",
        f"\tsha256h2 q{e2}, q{a2}, v{w0_3}.4s",
        f"\tstr q{w2_3}, [sp, #224]",
        f"\tsha256h2 q{e3}, q{a3}, v{w0_0}.4s",
    ]
    return p2_head, p2_tail


def _verify_4way_pp_v3_loop(name: str, loop_body: list[str], p2_su0_off: int) -> int:
    """Verify split R60_BUF (+0/+16 deferred to p1_read, +32/+48 in P2 Q40..59) and P2_SU0_BUF."""
    real = [
        s.strip() for s in loop_body
        if s.strip() and not s.strip().startswith("//") and not s.strip().startswith(".")
    ]
    ae_r: dict[int, list[int]] = {0: [], 1: [], 2: [], 3: []}
    ae_w: dict[int, list[int]] = {0: [], 1: [], 2: [], 3: []}
    w_r: dict[int, list[int]] = {0: [], 1: [], 2: [], 3: []}
    w_w: dict[int, list[int]] = {0: [], 1: [], 2: [], 3: []}
    p2_su0_w: dict[int, list[int]] = {0: [], 1: [], 2: [], 3: []}
    p2_su0_q: dict[int, list[int]] = {0: [], 1: [], 2: [], 3: []}
    for i, insn in enumerate(real):
        op = insn.split()[0]
        if "[sp" in insn:
            off_str = insn.split("#")[1].split("]")[0] if "#" in insn else "0"
            off = int(off_str)
            if 0 <= off < 256:
                li = off // 64
                sub = off % 64
                if sub < 32:
                    if op in ("ldr", "ldp", "ldur"):
                        ae_r[li].append(i)
                    elif op in ("str", "stp", "stur"):
                        ae_w[li].append(i)
                else:
                    if op in ("ldr", "ldp", "ldur"):
                        w_r[li].append(i)
                    elif op in ("str", "stp", "stur"):
                        w_w[li].append(i)
            elif p2_su0_off <= off < p2_su0_off + 64:
                li = (off - p2_su0_off) // 16
                if op == "str" and "w30" in insn:
                    p2_su0_w[li].append(i)
                elif op == "ldr" and " q" in insn:
                    p2_su0_q[li].append(i)
    for li in range(4):
        assert ae_r[li] and ae_w[li], f"{name}: missing R60_BUF[{li}] ae"
        assert w_r[li] and w_w[li], f"{name}: missing R60_BUF[{li}] w"
        # a/e written in p1_read BEFORE r60_check reads them in the same iteration!
        assert max(ae_w[li]) < min(ae_r[li]), (
            f"{name}: R60_BUF[{li}] ae order: write@{max(ae_w[li])} >= read@{min(ae_r[li])}"
        )
        # w2/w3/w1 read by r60_check BEFORE P2 Q40..59 overwrites them!
        assert max(w_r[li]) < min(w_w[li]), (
            f"{name}: R60_BUF[{li}] w anti-dep: read@{max(w_r[li])} >= write@{min(w_w[li])}"
        )
        assert p2_su0_w[li] and p2_su0_q[li] and max(p2_su0_w[li]) < min(p2_su0_q[li])
    min_ae_gap = min(min(ae_r[li]) - max(ae_w[li]) for li in range(4))
    min_w_gap = min((len(real) - max(w_w[li])) + min(w_r[li]) for li in range(4))
    assert min_ae_gap >= 100, f"{name}: R60 ae gap too small ({min_ae_gap})"
    assert min_w_gap >= 100, f"{name}: R60 w wrap gap too small ({min_w_gap})"
    return min(min_ae_gap, min_w_gap)


def emit_chunk_function_4way_pp_v3(
    name: str, level: int, su0_44_lanes: int = 0
) -> tuple[list[str], dict]:
    """Emit zero-V0-contention 4-way ping-pong P1_BUF scanner (pp3)."""
    assert level in (2, 3, 4)
    if level == 4:
        su0_44_lanes = 4
    r60_bytes = 256
    p2_su0_off = r60_bytes
    p2_su0_bytes = 64
    lane_strides = {2: 128, 3: 144, 4: 160}
    lane_stride = 160 if su0_44_lanes > 0 else lane_strides[level]
    p1_off = p2_su0_off + p2_su0_bytes
    p1_bytes = 4 * lane_stride
    save_off = p1_off + 2 * p1_bytes
    frame_size = save_off + 176
    assert frame_size % 16 == 0 and frame_size < 4096

    lbl_loop = f".L{name}_loop"
    lbl_hit_prev = f".L{name}_hit_prev"
    lbl_done = f".L{name}_done"
    lbl_empty = f".L{name}_empty"

    p1_all = emit_pass1_4way_pp_v3(lane_stride, level, su0_44_lanes)
    p1q60_p2e, p2e_blocked = emit_p1_q60_and_p2_early_4way_v3(p2_su0_off)
    p2_head, p2_tail = emit_pass2_main_4way_zb_v3()

    r60_lanes = emit_scalar_check_r60_lanes4()
    r60_all = r60_lanes[0] + r60_lanes[1] + r60_lanes[2] + r60_lanes[3]
    r60_chunks = [[s] for s in r60_all]

    prep_l0 = [["\tadd w1, w1, w2, lsl #2"]] + emit_p1_prep_lane_chunks_4way_v2(
        0, lane_stride, level, do_su0_44=(0 < su0_44_lanes)
    )
    prep_l1 = emit_p1_prep_lane_chunks_4way_v2(
        1, lane_stride, level, do_su0_44=(1 < su0_44_lanes)
    )
    prep_l2 = emit_p1_prep_lane_chunks_4way_v2(
        2, lane_stride, level, do_su0_44=(2 < su0_44_lanes)
    )
    prep_l3 = emit_p1_prep_lane_chunks_4way_v2(
        3, lane_stride, level, do_su0_44=(3 < su0_44_lanes)
    )

    scalar_chunks = prep_l0 + r60_chunks + prep_l1 + prep_l2 + prep_l3

    unified_crypto = p1_all + p1q60_p2e + p2_head
    p2e_offset = len(p1_all)
    unified_blocked = {p2e_offset + idx for idx in p2e_blocked}

    unified_sched = interleave_chunks(unified_crypto, scalar_chunks, unified_blocked)

    loop_body = (
        unified_sched
        + p2_tail
        + [
            f"\tcbnz w26, {lbl_hit_prev}",
            f"\tsub x8, x29, #{3 * lane_stride}",
            "\tmov x29, x28",
            "\tmov x28, x8",
            "\tsubs w7, w7, #1",
            f"\tb.ne {lbl_loop}",
        ]
    )

    min_r60_gap = _verify_4way_pp_v3_loop(name, loop_body, p2_su0_off)

    zero_r60 = [f"\tstp xzr, xzr, [sp, #{off}]" for off in range(0, r60_bytes, 16)]
    init_p2_su0 = [
        f"\tldr q0, [x6, #{OFF_P2_SU0_W3_BASE}]",
        f"\tstp q0, q0, [sp, #{p2_su0_off}]",
        f"\tstp q0, q0, [sp, #{p2_su0_off + 32}]",
    ]
    init_p1_templates = [
        "\tldp q0, q1, [x0]",
        "\tldr q2, [x0, #32]",
    ]
    for buf_idx in range(2):
        buf_base = p1_off + buf_idx * p1_bytes
        init_p1_templates.append(f"\tadd x9, sp, #{buf_base}")
        for li in range(4):
            off = li * lane_stride
            init_p1_templates.append(f"\tstp q0, q1, [x9, #{off}]")
            init_p1_templates.append(f"\tstr q2, [x9, #{off + 32}]")

    init_group0: list[str] = [f"\tadd x29, sp, #{p1_off}"]
    for li in range(4):
        for ch in emit_p1_prep_lane_chunks_4way_v2(
            li, lane_stride, level, do_su0_44=(li < su0_44_lanes)
        ):
            init_group0.extend(ch)

    flush_final_ae = [
        f"\tstp q{P2_LANES4[0][0]}, q{P2_LANES4[0][1]}, [sp, #0]",
        f"\tstp q{P2_LANES4[1][0]}, q{P2_LANES4[1][1]}, [sp, #64]",
        f"\tstp q{P2_LANES4[2][0]}, q{P2_LANES4[2][1]}, [sp, #128]",
        f"\tstp q{P2_LANES4[3][0]}, q{P2_LANES4[3][1]}, [sp, #192]",
    ]

    lines = [
        "\t.text",
        f"\t.hidden {name}",
        f"\t.globl {name}",
        "\t.p2align 6",
        f"\t.type {name}, %function",
        f"{name}:",
        "\t.cfi_startproc",
        f"\tcbz w3, {lbl_empty}",
        f"\tsub sp, sp, #{frame_size}",
        f"\t.cfi_def_cfa_offset {frame_size}",
        f"\tadd x9, sp, #{save_off}",
        "\tstp x19, x20, [x9, #0]",
        "\tstp x21, x22, [x9, #16]",
        "\tstp x23, x24, [x9, #32]",
        "\tstp x25, x26, [x9, #48]",
        "\tstp x27, x28, [x9, #64]",
        "\tstp x29, x30, [x9, #80]",
        "\tstp d8, d9, [x9, #96]",
        "\tstp d10, d11, [x9, #112]",
        "\tstp d12, d13, [x9, #128]",
        "\tstp d14, d15, [x9, #144]",
        "\tstr x5, [x9, #160]",
        "\tadrp x6, .Lcrypto_k",
        "\tadd x6, x6, :lo12:.Lcrypto_k",
        "\tldp w19, w20, [x0, #96]",
        "\tldp w21, w22, [x0, #104]",
        "\tldr w5, [x0, #112]",
        "\tldr w23, [x0, #36]",
        "\tadd w24, w2, w2, lsl #1",
        f"\tmovz w25, #0x{K60_H7 & 0xFFFF:04x}",
        f"\tmovk w25, #0x{(K60_H7 >> 16) & 0xFFFF:04x}, lsl #16",
        f"\tldp q{V4_MID_ABCD}, q{V4_MID_EFGH}, [x0, #64]",
        f"\tldr q{V4_PAD_W1}, [x6, #{OFF_PAD_W1}]",
        *zero_r60,
        *init_p2_su0,
        *init_p1_templates,
        *init_group0,
        f"\tadd x28, sp, #{p1_off}",
        f"\tadd x29, sp, #{p1_off + p1_bytes}",
        "\tmov w7, w3",
        "\t.p2align 6",
        f"{lbl_loop}:",
        *loop_body,
        *flush_final_ae,
        *r60_all,
        f"\tadd x9, sp, #{save_off}",
        "\tldr x5, [x9, #160]",
        "\tcbz w26, 1f",
        "\tsub w7, w3, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"\tb {lbl_done}",
        "1:",
        "\tstr w3, [x5]",
        "\tmov w0, wzr",
        f"\tb {lbl_done}",
        f"{lbl_hit_prev}:",
        f"\tadd x9, sp, #{save_off}",
        "\tldr x5, [x9, #160]",
        "\tsub w7, w3, w7",
        "\tsub w7, w7, #1",
        "\tstr w7, [x5]",
        "\tmov w0, w26",
        f"{lbl_done}:",
        f"\tadd x9, sp, #{save_off}",
        "\tldp d14, d15, [x9, #144]",
        "\tldp d12, d13, [x9, #128]",
        "\tldp d10, d11, [x9, #112]",
        "\tldp d8, d9, [x9, #96]",
        "\tldp x29, x30, [x9, #80]",
        "\tldp x27, x28, [x9, #64]",
        "\tldp x25, x26, [x9, #48]",
        "\tldp x23, x24, [x9, #32]",
        "\tldp x21, x22, [x9, #16]",
        "\tldp x19, x20, [x9, #0]",
        f"\tadd sp, sp, #{frame_size}",
        "\t.cfi_def_cfa_offset 0",
        "\tret",
        f"{lbl_empty}:",
        "\tstr wzr, [x5]",
        "\tmov w0, wzr",
        "\tret",
        "\t.cfi_endproc",
        f"\t.size {name}, .-{name}",
        "",
    ]
    stats = _collect_loop_stats(loop_body, {"min_r60_gap": min_r60_gap})
    stats["insns_per_nonce"] = stats["loop_insns"] / 4.0
    stats["v0_per_nonce"] = stats["v0_ops"] / 4.0
    stats["loads_per_nonce"] = (stats["loads_per_nonce"] * 3.0) / 4.0
    stats["stores_per_nonce"] = (stats["stores_per_nonce"] * 3.0) / 4.0
    return lines, stats


# ---------------------------------------------------------------------------
# Round 8 (Real Pi 5 silicon): Decode-slimmed target_top==0 4-way kernels (pp4)
#
# PMU profiling of pp3 showed 4way-asm-s42-pp3 and s43-pp3 hitting 0.00 stFE
# and 0.00 stBE at 3.96 IPC (exact 4-wide decode ceiling: (ins/n + 3.6)/4).
# Eliminating 25 instructions/group (-6.25 insns/nonce) unlocks s42/s43:
#   1. Specialize for target_top == 0 (all real Bitcoin diff >= 1; non-zero
#      target_top dispatches to the general pp3 kernel in sha256d_crypto.c):
#      replace `rev; cmp; cset; orr` + `cmp; csel; cbnz` with 4x `cbz w8`.
#      Prologue zeroes v2/v3/v8/v9/v14/v15/v20/v21 so iter-0 R60_BUF is all-zero
#      and evaluates to K60_H7 (0xec9fcd13 != 0), never false-triggering cbz.
#   2. Freed w4 and w26 hold SIGMA0_640 and w31_base; advancing w1 in-place
#      frees w24 for w16 -> ZERO [x0] loads inside p1_prep (-8 insns/group).
#   3. Center x28/x29 at buf + lane_stride so lanes 0..1 and 2..3 share one
#      `add x29, x29, #2*lane_stride` (-2 insns/group).
# ---------------------------------------------------------------------------


def _emit_ldr_q_x28(qreg: int, rel_off: int) -> str:
    if rel_off < 0:
        assert -256 <= rel_off <= 255
        return f"\tldur q{qreg}, [x28, #{rel_off}]"
    return f"\tldr q{qreg}, [x28, #{rel_off}]"


def emit_p1_prep_lane_chunks_4way_v4(
    li: int, lane_stride: int, level: int, do_su0_44: bool, advance_w1: bool = True
) -> list[list[str]]:
    """Zero-[x0]-load 4-way Pass 1 prep (w24=w16, w23=w17, w4=SIGMA0_640, w26=w31_base)."""
    rel_base = -lane_stride if (li & 1) == 0 else 0
    chunks: list[list[str]] = []

    if advance_w1:
        chunks.append(["\tadd w1, w1, w2", "\trev w8, w1"])
    else:
        chunks.append(["\trev w8, w1"])

    # a4, e4
    chunks.append([
        "\tadd w9, w8, w19",
        "\tadd w10, w8, w20",
        _emit_str_w("w9", rel_base + 0),
        _emit_str_w("w10", rel_base + 16),
    ])
    # W[18], W[19]
    chunks.append([
        "\tror w9, w8, #7",
        "\teor w9, w9, w8, ror #18",
        "\teor w9, w9, w8, lsr #3",
        "\tadd w9, w9, w21",
    ])
    chunks.append([
        "\tadd w10, w8, w22",
        _emit_stp_w("w9", "w10", rel_base + 40),
    ])
    # W[20], W[21]
    chunks.append([
        "\tror w11, w9, #17",
        "\teor w11, w11, w9, ror #19",
        "\teor w11, w11, w9, lsr #10",
        "\teor w11, w11, #0x80000000",
    ])
    chunks.append([
        "\tror w12, w10, #17",
        "\teor w12, w12, w10, ror #19",
        "\teor w12, w12, w10, lsr #10",
        _emit_stp_w("w11", "w12", rel_base + 48),
    ])
    # W[22], W[23] (w24 = w16 in reg!)
    chunks.append([
        "\tror w13, w11, #17",
        "\teor w13, w13, w11, ror #19",
        "\teor w13, w13, w11, lsr #10",
        "\tadd w13, w13, #640",
    ])
    chunks.append([
        "\tror w14, w12, #17",
        "\teor w14, w14, w12, ror #19",
        "\teor w14, w14, w12, lsr #10",
        "\tadd w14, w14, w24",
        _emit_stp_w("w13", "w14", rel_base + 56),
    ])
    # W[24] (w23 = w17 in reg!)
    chunks.append([
        "\tror w15, w13, #17",
        "\teor w15, w15, w13, ror #19",
        "\teor w15, w15, w13, lsr #10",
        "\tadd w15, w15, w23",
    ])
    if level >= 2:
        chunks.append([
            "\tror w27, w12, #7",
            "\teor w27, w27, w12, ror #18",
            "\teor w27, w27, w12, lsr #3",
            "\tadd w16, w11, w27",
        ])
        chunks.append([
            "\tror w27, w13, #7",
            "\teor w27, w27, w13, ror #18",
            "\teor w27, w27, w13, lsr #3",
            "\tadd w17, w12, w27",
            _emit_stp_w("w16", "w17", rel_base + 112),
        ])
        chunks.append([
            "\tror w27, w14, #7",
            "\teor w27, w27, w14, ror #18",
            "\teor w27, w27, w14, lsr #3",
            "\tadd w16, w13, w27",
        ])
        chunks.append([
            "\tror w27, w15, #7",
            "\teor w27, w27, w15, ror #18",
            "\teor w27, w27, w15, lsr #3",
            "\tadd w17, w14, w27",
            _emit_stp_w("w16", "w17", rel_base + 120),
        ])
    # W[25..29]
    chunks.append([
        "\tror w16, w14, #17",
        "\teor w16, w16, w14, ror #19",
        "\teor w16, w16, w14, lsr #10",
        "\tadd w16, w16, w9",
        _emit_stp_w("w15", "w16", rel_base + 64),
    ])
    chunks.append([
        "\tror w17, w15, #17",
        "\teor w17, w17, w15, ror #19",
        "\teor w17, w17, w15, lsr #10",
        "\tadd w17, w17, w10",
    ])
    chunks.append([
        "\tror w8, w16, #17",
        "\teor w8, w8, w16, ror #19",
        "\teor w8, w8, w16, lsr #10",
        "\tadd w8, w8, w11",
        _emit_stp_w("w17", "w8", rel_base + 72),
    ])
    chunks.append([
        "\tror w27, w17, #17",
        "\teor w27, w27, w17, ror #19",
        "\teor w27, w27, w17, lsr #10",
        "\tadd w12, w12, w27",
    ])
    chunks.append([
        "\tror w27, w8, #17",
        "\teor w27, w27, w8, ror #19",
        "\teor w27, w27, w8, lsr #10",
        "\tadd w13, w13, w27",
        _emit_stp_w("w12", "w13", rel_base + 80),
    ])
    if level >= 3:
        chunks.append([
            "\tror w30, w16, #7",
            "\teor w30, w30, w16, ror #18",
            "\teor w30, w30, w16, lsr #3",
            "\tadd w30, w15, w30",
            "\tror w27, w17, #7",
            "\teor w27, w27, w17, ror #18",
            "\teor w27, w27, w17, lsr #3",
            "\tadd w27, w16, w27",
            _emit_stp_w("w30", "w27", rel_base + 128),
        ])
        chunks.append([
            "\tror w30, w8, #7",
            "\teor w30, w30, w8, ror #18",
            "\teor w30, w30, w8, lsr #3",
            "\tadd w30, w17, w30",
            "\tror w27, w12, #7",
            "\teor w27, w27, w12, ror #18",
            "\teor w27, w27, w12, lsr #3",
            "\tadd w27, w8, w27",
            _emit_stp_w("w30", "w27", rel_base + 136),
        ])
    # W[30] = SIGMA0_640(w4) + W[23] + s1(W[28]), W[31] = w31_base(w26) + W[24] + s1(W[29])
    chunks.append([
        "\tadd w14, w14, w4",
        "\tror w27, w12, #17",
        "\teor w27, w27, w12, ror #19",
        "\teor w27, w27, w12, lsr #10",
        "\tadd w14, w14, w27",
        "\tadd w15, w15, w26",
    ])
    chunks.append([
        "\tror w27, w13, #17",
        "\teor w27, w27, w13, ror #19",
        "\teor w27, w27, w13, lsr #10",
        "\tadd w15, w15, w27",
        _emit_stp_w("w14", "w15", rel_base + 88),
    ])
    if level >= 1:
        chunks.append([
            "\tadd w16, w16, w5",
            "\tror w27, w14, #17",
            "\teor w27, w27, w14, ror #19",
            "\teor w27, w27, w14, lsr #10",
            "\tadd w16, w16, w27",
        ])
        if do_su0_44:
            chunks.append([
                "\tror w30, w13, #7",
                "\teor w30, w30, w13, ror #18",
                "\teor w30, w30, w13, lsr #3",
                "\tadd w30, w12, w30",
                "\tror w27, w14, #7",
                "\teor w27, w27, w14, ror #18",
                "\teor w27, w27, w14, lsr #3",
                "\tadd w27, w13, w27",
                _emit_stp_w("w30", "w27", rel_base + 144),
            ])
            chunks.append([
                "\tror w30, w15, #7",
                "\teor w30, w30, w15, ror #18",
                "\teor w30, w30, w15, lsr #3",
                "\tadd w30, w14, w30",
                "\tror w27, w16, #7",
                "\teor w27, w27, w16, ror #18",
                "\teor w27, w27, w16, lsr #3",
                "\tadd w27, w15, w27",
                _emit_stp_w("w30", "w27", rel_base + 152),
            ])
        chunks.append([
            "\tror w27, w9, #7",
            "\teor w27, w27, w9, ror #18",
            "\teor w27, w27, w9, lsr #3",
            "\tadd w17, w17, w23",
            "\tadd w17, w17, w27",
        ])
        chunks.append([
            "\tror w30, w15, #17",
            "\teor w30, w30, w15, ror #19",
            "\teor w30, w30, w15, lsr #10",
            "\tadd w17, w17, w30",
            _emit_stp_w("w16", "w17", rel_base + 96),
        ])
        chunks.append([
            "\tror w27, w10, #7",
            "\teor w27, w27, w10, ror #18",
            "\teor w27, w27, w10, lsr #3",
            "\tadd w8, w8, w9",
            "\tadd w8, w8, w27",
        ])
        chunks.append([
            "\tror w30, w16, #17",
            "\teor w30, w30, w16, ror #19",
            "\teor w30, w30, w16, lsr #10",
            "\tadd w8, w8, w30",
        ])
        chunks.append([
            "\tror w27, w11, #7",
            "\teor w27, w27, w11, ror #18",
            "\teor w27, w27, w11, lsr #3",
            "\tadd w12, w12, w10",
            "\tadd w12, w12, w27",
        ])
        chunks.append([
            "\tror w30, w17, #17",
            "\teor w30, w30, w17, ror #19",
            "\teor w30, w30, w17, lsr #10",
            "\tadd w12, w12, w30",
            _emit_stp_w("w8", "w12", rel_base + 104),
        ])

    if li == 1:
        chunks[-1].append(f"\tadd x29, x29, #{2 * lane_stride}")
    return chunks


def emit_scalar_check_r60_lane_t0(li: int, hit_lbl: str) -> list[str]:
    """Target-top==0 round-60 check: drops rev/cmp/cset/orr in favor of a single cbz."""
    l = emit_scalar_check_r60_lane(li)
    assert l[-4] == "\trev w8, w8" and l[-3] == "\tcmp w8, w4"
    return l[:-4] + [f"\tcbz w8, {hit_lbl}"]


def emit_pass1_4way_pp_v4(lane_stride: int, level: int, su0_44_lanes: int) -> list[str]:
    """Centered-x28 (buf + lane_stride) version of emit_pass1_4way_pp_v3."""
    assert level in (3, 4)
    if level == 4:
        su0_44_lanes = 4
    c = lane_stride
    insns: list[str] = [
        f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_P1_WK4}]",
        f"\tldp q{LANES4[0][0]}, q{LANES4[0][1]}, [x28, #{0 * lane_stride - c}]",
        f"\tldp q{LANES4[1][0]}, q{LANES4[1][1]}, [x28, #{1 * lane_stride - c}]",
        f"\tldp q{LANES4[2][0]}, q{LANES4[2][1]}, [x28, #{2 * lane_stride - c}]",
        f"\tldp q{LANES4[3][0]}, q{LANES4[3][1]}, [x28, #{3 * lane_stride - c}]",
    ]
    # Q4..7
    insns += [
        f"\tmov v{SAVED4}.16b, v{LANES4[0][0]}.16b",
        f"\tldr q{WKB4}, [x6, #{OFF_P1_WK12}]",
        f"\tsha256h q{LANES4[0][0]}, q{LANES4[0][1]}, v{KA4}.4s",
        f"\tstr q{LANES4[0][2]}, [sp, #0]",
        f"\tsha256h2 q{LANES4[0][1]}, q{SAVED4}, v{KA4}.4s",

        f"\tmov v{SAVED4}.16b, v{LANES4[1][0]}.16b",
        f"\tsha256h q{LANES4[1][0]}, q{LANES4[1][1]}, v{KA4}.4s",
        f"\tstr q{LANES4[0][3]}, [sp, #16]",
        f"\tsha256h2 q{LANES4[1][1]}, q{SAVED4}, v{KA4}.4s",

        f"\tmov v{SAVED4}.16b, v{LANES4[2][0]}.16b",
        f"\tldp q{LANES4[0][2]}, q{LANES4[0][3]}, [x28, #{0 * lane_stride + 32 - c}]",
        f"\tsha256h q{LANES4[2][0]}, q{LANES4[2][1]}, v{KA4}.4s",
        f"\tstr q{LANES4[1][2]}, [sp, #64]",
        f"\tsha256h2 q{LANES4[2][1]}, q{SAVED4}, v{KA4}.4s",

        f"\tmov v{SAVED4}.16b, v{LANES4[3][0]}.16b",
        f"\tldp q{LANES4[0][4]}, q{LANES4[0][5]}, [x28, #{0 * lane_stride + 64 - c}]",
        f"\tsha256h q{LANES4[3][0]}, q{LANES4[3][1]}, v{KA4}.4s",
        f"\tstr q{LANES4[1][3]}, [sp, #80]",
        f"\tsha256h2 q{LANES4[3][1]}, q{SAVED4}, v{KA4}.4s",
    ]
    # Q8..11
    insns += [
        f"\tmov v{SAVED4}.16b, v{LANES4[0][0]}.16b",
        f"\tldr q{KA4}, [x6, #{OFF_K16}]",
        f"\tldp q{LANES4[1][2]}, q{LANES4[1][3]}, [x28, #{1 * lane_stride + 32 - c}]",
        f"\tsha256h q{LANES4[0][0]}, q{LANES4[0][1]}, v{KB4}.4s",
        f"\tstr q{LANES4[2][2]}, [sp, #128]",
        f"\tsha256h2 q{LANES4[0][1]}, q{SAVED4}, v{KB4}.4s",

        f"\tmov v{SAVED4}.16b, v{LANES4[1][0]}.16b",
        f"\tldp q{LANES4[1][4]}, q{LANES4[1][5]}, [x28, #{1 * lane_stride + 64 - c}]",
        f"\tsha256h q{LANES4[1][0]}, q{LANES4[1][1]}, v{KB4}.4s",
        f"\tstr q{LANES4[2][3]}, [sp, #144]",
        f"\tsha256h2 q{LANES4[1][1]}, q{SAVED4}, v{KB4}.4s",

        f"\tmov v{SAVED4}.16b, v{LANES4[2][0]}.16b",
        f"\tldp q{LANES4[2][2]}, q{LANES4[2][3]}, [x28, #{2 * lane_stride + 32 - c}]",
        f"\tsha256h q{LANES4[2][0]}, q{LANES4[2][1]}, v{KB4}.4s",
        f"\tstr q{LANES4[3][2]}, [sp, #192]",
        f"\tsha256h2 q{LANES4[2][1]}, q{SAVED4}, v{KB4}.4s",

        f"\tmov v{SAVED4}.16b, v{LANES4[3][0]}.16b",
        f"\tldp q{LANES4[2][4]}, q{LANES4[2][5]}, [x28, #{2 * lane_stride + 64 - c}]",
        f"\tsha256h q{LANES4[3][0]}, q{LANES4[3][1]}, v{KB4}.4s",
        f"\tstr q{LANES4[3][3]}, [sp, #208]",
        f"\tsha256h2 q{LANES4[3][1]}, q{SAVED4}, v{KB4}.4s",
    ]
    # Q12..15
    for li in range(4):
        a, e = LANES4[li][0], LANES4[li][1]
        insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
        if li == 0:
            insns.append(f"\tldr q{KB4}, [x6, #{OFF_K20}]")
            insns.append(f"\tldp q{LANES4[3][2]}, q{LANES4[3][3]}, [x28, #{3 * lane_stride + 32 - c}]")
        elif li == 1:
            insns.append(f"\tldp q{LANES4[3][4]}, q{LANES4[3][5]}, [x28, #{3 * lane_stride + 64 - c}]")
        elif li == 2:
            insns.append(f"\tadd v{WKA4}.4s, v{LANES4[0][2]}.4s, v{KA4}.4s")
        insns.append(f"\tsha256h q{a}, q{e}, v{WKB4}.4s")
        insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{WKB4}.4s")
    # Q16..19
    for li in range(4):
        a, e, w0 = LANES4[li][0], LANES4[li][1], LANES4[li][2]
        wk_cur = WKA4 if (li & 1) == 0 else WKB4
        wk_nxt = WKB4 if (li & 1) == 0 else WKA4
        insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
        if li < 3:
            insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[li + 1][2]}.4s, v{KA4}.4s")
        else:
            insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[0][3]}.4s, v{KB4}.4s")
        insns.append(f"\tsha256h q{a}, q{e}, v{wk_cur}.4s")
        insns.append(_emit_ldr_q_x28(w0, li * lane_stride + 96 - c))
        insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{wk_cur}.4s")
    # Q20..23
    for li in range(4):
        a, e, w1 = LANES4[li][0], LANES4[li][1], LANES4[li][3]
        wk_cur = WKA4 if (li & 1) == 0 else WKB4
        wk_nxt = WKB4 if (li & 1) == 0 else WKA4
        insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
        if li < 3:
            insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[li + 1][3]}.4s, v{KB4}.4s")
        if li == 0:
            insns.append(f"\tldr q{KA4}, [x6, #{OFF_K24}]")
        elif li == 2:
            insns.append(f"\tldr q{KB4}, [x6, #{OFF_K28}]")
        insns.append(f"\tsha256h q{a}, q{e}, v{wk_cur}.4s")
        insns.append(_emit_ldr_q_x28(w1, li * lane_stride + 112 - c))
        insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{wk_cur}.4s")
    for li in range(4):
        if li == 2:
            insns.append(f"\tadd v{WKA4}.4s, v{LANES4[0][4]}.4s, v{KA4}.4s")
        insns.append(
            f"\tsha256su1 v{LANES4[li][3]}.4s, v{LANES4[li][5]}.4s, v{LANES4[li][2]}.4s"
        )
    # Q24..27
    for li in range(4):
        a, e, w2 = LANES4[li][0], LANES4[li][1], LANES4[li][4]
        wk_cur = WKA4 if (li & 1) == 0 else WKB4
        wk_nxt = WKB4 if (li & 1) == 0 else WKA4
        insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
        if li < 3:
            insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[li + 1][4]}.4s, v{KA4}.4s")
        if su0_44_lanes > 0 and li == 2:
            insns.append(f"\tldr q{KA4}, [x6, #{OFF_K32}]")
        insns.append(f"\tsha256h q{a}, q{e}, v{wk_cur}.4s")
        insns.append(_emit_ldr_q_x28(w2, li * lane_stride + 128 - c))
        insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{wk_cur}.4s")
    for li in range(4):
        if li == 2:
            insns.append(f"\tadd v{WKA4}.4s, v{LANES4[0][5]}.4s, v{KB4}.4s")
        insns.append(
            f"\tsha256su1 v{LANES4[li][4]}.4s, v{LANES4[li][2]}.4s, v{LANES4[li][3]}.4s"
        )
    if su0_44_lanes > 0:
        for li in range(4):
            a, e, w3 = LANES4[li][0], LANES4[li][1], LANES4[li][5]
            wk_cur = WKA4 if (li & 1) == 0 else WKB4
            wk_nxt = WKB4 if (li & 1) == 0 else WKA4
            insns.append(f"\tmov v{SAVED4}.16b, v{a}.16b")
            if li < 3:
                insns.append(f"\tadd v{wk_nxt}.4s, v{LANES4[li + 1][5]}.4s, v{KB4}.4s")
            if li == 2:
                insns.append(f"\tldr q{KB4}, [x6, #{OFF_K36}]")
            insns.append(f"\tsha256h q{a}, q{e}, v{wk_cur}.4s")
            if li < su0_44_lanes:
                insns.append(_emit_ldr_q_x28(w3, li * lane_stride + 144 - c))
            insns.append(f"\tsha256h2 q{e}, q{SAVED4}, v{wk_cur}.4s")
        for li in range(su0_44_lanes, 4):
            insns.append(f"\tsha256su0 v{LANES4[li][5]}.4s, v{LANES4[li][2]}.4s")
        su1_order = list(range(su0_44_lanes)) + list(range(su0_44_lanes, 4))
        for idx_o, li in enumerate(su1_order):
            if idx_o == 2:
                insns.append(f"\tadd v{WKA4}.4s, v{LANES4[0][2]}.4s, v{KA4}.4s")
            insns.append(
                f"\tsha256su1 v{LANES4[li][5]}.4s, v{LANES4[li][3]}.4s, v{LANES4[li][4]}.4s"
            )

    all_quads_28_47 = [
        (3, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K32}]", (3, 0, 1, 2), 0, KA4),
        (0, KA4, None, (0, 1, 2, 3), 1, KB4),
        (1, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K40}]", (1, 2, 3, 0), 2, KA4),
        (2, KA4, None, (2, 3, 0, 1), 3, KB4),
        (3, KB4, f"\tldp q{KA4}, q{KB4}, [x6, #{OFF_K48}]", (3, 0, 1, 2), 0, KA4),
    ]
    start_idx = 0 if su0_44_lanes == 0 else 1
    for w_slot, kreg, ld, sched, nw, nk in all_quads_28_47[start_idx:]:
        insns += emit_rounds4_var_zb(
            LANES4, w_slot, kreg, load_pair=ld, post_sched=sched,
            next_w_slot=nw, next_kreg=nk, wk_parity=0,
        )
    insns += emit_rounds4_var_zb(
        LANES4, 0, KA4,
        post_w3_loads=[f"\tldr q{KA4}, [x6, #{OFF_K56}]"],
        next_w_slot=1, next_kreg=KB4, wk_parity=0,
    )
    insns += emit_rounds4_var_zb(
        LANES4, 1, KB4,
        post_w3_loads=[f"\tldr q{KB4}, [x6, #{OFF_K60}]"],
        next_w_slot=2, next_kreg=KA4, wk_parity=0,
    )
    insns += emit_rounds4_var_zb(
        LANES4, 2, KA4,
        early_loads=[
            f"\tldp q{LANES4[0][2]}, q{LANES4[0][3]}, [x6, #{OFF_INIT2_ABCD}]",
            f"\tldp q{LANES4[1][2]}, q{LANES4[1][3]}, [x6, #{OFF_INIT2_ABCD}]",
        ],
        post_w3_loads=[
            f"\tldp q{LANES4[2][2]}, q{LANES4[2][3]}, [x6, #{OFF_INIT2_ABCD}]",
            f"\tldp q{LANES4[3][2]}, q{LANES4[3][3]}, [x6, #{OFF_INIT2_ABCD}]",
            f"\tldr q{KA4}, [x0, #{PREP_OFF_MIDSTATE_ABCD_K0}]",
        ],
        next_w_slot=3, next_kreg=KB4, wk_parity=0,
    )
    return insns


def emit_chunk_function_4way_pp_v4(
    name: str, level: int, su0_44_lanes: int = 0
) -> tuple[list[str], dict]:
    """Emit decode-slimmed target_top==0 4-way ping-pong scanner (pp4).

    Caller MUST ensure target_top == 0 (sha256d_crypto.c dispatches non-zero
    target_top to the general pp3 kernel).
    """
    assert level in (3, 4)
    if level == 4:
        su0_44_lanes = 4
    r60_bytes = 256
    p2_su0_off = r60_bytes
    p2_su0_bytes = 64
    lane_stride = 160 if su0_44_lanes > 0 else 144
    p1_off = p2_su0_off + p2_su0_bytes
    p1_bytes = 4 * lane_stride
    save_off = p1_off + 2 * p1_bytes
    frame_size = save_off + 176
    assert frame_size % 16 == 0 and frame_size < 4096

    lbl_loop = f".L{name}_loop"
    lbl_hit_prev = f".L{name}_hit_prev"
    lbl_hit_last = f".L{name}_hit_last"
    lbl_done = f".L{name}_done"
    lbl_empty = f".L{name}_empty"

    p1_all = emit_pass1_4way_pp_v4(lane_stride, level, su0_44_lanes)
    p1q60_p2e, p2e_blocked = emit_p1_q60_and_p2_early_4way_v3(p2_su0_off)
    p2_head, p2_tail_v3 = emit_pass2_main_4way_zb_v3()
    # Drop `cmp w7, w3` and `csel w26, wzr, w26, eq` from p2_tail (zeroed iter-0 R60_BUF -> K60_H7 != 0!)
    p2_tail = [s for s in p2_tail_v3 if s not in ("\tcmp w7, w3", "\tcsel w26, wzr, w26, eq")]

    r60_loop = (
        emit_scalar_check_r60_lane_t0(0, lbl_hit_prev)
        + emit_scalar_check_r60_lane_t0(1, lbl_hit_prev)
        + emit_scalar_check_r60_lane_t0(2, lbl_hit_prev)
        + emit_scalar_check_r60_lane_t0(3, lbl_hit_prev)
    )
    r60_epilogue = (
        emit_scalar_check_r60_lane_t0(0, lbl_hit_last)
        + emit_scalar_check_r60_lane_t0(1, lbl_hit_last)
        + emit_scalar_check_r60_lane_t0(2, lbl_hit_last)
        + emit_scalar_check_r60_lane_t0(3, lbl_hit_last)
    )
    r60_chunks = [[s] for s in r60_loop]

    prep_l0 = emit_p1_prep_lane_chunks_4way_v4(0, lane_stride, level, 0 < su0_44_lanes, advance_w1=True)
    prep_l1 = emit_p1_prep_lane_chunks_4way_v4(1, lane_stride, level, 1 < su0_44_lanes, advance_w1=True)
    prep_l2 = emit_p1_prep_lane_chunks_4way_v4(2, lane_stride, level, 2 < su0_44_lanes, advance_w1=True)
    prep_l3 = emit_p1_prep_lane_chunks_4way_v4(3, lane_stride, level, 3 < su0_44_lanes, advance_w1=True)

    scalar_chunks = prep_l0 + r60_chunks + prep_l1 + prep_l2 + prep_l3

    unified_crypto = p1_all + p1q60_p2e + p2_head
    p2e_offset = len(p1_all)
    unified_blocked = {p2e_offset + idx for idx in p2e_blocked}

    unified_sched = interleave_chunks(unified_crypto, scalar_chunks, unified_blocked)

    loop_body = (
        unified_sched
        + p2_tail
        + [
            f"\tsub x8, x29, #{2 * lane_stride}",
            "\tmov x29, x28",
            "\tmov x28, x8",
            "\tsubs w7, w7, #1",
            f"\tb.ne {lbl_loop}",
        ]
    )

    min_r60_gap = _verify_4way_pp_v3_loop(name, loop_body, p2_su0_off)

    zero_r60 = [f"\tstp xzr, xzr, [sp, #{off}]" for off in range(0, r60_bytes, 16)]
    init_p2_su0 = [
        f"\tldr q0, [x6, #{OFF_P2_SU0_W3_BASE}]",
        f"\tstp q0, q0, [sp, #{p2_su0_off}]",
        f"\tstp q0, q0, [sp, #{p2_su0_off + 32}]",
    ]
    init_p1_templates = [
        "\tldp q0, q1, [x0]",
        "\tldr q2, [x0, #32]",
    ]
    for buf_idx in range(2):
        buf_base = p1_off + buf_idx * p1_bytes
        init_p1_templates.append(f"\tadd x9, sp, #{buf_base}")
        for li in range(4):
            off = li * lane_stride
            init_p1_templates.append(f"\tstp q0, q1, [x9, #{off}]")
            init_p1_templates.append(f"\tstr q2, [x9, #{off + 32}]")

    init_group0: list[str] = [f"\tadd x29, sp, #{p1_off + lane_stride}"]
    for li in range(4):
        for ch in emit_p1_prep_lane_chunks_4way_v4(
            li, lane_stride, level, li < su0_44_lanes, advance_w1=(li > 0)
        ):
            init_group0.extend(ch)

    # Zero deferred (a56, e60) regs so iter-0 p1_read writes all-zero R60_BUF -> state7 == K60_H7 != 0!
    zero_init_ae = [
        f"\tmovi v{LANES4[li][2]}.16b, #0" for li in range(4)
    ] + [
        f"\tmovi v{LANES4[li][3]}.16b, #0" for li in range(4)
    ]

    flush_final_ae = [
        f"\tstp q{P2_LANES4[0][0]}, q{P2_LANES4[0][1]}, [sp, #0]",
        f"\tstp q{P2_LANES4[1][0]}, q{P2_LANES4[1][1]}, [sp, #64]",
        f"\tstp q{P2_LANES4[2][0]}, q{P2_LANES4[2][1]}, [sp, #128]",
        f"\tstp q{P2_LANES4[3][0]}, q{P2_LANES4[3][1]}, [sp, #192]",
    ]

    lines = [
        "\t.text",
        f"\t.hidden {name}",
        f"\t.globl {name}",
        "\t.p2align 6",
        f"\t.type {name}, %function",
        f"{name}:",
        "\t.cfi_startproc",
        f"\tcbz w3, {lbl_empty}",
        f"\tsub sp, sp, #{frame_size}",
        f"\t.cfi_def_cfa_offset {frame_size}",
        f"\tadd x9, sp, #{save_off}",
        "\tstp x19, x20, [x9, #0]",
        "\tstp x21, x22, [x9, #16]",
        "\tstp x23, x24, [x9, #32]",
        "\tstp x25, x26, [x9, #48]",
        "\tstp x27, x28, [x9, #64]",
        "\tstp x29, x30, [x9, #80]",
        "\tstp d8, d9, [x9, #96]",
        "\tstp d10, d11, [x9, #112]",
        "\tstp d12, d13, [x9, #128]",
        "\tstp d14, d15, [x9, #144]",
        "\tstr x5, [x9, #160]",
        "\tadrp x6, .Lcrypto_k",
        "\tadd x6, x6, :lo12:.Lcrypto_k",
        "\tldp w19, w20, [x0, #96]",
        "\tldp w21, w22, [x0, #104]",
        "\tldr w5, [x0, #112]",
        "\tldp w24, w23, [x0, #32]",   # w24 = w16, w23 = w17
        "\tldp w4, w26, [x0, #56]",    # w4 = SIGMA0_640, w26 = w31_base
        f"\tmovz w25, #0x{K60_H7 & 0xFFFF:04x}",
        f"\tmovk w25, #0x{(K60_H7 >> 16) & 0xFFFF:04x}, lsl #16",
        f"\tldp q{V4_MID_ABCD}, q{V4_MID_EFGH}, [x0, #64]",
        f"\tldr q{V4_PAD_W1}, [x6, #{OFF_PAD_W1}]",
        *zero_r60,
        *init_p2_su0,
        *init_p1_templates,
        *init_group0,
        *zero_init_ae,
        f"\tadd x28, sp, #{p1_off + lane_stride}",
        f"\tadd x29, sp, #{p1_off + p1_bytes + lane_stride}",
        "\tmov w7, w3",
        "\t.p2align 6",
        f"{lbl_loop}:",
        *loop_body,
        *flush_final_ae,
        *r60_epilogue,
        f"\tadd x9, sp, #{save_off}",
        "\tldr x5, [x9, #160]",
        "\tstr w3, [x5]",
        "\tmov w0, wzr",
        f"\tb {lbl_done}",
        f"{lbl_hit_last}:",
        f"\tadd x9, sp, #{save_off}",
        "\tldr x5, [x9, #160]",
        "\tsub w7, w3, #1",
        "\tstr w7, [x5]",
        "\tmov w0, #15",
        f"\tb {lbl_done}",
        f"{lbl_hit_prev}:",
        f"\tadd x9, sp, #{save_off}",
        "\tldr x5, [x9, #160]",
        "\tsub w7, w3, w7",
        "\tsub w7, w7, #1",
        "\tstr w7, [x5]",
        "\tmov w0, #15",
        f"{lbl_done}:",
        f"\tadd x9, sp, #{save_off}",
        "\tldp d14, d15, [x9, #144]",
        "\tldp d12, d13, [x9, #128]",
        "\tldp d10, d11, [x9, #112]",
        "\tldp d8, d9, [x9, #96]",
        "\tldp x29, x30, [x9, #80]",
        "\tldp x27, x28, [x9, #64]",
        "\tldp x25, x26, [x9, #48]",
        "\tldp x23, x24, [x9, #32]",
        "\tldp x21, x22, [x9, #16]",
        "\tldp x19, x20, [x9, #0]",
        f"\tadd sp, sp, #{frame_size}",
        "\t.cfi_def_cfa_offset 0",
        "\tret",
        f"{lbl_empty}:",
        "\tstr wzr, [x5]",
        "\tmov w0, wzr",
        "\tret",
        "\t.cfi_endproc",
        f"\t.size {name}, .-{name}",
        "",
    ]
    stats = _collect_loop_stats(loop_body, {"min_r60_gap": min_r60_gap})
    stats["insns_per_nonce"] = stats["loop_insns"] / 4.0
    stats["v0_per_nonce"] = stats["v0_ops"] / 4.0
    stats["loads_per_nonce"] = (stats["loads_per_nonce"] * 3.0) / 4.0
    stats["stores_per_nonce"] = (stats["stores_per_nonce"] * 3.0) / 4.0
    return lines, stats


def main() -> None:
    out_path = Path(__file__).resolve().parent / "sha256d_crypto_aarch64.S"
    header = [
        "/* Auto-generated by native/gen_crypto_aarch64_asm.py — do not edit by hand. */",
        "#if defined(__aarch64__) && (!defined(__BYTE_ORDER__) || __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)",
        "",
    ]
    r60_lines, r60_stats = emit_chunk_function("sha256d_c3_r60_chunk_aarch64", deep_r55=False)
    r55_lines, r55_stats = emit_chunk_function("sha256d_c3_r55_chunk_aarch64", deep_r55=True)
    s31_lines, s31_stats = emit_chunk_function_pipelined("sha256d_c3_s31_r60_chunk_aarch64", level=0)
    s35_lines, s35_stats = emit_chunk_function_pipelined("sha256d_c3_s35_r60_chunk_aarch64", level=1)
    s36_lines, s36_stats = emit_chunk_function_pipelined("sha256d_c3_s36_r60_chunk_aarch64", level=2)
    s40_lines, s40_stats = emit_chunk_function_pipelined("sha256d_c3_s40_r60_chunk_aarch64", level=3)
    v2_lines, v2_stats = emit_chunk_function_v2("sha256d_c3_v2_r60_chunk_aarch64")
    s31_v2_lines, s31_v2_stats = emit_chunk_function_pipelined_v1(
        "sha256d_c3_s31_v2_r60_chunk_aarch64",
        level=0,
        p1_v1_map={1: 0, 4: 1, 7: 2},
        p2_v1_map={0: 0, 3: 1, 6: 2},
    )
    s35_v2_lines, s35_v2_stats = emit_chunk_function_pipelined_v1(
        "sha256d_c3_s35_v2_r60_chunk_aarch64",
        level=1,
        p1_v1_map={1: 0, 4: 1, 7: 2},
        p2_v1_map={0: 0, 3: 1, 6: 2},
    )
    s35_v3_lines, s35_v3_stats = emit_chunk_function_pipelined_v1(
        "sha256d_c3_s35_v3_r60_chunk_aarch64",
        level=1,
        p1_v1_map={1: 0, 3: 1, 5: 2, 7: 0},
        p2_v1_map={0: 0, 2: 1, 4: 2, 5: 0, 6: 1},
    )
    v4_lines, v4_stats = emit_chunk_function_v4(
        "sha256d_c3_v4_r60_chunk_aarch64",
        p1_v1_map={0: 0, 1: 1, 3: 2, 4: 0, 6: 1, 7: 2},
        p2_v1_map={0: 0, 1: 1, 2: 2, 4: 0, 5: 1, 6: 2},
    )
    s31_v4_lines, s31_v4_stats = emit_chunk_function_pipelined_r3(
        "sha256d_c3_s31_v4_r60_chunk_aarch64",
        level=0,
        p1_v1_map={0: 0, 1: 1, 3: 2, 4: 0, 6: 1, 7: 2},
        p2_v1_map={0: 0, 1: 1, 2: 2, 4: 0, 5: 1, 6: 2},
    )
    s35_v3x_lines, s35_v3x_stats = emit_chunk_function_pipelined_r3(
        "sha256d_c3_s35_v3x_r60_chunk_aarch64",
        level=1,
        p1_v1_map={1: 0, 2: 1, 4: 2, 5: 0, 7: 1},
        p2_v1_map={0: 0, 1: 1, 3: 2, 4: 0},
    )
    s35_v4_lines, s35_v4_stats = emit_chunk_function_pipelined_r3(
        "sha256d_c3_s35_v4_r60_chunk_aarch64",
        level=1,
        p1_v1_map={1: 0, 2: 1, 3: 2, 5: 0, 6: 1, 7: 2},
        p2_v1_map={0: 0, 1: 1, 2: 2, 4: 0, 5: 1, 6: 2},
    )
    s31_r3_lines, s31_r3_stats = emit_chunk_function_pipelined_zb(
        "sha256d_c3_s31_r3_chunk_aarch64", level=0
    )
    s35_r3_lines, s35_r3_stats = emit_chunk_function_pipelined_zb(
        "sha256d_c3_s35_r3_chunk_aarch64", level=1
    )
    s36_r3_lines, s36_r3_stats = emit_chunk_function_pipelined_zb(
        "sha256d_c3_s36_r3_chunk_aarch64", level=2
    )
    s40_r3_lines, s40_r3_stats = emit_chunk_function_pipelined_zb(
        "sha256d_c3_s40_r3_chunk_aarch64", level=3
    )
    s44_r3_lines, s44_r3_stats = emit_chunk_function_pipelined_zb(
        "sha256d_c3_s44_r3_chunk_aarch64", level=4
    )
    c4_s31_lines, c4_s31_stats = emit_chunk_function_4way_pp(
        "sha256d_c4_s31_pp_chunk_aarch64", level=0
    )
    c4_s35_lines, c4_s35_stats = emit_chunk_function_4way_pp(
        "sha256d_c4_s35_pp_chunk_aarch64", level=1
    )
    c4_s36_lines, c4_s36_stats = emit_chunk_function_4way_pp(
        "sha256d_c4_s36_pp_chunk_aarch64", level=2
    )
    c4_s40_lines, c4_s40_stats = emit_chunk_function_4way_pp(
        "sha256d_c4_s40_pp_chunk_aarch64", level=3
    )
    c4_s44_lines, c4_s44_stats = emit_chunk_function_4way_pp(
        "sha256d_c4_s44_pp_chunk_aarch64", level=4
    )
    c4_s36_v2_lines, c4_s36_v2_stats = emit_chunk_function_4way_pp_v2(
        "sha256d_c4_s36_pp2_chunk_aarch64", level=2
    )
    c4_s40_v2_lines, c4_s40_v2_stats = emit_chunk_function_4way_pp_v2(
        "sha256d_c4_s40_pp2_chunk_aarch64", level=3
    )
    c4_s41_v2_lines, c4_s41_v2_stats = emit_chunk_function_4way_pp_v2(
        "sha256d_c4_s41_pp2_chunk_aarch64", level=3, su0_44_lanes=1
    )
    c4_s42_v2_lines, c4_s42_v2_stats = emit_chunk_function_4way_pp_v2(
        "sha256d_c4_s42_pp2_chunk_aarch64", level=3, su0_44_lanes=2
    )
    c4_s44_v2_lines, c4_s44_v2_stats = emit_chunk_function_4way_pp_v2(
        "sha256d_c4_s44_pp2_chunk_aarch64", level=4
    )
    c4_s36_v3_lines, c4_s36_v3_stats = emit_chunk_function_4way_pp_v3(
        "sha256d_c4_s36_pp3_chunk_aarch64", level=2
    )
    c4_s40_v3_lines, c4_s40_v3_stats = emit_chunk_function_4way_pp_v3(
        "sha256d_c4_s40_pp3_chunk_aarch64", level=3
    )
    c4_s41_v3_lines, c4_s41_v3_stats = emit_chunk_function_4way_pp_v3(
        "sha256d_c4_s41_pp3_chunk_aarch64", level=3, su0_44_lanes=1
    )
    c4_s42_v3_lines, c4_s42_v3_stats = emit_chunk_function_4way_pp_v3(
        "sha256d_c4_s42_pp3_chunk_aarch64", level=3, su0_44_lanes=2
    )
    c4_s43_v3_lines, c4_s43_v3_stats = emit_chunk_function_4way_pp_v3(
        "sha256d_c4_s43_pp3_chunk_aarch64", level=3, su0_44_lanes=3
    )
    c4_s40_v4_lines, c4_s40_v4_stats = emit_chunk_function_4way_pp_v4(
        "sha256d_c4_s40_pp4_chunk_aarch64", level=3, su0_44_lanes=0
    )
    c4_s41_v4_lines, c4_s41_v4_stats = emit_chunk_function_4way_pp_v4(
        "sha256d_c4_s41_pp4_chunk_aarch64", level=3, su0_44_lanes=1
    )
    c4_s42_v4_lines, c4_s42_v4_stats = emit_chunk_function_4way_pp_v4(
        "sha256d_c4_s42_pp4_chunk_aarch64", level=3, su0_44_lanes=2
    )
    c4_s43_v4_lines, c4_s43_v4_stats = emit_chunk_function_4way_pp_v4(
        "sha256d_c4_s43_pp4_chunk_aarch64", level=3, su0_44_lanes=3
    )
    c4_s44_v4_lines, c4_s44_v4_stats = emit_chunk_function_4way_pp_v4(
        "sha256d_c4_s44_pp4_chunk_aarch64", level=4, su0_44_lanes=4
    )
    const_lines = emit_const_table()
    footer = [
        "",
        "#if defined(__linux__) && defined(__ELF__)",
        '\t.section .note.GNU-stack,"",%progbits',
        "#endif",
        "#endif /* __aarch64__ && little-endian */",
        "",
    ]

    text = "\n".join(
        header
        + r60_lines + r55_lines + s31_lines + s35_lines + s36_lines + s40_lines
        + v2_lines + s31_v2_lines + s35_v2_lines + s35_v3_lines
        + v4_lines + s31_v4_lines + s35_v3x_lines + s35_v4_lines
        + s31_r3_lines + s35_r3_lines + s36_r3_lines + s40_r3_lines + s44_r3_lines
        + c4_s31_lines + c4_s35_lines + c4_s36_lines + c4_s40_lines + c4_s44_lines
        + c4_s36_v2_lines + c4_s40_v2_lines + c4_s41_v2_lines + c4_s42_v2_lines + c4_s44_v2_lines
        + c4_s36_v3_lines + c4_s40_v3_lines + c4_s41_v3_lines + c4_s42_v3_lines + c4_s43_v3_lines
        + c4_s40_v4_lines + c4_s41_v4_lines + c4_s42_v4_lines + c4_s43_v4_lines + c4_s44_v4_lines
        + const_lines + footer
    )
    out_path.write_text(text, encoding="utf-8", newline="\n")

    print(f"Wrote {out_path} ({len(text.splitlines())} lines)")
    for label, st in [
        ("3way-asm (r60)", r60_stats),
        ("3way-asm-r55", r55_stats),
        ("3way-asm-s31", s31_stats),
        ("3way-asm-s35", s35_stats),
        ("3way-asm-s36", s36_stats),
        ("3way-asm-s40", s40_stats),
        ("3way-asm-v2", v2_stats),
        ("3way-asm-s31-v2", s31_v2_stats),
        ("3way-asm-s35-v2", s35_v2_stats),
        ("3way-asm-s35-v3", s35_v3_stats),
        ("3way-asm-v4", v4_stats),
        ("3way-asm-s31-v4", s31_v4_stats),
        ("3way-asm-s35-v3x", s35_v3x_stats),
        ("3way-asm-s35-v4", s35_v4_stats),
        ("3way-asm-s31-r3", s31_r3_stats),
        ("3way-asm-s35-r3", s35_r3_stats),
        ("3way-asm-s36-r3", s36_r3_stats),
        ("3way-asm-s40-r3", s40_r3_stats),
        ("3way-asm-s44-r3", s44_r3_stats),
        ("4way-asm-s31-pp", c4_s31_stats),
        ("4way-asm-s35-pp", c4_s35_stats),
        ("4way-asm-s36-pp", c4_s36_stats),
        ("4way-asm-s40-pp", c4_s40_stats),
        ("4way-asm-s44-pp", c4_s44_stats),
        ("4way-asm-s36-pp2", c4_s36_v2_stats),
        ("4way-asm-s40-pp2", c4_s40_v2_stats),
        ("4way-asm-s41-pp2", c4_s41_v2_stats),
        ("4way-asm-s42-pp2", c4_s42_v2_stats),
        ("4way-asm-s44-pp2", c4_s44_v2_stats),
        ("4way-asm-s36-pp3", c4_s36_v3_stats),
        ("4way-asm-s40-pp3", c4_s40_v3_stats),
        ("4way-asm-s41-pp3", c4_s41_v3_stats),
        ("4way-asm-s42-pp3", c4_s42_v3_stats),
        ("4way-asm-s43-pp3", c4_s43_v3_stats),
        ("4way-asm-s40-pp4", c4_s40_v4_stats),
        ("4way-asm-s41-pp4", c4_s41_v4_stats),
        ("4way-asm-s42-pp4", c4_s42_v4_stats),
        ("4way-asm-s43-pp4", c4_s43_v4_stats),
        ("4way-asm-s44-pp4", c4_s44_v4_stats),
    ]:
        extra = ""
        if "v1_per_nonce" in st:
            extra += f", V1={st['v1_per_nonce']:4.1f}/n, win30={st['max_win_ipc']:.2f}"
        if "min_r60_gap" in st:
            extra += f", r60_gap={st['min_r60_gap']:3d}"
        if "min_p1_gap" in st:
            extra += f", p1_gap={st['min_p1_gap']:3d}"
        print(
            f"  {label:15s}: {st['loop_insns']:4d} insns/group "
            f"({st['insns_per_nonce']:5.1f}/nonce), "
            f"{st['v0_ops']:3d} V0 ops/group ({st['v0_per_nonce']:4.1f}/nonce), "
            f"IPC@V0={st['ipc_at_v0']:.2f}, max_gap={st['max_non_v0_gap']:2d}, "
            f"{st['loads_per_nonce']:4.1f} ld/n, "
            f"{st['stores_per_nonce']:3.1f} st/n{extra}"
        )


if __name__ == "__main__":
    main()
