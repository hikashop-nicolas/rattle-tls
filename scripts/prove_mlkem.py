#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check the production ML-KEM library and its encapsulation refusal cases."""

from prove_sig import run

# (label, file under crates/mlkem/src, old text, new text, obligation): each must make the proved
# build fail in the declaration named last.
MUTATIONS = [
    ("add-reduction", "kem.rt", "((d & (!mask)) | (s & mask))", "((d & mask) | (s & (!mask)))", "kem-add_q-returns"),
    ("sub-borrow", "kem.rt", "d.wrapping_add(Q & mask)", "d.wrapping_add(Q)", "kem-sub_q-returns"),
    ("barrett-shift", "kem.rt", "wrapping_mul(5039u64)) >> 24", "wrapping_mul(5039u64)) >> 25", "kem-mul_q-returns"),
    ("compress-rounding", "kem.rt", "wrapping_add(1664u64)", "wrapping_add(1665u64)", "kem-compress_u16-returns"),
    ("zeta-table", "kem.rt", "1, 1729, 2580,", "1, 1728, 2580,", "kem-ntt-loop-start-preserved"),
    ("ntt-butterfly", "kem.rt", "let t = mul_q(z, a[idx1]);", "let t = mul_q(z, a[idx0]);", "kem-ntt-loop-j-preserved"),
    ("inverse-butterfly", "kem.rt", "mul_q(z, sub_q(b, t))", "mul_q(z, sub_q(t, b))", "kem-inv_ntt-loop-j-preserved"),
    ("inverse-scale", "kem.rt", "const INV128: u32 = 3303;", "const INV128: u32 = 3302;", "kem-inv_ntt-loop-i-preserved"),
    ("product-gamma", "kem.rt", "mul_q(mul_q(a1, b1), g)", "mul_q(mul_q(a1, b0), g)", "kem-poly_mul_acc-loop-i-preserved"),
    ("sample-bound", "kem.rt", "if d1 < (Q as u16) {", "if d1 <= (Q as u16) {", "kem-sample_ntt-loop-n-preserved"),
    ("sample-seed", "kem.rt", "seed[32] = j;\n    seed[33] = i;", "seed[32] = i;\n    seed[33] = j;", "kem-sample_ntt-returns"),
    ("noise-bit", "kem.rt", "((nib >> 3) & 1)", "((nib >> 2) & 1)", "kem-sample_cbd2-loop-i-preserved"),
    ("key-check", "kem.rt", "|| b >= (Q as u16)", "|| b > (Q as u16)", "kem-decode_12_checked-loop-i-preserved"),
    ("pack-ten", "kem.rt", "((c1 & 0x3f) << 2)", "((c1 & 0x1f) << 2)", "kem-encode_d10-loop-i-preserved"),
    ("pack-four", "kem.rt", "(c0 & 0x0f) | ((c1 & 0x0f) << 4)", "(c1 & 0x0f) | ((c0 & 0x0f) << 4)", "kem-encode_d4-loop-i-preserved"),
    ("matrix-transpose", "kem.rt", "sample_ntt(&rho, i, 1)", "sample_ntt(&rho, 1, i)", "kem-kpke_encrypt-loop-i-preserved"),
    ("noise-nonce", "kem.rt", "sample_cbd2(r, 3 + i)", "sample_cbd2(r, 2 + i)", "kem-kpke_encrypt-loop-i-preserved"),
    ("last-nonce", "kem.rt", "sample_cbd2(r, 6)", "sample_cbd2(r, 5)", "kem-kpke_encrypt-returns"),
    ("message-scale", "kem.rt", "& 1665u16;", "& 1664u16;", "kem-kpke_encrypt-loop-idx-2-preserved"),
    ("encryption-coins", "kem.rt", "kpke_encrypt(ek, m, &r)", "kpke_encrypt(ek, m, &k)", "kem-mlkem768_encaps-returns-clause-exact"),
    ("hybrid-coins", "kem.rt", "&client_share[..MLKEM768_EK_LEN], kem_coin)", "&client_share[..MLKEM768_EK_LEN], x_priv)",
     "kem-x25519mlkem768_server_encaps-returns-clause-exact"),
]


if __name__ == "__main__":
    run(__doc__, "mlkem", MUTATIONS)
