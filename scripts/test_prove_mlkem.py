#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Evidence that must not count as a refusal of the ML-KEM proof."""

import unittest

import prove_mlkem as proof
from prove_crypto import mutate
from prove_sig import ROOT, declarations, rejected


class RefusalTests(unittest.TestCase):
    def test_only_an_mlkem_proof_counts(self):
        obligation = "kem-mul_q-returns"
        owners = {"Words.antt": ["", obligation, "kem-add_q-returns"]}
        report = (
            "ERROR: Checking the theorem of //crates/mlkem:rattle_tls_mlkem failed: (Exit 1): rattle failed\n"
            "error: `grind` found no proof.\n"
            "   --> crates/mlkem/proofs/Words.antt:2:5\nfound 1 error\n"
            "ERROR: Build did NOT complete successfully\n"
        )
        self.assertTrue(rejected(1, report, obligation, owners, "mlkem"))
        for output in (
            report.replace("//crates/mlkem:rattle_tls_mlkem", "//crates/crypto:rattle_tls_crypto"),
            report.replace("crates/mlkem/proofs", "crates/crypto/proofs"),
            report.replace("antt:2:", "antt:3:"),
        ):
            self.assertFalse(rejected(1, output, obligation, owners, "mlkem"), output)
        self.assertFalse(rejected(1, report, obligation, owners))

    def test_each_mutation_has_one_site_and_a_proof(self):
        crate = ROOT / "crates/mlkem"
        owners = {name for lines in declarations(crate).values() for name in lines}
        self.assertEqual(len({m[0] for m in proof.MUTATIONS}), 21)
        self.assertEqual(len({m[1:4] for m in proof.MUTATIONS}), 21)
        for name, rel, old, new, obligation in proof.MUTATIONS:
            source = (crate / "src" / rel).read_text()
            self.assertNotEqual(mutate(source, (name, rel, old, new)), source)
            self.assertIn(obligation, owners)


if __name__ == "__main__":
    unittest.main()
