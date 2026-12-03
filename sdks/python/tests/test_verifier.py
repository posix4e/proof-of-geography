import copy
import json
import math
import pathlib
import unittest

from pog_verifier import (
    EARTH_RADIUS_KM,
    HALF_CIRCUMFERENCE_KM,
    HTTP_HEADER_POG_LEASE,
    LikelihoodObservation,
    SpatialLikelihoodConfig,
    TrustedNetwork,
    VerificationPolicy,
    compute_spatial_likelihood,
    decode_lease_header,
    decode_proof_header,
    effective_outer_radius_km,
    validate_production_registry,
    verify_anchor_endorsement,
    verify_anchor_info_identity,
    verify_coarse_jurisdiction_lease,
    verify_federated_proof,
    verify_proof,
    verify_signed_registry,
)
from pog_verifier.verifier import _solve_byzantine_core, _to_unit


class TestPogVerifierPythonSDK(unittest.TestCase):
    def test_verifies_rust_generated_headers_and_observed_ips(self):
        fixture_path = pathlib.Path(__file__).resolve().parents[2] / "testdata" / "fixture.json"
        fx = json.loads(fixture_path.read_text())
        policy = VerificationPolicy(
            allow_software_dev=True,
            max_byzantine=1,
            min_anchors=5,
            min_cloud_providers=3,
        )

        honest = verify_proof(fx["honest_tokyo_header"], fx["grid"], policy, fx["now_unix_s"])
        self.assertTrue(honest.overall_valid, f"Failures: {honest.failure_reasons}")
        self.assertTrue(honest.has_gpu_binding)
        self.assertFalse(honest.hardware_attested)  # SoftwareDev prover is NEVER hardware_attested!
        self.assertLess(honest.tier1a_vacuum.proven_max_radius_miles, 186.0)
        self.assertGreaterEqual(len(honest.observed_prover_ips), 5)
        self.assertTrue(honest.ip_view_consistent)

        # Under production policy (allow_software_dev=False), SoftwareDev bundle MUST be rejected!
        prod_rep = verify_proof(fx["honest_tokyo_header"], fx["grid"], VerificationPolicy(), fx["now_unix_s"])
        self.assertFalse(prod_rep.overall_valid)
        self.assertFalse(prod_rep.hardware_attested)

        spoof = verify_proof(fx["spoofed_singapore_header"], fx["grid"], policy, fx["now_unix_s"])
        self.assertFalse(spoof.overall_valid)
        self.assertGreater(spoof.tier1a_vacuum.proven_max_radius_km, 4000.0)

    def test_geometry_edge_cases_150ms_repro_near_colocated_and_disconnected(self):
        pol = VerificationPolicy()
        # 1. Production v6 repro: San Jose, Frankfurt, Tokyo at 150 ms -> whole Earth!
        r_150 = effective_outer_radius_km(150_000, "vacuum", pol)
        self.assertAlmostEqual(r_150, HALF_CIRCUMFERENCE_KM, places=3)
        th = min(math.pi, r_150 / EARTH_RADIUS_KM)
        disks_150 = [
            (_to_unit(37.4, -121.9), th, math.cos(th)),
            (_to_unit(50.1, 8.7), th, math.cos(th)),
            (_to_unit(35.7, 139.7), th, math.cos(th)),
        ]
        res_150 = _solve_byzantine_core(disks_150, 0, {"lat": 37.4, "lon": -121.9}, 15_000.0)
        self.assertTrue(res_150.whole_earth)
        self.assertAlmostEqual(res_150.proven_max_radius_km, HALF_CIRCUMFERENCE_KM, places=2)
        self.assertFalse(res_150.contained_within_target)

        # 2. Near-co-located anchors (~1 meter apart) MUST NOT suffer 1-d^2 cancellation!
        th300 = 300.0 / EARTH_RADIUS_KM
        near_disks = [
            (_to_unit(50.1109, 8.6821), th300, math.cos(th300)),
            (_to_unit(50.110909, 8.6821), th300, math.cos(th300)),
        ]
        res_near = _solve_byzantine_core(near_disks, 0, {"lat": 50.1109, "lon": 8.6821}, 350.0)
        self.assertTrue(res_near.feasible)
        self.assertTrue(res_near.contained_within_target)
        self.assertAlmostEqual(res_near.proven_max_radius_km, 300.0, delta=1.5)

        # 3. Disconnected 2-of-4 core: centroid MUST lie inside core and max radius reaches far component!
        th400 = 400.0 / EARTH_RADIUS_KM
        disc = [
            (_to_unit(40.71, -74.00), th400, math.cos(th400)),
            (_to_unit(40.80, -74.10), th400, math.cos(th400)),
            (_to_unit(50.11, 8.68), th400, math.cos(th400)),
            (_to_unit(50.20, 8.70), th400, math.cos(th400)),
        ]
        res_disc = _solve_byzantine_core(disc, 2, {"lat": 40.71, "lon": -74.00}, 1000.0)
        self.assertTrue(res_disc.feasible)
        self.assertGreater(res_disc.proven_max_radius_km, 6400.0)
        cu = _to_unit(res_disc.witness_centroid["lat"], res_disc.witness_centroid["lon"])
        in_cnt = sum(1 for u, _t, c in disc if u[0]*cu[0] + u[1]*cu[1] + u[2]*cu[2] >= c - 1e-8)
        self.assertGreaterEqual(in_cnt, 2)

    def test_rejects_software_dev_anchors_workload_tamper_and_stale_endorsement(self):
        fixture_path = pathlib.Path(__file__).resolve().parents[2] / "testdata" / "fixture.json"
        fx = json.loads(fixture_path.read_text())
        bundle = decode_proof_header(fx["honest_tokyo_header"])

        # Tampering workload_measurement_hex on a receipt MUST fail verification!
        tampered_b = copy.deepcopy(bundle)
        tampered_b["receipts"][0]["workload_measurement_hex"] = "ff" * 32
        rep_t = verify_proof(
            tampered_b,
            fx["grid"],
            VerificationPolicy(allow_software_dev=True, max_byzantine=1, min_anchors=6, min_cloud_providers=3),
            fx["now_unix_s"],
        )
        self.assertFalse(rep_t.overall_valid)
        self.assertGreaterEqual(len(rep_t.unverified_receipts), 1)

        # Production registry validator rejects SoftwareDev anchors!
        dev_reg = {"grid": {"anchors": [{"anchor_id": "dev-1", "tee_vendor": "SoftwareDev"}]}}
        ok_prod, errs = validate_production_registry(dev_reg)
        self.assertFalse(ok_prod)
        self.assertTrue(any("SoftwareDev" in e for e in errs))

        # Stale endorsement after restart (live key != published key & != endorsement key) MUST fail!
        ok_id, id_errs = verify_anchor_info_identity(
            {
                "anchor_id": "aws-fra",
                "tee_vendor": "SoftwareDev",
                "public_key_hex": "bb" * 32,
                "operator_endorsement": {
                    "network_id": "pog",
                    "anchor_id": "aws-fra",
                    "anchor_public_key_hex": "aa" * 32,
                    "lat": 50.11,
                    "lon": 8.68,
                    "issued_at_unix_s": 1000,
                    "expires_at_unix_s": 2000,
                    "root_public_key_hex": "cc" * 32,
                    "root_signature_hex": "00" * 64,
                },
                "tee_quote": {"public_key_hex": "bb" * 32},
            },
            {"anchor_id": "aws-fra", "public_key_hex": "aa" * 32},
            "cc" * 32,
            allow_software_dev=False,
            now_unix_s=1500,
        )
        self.assertFalse(ok_id)
        self.assertTrue(any("stale endorsement" in e for e in id_errs))
        self.assertTrue(any("SoftwareDev" in e for e in id_errs))

    def test_cross_verifies_rust_signed_registry_and_federation(self):
        repo_root = pathlib.Path(__file__).resolve().parents[3]
        signed72 = json.loads((repo_root / "config" / "signed_grid_72_network.json").read_text())
        ok, err = verify_signed_registry(
            signed72,
            signed72["root_public_key_hex"],
            int(signed72["issued_at_unix_s"]) + 10,
        )
        self.assertTrue(ok, f"Rust-signed 72-node registry failed in Python: {err}")

        tampered = copy.deepcopy(signed72)
        tampered["grid"]["anchors"][0]["location"]["lat"] += 0.25
        ok_t, _ = verify_signed_registry(
            tampered,
            signed72["root_public_key_hex"],
            int(signed72["issued_at_unix_s"]) + 10,
        )
        self.assertFalse(ok_t)

        fixture_path = repo_root / "sdks" / "testdata" / "fixture.json"
        fx = json.loads(fixture_path.read_text())
        fed_dup = verify_federated_proof(
            [("net-a", fx["honest_tokyo_header"]), ("net-b", fx["honest_tokyo_header"])],
            [
                TrustedNetwork("net-a", signed72["root_public_key_hex"], signed72),
                TrustedNetwork("net-b", signed72["root_public_key_hex"], signed72),
            ],
            VerificationPolicy(allow_software_dev=True, max_byzantine=1, min_anchors=5, min_cloud_providers=3),
            min_independent_networks=2,
            now_unix_s=int(signed72["issued_at_unix_s"]) + 10,
        )
        self.assertFalse(fed_dup.overall_valid)

    def test_spatial_likelihood_correlated_deweighting_and_multipeak(self):
        base = [
            LikelihoodObservation("a1", 40.71, -74.00, 28.0, 27.5, 0.5),
            LikelihoodObservation("a2", 37.34, -121.89, 52.0, 51.4, 0.6),
            LikelihoodObservation("a3", 43.65, -79.38, 19.0, 18.6, 0.4),
            LikelihoodObservation("a4", 29.42, -98.49, 34.0, 33.5, 0.5),
        ]
        dup = list(base) + [LikelihoodObservation(f"dup-{i}", 40.71, -74.00, 28.0, 27.5, 0.5) for i in range(7)]
        s_base = compute_spatial_likelihood(base, SpatialLikelihoodConfig(grid_points=1200))
        s_dup = compute_spatial_likelihood(dup, SpatialLikelihoodConfig(grid_points=1200))
        self.assertTrue(s_base.is_empirical_estimate and not s_base.is_hard_proof)
        self.assertLess(s_dup.effective_independent_anchors, 5.0)
        self.assertGreaterEqual(s_dup.more_likely_area_km2, s_base.more_likely_area_km2 * 0.45)
        self.assertLessEqual(s_base.more_likely_area_km2, s_base.vacuum_outer_area_km2 + 1e-6)

        sym = [
            LikelihoodObservation("west", 0.0, -15.0, 35.0, 34.8, 0.2),
            LikelihoodObservation("east", 0.0, 15.0, 35.0, 34.8, 0.2),
        ]
        s_sym = compute_spatial_likelihood(sym, SpatialLikelihoodConfig(grid_points=1200))
        self.assertGreaterEqual(len(s_sym.peaks), 2)

    def test_v020_parity_rust_lease_overrides_and_country_exclusion(self):
        self.assertEqual(HTTP_HEADER_POG_LEASE, "X-PoG-Lease")
        fixture_path = pathlib.Path(__file__).resolve().parents[2] / "testdata" / "fixture.json"
        fx = json.loads(fixture_path.read_text())
        issuer_pk = fx["lease_issuer_pk_hex"]
        lease_hdr = fx["honest_tokyo_lease_header"]
        lease = decode_lease_header(lease_hdr)

        ok, err = verify_coarse_jurisdiction_lease(
            lease_hdr,
            issuer_pk,
            expected_prover_pk_hex=lease["prover_pk_hex"],
            required_allowed_jurisdiction="JP-TOKYO",
            required_excluded_region="CN",
            require_hardware_attested=False,
            now_unix_s=fx["now_unix_s"] + 10,
            elapsed_monotonic_seconds=120,
        )
        self.assertTrue(ok, f"Rust-signed lease failed in Python: {err}")

        # Adversarial rejections
        self.assertFalse(verify_coarse_jurisdiction_lease(lease_hdr, "00" * 32, require_hardware_attested=False, now_unix_s=fx["now_unix_s"] + 10)[0])
        tampered = copy.deepcopy(lease)
        tampered["allowed_jurisdictions"].append("US-DC")
        self.assertFalse(verify_coarse_jurisdiction_lease(tampered, issuer_pk, require_hardware_attested=False, now_unix_s=fx["now_unix_s"] + 10)[0])
        self.assertFalse(verify_coarse_jurisdiction_lease(lease_hdr, issuer_pk, require_hardware_attested=False, now_unix_s=fx["now_unix_s"] + 4000)[0])
        self.assertFalse(verify_coarse_jurisdiction_lease(lease_hdr, issuer_pk, require_hardware_attested=False, now_unix_s=fx["now_unix_s"] + 10, elapsed_monotonic_seconds=3601)[0])
        self.assertFalse(verify_coarse_jurisdiction_lease(lease_hdr, issuer_pk, require_hardware_attested=False, required_excluded_region="IR", now_unix_s=fx["now_unix_s"] + 10)[0])

        # Verifier-owned expected_target_location & max_allowed_radius_km
        wrong_target = verify_proof(
            fx["honest_tokyo_header"],
            fx["grid"],
            VerificationPolicy(
                allow_software_dev=True,
                max_byzantine=1,
                min_anchors=5,
                min_cloud_providers=3,
                expected_target_location={"lat": 51.5074, "lon": -0.1278},
            ),
            now_unix_s=fx["now_unix_s"],
        )
        self.assertFalse(wrong_target.overall_valid)
        self.assertEqual(wrong_target.effective_target_location["lat"], 51.5074)

        tight_cap = verify_proof(
            fx["honest_tokyo_header"],
            fx["grid"],
            VerificationPolicy(
                allow_software_dev=True,
                max_byzantine=1,
                min_anchors=5,
                min_cloud_providers=3,
                max_allowed_radius_km=1.0,
            ),
            now_unix_s=fx["now_unix_s"],
        )
        self.assertFalse(tight_cap.overall_valid)
        self.assertEqual(tight_cap.effective_required_radius_km, 1.0)

        # Striking-distance anchor exclusion
        honest_bundle = decode_proof_header(fx["honest_tokyo_header"])
        first_anchor_id = honest_bundle["receipts"][0]["anchor_id"]
        tagged_grid = copy.deepcopy(fx["grid"])
        for a in tagged_grid["anchors"]:
            a["country_code"] = "JP" if a["anchor_id"] == first_anchor_id else "US"
        excl = verify_proof(
            fx["honest_tokyo_header"],
            tagged_grid,
            VerificationPolicy(
                allow_software_dev=True,
                max_byzantine=1,
                min_anchors=2,
                min_cloud_providers=1,
                excluded_anchor_countries=["JP"],
            ),
            now_unix_s=fx["now_unix_s"],
        )
        self.assertTrue(any("country JP" in u.reason for u in excl.unverified_receipts))
        self.assertEqual(excl.distinct_countries, 1)

        # Verifier-enforced expected_epoch_challenge_hex & expected_client_nonce
        match_ep = verify_proof(
            fx["honest_tokyo_header"],
            fx["grid"],
            VerificationPolicy(
                allow_software_dev=True,
                max_byzantine=1,
                min_anchors=5,
                min_cloud_providers=3,
                expected_epoch_challenge_hex=honest_bundle["epoch_challenge_hex"],
            ),
            now_unix_s=fx["now_unix_s"],
        )
        self.assertTrue(match_ep.overall_valid)

        wrong_ep = verify_proof(
            fx["honest_tokyo_header"],
            fx["grid"],
            VerificationPolicy(
                allow_software_dev=True,
                max_byzantine=1,
                min_anchors=5,
                min_cloud_providers=3,
                expected_epoch_challenge_hex="11" * 32,
            ),
            now_unix_s=fx["now_unix_s"],
        )
        self.assertFalse(wrong_ep.overall_valid)
        self.assertTrue(any("expected_epoch_challenge_hex" in r for r in wrong_ep.failure_reasons))

        # Unsigned JSON tampering: matching client_nonce_hex without matching epoch commitment MUST fail!
        tampered_nc = verify_proof(
            fx["honest_tokyo_header"],
            fx["grid"],
            VerificationPolicy(
                allow_software_dev=True,
                max_byzantine=1,
                min_anchors=5,
                min_cloud_providers=3,
                expected_client_nonce="client-handshake-nonce-deadbeef",
            ),
            now_unix_s=fx["now_unix_s"],
        )
        self.assertFalse(tampered_nc.overall_valid)
        self.assertTrue(any("cryptographically commit" in r for r in tampered_nc.failure_reasons))

    def test_post_quantum_crypto_agility_fail_closed_and_hybrid_hook(self) -> None:
        fixture_path = pathlib.Path(__file__).resolve().parents[2] / "testdata" / "fixture.json"
        fx = json.loads(fixture_path.read_text())
        base_bundle = decode_proof_header(fx["honest_tokyo_header"])

        rep_cl = verify_proof(
            base_bundle,
            fx["grid"],
            VerificationPolicy(allow_software_dev=True, max_byzantine=1, min_anchors=5, min_cloud_providers=3),
            now_unix_s=fx["now_unix_s"],
        )
        self.assertTrue(rep_cl.overall_valid)
        self.assertFalse(rep_cl.post_quantum_verified)

        rep_req_pq = verify_proof(
            base_bundle,
            fx["grid"],
            VerificationPolicy(
                allow_software_dev=True,
                max_byzantine=1,
                min_anchors=5,
                min_cloud_providers=3,
                require_post_quantum=True,
            ),
            now_unix_s=fx["now_unix_s"],
        )
        self.assertFalse(rep_req_pq.overall_valid)
        self.assertFalse(rep_req_pq.post_quantum_verified)

        # Unknown sig_alg / kem_alg MUST fail closed
        bad_sig = copy.deepcopy(base_bundle)
        bad_sig["receipts"][0]["sig_alg"] = "falcon-999"
        rep_bad_sig = verify_proof(
            bad_sig,
            fx["grid"],
            VerificationPolicy(
                allow_software_dev=True,
                max_byzantine=0,
                min_anchors=len(base_bundle["receipts"]),
                min_cloud_providers=3,
            ),
            now_unix_s=fx["now_unix_s"],
        )
        self.assertFalse(rep_bad_sig.overall_valid)
        self.assertTrue(any("unsupported receipt sig_alg" in u.reason for u in rep_bad_sig.unverified_receipts))

        bad_kem = copy.deepcopy(base_bundle)
        bad_kem["receipts"][0]["kem_alg"] = "bike-l1"
        rep_bad_kem = verify_proof(
            bad_kem,
            fx["grid"],
            VerificationPolicy(
                allow_software_dev=True,
                max_byzantine=0,
                min_anchors=len(base_bundle["receipts"]),
                min_cloud_providers=3,
            ),
            now_unix_s=fx["now_unix_s"],
        )
        self.assertFalse(rep_bad_kem.overall_valid)
        self.assertTrue(any("unsupported receipt kem_alg" in u.reason for u in rep_bad_kem.unverified_receipts))

        # REAL Rust-generated FIPS 204 ML-DSA-65 hybrid bundle verifies out-of-the-box with ZERO external deps!
        rep_real = verify_proof(
            fx["hybrid_pq_tokyo_bundle"],
            fx["hybrid_pq_grid"],
            VerificationPolicy(
                allow_software_dev=True,
                max_byzantine=1,
                min_anchors=5,
                min_cloud_providers=3,
                enforce_tier="fiber",
                require_post_quantum=True,
            ),
            now_unix_s=fx["now_unix_s"],
        )
        self.assertTrue(rep_real.overall_valid, f"real ML-DSA-65 failures: {rep_real.failure_reasons}")
        self.assertTrue(rep_real.post_quantum_verified)

        def flip_first_byte(hex_str: str) -> str:
            return f"{(int(hex_str[:2], 16) ^ 0x01):02x}" + hex_str[2:]

        # Flipping 1 byte in an ML-DSA-65 receipt signature MUST fail closed while Ed25519 stays valid!
        tampered_pq = copy.deepcopy(fx["hybrid_pq_tokyo_bundle"])
        tampered_pq["receipts"][0]["anchor_pq_signature_hex"] = flip_first_byte(
            tampered_pq["receipts"][0]["anchor_pq_signature_hex"]
        )
        rep_tamp = verify_proof(
            tampered_pq,
            fx["hybrid_pq_grid"],
            VerificationPolicy(
                allow_software_dev=True,
                max_byzantine=0,
                min_anchors=len(tampered_pq["receipts"]),
                min_cloud_providers=3,
                require_post_quantum=True,
            ),
            now_unix_s=fx["now_unix_s"],
        )
        self.assertFalse(rep_tamp.overall_valid)

        # REAL Rust-generated hybrid PQ SignedNetworkRegistry, AnchorEndorsement & CoarseJurisdictionLease!
        ok_reg, err_reg = verify_signed_registry(
            fx["hybrid_pq_signed_registry"],
            fx["hybrid_pq_root_pk_hex"],
            now_unix_s=fx["now_unix_s"],
            pinned_root_pq_public_key_hex=fx["hybrid_pq_root_pq_pk_hex"],
            require_post_quantum=True,
        )
        self.assertTrue(ok_reg, err_reg)
        bad_reg = copy.deepcopy(fx["hybrid_pq_signed_registry"])
        bad_reg["operator_pq_signature_hex"] = flip_first_byte(bad_reg["operator_pq_signature_hex"])
        self.assertFalse(
            verify_signed_registry(
                bad_reg,
                fx["hybrid_pq_root_pk_hex"],
                now_unix_s=fx["now_unix_s"],
                pinned_root_pq_public_key_hex=fx["hybrid_pq_root_pq_pk_hex"],
                require_post_quantum=True,
            )[0]
        )

        ok_end, err_end = verify_anchor_endorsement(
            fx["hybrid_pq_endorsement"],
            fx["hybrid_pq_root_pk_hex"],
            now_unix_s=fx["now_unix_s"],
            pinned_root_pq_public_key_hex=fx["hybrid_pq_root_pq_pk_hex"],
            require_post_quantum=True,
        )
        self.assertTrue(ok_end, err_end)
        bad_end = copy.deepcopy(fx["hybrid_pq_endorsement"])
        bad_end["root_pq_signature_hex"] = flip_first_byte(bad_end["root_pq_signature_hex"])
        self.assertFalse(
            verify_anchor_endorsement(
                bad_end,
                fx["hybrid_pq_root_pk_hex"],
                now_unix_s=fx["now_unix_s"],
                pinned_root_pq_public_key_hex=fx["hybrid_pq_root_pq_pk_hex"],
                require_post_quantum=True,
            )[0]
        )

        ok_pq_lease, err_pq_lease = verify_coarse_jurisdiction_lease(
            fx["hybrid_pq_tokyo_lease"],
            fx["hybrid_pq_lease_issuer_pk_hex"],
            required_allowed_jurisdiction="JP-TOKYO",
            required_excluded_region="CN",
            require_hardware_attested=False,
            now_unix_s=fx["now_unix_s"] + 10,
            pinned_issuer_pq_public_key_hex=fx["hybrid_pq_lease_issuer_pq_pk_hex"],
            require_post_quantum=True,
        )
        self.assertTrue(ok_pq_lease, err_pq_lease)
        bad_pq_lease = copy.deepcopy(fx["hybrid_pq_tokyo_lease"])
        bad_pq_lease["issuer_pq_signature_hex"] = flip_first_byte(bad_pq_lease["issuer_pq_signature_hex"])
        self.assertFalse(
            verify_coarse_jurisdiction_lease(
                bad_pq_lease,
                fx["hybrid_pq_lease_issuer_pk_hex"],
                require_hardware_attested=False,
                now_unix_s=fx["now_unix_s"] + 10,
                pinned_issuer_pq_public_key_hex=fx["hybrid_pq_lease_issuer_pq_pk_hex"],
                require_post_quantum=True,
            )[0]
        )

        # Lease rejects unknown sig_alg fail-closed
        bad_lease = copy.deepcopy(fx["honest_tokyo_lease"])
        bad_lease["sig_alg"] = "sphincs-unknown"
        ok_lease, _ = verify_coarse_jurisdiction_lease(
            bad_lease,
            fx["lease_issuer_pk_hex"],
            require_hardware_attested=False,
            now_unix_s=fx["now_unix_s"] + 10,
        )
        self.assertFalse(ok_lease)


if __name__ == "__main__":
    unittest.main()
