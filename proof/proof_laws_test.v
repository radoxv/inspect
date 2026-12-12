module proof

import check
import inspect
import inspect.spec

fn law_commit() string {
	return '0123456789abcdef0123456789abcdef01234567'
}

fn oracle_overall(refuted int, timeout_cnt int, unsup_cnt int, unknown_cnt int, missing_cnt int) ProofVerdict {
	if refuted > 0 {
		return .refuted
	}
	if timeout_cnt > 0 {
		return .timeout
	}
	if unsup_cnt > 0 {
		return .unsupported
	}
	if unknown_cnt > 0 || missing_cnt > 0 {
		return .unknown
	}
	return .proved
}

fn law_sha256(s string) inspect.Digest {
	b := s.bytes()
	d := inspect.sha256_bytes(b)
	unsafe { b.free() }
	return d
}

fn run_oracle_trial(n_obs int, has_undischarged bool, use_pinned bool, use_strict_assume bool, use_strict_pin bool, choices [5]u64, md inspect.Digest, ob_ids [5]string, a_ids [5]string) ! {
	mut obs_list := []Obligation{cap: n_obs}
	defer {
		for mut ob in obs_list {
			unsafe { ob.assumptions.free() }
		}
		unsafe { obs_list.free() }
	}
	for i in 0 .. n_obs {
		discharged := !(has_undischarged && i == 0)
		obs_list << Obligation{
			id:          ob_ids[i]
			kind:        .assertion
			expr_format: .smtlib2
			symbol:      'sym'
			expr:        'true'
			assumptions: [
				Assumption{
					id:         a_ids[i]
					statement:  'stmt'
					discharged: discharged
				},
			]
		}
	}
	commit_str := if use_pinned { law_commit() } else { '' }
	mut ps := new_proof_spec('law_spec', commit_str, md, obs_list, ProofLimits{
		max_obligations:                8
		max_assumptions_per_obligation: 4
	})!
	defer {
		ps.destroy()
		unsafe { free(&ps) }
	}

	mut exp_proved := 0
	mut exp_refuted := 0
	mut exp_unknown := 0
	mut exp_timeout := 0
	mut exp_unsup := 0
	mut exp_missing := 0

	mut prover_obs := []ProverObservation{cap: n_obs}
	defer {
		unsafe { prover_obs.free() }
	}
	sd := ps.spec_digest()
	for i in 0 .. n_obs {
		choice := choices[i]
		match choice {
			0 {
				exp_missing++
			}
			1 {
				exp_proved++
				prover_obs << ProverObservation{
					obligation_id:  ob_ids[i]
					spec_digest:    sd
					prover_name:    'z3'
					prover_version: '4.13'
					verdict:        .proved
				}
			}
			2 {
				exp_refuted++
				prover_obs << ProverObservation{
					obligation_id:  ob_ids[i]
					spec_digest:    sd
					prover_name:    'z3'
					prover_version: '4.13'
					verdict:        .refuted
				}
			}
			3 {
				exp_unknown++
				prover_obs << ProverObservation{
					obligation_id:  ob_ids[i]
					spec_digest:    sd
					prover_name:    'z3'
					prover_version: '4.13'
					verdict:        .unknown
				}
			}
			4 {
				exp_timeout++
				prover_obs << ProverObservation{
					obligation_id:  ob_ids[i]
					spec_digest:    sd
					prover_name:    'z3'
					prover_version: '4.13'
					verdict:        .timeout
				}
			}
			else {
				exp_unsup++
				prover_obs << ProverObservation{
					obligation_id:  ob_ids[i]
					spec_digest:    sd
					prover_name:    'z3'
					prover_version: '4.13'
					verdict:        .unsupported
				}
			}
		}
	}

	policy := ProofPolicy{
		assumption_policy: if use_strict_assume {
			AssumptionPolicy.require_all_discharged
		} else {
			AssumptionPolicy.audit_allow_undischarged
		}
		commit_pin_policy: if use_strict_pin {
			CommitPinPolicy.require_hex40_pin
		} else {
			CommitPinPolicy.audit_allow_unpinned
		}
		max_observations:  8
	}

	mut rep := evaluate(&ps, prover_obs, policy)!
	defer {
		rep.destroy()
	}

	exp_overall := oracle_overall(exp_refuted, exp_timeout, exp_unsup, exp_unknown, exp_missing)
	exp_verified := use_strict_assume && use_strict_pin && use_pinned && !has_undischarged
		&& exp_overall == .proved

	assert rep.overall_verdict() == exp_overall
	assert rep.proved_count() == exp_proved
	assert rep.refuted_count() == exp_refuted
	assert rep.unknown_count() == exp_unknown
	assert rep.timeout_count() == exp_timeout
	assert rep.unsupported_count() == exp_unsup
	assert rep.missing_count() == exp_missing
	assert rep.undischarged_assumptions() == (if has_undischarged { 1 } else { 0 })
	assert rep.is_verified() == exp_verified
	assert rep.evidence_kind() == (if exp_verified {
		spec.EvidenceKind.proof_ev
	} else {
		spec.EvidenceKind.audit_ev
	})
	assert !rep.is_drift_release_gate()
}

fn test_law_verdict_dominance_and_verification_oracle() {
	seed := check.new_seed(1337, 99, .xoshiro256ss_v1) or { panic(err) }
	mut rng := seed.rng() or { panic(err) }
	bias := check.uniform_bias()
	md := law_sha256('law-model')

	ob_ids := ['ob_0', 'ob_1', 'ob_2', 'ob_3', 'ob_4']!
	a_ids := ['a_0', 'a_1', 'a_2', 'a_3', 'a_4']!

	for _ in 0 .. 40 {
		n_obs := int(check.sample_u64(mut rng, 1, 5, bias) or { panic(err) })
		has_undischarged := (check.sample_u64(mut rng, 0, 1, bias) or { panic(err) }) == 1
		use_pinned := (check.sample_u64(mut rng, 0, 1, bias) or { panic(err) }) == 1
		use_strict_assume := (check.sample_u64(mut rng, 0, 1, bias) or { panic(err) }) == 1
		use_strict_pin := (check.sample_u64(mut rng, 0, 1, bias) or { panic(err) }) == 1
		mut choices := [5]u64{}
		for i in 0 .. n_obs {
			choices[i] = check.sample_u64(mut rng, 0, 5, bias) or { panic(err) }
		}
		run_oracle_trial(n_obs, has_undischarged, use_pinned, use_strict_assume, use_strict_pin,
			choices, md, ob_ids, a_ids) or { panic(err) }
	}
}

fn test_law_export_byte_determinism_all_formats() {
	md := law_sha256('export-law-model')
	formats := [ProverFormat.smtlib2, .lean4, .spark_ada]!
	lim := spec.ExportLimits{
		max_output_bytes: 16384
	}

	for fmt in formats {
		obs1 := [
			Obligation{
				id:          'ob_b'
				kind:        .postcondition
				expr_format: fmt
				symbol:      'beta'
				expr:        'b > 0'
				domain_note: 'positive beta'
				assumptions: [
					Assumption{
						id:         'a1'
						statement:  'b bounded'
						discharged: true
					},
				]
			},
			Obligation{
				id:          'ob_a'
				kind:        .precondition
				expr_format: fmt
				symbol:      'alpha'
				expr:        'a >= 0'
			},
		]
		obs2 := [obs1[1], obs1[0]]
		mut ps1 := new_proof_spec('det_spec', law_commit(), md, obs1, ProofLimits{
			max_obligations:                8
			max_assumptions_per_obligation: 4
		}) or { panic(err) }
		mut ps2 := new_proof_spec('det_spec', law_commit(), md, obs2, ProofLimits{
			max_obligations:                8
			max_assumptions_per_obligation: 4
		}) or { panic(err) }
		unsafe {
			obs1[0].assumptions.free()
			obs1.free()
			obs2.free()
		}

		// Canonical spec_digest and export are invariant to input obligation order.
		assert ps1.spec_digest().equal(ps2.spec_digest())
		out1 := export_obligations(&ps1, fmt, lim) or { panic(err) }
		out2 := export_obligations(&ps2, fmt, lim) or { panic(err) }
		assert out1 == out2
		unsafe {
			out1.free()
			out2.free()
		}
		ps1.destroy()
		ps2.destroy()
	}
}
