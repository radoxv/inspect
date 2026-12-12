module main

import base.errors
import drift_v
import inspect
import inspect.proof
import inspect.spec
import x.json2

fn proof_commit_sha() string {
	return 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678'
}

fn proof_model_digest() inspect.Digest {
	b := 'drift-proof-model'.bytes()
	d := inspect.sha256_bytes(b)
	unsafe { b.free() }
	return d
}

fn proof_limits() proof.ProofLimits {
	return proof.ProofLimits{
		max_obligations:                16
		max_assumptions_per_obligation: 8
	}
}

fn proof_strict_policy() proof.ProofPolicy {
	return proof.ProofPolicy{
		assumption_policy: .require_all_discharged
		commit_pin_policy: .require_hex40_pin
		max_observations:  16
	}
}

fn evidence_label(ek spec.EvidenceKind) string {
	return match ek {
		.unset { 'unset' }
		.test_ev { 'test_ev' }
		.bounded_ev { 'bounded_ev' }
		.proof_ev { 'proof_ev' }
		.audit_ev { 'audit_ev' }
	}
}

fn verdict_label(v proof.ProofVerdict) string {
	return match v {
		.unset { 'unset' }
		.proved { 'proved' }
		.refuted { 'refuted' }
		.unknown { 'unknown' }
		.timeout { 'timeout' }
		.unsupported { 'unsupported' }
	}
}

fn run_proof_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut bool_out := false
	mut bool_sec := false
	mut text_out := ''
	mut observed_writes := []string{}

	md := proof_model_digest()
	sha := proof_commit_sha()

	match op {
		'proof_eval_all_proved' {
			obs := [
				proof.Obligation{
					id:          'ob_1'
					kind:        .precondition
					expr_format: .smtlib2
					symbol:      'safe_fn'
					expr:        '(>= x 0)'
					assumptions: [
						proof.Assumption{
							id:         'a1'
							statement:  'x fits i64'
							discharged: true
						},
					]
				},
			]
			mut ps := proof.new_proof_spec('all_proved', sha, md, obs, proof_limits())!
			defer {
				ps.destroy()
			}
			unsafe {
				obs[0].assumptions.free()
				obs.free()
			}
			pobs := [
				proof.ProverObservation{
					obligation_id:  'ob_1'
					spec_digest:    ps.spec_digest()
					prover_name:    'z3'
					prover_version: '4.13.0'
					verdict:        .proved
				},
			]
			mut rep := proof.evaluate(&ps, pobs, proof_strict_policy())!
			defer {
				rep.destroy()
			}
			unsafe { pobs.free() }
			status = verdict_label(rep.overall_verdict())
			text_out = evidence_label(rep.evidence_kind())
			bool_out = rep.is_verified()
			bool_sec = rep.is_drift_release_gate()
			observed_writes = ['proof_state']
		}
		'proof_eval_stale_spec_digest' {
			obs := [
				proof.Obligation{
					id:          'ob_1'
					kind:        .assertion
					expr_format: .smtlib2
					symbol:      'f'
					expr:        'true'
				},
			]
			mut ps := proof.new_proof_spec('stale_spec', sha, md, obs, proof_limits())!
			defer {
				ps.destroy()
			}
			unsafe { obs.free() }
			stale_b := 'stale-digest'.bytes()
			stale := inspect.sha256_bytes(stale_b)
			unsafe { stale_b.free() }
			pobs := [
				proof.ProverObservation{
					obligation_id:  'ob_1'
					spec_digest:    stale
					prover_name:    'z3'
					prover_version: '4.13.0'
					verdict:        .proved
				},
			]
			defer {
				unsafe { pobs.free() }
			}
			if mut rep := proof.evaluate(&ps, pobs, proof_strict_policy()) {
				rep.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'proof_eval_unknown_not_verified' {
			obs := [
				proof.Obligation{
					id:          'ob_1'
					kind:        .assertion
					expr_format: .smtlib2
					symbol:      'f'
					expr:        'true'
				},
			]
			mut ps := proof.new_proof_spec('unk_spec', sha, md, obs, proof_limits())!
			defer {
				ps.destroy()
			}
			unsafe { obs.free() }
			pobs := [
				proof.ProverObservation{
					obligation_id:  'ob_1'
					spec_digest:    ps.spec_digest()
					prover_name:    'z3'
					prover_version: '4.13.0'
					verdict:        .unknown
				},
			]
			mut rep := proof.evaluate(&ps, pobs, proof_strict_policy())!
			defer {
				rep.destroy()
			}
			unsafe { pobs.free() }
			status = verdict_label(rep.overall_verdict())
			text_out = evidence_label(rep.evidence_kind())
			bool_out = rep.is_verified()
			int_out = i64(rep.unknown_count())
			observed_writes = ['proof_state']
		}
		'proof_eval_timeout_unsupported' {
			obs := [
				proof.Obligation{
					id:          'ob_1'
					kind:        .assertion
					expr_format: .smtlib2
					symbol:      'f1'
					expr:        'true'
				},
				proof.Obligation{
					id:          'ob_2'
					kind:        .assertion
					expr_format: .smtlib2
					symbol:      'f2'
					expr:        'true'
				},
			]
			mut ps := proof.new_proof_spec('tu_spec', sha, md, obs, proof_limits())!
			defer {
				ps.destroy()
			}
			unsafe { obs.free() }
			sd := ps.spec_digest()
			pobs := [
				proof.ProverObservation{
					obligation_id:  'ob_1'
					spec_digest:    sd
					prover_name:    'z3'
					prover_version: '4.13.0'
					verdict:        .timeout
				},
				proof.ProverObservation{
					obligation_id:  'ob_2'
					spec_digest:    sd
					prover_name:    'z3'
					prover_version: '4.13.0'
					verdict:        .unsupported
				},
			]
			mut rep := proof.evaluate(&ps, pobs, proof_strict_policy())!
			defer {
				rep.destroy()
			}
			unsafe { pobs.free() }
			status = verdict_label(rep.overall_verdict())
			text_out = evidence_label(rep.evidence_kind())
			bool_out = rep.is_verified()
			int_out = i64(rep.timeout_count())
			int_sec = i64(rep.unsupported_count())
			observed_writes = ['proof_state']
		}
		'proof_eval_undischarged_assumption' {
			obs := [
				proof.Obligation{
					id:          'ob_1'
					kind:        .loop_invariant
					expr_format: .smtlib2
					symbol:      'loop_fn'
					expr:        '(<= i n)'
					assumptions: [
						proof.Assumption{
							id:         'a1'
							statement:  'n >= 0'
							discharged: false
						},
					]
				},
			]
			mut ps := proof.new_proof_spec('undischarged', sha, md, obs, proof_limits())!
			defer {
				ps.destroy()
			}
			unsafe {
				obs[0].assumptions.free()
				obs.free()
			}
			pobs := [
				proof.ProverObservation{
					obligation_id:  'ob_1'
					spec_digest:    ps.spec_digest()
					prover_name:    'z3'
					prover_version: '4.13.0'
					verdict:        .proved
				},
			]
			waiver_policy := proof.ProofPolicy{
				assumption_policy: .audit_allow_undischarged
				commit_pin_policy: .require_hex40_pin
				max_observations:  16
			}
			mut rep := proof.evaluate(&ps, pobs, waiver_policy)!
			defer {
				rep.destroy()
			}
			unsafe { pobs.free() }
			text_out = evidence_label(rep.evidence_kind())
			bool_out = rep.is_verified()
			int_out = i64(rep.undischarged_assumptions())
			observed_writes = ['proof_state']
		}
		'proof_eval_refuted_dominates' {
			obs := [
				proof.Obligation{
					id:          'ob_1'
					kind:        .assertion
					expr_format: .smtlib2
					symbol:      'f1'
					expr:        'true'
				},
				proof.Obligation{
					id:          'ob_2'
					kind:        .assertion
					expr_format: .smtlib2
					symbol:      'f2'
					expr:        'false'
				},
			]
			mut ps := proof.new_proof_spec('ref_dom', sha, md, obs, proof_limits())!
			defer {
				ps.destroy()
			}
			unsafe { obs.free() }
			sd := ps.spec_digest()
			pobs := [
				proof.ProverObservation{
					obligation_id:  'ob_1'
					spec_digest:    sd
					prover_name:    'z3'
					prover_version: '4.13.0'
					verdict:        .proved
				},
				proof.ProverObservation{
					obligation_id:  'ob_2'
					spec_digest:    sd
					prover_name:    'z3'
					prover_version: '4.13.0'
					verdict:        .refuted
				},
			]
			mut rep := proof.evaluate(&ps, pobs, proof_strict_policy())!
			defer {
				rep.destroy()
			}
			unsafe { pobs.free() }
			status = verdict_label(rep.overall_verdict())
			bool_out = rep.is_verified()
			observed_writes = ['proof_state']
		}
		'proof_export_all_formats' {
			exp_lim := spec.ExportLimits{
				max_output_bytes: 8192
			}
			obs_smt := [
				proof.Obligation{
					id:          'ob_smt'
					kind:        .assertion
					expr_format: .smtlib2
					symbol:      'f'
					expr:        '(> x 0)'
				},
			]
			mut ps_smt := proof.new_proof_spec('exp_smt', sha, md, obs_smt, proof_limits())!
			defer {
				ps_smt.destroy()
			}
			unsafe { obs_smt.free() }
			s1 := proof.export_obligations(&ps_smt, .smtlib2, exp_lim)!
			s2 := proof.export_obligations(&ps_smt, .smtlib2, exp_lim)!
			defer {
				unsafe {
					s1.free()
					s2.free()
				}
			}
			text_out = if s1.contains('(check-sat)') { '(check-sat)' } else { '' }

			obs_lean := [
				proof.Obligation{
					id:          'ob_lean'
					kind:        .assertion
					expr_format: .lean4
					symbol:      'f'
					expr:        'x > 0'
				},
			]
			mut ps_lean := proof.new_proof_spec('exp_lean', sha, md, obs_lean, proof_limits())!
			defer {
				ps_lean.destroy()
			}
			unsafe { obs_lean.free() }
			l1 := proof.export_obligations(&ps_lean, .lean4, exp_lim)!
			l2 := proof.export_obligations(&ps_lean, .lean4, exp_lim)!
			defer {
				unsafe {
					l1.free()
					l2.free()
				}
			}

			obs_spark := [
				proof.Obligation{
					id:          'ob_spark'
					kind:        .assertion
					expr_format: .spark_ada
					symbol:      'f'
					expr:        'X > 0'
				},
			]
			mut ps_spark := proof.new_proof_spec('exp_spark', sha, md, obs_spark, proof_limits())!
			defer {
				ps_spark.destroy()
			}
			unsafe { obs_spark.free() }
			k1 := proof.export_obligations(&ps_spark, .spark_ada, exp_lim)!
			k2 := proof.export_obligations(&ps_spark, .spark_ada, exp_lim)!
			defer {
				unsafe {
					k1.free()
					k2.free()
				}
			}

			bool_out = s1 == s2 && l1 == l2 && k1 == k2
			bool_sec = l1.contains('theorem ob_lean') && k1.contains('pragma Assert (X > 0);')
			observed_writes = ['proof_state']
		}
		'proof_export_format_mismatch' {
			obs := [
				proof.Obligation{
					id:          'ob_1'
					kind:        .assertion
					expr_format: .smtlib2
					symbol:      'f'
					expr:        'true'
				},
			]
			mut ps := proof.new_proof_spec('fmt_mismatch', sha, md, obs, proof_limits())!
			defer {
				ps.destroy()
			}
			unsafe { obs.free() }
			if out := proof.export_obligations(&ps, .lean4, spec.ExportLimits{
				max_output_bytes: 4096
			})
			{
				unsafe { out.free() }
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'proof_duplicate_obligation' {
			obs := [
				proof.Obligation{
					id:          'dup'
					kind:        .assertion
					expr_format: .smtlib2
					symbol:      'f'
					expr:        'true'
				},
				proof.Obligation{
					id:          'dup'
					kind:        .assertion
					expr_format: .smtlib2
					symbol:      'g'
					expr:        'true'
				},
			]
			defer {
				unsafe { obs.free() }
			}
			if mut ps := proof.new_proof_spec('dup_spec', sha, md, obs, proof_limits()) {
				ps.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'proof_eval_unknown_obligation_id' {
			obs := [
				proof.Obligation{
					id:          'ob_1'
					kind:        .assertion
					expr_format: .smtlib2
					symbol:      'f'
					expr:        'true'
				},
			]
			mut ps := proof.new_proof_spec('unk_id', sha, md, obs, proof_limits())!
			defer {
				ps.destroy()
			}
			unsafe { obs.free() }
			pobs := [
				proof.ProverObservation{
					obligation_id:  'no_such_ob'
					spec_digest:    ps.spec_digest()
					prover_name:    'z3'
					prover_version: '4.13.0'
					verdict:        .proved
				},
			]
			defer {
				unsafe { pobs.free() }
			}
			if mut rep := proof.evaluate(&ps, pobs, proof_strict_policy()) {
				rep.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'proof_eval_unset_policy' {
			obs := [
				proof.Obligation{
					id:          'ob_1'
					kind:        .assertion
					expr_format: .smtlib2
					symbol:      'f'
					expr:        'true'
				},
			]
			mut ps := proof.new_proof_spec('unset_pol', sha, md, obs, proof_limits())!
			defer {
				ps.destroy()
			}
			unsafe { obs.free() }
			if mut rep := proof.evaluate(&ps, []proof.ProverObservation{}, proof.ProofPolicy{
				assumption_policy: .unset
				commit_pin_policy: .require_hex40_pin
				max_observations:  8
			})
			{
				rep.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut frame_map := map[string]json2.Any{}
	if 'proof_state' !in observed_writes {
		frame_map['proof_state'] = json2.Any(0)
	}
	if frame_map.len > 0 {
		frame_json := json2.Any(frame_map).json_str()
		defer {
			unsafe { frame_json.free() }
		}
		ctx.check_frame(case_id, frame_json)!
	}

	mut obs_map := map[string]json2.Any{}
	obs_map['ok'] = json2.Any(ok)
	obs_map['error_code'] = json2.Any(err_code)
	obs_map['category'] = json2.Any(category)
	obs_map['status'] = json2.Any(status)
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['int_secondary'] = json2.Any(int_sec)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs_map['bool_secondary'] = json2.Any(bool_sec)
	obs_map['text_output'] = json2.Any(text_out)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_inspect_proof_contract() ! {
	cases := [
		'all-obligations-proved-and-assumptions-discharged-verified',
		'stale-spec-digest-observation-fails-closed',
		'unknown-verdict-is-never-verified',
		'timeout-and-unsupported-are-never-verified',
		'undischarged-assumption-and-audit-waiver-never-verified',
		'refuted-obligation-dominates-report',
		'export-smtlib2-lean4-and-spark-deterministic',
		'export-format-mismatch-fails-closed',
		'duplicate-obligation-id-fails-closed',
		'unknown-obligation-observation-fails-closed',
		'unset-policy-fails-closed',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'inspect-proof'
		test:     'tools.drift.tests.inspect_proof_drift_test#test_inspect_proof_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_proof_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
