module proof

import base.errors
import inspect
import inspect.spec

fn sample_commit_sha() string {
	return 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678'
}

fn sha256_str(s string) inspect.Digest {
	b := s.bytes()
	d := inspect.sha256_bytes(b)
	unsafe { b.free() }
	return d
}

fn sample_model_digest() inspect.Digest {
	return sha256_str('proof-model-v1')
}

fn default_limits() ProofLimits {
	return ProofLimits{
		max_obligations:                16
		max_assumptions_per_obligation: 8
	}
}

fn strict_policy() ProofPolicy {
	return ProofPolicy{
		assumption_policy: .require_all_discharged
		commit_pin_policy: .require_hex40_pin
		max_observations:  16
	}
}

fn test_all_proved_and_assumptions_discharged_verified() {
	md := sample_model_digest()
	obs := [
		Obligation{
			id:          'ob_pre'
			kind:        .precondition
			expr_format: .smtlib2
			symbol:      'safe_add'
			expr:        '(>= x 0)'
			domain_note: 'non-negative input'
			assumptions: [
				Assumption{
					id:         'a1'
					statement:  'x fits in i64'
					discharged: true
				},
			]
		},
		Obligation{
			id:          'ob_post'
			kind:        .postcondition
			expr_format: .smtlib2
			symbol:      'safe_add'
			expr:        '(>= (+ x 1) 1)'
			assumptions: []
		},
	]
	mut ps := new_proof_spec('arith_proof', sample_commit_sha(), md, obs, default_limits()) or {
		panic(err)
	}
	defer {
		ps.destroy()
	}
	unsafe {
		obs[0].assumptions.free()
		obs.free()
	}

	assert ps.is_valid()
	assert ps.name() == 'arith_proof'
	assert ps.commit_sha() == sample_commit_sha()
	assert ps.model_digest().equal(md)
	assert ps.obligation_count() == 2
	assert ps.spec_digest().is_valid()

	sd := ps.spec_digest()
	prover_obs := [
		ProverObservation{
			obligation_id:  'ob_pre'
			spec_digest:    sd
			prover_name:    'z3'
			prover_version: '4.13.0'
			verdict:        .proved
			elapsed_ms:     12
		},
		ProverObservation{
			obligation_id:  'ob_post'
			spec_digest:    sd
			prover_name:    'z3'
			prover_version: '4.13.0'
			verdict:        .proved
			elapsed_ms:     18
		},
	]
	mut rep := evaluate(&ps, prover_obs, strict_policy()) or { panic(err) }
	defer {
		rep.destroy()
	}
	unsafe { prover_obs.free() }

	assert rep.is_valid()
	assert rep.overall_verdict() == .proved
	assert rep.evidence_kind() == .proof_ev
	assert rep.is_verified()
	assert rep.proved_count() == 2
	assert rep.refuted_count() == 0
	assert rep.unknown_count() == 0
	assert rep.timeout_count() == 0
	assert rep.unsupported_count() == 0
	assert rep.missing_count() == 0
	assert rep.undischarged_assumptions() == 0
	assert rep.commit_sha() == sample_commit_sha()
	assert rep.model_digest().equal(md)
	assert !rep.is_drift_release_gate()
}

fn test_stale_spec_digest_fails_closed() {
	md := sample_model_digest()
	obs := [
		Obligation{
			id:          'ob1'
			kind:        .assertion
			expr_format: .smtlib2
			symbol:      'f'
			expr:        'true'
		},
	]
	mut ps := new_proof_spec('stale_test', sample_commit_sha(), md, obs, default_limits()) or {
		panic(err)
	}
	defer {
		ps.destroy()
	}
	unsafe { obs.free() }

	stale_digest := sha256_str('old-spec')
	prover_obs := [
		ProverObservation{
			obligation_id:  'ob1'
			spec_digest:    stale_digest
			prover_name:    'z3'
			prover_version: '4.13.0'
			verdict:        .proved
		},
	]
	defer {
		unsafe { prover_obs.free() }
	}
	if mut rep := evaluate(&ps, prover_obs, strict_policy()) {
		rep.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_digest_mismatch
		assert errors.category_of(err) == .conflict
		errors.destroy_error(err)
	}
}

fn test_unknown_timeout_unsupported_missing_never_verified() {
	md := sample_model_digest()
	obs := [
		Obligation{
			id:          'ob1'
			kind:        .assertion
			expr_format: .smtlib2
			symbol:      'f1'
			expr:        'true'
		},
		Obligation{
			id:          'ob2'
			kind:        .assertion
			expr_format: .smtlib2
			symbol:      'f2'
			expr:        'true'
		},
		Obligation{
			id:          'ob3'
			kind:        .assertion
			expr_format: .smtlib2
			symbol:      'f3'
			expr:        'true'
		},
	]
	mut ps := new_proof_spec('tri_state', sample_commit_sha(), md, obs, default_limits()) or {
		panic(err)
	}
	defer {
		ps.destroy()
	}
	unsafe { obs.free() }
	sd := ps.spec_digest()

	// Unknown verdict
	obs_unk := [
		ProverObservation{
			obligation_id:  'ob1'
			spec_digest:    sd
			prover_name:    'z3'
			prover_version: '4.13.0'
			verdict:        .unknown
		},
		ProverObservation{
			obligation_id:  'ob2'
			spec_digest:    sd
			prover_name:    'z3'
			prover_version: '4.13.0'
			verdict:        .proved
		},
		ProverObservation{
			obligation_id:  'ob3'
			spec_digest:    sd
			prover_name:    'z3'
			prover_version: '4.13.0'
			verdict:        .proved
		},
	]
	mut rep_unk := evaluate(&ps, obs_unk, strict_policy()) or { panic(err) }
	unsafe { obs_unk.free() }
	assert rep_unk.overall_verdict() == .unknown
	assert rep_unk.evidence_kind() == .audit_ev
	assert !rep_unk.is_verified()
	assert rep_unk.unknown_count() == 1
	assert !rep_unk.is_drift_release_gate()
	rep_unk.destroy()

	// Timeout + unsupported + missing
	obs_tu := [
		ProverObservation{
			obligation_id:  'ob1'
			spec_digest:    sd
			prover_name:    'z3'
			prover_version: '4.13.0'
			verdict:        .timeout
		},
		ProverObservation{
			obligation_id:  'ob2'
			spec_digest:    sd
			prover_name:    'z3'
			prover_version: '4.13.0'
			verdict:        .unsupported
		},
	]
	mut rep_tu := evaluate(&ps, obs_tu, strict_policy()) or { panic(err) }
	unsafe { obs_tu.free() }
	assert rep_tu.overall_verdict() == .timeout
	assert rep_tu.evidence_kind() == .audit_ev
	assert !rep_tu.is_verified()
	assert rep_tu.timeout_count() == 1
	assert rep_tu.unsupported_count() == 1
	assert rep_tu.missing_count() == 1
	rep_tu.destroy()
}

fn test_undischarged_and_audit_waivers_never_verified() {
	md := sample_model_digest()
	obs := [
		Obligation{
			id:          'ob1'
			kind:        .loop_invariant
			expr_format: .smtlib2
			symbol:      'loop_fn'
			expr:        '(<= i n)'
			assumptions: [
				Assumption{
					id:         'a_undischarged'
					statement:  'n >= 0'
					discharged: false
				},
			]
		},
	]
	mut ps := new_proof_spec('undischarged_spec', sample_commit_sha(), md, obs, default_limits()) or {
		panic(err)
	}
	defer {
		ps.destroy()
	}
	unsafe {
		obs[0].assumptions.free()
		obs.free()
	}

	prover_obs := [
		ProverObservation{
			obligation_id:  'ob1'
			spec_digest:    ps.spec_digest()
			prover_name:    'cvc5'
			prover_version: '1.1.0'
			verdict:        .proved
		},
	]
	defer {
		unsafe { prover_obs.free() }
	}

	// Strict policy: undischarged assumption forces audit_ev and !is_verified()
	mut rep_strict := evaluate(&ps, prover_obs, strict_policy()) or { panic(err) }
	assert rep_strict.overall_verdict() == .proved
	assert rep_strict.evidence_kind() == .audit_ev
	assert !rep_strict.is_verified()
	assert rep_strict.undischarged_assumptions() == 1
	rep_strict.destroy()

	// Audit waiver policy: still forces audit_ev and !is_verified()
	waiver_policy := ProofPolicy{
		assumption_policy: .audit_allow_undischarged
		commit_pin_policy: .audit_allow_unpinned
		max_observations:  16
	}
	mut rep_waiver := evaluate(&ps, prover_obs, waiver_policy) or { panic(err) }
	assert rep_waiver.evidence_kind() == .audit_ev
	assert !rep_waiver.is_verified()
	assert rep_waiver.undischarged_assumptions() == 1
	rep_waiver.destroy()

	// Unpinned commit with discharged assumptions under audit_allow_unpinned -> still audit_ev
	obs_clean := [
		Obligation{
			id:          'ob1'
			kind:        .assertion
			expr_format: .smtlib2
			symbol:      'f'
			expr:        'true'
		},
	]
	mut ps_unpinned := new_proof_spec('unpinned', '', md, obs_clean, default_limits()) or {
		panic(err)
	}
	defer {
		ps_unpinned.destroy()
	}
	unsafe { obs_clean.free() }
	p_unpinned := [
		ProverObservation{
			obligation_id:  'ob1'
			spec_digest:    ps_unpinned.spec_digest()
			prover_name:    'z3'
			prover_version: '4.13.0'
			verdict:        .proved
		},
	]
	defer {
		unsafe { p_unpinned.free() }
	}
	mut rep_unpinned := evaluate(&ps_unpinned, p_unpinned, ProofPolicy{
		assumption_policy: .require_all_discharged
		commit_pin_policy: .audit_allow_unpinned
		max_observations:  8
	}) or { panic(err) }
	assert rep_unpinned.evidence_kind() == .audit_ev
	assert !rep_unpinned.is_verified()
	rep_unpinned.destroy()
}

fn test_refuted_dominates_all_other_verdicts() {
	md := sample_model_digest()
	obs := [
		Obligation{
			id:          'ob1'
			kind:        .assertion
			expr_format: .smtlib2
			symbol:      'f1'
			expr:        'true'
		},
		Obligation{
			id:          'ob2'
			kind:        .assertion
			expr_format: .smtlib2
			symbol:      'f2'
			expr:        'false'
		},
		Obligation{
			id:          'ob3'
			kind:        .assertion
			expr_format: .smtlib2
			symbol:      'f3'
			expr:        'true'
		},
	]
	mut ps := new_proof_spec('refuted_dom', sample_commit_sha(), md, obs, default_limits()) or {
		panic(err)
	}
	defer {
		ps.destroy()
	}
	unsafe { obs.free() }
	sd := ps.spec_digest()

	prover_obs := [
		ProverObservation{
			obligation_id:  'ob1'
			spec_digest:    sd
			prover_name:    'z3'
			prover_version: '4.13.0'
			verdict:        .proved
		},
		ProverObservation{
			obligation_id:       'ob2'
			spec_digest:         sd
			prover_name:         'z3'
			prover_version:      '4.13.0'
			verdict:             .refuted
			counterexample_note: 'x = -1'
		},
		ProverObservation{
			obligation_id:  'ob3'
			spec_digest:    sd
			prover_name:    'z3'
			prover_version: '4.13.0'
			verdict:        .timeout
		},
	]
	mut rep := evaluate(&ps, prover_obs, strict_policy()) or { panic(err) }
	defer {
		rep.destroy()
	}
	unsafe { prover_obs.free() }

	assert rep.overall_verdict() == .refuted
	assert !rep.is_verified()
	assert rep.evidence_kind() == .audit_ev
	assert rep.refuted_count() == 1
	assert rep.proved_count() == 1
	assert rep.timeout_count() == 1
}

fn test_export_all_formats_and_mismatch() {
	md := sample_model_digest()
	exp_lim := spec.ExportLimits{
		max_output_bytes: 8192
	}

	// SMT-LIB2
	obs_smt := [
		Obligation{
			id:          'ob.1'
			kind:        .precondition
			expr_format: .smtlib2
			symbol:      'fn_a'
			expr:        '(> x 0)'
			assumptions: [
				Assumption{
					id:         'a1'
					statement:  'x is int'
					discharged: true
				},
			]
		},
	]
	mut ps_smt := new_proof_spec('smt_spec', sample_commit_sha(), md, obs_smt, default_limits()) or {
		panic(err)
	}
	defer {
		ps_smt.destroy()
	}
	unsafe {
		obs_smt[0].assumptions.free()
		obs_smt.free()
	}

	out_smt1 := export_obligations(&ps_smt, .smtlib2, exp_lim) or { panic(err) }
	out_smt2 := export_obligations(&ps_smt, .smtlib2, exp_lim) or { panic(err) }
	assert out_smt1 == out_smt2
	assert out_smt1.contains('(push 1)')
	assert out_smt1.contains('(assert (not (> x 0)))')
	assert out_smt1.contains('(check-sat)')
	assert out_smt1.contains('(pop 1)')
	unsafe {
		out_smt1.free()
		out_smt2.free()
	}

	// Format mismatch -> 91008
	if out_bad := export_obligations(&ps_smt, .lean4, exp_lim) {
		unsafe { out_bad.free() }
		assert false
	} else {
		assert errors.code_of(err) == err_format_mismatch
		assert errors.category_of(err) == .invalid_input
		errors.destroy_error(err)
	}

	// Lean 4
	obs_lean := [
		Obligation{
			id:          '0_lean-thm'
			kind:        .postcondition
			expr_format: .lean4
			symbol:      'fn_b'
			expr:        'x > 0'
		},
	]
	mut ps_lean := new_proof_spec('lean_spec', sample_commit_sha(), md, obs_lean, default_limits()) or {
		panic(err)
	}
	defer {
		ps_lean.destroy()
	}
	unsafe { obs_lean.free() }
	out_lean := export_obligations(&ps_lean, .lean4, exp_lim) or { panic(err) }
	assert out_lean.contains('theorem ob_0_lean_thm : x > 0 := by sorry')
	unsafe { out_lean.free() }

	// SPARK Ada
	obs_spark := [
		Obligation{
			id:          'ob_spark'
			kind:        .assertion
			expr_format: .spark_ada
			symbol:      'Proc_C'
			expr:        'X > 0'
		},
	]
	mut ps_spark := new_proof_spec('spark_spec', sample_commit_sha(), md, obs_spark, default_limits()) or {
		panic(err)
	}
	defer {
		ps_spark.destroy()
	}
	unsafe { obs_spark.free() }
	out_spark := export_obligations(&ps_spark, .spark_ada, exp_lim) or { panic(err) }
	assert out_spark.contains('pragma Assert (X > 0); -- ob_spark (Proc_C)')
	unsafe { out_spark.free() }

	// Export byte limit exceeded -> 91005
	if out_tiny := export_obligations(&ps_spark, .spark_ada, spec.ExportLimits{
		max_output_bytes: 8
	})
	{
		unsafe { out_tiny.free() }
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		assert errors.category_of(err) == .limit_exceeded
		errors.destroy_error(err)
	}

	// Zero ExportLimits -> mapped to local err_invalid_config (91001)
	if out_zero := export_obligations(&ps_spark, .spark_ada, spec.ExportLimits{
		max_output_bytes: 0
	})
	{
		unsafe { out_zero.free() }
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
}

fn test_negative_validation_and_idempotent_destroy() {
	md := sample_model_digest()

	// Duplicate obligation ID -> 91003
	dup_obs := [
		Obligation{
			id:          'dup'
			kind:        .assertion
			expr_format: .smtlib2
			symbol:      'f'
			expr:        'true'
		},
		Obligation{
			id:          'dup'
			kind:        .assertion
			expr_format: .smtlib2
			symbol:      'g'
			expr:        'true'
		},
	]
	if mut ps_dup := new_proof_spec('dup_spec', sample_commit_sha(), md, dup_obs, default_limits()) {
		ps_dup.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_duplicate_obligation
		assert errors.category_of(err) == .conflict
		errors.destroy_error(err)
	}
	unsafe { dup_obs.free() }

	// Valid spec for evaluate negative checks
	obs := [
		Obligation{
			id:          'ob1'
			kind:        .assertion
			expr_format: .smtlib2
			symbol:      'f'
			expr:        'true'
		},
	]
	mut ps := new_proof_spec('valid', sample_commit_sha(), md, obs, default_limits()) or {
		panic(err)
	}
	unsafe { obs.free() }

	// Unknown obligation ID -> 91004
	unk_obs := [
		ProverObservation{
			obligation_id:  'missing_id'
			spec_digest:    ps.spec_digest()
			prover_name:    'z3'
			prover_version: '4.13.0'
			verdict:        .proved
		},
	]
	if mut rep_unk := evaluate(&ps, unk_obs, strict_policy()) {
		rep_unk.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_unknown_obligation
		assert errors.category_of(err) == .not_found
		errors.destroy_error(err)
	}
	unsafe { unk_obs.free() }

	// Unset policy -> 91001
	if mut rep_unset := evaluate(&ps, []ProverObservation{}, ProofPolicy{
		assumption_policy: .unset
		commit_pin_policy: .require_hex40_pin
		max_observations:  8
	})
	{
		rep_unset.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		assert errors.category_of(err) == .invalid_input
		errors.destroy_error(err)
	}

	// Zero-value ProofReport invariants
	zero_rep := ProofReport{}
	assert !zero_rep.is_valid()
	assert zero_rep.evidence_kind() == .unset
	assert !zero_rep.is_verified()
	assert !zero_rep.is_drift_release_gate()

	// Idempotent destroy on ProofSpec and ProofReport
	mut rep := evaluate(&ps, []ProverObservation{}, strict_policy()) or { panic(err) }
	rep.destroy()
	rep.destroy()
	assert !rep.is_valid()
	assert rep.evidence_kind() == .unset

	ps.destroy()
	ps.destroy()
	assert !ps.is_valid()
}

fn test_lean_ident_empty_and_digit_prefix_no_leak() {
	empty_lid := lean_ident_str('')
	assert empty_lid == 'ob_empty'
	unsafe { empty_lid.free() }

	digit_lid := lean_ident_str('9abc')
	assert digit_lid == 'ob_9abc'
	unsafe { digit_lid.free() }
}

fn test_newline_injection_lean_collision_and_smt_validity() {
	md := sample_model_digest()
	sha := sample_commit_sha()

	// Reject newline injection -> 91001
	nl_obs := [
		Obligation{
			id:          'ob_nl'
			kind:        .assertion
			expr_format: .smtlib2
			symbol:      'f'
			expr:        'true)\n(check-sat'
		},
	]
	if mut ps_nl := new_proof_spec('nl_spec', sha, md, nl_obs, default_limits()) {
		ps_nl.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	unsafe { nl_obs.free() }

	// Reject sanitized Lean identifier collision ('a-b' vs 'a_b') -> 91003
	col_obs := [
		Obligation{
			id:          'a-b'
			kind:        .assertion
			expr_format: .lean4
			symbol:      'f1'
			expr:        'True'
		},
		Obligation{
			id:          'a_b'
			kind:        .assertion
			expr_format: .lean4
			symbol:      'f2'
			expr:        'True'
		},
	]
	if mut ps_col := new_proof_spec('col_spec', sha, md, col_obs, default_limits()) {
		ps_col.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_duplicate_obligation
		errors.destroy_error(err)
	}
	unsafe { col_obs.free() }

	// Per-obligation push/pop, S-expression assumption, and negated validity query
	smt_obs := [
		Obligation{
			id:          'ob_1'
			kind:        .postcondition
			expr_format: .smtlib2
			symbol:      'fn1'
			expr:        '(>= y 0)'
			assumptions: [
				Assumption{
					id:         'a_sexpr'
					statement:  '(>= x 0)'
					discharged: true
				},
			]
		},
	]
	mut ps_smt := new_proof_spec('smt_valid', sha, md, smt_obs, default_limits()) or { panic(err) }
	defer {
		ps_smt.destroy()
	}
	unsafe {
		smt_obs[0].assumptions.free()
		smt_obs.free()
	}
	out := export_obligations(&ps_smt, .smtlib2, spec.ExportLimits{
		max_output_bytes: 8192
	}) or { panic(err) }
	defer {
		unsafe { out.free() }
	}
	assert out.contains('(push 1)')
	assert out.contains('(assert (>= x 0))')
	assert out.contains('(assert (not (>= y 0)))')
	assert out.contains('(check-sat)')
	assert out.contains('(pop 1)')

	// Tiny max_output_bytes fails fast -> 91005
	if out_small := export_obligations(&ps_smt, .smtlib2, spec.ExportLimits{
		max_output_bytes: 16
	})
	{
		unsafe { out_small.free() }
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}
