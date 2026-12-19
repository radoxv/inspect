module effects

import base.errors
import inspect

fn fx_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn fx_limits() inspect.SourceLimits {
	return inspect.SourceLimits{
		max_files:      32
		max_file_bytes: 1048576
		max_tokens:     10000
		max_decls:      500
		max_calls:      1000
		max_imports:    200
		max_body_facts: 1000
		max_findings:   500
	}
}

fn default_policy() EffectPolicy {
	return EffectPolicy{
		mode:               .inventory_only
		unknown_policy:     .record_only
		max_fixpoint_iters: 64
		max_diagnostics:    128
		forbid_effects:     effect_none
	}
}

fn test_invalid_unsafe_site_owner_fails_closed() ! {
	mapping := [0, -1]
	defer { unsafe { mapping.free() } }
	ids := [-1, 2]!
	for id in ids {
		if _ := unsafe_site_function_index(id, mapping) {
			assert false
		} else {
			assert errors.code_of(err) == 90306
			errors.destroy_error(err)
		}
	}
	assert unsafe_site_function_index(0, mapping)! == 0
	assert unsafe_site_function_index(1, mapping)! == -1
}

fn test_effect_set_basics_and_fail_closed() {
	zero_set := EffectSet{}
	assert !zero_set.is_valid()
	assert !zero_set.has(.alloc_fx)
	assert !zero_set.is_pure_observed()
	assert !zero_set.has_unknown()

	pure_set := new_effect_set(effect_none) or { panic(err) }
	assert pure_set.is_valid()
	assert pure_set.is_pure_observed()
	assert !pure_set.has_unknown()
	assert pure_set.bits() == effect_none

	a := new_effect_set(effect_alloc | effect_io) or { panic(err) }
	b := new_effect_set(effect_unsafe) or { panic(err) }
	assert a.has(.alloc_fx)
	assert a.has(.io_fx)
	assert !a.has(.unsafe_fx)
	assert !a.has(.unset)
	assert !a.is_pure_observed()

	u := a.union_with(b) or { panic(err) }
	assert u.has(.alloc_fx)
	assert u.has(.io_fx)
	assert u.has(.unsafe_fx)
	assert !u.has(.ffi_fx)

	if _ := new_effect_set(u32(1) << 10) {
		assert false, 'expected err_invalid_config for unknown mask bit'
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	if _ := zero_set.union_with(a) {
		assert false, 'expected err_uninitialized for zero EffectSet'
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}

fn test_policy_validation_and_uninitialized_inputs() {
	bad_policies := [
		EffectPolicy{
			mode:               .unset
			unknown_policy:     .record_only
			max_fixpoint_iters: 10
			max_diagnostics:    10
		},
		EffectPolicy{
			mode:               .inventory_only
			unknown_policy:     .unset
			max_fixpoint_iters: 10
			max_diagnostics:    10
		},
		EffectPolicy{
			mode:               .inventory_only
			unknown_policy:     .record_only
			max_fixpoint_iters: 0
			max_diagnostics:    10
		},
		EffectPolicy{
			mode:               .inventory_only
			unknown_policy:     .record_only
			max_fixpoint_iters: 10
			max_diagnostics:    0
		},
		EffectPolicy{
			mode:               .inventory_only
			unknown_policy:     .record_only
			max_fixpoint_iters: 10
			max_diagnostics:    10
			forbid_effects:     u32(1) << 9
		},
		EffectPolicy{
			mode:               .enforce_forbid_mask
			unknown_policy:     .record_only
			max_fixpoint_iters: 10
			max_diagnostics:    10
			forbid_effects:     effect_none
		},
	]
	defer {
		unsafe { bad_policies.free() }
	}
	for p in bad_policies {
		if _ := p.validate() {
			assert false, 'expected invalid policy error'
		} else {
			assert errors.code_of(err) == err_invalid_config
			errors.destroy_error(err)
		}
	}

	zero_proj := inspect.Project{}
	zero_cg := inspect.CallGraph{}
	if mut r := audit(&zero_proj, &zero_cg, default_policy()) {
		r.destroy()
		assert false, 'expected err_uninitialized'
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}

fn test_project_digest_mismatch_fails_closed() {
	files1 := [
		inspect.SourceInput{
			path:    'a.v'
			content: 'module a\nfn f() int {\n\treturn 1\n}\n'
		},
	]
	mut p1 := inspect.parse_project(fx_pin(), files1, fx_limits()) or { panic(err) }
	unsafe { files1.free() }
	defer {
		p1.destroy()
	}

	files2 := [
		inspect.SourceInput{
			path:    'b.v'
			content: 'module b\nfn g() int {\n\treturn 2\n}\n'
		},
	]
	mut p2 := inspect.parse_project(fx_pin(), files2, fx_limits()) or { panic(err) }
	unsafe { files2.free() }
	defer {
		p2.destroy()
	}

	mut cg2 := inspect.build_call_graph(&p2) or { panic(err) }
	defer {
		cg2.destroy()
	}

	if mut r := audit(&p1, &cg2, default_policy()) {
		r.destroy()
		assert false, 'expected err_project_mismatch'
	} else {
		assert errors.code_of(err) == err_project_mismatch
		errors.destroy_error(err)
	}
}

fn test_direct_and_transitive_effects_and_capabilities() {
	src := 'module demo\n\nimport os\n\nfn pure_add(a int, b int) int {\n\treturn a + b\n}\n\nfn leaf_unsafe() {\n\tunsafe {\n\t\t_ = 1\n\t}\n}\n\nfn leaf_alloc_and_mut(mut x []int) {\n\tx << 1\n}\n\nfn leaf_io() {\n\t_ = os.read_file("x") or { "" }\n}\n\nfn caller_chain() {\n\tleaf_unsafe()\n}\n'
	files := [
		inspect.SourceInput{
			path:    'demo.v'
			content: src
		},
	]
	mut proj := inspect.parse_project(fx_pin(), files, fx_limits()) or { panic(err) }
	unsafe { files.free() }
	defer {
		proj.destroy()
	}

	mut cg := inspect.build_call_graph(&proj) or { panic(err) }
	defer {
		cg.destroy()
	}

	mut rep := audit(&proj, &cg, default_policy()) or { panic(err) }
	defer {
		rep.destroy()
	}

	assert rep.is_valid()
	assert !rep.is_sound_effect_system()
	assert rep.passed()
	assert rep.function_count() == 5

	f_pure := rep.find_function('demo', '', 'pure_add') or { panic('missing pure_add') }
	assert f_pure.direct.is_pure_observed()
	assert f_pure.transitive.is_pure_observed()
	assert !f_pure.has_unknown_edge

	f_leaf_u := rep.find_function('demo', '', 'leaf_unsafe') or { panic('missing leaf_unsafe') }
	assert f_leaf_u.direct.has(.unsafe_fx)
	assert f_leaf_u.transitive.has(.unsafe_fx)

	f_mut := rep.find_function('demo', '', 'leaf_alloc_and_mut') or {
		panic('missing leaf_alloc_and_mut')
	}
	assert f_mut.direct.has(.mut_state_fx)
	assert f_mut.direct.has(.alloc_fx)

	f_io := rep.find_function('demo', '', 'leaf_io') or { panic('missing leaf_io') }
	assert f_io.direct.has(.io_fx)
	assert f_io.transitive.has(.io_fx)
	assert f_io.transitive.has_unknown()
	assert f_io.has_unknown_edge
	assert rep.capability_count() >= 1
	cap0 := rep.capability_at(0) or { panic(err) }
	assert cap0.decl_name == 'leaf_io'
	assert cap0.module_import == 'os'
	assert cap0.capability == 'io'

	f_caller := rep.find_function('demo', '', 'caller_chain') or { panic('missing caller_chain') }
	assert f_caller.direct.is_pure_observed()
	assert f_caller.transitive.has(.unsafe_fx)
	assert !f_caller.has_unknown_edge
}

fn test_unknown_edges_and_tristate_policies() {
	src := 'module m\n\ninterface Runner {\n\trun()\n}\n\nfn C.puts(s &char) int\n\nfn dyn_entry(r Runner) {\n\tr.run()\n}\n\nfn ffi_entry() {\n\tC.puts(0)\n}\n'
	files := [
		inspect.SourceInput{
			path:    'u.v'
			content: src
		},
	]
	mut proj := inspect.parse_project(fx_pin(), files, fx_limits()) or { panic(err) }
	unsafe { files.free() }
	defer {
		proj.destroy()
	}
	mut cg := inspect.build_call_graph(&proj) or { panic(err) }
	defer {
		cg.destroy()
	}

	// 1) inventory_only + record_only -> passes
	mut rep1 := audit(&proj, &cg, EffectPolicy{
		mode:               .inventory_only
		unknown_policy:     .record_only
		max_fixpoint_iters: 32
		max_diagnostics:    32
		forbid_effects:     effect_none
	}) or { panic(err) }
	defer {
		rep1.destroy()
	}
	assert rep1.passed()
	assert rep1.unknown_edge_count() == 2

	// 2) inventory_only + treat_as_violation -> fails due to effect_unknown
	mut rep2 := audit(&proj, &cg, EffectPolicy{
		mode:               .inventory_only
		unknown_policy:     .treat_as_violation
		max_fixpoint_iters: 32
		max_diagnostics:    32
		forbid_effects:     effect_none
	}) or { panic(err) }
	defer {
		rep2.destroy()
	}
	assert !rep2.passed()
	assert rep2.diagnostic_count() == 3

	// 3) enforce_forbid_mask(effect_ffi) + record_only -> only C.puts / C.puts decl fail
	mut rep3 := audit(&proj, &cg, EffectPolicy{
		mode:               .enforce_forbid_mask
		unknown_policy:     .record_only
		max_fixpoint_iters: 32
		max_diagnostics:    32
		forbid_effects:     effect_ffi
	}) or { panic(err) }
	defer {
		rep3.destroy()
	}
	assert !rep3.passed()
	assert rep3.diagnostic_count() == 2
}

fn test_limits_accessors_and_idempotent_destroy() {
	src := 'module lim\n\nfn a() {\n\tb()\n}\n\nfn b() {\n\tc()\n}\n\nfn c() {\n\tunsafe {\n\t\t_ = 1\n\t}\n}\n'
	files := [
		inspect.SourceInput{
			path:    'lim.v'
			content: src
		},
	]
	mut proj := inspect.parse_project(fx_pin(), files, fx_limits()) or { panic(err) }
	unsafe { files.free() }
	defer {
		proj.destroy()
	}
	mut cg := inspect.build_call_graph(&proj) or { panic(err) }
	defer {
		cg.destroy()
	}

	// Fixpoint limit exceeded on 2-hop chain with max_fixpoint_iters = 1
	if mut r := audit(&proj, &cg, EffectPolicy{
		mode:               .inventory_only
		unknown_policy:     .record_only
		max_fixpoint_iters: 1
		max_diagnostics:    16
		forbid_effects:     effect_none
	})
	{
		r.destroy()
		assert false, 'expected err_limit_exceeded for max_fixpoint_iters'
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Diagnostic limit exceeded
	if mut r := audit(&proj, &cg, EffectPolicy{
		mode:               .enforce_forbid_mask
		unknown_policy:     .record_only
		max_fixpoint_iters: 16
		max_diagnostics:    1
		forbid_effects:     effect_unsafe
	})
	{
		r.destroy()
		assert false, 'expected err_limit_exceeded for max_diagnostics'
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Valid report accessors + out_of_bounds + idempotent destroy
	mut rep := audit(&proj, &cg, default_policy()) or { panic(err) }
	if _ := rep.function_at(-1) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}
	if _ := rep.capability_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}
	if _ := rep.unknown_edge_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}
	if _ := rep.diagnostic_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}
	assert rep.find_function('lim', '', 'missing') == none

	rep.destroy()
	rep.destroy()
	assert !rep.is_valid()
	assert !rep.passed()
	assert !rep.is_sound_effect_system()
	assert rep.find_function('lim', '', 'a') == none

	if _ := rep.function_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}

fn test_reversed_file_order_produces_identical_effects() {
	fa := inspect.SourceInput{
		path:    'a.v'
		content: 'module m\n\nfn pure_fn(x int) int {\n\treturn x + 1\n}\n'
	}
	fb := inspect.SourceInput{
		path:    'b.v'
		content: 'module m\n\nfn eff_caller() {\n\tunsafe {\n\t\t_ = 1\n\t}\n}\n'
	}
	ab := [fa, fb]
	ba := [fb, fa]

	mut p_ab := inspect.parse_project(fx_pin(), ab, fx_limits()) or { panic(err) }
	unsafe { ab.free() }
	defer {
		p_ab.destroy()
	}
	mut p_ba := inspect.parse_project(fx_pin(), ba, fx_limits()) or { panic(err) }
	unsafe { ba.free() }
	defer {
		p_ba.destroy()
	}

	mut cg_ab := inspect.build_call_graph(&p_ab) or { panic(err) }
	defer {
		cg_ab.destroy()
	}
	mut cg_ba := inspect.build_call_graph(&p_ba) or { panic(err) }
	defer {
		cg_ba.destroy()
	}

	mut rep_ab := audit(&p_ab, &cg_ab, default_policy()) or { panic(err) }
	defer {
		rep_ab.destroy()
	}
	mut rep_ba := audit(&p_ba, &cg_ba, default_policy()) or { panic(err) }
	defer {
		rep_ba.destroy()
	}

	assert rep_ab.function_count() == rep_ba.function_count()
	pure_ab := rep_ab.find_function('m', '', 'pure_fn') or { panic('missing pure_fn') }
	pure_ba := rep_ba.find_function('m', '', 'pure_fn') or { panic('missing pure_fn') }
	assert pure_ab.decl_id == pure_ba.decl_id
	assert pure_ab.transitive.bits() == pure_ba.transitive.bits()

	eff_ab := rep_ab.find_function('m', '', 'eff_caller') or { panic('missing eff_caller') }
	eff_ba := rep_ba.find_function('m', '', 'eff_caller') or { panic('missing eff_caller') }
	assert eff_ab.decl_id == eff_ba.decl_id
	assert eff_ab.transitive.bits() == eff_ba.transitive.bits()
	assert eff_ab.transitive.has(.unsafe_fx)
}

fn test_untyped_local_method_call_is_conservative_unknown() {
	src := 'module m\n\nstruct PureSink {\n\tv int\n}\n\nfn (s PureSink) write() {}\n\nfn caller() {\n\tf := get_handle()\n\tf.write()\n}\n'
	files := [
		inspect.SourceInput{
			path:    'c.v'
			content: src
		},
	]
	mut proj := inspect.parse_project(fx_pin(), files, fx_limits()) or { panic(err) }
	unsafe { files.free() }
	defer {
		proj.destroy()
	}
	mut cg := inspect.build_call_graph(&proj) or { panic(err) }
	defer {
		cg.destroy()
	}
	mut rep := audit(&proj, &cg, default_policy()) or { panic(err) }
	defer {
		rep.destroy()
	}

	f_caller := rep.find_function('m', '', 'caller') or { panic('missing caller') }
	assert f_caller.has_unknown_edge
	assert f_caller.transitive.has_unknown()
	assert rep.unknown_edge_count() >= 2 // get_handle() + f.write()
	mut found_write_unknown := false
	for i in 0 .. rep.unknown_edge_count() {
		ue := rep.unknown_edge_at(i) or { panic(err) }
		if ue.callee_name == 'f.write' {
			found_write_unknown = true
			break
		}
	}
	assert found_write_unknown
}
