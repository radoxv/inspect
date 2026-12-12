module api

import base.errors
import inspect

fn sample_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn sample_source_limits() inspect.SourceLimits {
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

fn sample_api_limits() ApiLimits {
	return ApiLimits{
		max_symbols: 128
		max_changes: 128
	}
}

fn test_zero_value_and_invalid_inputs_fail_closed() {
	mut zero_proj := inspect.Project{}
	if mut s := extract_surface(&zero_proj, sample_api_limits()) {
		s.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	mut zero_s := ApiSurface{}
	assert !zero_s.is_valid()
	assert zero_s.symbol_count() == 0
	if _ := zero_s.symbol_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	assert zero_s.find_symbol('m', '', 'f') == none

	if mut d := diff_surfaces(&zero_s, &zero_s, DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 16
	})
	{
		d.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	mut zero_diff := ApiDiff{}
	assert !zero_diff.is_valid()
	assert !zero_diff.is_source_compatible()
	assert !zero_diff.abi_checked()
	assert zero_diff.is_abi_compatible() == none
	if _ := zero_diff.change_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	mut zero_rep := ApiCheckReport{}
	assert !zero_rep.is_valid()
	assert !zero_rep.passed()
	if _ := zero_rep.finding_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	if _ := (ApiLimits{
		max_symbols: 0
		max_changes: 10
	}).validate()
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	if _ := (DiffPolicy{
		strictness:  .unset
		max_changes: 10
	}).validate()
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
}

fn test_extract_surface_public_only_and_cost_parsing() ! {
	src := 'module demo\n\n// Cost: O(1), alloc=zero, concurrency=pure_reentrant, error_atomic=true\npub fn add(a int, b int) int {\n\treturn a + b\n}\n\nfn helper() int {\n\treturn 1\n}\n\npub struct Box {\npub:\n\tval int\n}\n\npub fn (mut b Box) reset() {\n\tb.val = 0\n}\n'
	mut inputs := [
		inspect.SourceInput{
			path:    'demo.v'
			content: src
		},
	]
	defer {
		unsafe { inputs.free() }
	}
	mut proj := inspect.parse_project(sample_pin(), inputs, sample_source_limits())!
	defer {
		proj.destroy()
	}

	mut surf := extract_surface(&proj, sample_api_limits())!
	defer {
		surf.destroy()
	}

	assert surf.is_valid()
	assert surf.symbol_count() == 3
	assert surf.find_symbol('demo', '', 'helper') == none

	add_sym := surf.find_symbol('demo', '', 'add') or {
		assert false
		return
	}
	assert add_sym.cost.time_complexity == 'O(1)'
	assert add_sym.cost.alloc == .zero_alloc
	assert add_sym.cost.concurrency == .pure_reentrant
	assert add_sym.cost.error_atomic == true

	reset_sym := surf.find_symbol('demo', 'Box', 'reset') or {
		assert false
		return
	}
	assert reset_sym.receiver_mut == true
	assert reset_sym.cost.alloc == .undocumented
	assert reset_sym.cost.concurrency == .undocumented

	if _ := surf.symbol_at(99) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}

	if mut limited := extract_surface(&proj, ApiLimits{
		max_symbols: 1
		max_changes: 10
	})
	{
		limited.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	surf.destroy()
	surf.destroy()
	assert !surf.is_valid()
}

fn test_diff_source_and_abi_deltas() ! {
	old_src := 'module demo\n\npub fn add(a int, b int) int {\n\treturn a + b\n}\n\npub struct Packet {\npub:\n\ta u8\n\tb u64\n}\n\npub enum Mode {\n\tunset\n\tfast\n\tsafe\n}\n'
	new_src := 'module demo\n\npub fn add(a int, b i64) int {\n\treturn a\n}\n\npub struct Packet {\npub:\n\tb u64\n\ta u8\n}\n\npub enum Mode {\n\tunset\n\tsafe\n\tfast\n}\n\npub fn extra() {}\n'

	mut old_inputs := [
		inspect.SourceInput{
			path:    'demo.v'
			content: old_src
		},
	]
	defer {
		unsafe { old_inputs.free() }
	}
	mut p_old := inspect.parse_project(sample_pin(), old_inputs, sample_source_limits())!
	defer {
		p_old.destroy()
	}
	mut new_inputs := [
		inspect.SourceInput{
			path:    'demo.v'
			content: new_src
		},
	]
	defer {
		unsafe { new_inputs.free() }
	}
	mut p_new := inspect.parse_project(sample_pin(), new_inputs, sample_source_limits())!
	defer {
		p_new.destroy()
	}

	mut s_old := extract_surface(&p_old, sample_api_limits())!
	defer {
		s_old.destroy()
	}
	mut s_new := extract_surface(&p_new, sample_api_limits())!
	defer {
		s_new.destroy()
	}

	mut d_full := diff_surfaces(&s_old, &s_new, DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 32
	})!
	defer {
		d_full.destroy()
	}
	assert d_full.is_valid()
	assert d_full.overall_compat() == .source_breaking
	assert !d_full.is_source_compatible()
	assert d_full.abi_checked()
	abi_full := d_full.is_abi_compatible() or {
		assert false
		return
	}
	assert !abi_full
	assert d_full.change_count() == 4

	mut seen_param := false
	mut seen_struct_abi := false
	mut seen_enum_abi := false
	mut seen_added := false
	for i in 0 .. d_full.change_count() {
		ch := d_full.change_at(i)!
		match ch.kind {
			.param_type_changed { seen_param = true }
			.field_reordered_abi { seen_struct_abi = true }
			.enum_variant_reordered_abi { seen_enum_abi = true }
			.symbol_added { seen_added = true }
			else {}
		}
	}
	assert seen_param && seen_struct_abi && seen_enum_abi && seen_added

	mut d_src := diff_surfaces(&s_old, &s_new, DiffPolicy{
		strictness:  .source_only
		max_changes: 32
	})!
	defer {
		d_src.destroy()
	}
	assert !d_src.abi_checked()
	assert d_src.is_abi_compatible() == none
	assert d_src.change_count() == 3

	d_full.destroy()
	d_full.destroy()
	assert !d_full.is_valid()
}

fn test_check_api_all_six_rules_and_limits() ! {
	src_a := 'module log\n\npub enum State {\n\tready\n}\n\npub struct Buf {\npub:\n\tdata string\n}\n\npub struct DupType {\npub:\n\tx int\n}\n\npub fn work() int {\n\treturn 1\n}\n'
	src_b := 'module other\n\n// DupType is duplicated.\npub struct DupType {\npub:\n\ty int\n}\n'

	mut inputs := [
		inspect.SourceInput{
			path:    'a.v'
			content: src_a
		},
		inspect.SourceInput{
			path:    'b.v'
			content: src_b
		},
	]
	defer {
		unsafe { inputs.free() }
	}
	mut proj := inspect.parse_project(sample_pin(), inputs, sample_source_limits())!
	defer {
		proj.destroy()
	}

	mut surf := extract_surface(&proj, sample_api_limits())!
	defer {
		surf.destroy()
	}

	mut rules := [
		ApiRule{
			id:       'r1'
			version:  '1.0'
			kind:     .require_unset_enum_variant
			severity: .error_sev
			enabled:  true
		},
		ApiRule{
			id:       'r2'
			version:  '1.0'
			kind:     .require_pub_docs
			severity: .error_sev
			enabled:  true
		},
		ApiRule{
			id:       'r3'
			version:  '1.0'
			kind:     .forbid_duplicate_type_name
			severity: .error_sev
			enabled:  true
		},
		ApiRule{
			id:       'r4'
			version:  '1.0'
			kind:     .require_explicit_cost_contract
			severity: .warning
			enabled:  true
		},
		ApiRule{
			id:       'r5'
			version:  '1.0'
			kind:     .forbid_vlib_shadow_name
			severity: .error_sev
			enabled:  true
		},
		ApiRule{
			id:       'r6'
			version:  '1.0'
			kind:     .require_destroy_on_owning_struct
			severity: .error_sev
			enabled:  true
		},
	]
	defer {
		unsafe { rules.free() }
	}

	mut rep := check_api(&surf, rules, 64)!
	defer {
		rep.destroy()
	}
	assert rep.is_valid()
	assert !rep.passed()
	assert rep.finding_count() >= 6

	mut saw_r1 := false
	mut saw_r2 := false
	mut saw_r3 := false
	mut saw_r4 := false
	mut saw_r5 := false
	mut saw_r6 := false
	for i in 0 .. rep.finding_count() {
		f := rep.finding_at(i)!
		match f.rule_id {
			'r1' { saw_r1 = true }
			'r2' { saw_r2 = true }
			'r3' { saw_r3 = true }
			'r4' { saw_r4 = true }
			'r5' { saw_r5 = true }
			'r6' { saw_r6 = true }
			else {}
		}
	}
	assert saw_r1 && saw_r2 && saw_r3 && saw_r4 && saw_r5 && saw_r6

	if mut capped := check_api(&surf, rules, 1) {
		capped.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	rep.destroy()
	rep.destroy()
	assert !rep.is_valid()
}

fn test_enum_insertion_vs_append_and_struct_field_visibility_diff() ! {
	// 1. Enum variant inserted before existing variants -> abi_breaking
	old_enum := 'module demo\n\npub enum Mode {\n\tunset\n\ta\n\tb\n}\n'
	ins_enum := 'module demo\n\npub enum Mode {\n\tunset\n\tx\n\ta\n\tb\n}\n'
	app_enum := 'module demo\n\npub enum Mode {\n\tunset\n\ta\n\tb\n\tc\n}\n'

	in_old_e := [inspect.SourceInput{
		path:    'e.v'
		content: old_enum
	}]
	defer {
		unsafe { in_old_e.free() }
	}
	in_ins_e := [inspect.SourceInput{
		path:    'e.v'
		content: ins_enum
	}]
	defer {
		unsafe { in_ins_e.free() }
	}
	in_app_e := [inspect.SourceInput{
		path:    'e.v'
		content: app_enum
	}]
	defer {
		unsafe { in_app_e.free() }
	}
	mut pe_old := inspect.parse_project(sample_pin(), in_old_e, sample_source_limits())!
	defer {
		pe_old.destroy()
	}
	mut pe_ins := inspect.parse_project(sample_pin(), in_ins_e, sample_source_limits())!
	defer {
		pe_ins.destroy()
	}
	mut pe_app := inspect.parse_project(sample_pin(), in_app_e, sample_source_limits())!
	defer {
		pe_app.destroy()
	}
	mut se_old := extract_surface(&pe_old, sample_api_limits())!
	defer {
		se_old.destroy()
	}
	mut se_ins := extract_surface(&pe_ins, sample_api_limits())!
	defer {
		se_ins.destroy()
	}
	mut se_app := extract_surface(&pe_app, sample_api_limits())!
	defer {
		se_app.destroy()
	}

	mut d_ins := diff_surfaces(&se_old, &se_ins, DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 16
	})!
	defer {
		d_ins.destroy()
	}
	assert d_ins.overall_compat() == .abi_breaking
	assert d_ins.is_source_compatible()
	abi_ins := d_ins.is_abi_compatible() or {
		assert false
		return
	}
	assert !abi_ins

	mut d_app := diff_surfaces(&se_old, &se_app, DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 16
	})!
	defer {
		d_app.destroy()
	}
	assert d_app.overall_compat() == .compatible_addition
	assert d_app.is_source_compatible()
	abi_app := d_app.is_abi_compatible() or {
		assert false
		return
	}
	assert abi_app

	// 2. Struct public field narrowed to private -> visibility_narrowed, source_breaking
	// 3. Struct private field removed -> source_compatible == true, abi_compatible == false under source_and_abi
	old_st := 'module demo\n\npub struct Config {\npub:\n\tport int\n\tsecret int\n}\n'
	narrow_st := 'module demo\n\npub struct Config {\n\tport int\npub:\n\tsecret int\n}\n'
	priv_old_st := 'module demo\n\npub struct Box {\n\tinternal int\npub:\n\tval int\n}\n'
	priv_rem_st := 'module demo\n\npub struct Box {\npub:\n\tval int\n}\n'

	in_old_st := [inspect.SourceInput{
		path:    's.v'
		content: old_st
	}]
	defer {
		unsafe { in_old_st.free() }
	}
	in_nar_st := [inspect.SourceInput{
		path:    's.v'
		content: narrow_st
	}]
	defer {
		unsafe { in_nar_st.free() }
	}
	in_pold := [inspect.SourceInput{
		path:    'b.v'
		content: priv_old_st
	}]
	defer {
		unsafe { in_pold.free() }
	}
	in_prem := [inspect.SourceInput{
		path:    'b.v'
		content: priv_rem_st
	}]
	defer {
		unsafe { in_prem.free() }
	}

	mut ps_old := inspect.parse_project(sample_pin(), in_old_st, sample_source_limits())!
	defer {
		ps_old.destroy()
	}
	mut ps_nar := inspect.parse_project(sample_pin(), in_nar_st, sample_source_limits())!
	defer {
		ps_nar.destroy()
	}
	mut pp_old := inspect.parse_project(sample_pin(), in_pold, sample_source_limits())!
	defer {
		pp_old.destroy()
	}
	mut pp_rem := inspect.parse_project(sample_pin(), in_prem, sample_source_limits())!
	defer {
		pp_rem.destroy()
	}

	mut ss_old := extract_surface(&ps_old, sample_api_limits())!
	defer {
		ss_old.destroy()
	}
	mut ss_nar := extract_surface(&ps_nar, sample_api_limits())!
	defer {
		ss_nar.destroy()
	}
	mut sp_old := extract_surface(&pp_old, sample_api_limits())!
	defer {
		sp_old.destroy()
	}
	mut sp_rem := extract_surface(&pp_rem, sample_api_limits())!
	defer {
		sp_rem.destroy()
	}

	mut d_nar := diff_surfaces(&ss_old, &ss_nar, DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 16
	})!
	defer {
		d_nar.destroy()
	}
	assert d_nar.overall_compat() == .source_breaking
	assert !d_nar.is_source_compatible()
	assert d_nar.change_count() >= 1
	assert d_nar.change_at(0)!.kind == .visibility_narrowed

	mut d_prem := diff_surfaces(&sp_old, &sp_rem, DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 16
	})!
	defer {
		d_prem.destroy()
	}
	assert d_prem.overall_compat() == .abi_breaking
	assert d_prem.is_source_compatible()
	abi_prem := d_prem.is_abi_compatible() or {
		assert false
		return
	}
	assert !abi_prem
}
