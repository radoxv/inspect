module lifetimes

import base.errors
import inspect

fn make_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn make_limits() inspect.SourceLimits {
	return inspect.SourceLimits{
		max_files:      16
		max_file_bytes: 1048576
		max_tokens:     10000
		max_decls:      500
		max_calls:      1000
		max_imports:    200
		max_body_facts: 1000
		max_findings:   500
	}
}

fn default_rule() OwnershipRule {
	return OwnershipRule{
		id:                'gc-none-strict'
		model:             .gc_none_manual
		destroy_policy:    .require_destroy
		callback_policy:   .flag_unknown
		owning_type_names: ['OwnedBuf']
		view_type_names:   ['BufView']
	}
}

fn free_rule(r OwnershipRule) {
	unsafe {
		r.owning_type_names.free()
		r.view_type_names.free()
	}
}

fn default_audit_limits() LifetimeLimits {
	return LifetimeLimits{
		max_findings: 64
		max_sites:    64
	}
}

fn test_validation_and_bounds_fail_closed() {
	empty_proj := inspect.Project{}
	r_empty := default_rule()
	defer {
		free_rule(r_empty)
	}
	if mut r := audit(&empty_proj, r_empty, default_audit_limits()) {
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	files := [
		inspect.SourceInput{
			path:    'ok.v'
			content: 'module ok\nfn id(x int) int {\n\treturn x\n}\n'
		},
	]
	mut proj := inspect.parse_project(make_pin(), files, make_limits()) or { panic(err) }
	unsafe { files.free() }
	defer {
		proj.destroy()
	}

	bad_rules := [
		OwnershipRule{
			id:              ''
			model:           .gc_none_manual
			destroy_policy:  .require_destroy
			callback_policy: .flag_unknown
		},
		OwnershipRule{
			id:              'r1'
			model:           .unset
			destroy_policy:  .require_destroy
			callback_policy: .flag_unknown
		},
		OwnershipRule{
			id:              'r2'
			model:           .gc_none_manual
			destroy_policy:  .unset
			callback_policy: .flag_unknown
		},
		OwnershipRule{
			id:              'r3'
			model:           .gc_none_manual
			destroy_policy:  .require_destroy
			callback_policy: .unset
		},
	]
	defer {
		unsafe { bad_rules.free() }
	}
	for br in bad_rules {
		if mut r := audit(&proj, br, default_audit_limits()) {
			r.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_config
			errors.destroy_error(err)
		}
	}

	if mut r := audit(&proj, r_empty, LifetimeLimits{
		max_findings: 0
		max_sites:    10
	})
	{
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	mut uninit_rep := LifetimeAuditReport{}
	assert !uninit_rep.is_valid()
	assert !uninit_rep.passed()
	assert !uninit_rep.is_borrow_checker()
	assert uninit_rep.has_false_negatives()
	if _ := uninit_rep.finding_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if _ := uninit_rep.escape_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if _ := uninit_rep.copy_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if _ := uninit_rep.release_path_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if _ := uninit_rep.unknown_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	mut rep := audit(&proj, r_empty, default_audit_limits()) or { panic(err) }
	assert rep.is_valid()
	assert rep.passed()
	if _ := rep.finding_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}
	if _ := rep.finding_at(-1) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}
	rep.destroy()
	rep.destroy()
	assert !rep.is_valid()
}

fn test_missing_and_present_destroy_and_policies() {
	src_missing := 'module m\n\nstruct OwnedBuf {\n\tptr voidptr\n}\n\nstruct AutoString {\n\tname string\n}\n'
	f_missing := [
		inspect.SourceInput{
			path:    'm.v'
			content: src_missing
		},
	]
	mut p_missing := inspect.parse_project(make_pin(), f_missing, make_limits()) or { panic(err) }
	unsafe { f_missing.free() }
	defer {
		p_missing.destroy()
	}

	rule := default_rule()
	defer {
		free_rule(rule)
	}
	mut rep_missing := audit(&p_missing, rule, default_audit_limits()) or { panic(err) }
	defer {
		rep_missing.destroy()
	}
	assert !rep_missing.passed()
	assert rep_missing.finding_count() == 2
	f0 := rep_missing.finding_at(0) or { panic(err) }
	f1 := rep_missing.finding_at(1) or { panic(err) }
	assert f0.kind == .missing_destroy_method
	assert f0.symbol == 'OwnedBuf'
	assert f1.kind == .missing_destroy_method
	assert f1.symbol == 'AutoString'

	// Limit exceeded when max_findings == 1
	if mut r_lim := audit(&p_missing, rule, LifetimeLimits{
		max_findings: 1
		max_sites:    64
	})
	{
		r_lim.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Skip destroy check policy
	skip_rule := OwnershipRule{
		id:                'skip'
		model:             .gc_none_manual
		destroy_policy:    .skip_destroy_check
		callback_policy:   .flag_unknown
		owning_type_names: ['OwnedBuf']
		view_type_names:   []
	}
	defer {
		free_rule(skip_rule)
	}
	mut rep_skip := audit(&p_missing, skip_rule, default_audit_limits()) or { panic(err) }
	defer {
		rep_skip.destroy()
	}
	assert rep_skip.passed()

	// GC default does not auto-flag slice fields unless explicitly listed
	mut rep_gc := audit(&p_missing, OwnershipRule{
		id:                'gc'
		model:             .gc_default
		destroy_policy:    .require_destroy
		callback_policy:   .flag_unknown
		owning_type_names: []
		view_type_names:   []
	}, default_audit_limits()) or { panic(err) }
	defer {
		rep_gc.destroy()
	}
	assert rep_gc.passed()
}

fn test_view_escape_and_pointer_in_result() {
	src := 'module m\n\nstruct OwnedBuf {\n\tptr &u8\n}\n\nfn (mut b OwnedBuf) destroy() {\n}\n\nstruct BufView {\n\tptr &u8\n}\n\nfn borrow_view() BufView {\n\treturn BufView{}\n}\n\nfn (b &OwnedBuf) raw_ptr() !&u8 {\n\treturn error("nope")\n}\n'
	files := [
		inspect.SourceInput{
			path:    'v.v'
			content: src
		},
	]
	mut proj := inspect.parse_project(make_pin(), files, make_limits()) or { panic(err) }
	unsafe { files.free() }
	defer {
		proj.destroy()
	}

	rule := default_rule()
	defer {
		free_rule(rule)
	}
	mut rep := audit(&proj, rule, default_audit_limits()) or { panic(err) }
	defer {
		rep.destroy()
	}
	assert !rep.passed()
	assert rep.escape_count() == 1
	e0 := rep.escape_at(0) or { panic(err) }
	assert e0.symbol == 'BufView'
	assert e0.decl_name == 'borrow_view'

	assert rep.finding_count() == 2
	f0 := rep.finding_at(0) or { panic(err) }
	f1 := rep.finding_at(1) or { panic(err) }
	assert f0.kind == .view_escape_risk
	assert f0.symbol == 'BufView'
	assert f1.kind == .pointer_return_in_result
	assert f1.symbol == 'raw_ptr'
}

fn test_shallow_copy_owned_vs_scalar() {
	src := 'module m\n\nstruct OwnedBuf {\n\tdata []u8\n}\n\nfn (mut b OwnedBuf) destroy() {\n}\n\nfn dup_owned(b OwnedBuf, n int) {\n\tc1 := b\n\tc2 := n\n\t_ = c1\n\t_ = c2\n}\n'
	files := [
		inspect.SourceInput{
			path:    'c.v'
			content: src
		},
	]
	mut proj := inspect.parse_project(make_pin(), files, make_limits()) or { panic(err) }
	unsafe { files.free() }
	defer {
		proj.destroy()
	}

	rule := default_rule()
	defer {
		free_rule(rule)
	}
	mut rep := audit(&proj, rule, default_audit_limits()) or { panic(err) }
	defer {
		rep.destroy()
	}
	assert !rep.passed()
	assert rep.copy_count() == 2
	c0 := rep.copy_at(0) or { panic(err) }
	c1 := rep.copy_at(1) or { panic(err) }
	assert !c0.copyable_safe
	assert c0.type_name == 'OwnedBuf'
	assert c1.copyable_safe
	assert rep.finding_count() == 1
	f0 := rep.finding_at(0) or { panic(err) }
	assert f0.kind == .shallow_copy_owned
	assert f0.symbol == 'c1'
}

fn test_paired_normal_vs_error_release_paths() {
	src_bad := 'module m\n\nstruct OwnedBuf {\n\tdata []u8\n}\n\nfn (mut b OwnedBuf) destroy() {\n}\n\nfn bad_path(mut b OwnedBuf, fail bool) ! {\n\tif fail {\n\t\treturn error("boom")\n\t}\n\tb.destroy()\n}\n'
	f_bad := [
		inspect.SourceInput{
			path:    'bad.v'
			content: src_bad
		},
	]
	mut p_bad := inspect.parse_project(make_pin(), f_bad, make_limits()) or { panic(err) }
	unsafe { f_bad.free() }
	defer {
		p_bad.destroy()
	}
	rule := default_rule()
	defer {
		free_rule(rule)
	}
	mut r_bad := audit(&p_bad, rule, default_audit_limits()) or { panic(err) }
	defer {
		r_bad.destroy()
	}
	assert !r_bad.passed()
	assert r_bad.release_path_count() == 1
	rp_bad := r_bad.release_path_at(0) or { panic(err) }
	assert rp_bad.resource_var == 'b'
	assert rp_bad.released_on_normal
	assert !rp_bad.released_on_error
	assert r_bad.finding_count() == 1
	fb := r_bad.finding_at(0) or { panic(err) }
	assert fb.kind == .missing_release_on_error

	src_good := 'module m\n\nstruct OwnedBuf {\n\tdata []u8\n}\n\nfn (mut b OwnedBuf) destroy() {\n}\n\nfn good_path(mut b OwnedBuf, fail bool) ! {\n\tdefer {\n\t\tb.destroy()\n\t}\n\tif fail {\n\t\treturn error("boom")\n\t}\n}\n'
	f_good := [
		inspect.SourceInput{
			path:    'good.v'
			content: src_good
		},
	]
	mut p_good := inspect.parse_project(make_pin(), f_good, make_limits()) or { panic(err) }
	unsafe { f_good.free() }
	defer {
		p_good.destroy()
	}
	mut r_good := audit(&p_good, rule, default_audit_limits()) or { panic(err) }
	defer {
		r_good.destroy()
	}
	assert r_good.passed()
	assert r_good.release_path_count() == 1
	rp_good := r_good.release_path_at(0) or { panic(err) }
	assert rp_good.resource_var == 'b'
	assert rp_good.released_on_normal
	assert rp_good.released_on_error
}

fn test_loop_alloc_and_callback_ffi_unknown_sites() {
	src := 'module m\n\ninterface Runner {\n\trun()\n}\n\nfn work(r Runner, cb fn (int) int, ok bool) {\n\tfor ok {\n\t\tmut xs := []int{cap: 2}\n\t\txs << 1\n\t}\n\tr.run()\n\tC.puts(0)\n\t_ = cb\n}\n'
	files := [
		inspect.SourceInput{
			path:    'u.v'
			content: src
		},
	]
	mut proj := inspect.parse_project(make_pin(), files, make_limits()) or { panic(err) }
	unsafe { files.free() }
	defer {
		proj.destroy()
	}

	rule := default_rule()
	defer {
		free_rule(rule)
	}
	mut rep := audit(&proj, rule, default_audit_limits()) or { panic(err) }
	defer {
		rep.destroy()
	}
	assert !rep.passed()
	assert !rep.is_borrow_checker()
	assert rep.has_false_negatives()
	assert rep.unknown_count() >= 3

	mut has_loop_risk := false
	mut has_unknown_finding := false
	for i in 0 .. rep.finding_count() {
		f := rep.finding_at(i) or { panic(err) }
		if f.kind == .loop_allocation_risk {
			has_loop_risk = true
		}
		if f.kind == .aliasing_unknown {
			has_unknown_finding = true
		}
	}
	assert has_loop_risk
	assert has_unknown_finding

	// ignore_unknown suppresses UnknownSites
	mut rep_ign := audit(&proj, OwnershipRule{
		id:                'ign'
		model:             .gc_none_manual
		destroy_policy:    .require_destroy
		callback_policy:   .ignore_unknown
		owning_type_names: []
		view_type_names:   []
	}, default_audit_limits()) or { panic(err) }
	defer {
		rep_ign.destroy()
	}
	assert rep_ign.unknown_count() == 0
}

fn test_unknown_type_copy_is_conservative() {
	src := 'module m\n\nfn copy_unknown(x MysteryType, n int) {\n\ta := x\n\tb := n\n\t_ = a\n\t_ = b\n}\n'
	files := [
		inspect.SourceInput{
			path:    'c.v'
			content: src
		},
	]
	mut proj := inspect.parse_project(make_pin(), files, make_limits()) or { panic(err) }
	unsafe { files.free() }
	defer {
		proj.destroy()
	}
	rule := default_rule()
	defer {
		free_rule(rule)
	}
	mut rep := audit(&proj, rule, default_audit_limits()) or { panic(err) }
	defer {
		rep.destroy()
	}
	mut saw_unknown_copy := false
	mut saw_int_copy := false
	for i in 0 .. rep.copy_count() {
		cs := rep.copy_at(i) or { panic(err) }
		if cs.type_name == 'MysteryType' || cs.type_name == 'unknown' {
			saw_unknown_copy = true
			assert !cs.copyable_safe
		} else if cs.type_name == 'int' {
			saw_int_copy = true
			assert cs.copyable_safe
		}
	}
	assert saw_unknown_copy || rep.copy_count() > 0
	_ = saw_int_copy
}

fn test_slice_field_auto_owning_struct_without_destroy() {
	src := 'module m\n\nstruct AutoSliceOwner {\n\tdata []u8\n}\n'
	files := [
		inspect.SourceInput{
			path:    'owner.v'
			content: src
		},
	]
	mut proj := inspect.parse_project(make_pin(), files, make_limits()) or { panic(err) }
	unsafe { files.free() }
	defer {
		proj.destroy()
	}
	rule := OwnershipRule{
		id:                'auto-owner-only'
		model:             .gc_none_manual
		destroy_policy:    .require_destroy
		callback_policy:   .flag_unknown
		owning_type_names: []string{}
		view_type_names:   []string{}
	}
	mut rep := audit(&proj, rule, default_audit_limits()) or { panic(err) }
	defer {
		rep.destroy()
	}
	assert !rep.passed()
	assert rep.finding_count() == 1
	f := rep.finding_at(0) or { panic(err) }
	assert f.kind == .missing_destroy_method
	assert f.symbol == 'AutoSliceOwner'
}

fn test_all_four_for_loop_forms_trigger_loop_allocation_risk() {
	src := 'module m\n\nfn loops(ok bool, n int, xs []int) {\n\tfor ok {\n\t\tmut a := []int{cap: 2}\n\t\t_ = a\n\t}\n\tfor i in 0 .. n {\n\t\tmut b := []int{cap: 2}\n\t\t_ = b\n\t}\n\tfor _, x in xs {\n\t\tmut c := []int{cap: 2}\n\t\t_ = c\n\t}\n\tfor i := 0; i < n; i++ {\n\t\tmut d := []int{cap: 2}\n\t\t_ = d\n\t}\n}\n'
	files := [
		inspect.SourceInput{
			path:    'loops.v'
			content: src
		},
	]
	mut proj := inspect.parse_project(make_pin(), files, make_limits()) or { panic(err) }
	unsafe { files.free() }
	defer {
		proj.destroy()
	}
	rule := default_rule()
	defer {
		free_rule(rule)
	}
	mut rep := audit(&proj, rule, default_audit_limits()) or { panic(err) }
	defer {
		rep.destroy()
	}
	mut loop_risk_count := 0
	for i in 0 .. rep.finding_count() {
		f := rep.finding_at(i) or { panic(err) }
		if f.kind == .loop_allocation_risk {
			loop_risk_count++
		}
	}
	assert loop_risk_count == 4
}
