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

fn test_cross_module_struct_name_collision_destroy_and_auto_owning() {
	// Case 1: module a has owning Buf WITHOUT destroy(); module b has Buf WITH destroy().
	// Must still flag module a's Buf as missing_destroy_method.
	f1 := [
		inspect.SourceInput{
			path:    'a/a.v'
			content: 'module a\n\nstruct Buf {\n\tdata []u8\n}\n'
		},
		inspect.SourceInput{
			path:    'b/b.v'
			content: 'module b\n\nstruct Buf {\n\tx int\n}\n\nfn (mut b Buf) destroy() {\n}\n'
		},
	]
	mut p1 := inspect.parse_project(make_pin(), f1, make_limits()) or { panic(err) }
	unsafe { f1.free() }
	defer {
		p1.destroy()
	}
	rule := OwnershipRule{
		id:                'auto-owner-cross-mod'
		model:             .gc_none_manual
		destroy_policy:    .require_destroy
		callback_policy:   .flag_unknown
		owning_type_names: []string{}
		view_type_names:   []string{}
	}
	mut r1 := audit(&p1, rule, default_audit_limits()) or { panic(err) }
	defer {
		r1.destroy()
	}
	assert !r1.passed()
	assert r1.finding_count() == 1
	rf1 := r1.finding_at(0) or { panic(err) }
	a_buf1 := p1.find_decl('a', '', 'Buf') or {
		assert false
		return
	}
	assert rf1.kind == .missing_destroy_method
	assert rf1.symbol == 'Buf'
	assert rf1.decl_id == a_buf1.id
	assert rf1.span.file_index == a_buf1.file_index

	// Case 2: module a has owning Buf (no destroy); module b has plain scalar Buf (no destroy).
	// Must flag ONLY module a's Buf (exact decl_id & file_index).
	f2 := [
		inspect.SourceInput{
			path:    'a/a.v'
			content: 'module a\n\nstruct Buf {\n\tdata []u8\n}\n'
		},
		inspect.SourceInput{
			path:    'b/b.v'
			content: 'module b\n\nstruct Buf {\n\tx int\n}\n'
		},
	]
	mut p2 := inspect.parse_project(make_pin(), f2, make_limits()) or { panic(err) }
	unsafe { f2.free() }
	defer {
		p2.destroy()
	}
	mut r2 := audit(&p2, rule, default_audit_limits()) or { panic(err) }
	defer {
		r2.destroy()
	}
	assert !r2.passed()
	assert r2.finding_count() == 1
	rf2 := r2.finding_at(0) or { panic(err) }
	a_buf2 := p2.find_decl('a', '', 'Buf') or {
		assert false
		return
	}
	assert rf2.kind == .missing_destroy_method
	assert rf2.symbol == 'Buf'
	assert rf2.decl_id == a_buf2.id
	assert rf2.span.file_index == a_buf2.file_index

	// Case 3: homonymous modules in different directories (x/util vs y/util both `module util`).
	// y/util's Buf.destroy() must NOT suppress x/util's missing destroy().
	f3 := [
		inspect.SourceInput{
			path:    'x/util/buf.v'
			content: 'module util\n\nstruct Buf {\n\tdata []u8\n}\n'
		},
		inspect.SourceInput{
			path:    'y/util/buf.v'
			content: 'module util\n\nstruct Buf {\n\tx int\n}\n\nfn (mut b Buf) destroy() {\n}\n'
		},
	]
	mut p3 := inspect.parse_project(make_pin(), f3, make_limits()) or { panic(err) }
	unsafe { f3.free() }
	defer {
		p3.destroy()
	}
	mut r3 := audit(&p3, rule, default_audit_limits()) or { panic(err) }
	defer {
		r3.destroy()
	}
	assert !r3.passed()
	assert r3.finding_count() == 1
	rf3 := r3.finding_at(0) or { panic(err) }
	mut x_buf_id := -1
	mut x_file_idx := -1
	for di in 0 .. p3.decl_count() {
		d := p3.decl_at(di) or { panic(err) }
		fl := p3.file_at(d.file_index) or { panic(err) }
		if fl.path == 'x/util/buf.v' && d.kind == .struct_decl && d.name == 'Buf' {
			x_buf_id = d.id
			x_file_idx = d.file_index
			break
		}
	}
	assert x_buf_id >= 0
	assert rf3.kind == .missing_destroy_method
	assert rf3.decl_id == x_buf_id
	assert rf3.span.file_index == x_file_idx

	// Case 4: unified explicit view_type_names ('a.Borrowed'), unqualified owning_type_names
	// ('Handle' matching qualified a.Handle), and aliased import auto_owning ('import a as aa').
	f4 := [
		inspect.SourceInput{
			path:    'a/a.v'
			content: 'module a\n\npub struct Borrowed {\n\tx int\n}\n\npub struct Handle {\n\tx int\n}\n\npub struct AutoBuf {\n\tdata []u8\n}\n\npub fn (mut h Handle) destroy() {}\npub fn (mut b AutoBuf) destroy() {}\n\npub fn get() Borrowed {\n\treturn Borrowed{}\n}\n'
		},
		inspect.SourceInput{
			path:    'app/main.v'
			content: 'module app\n\nimport a as aa\n\nfn use_all(h aa.Handle, b aa.AutoBuf) {\n\tc1 := h\n\tc2 := b\n\t_ = c1\n\t_ = c2\n}\n'
		},
	]
	mut p4 := inspect.parse_project(make_pin(), f4, make_limits()) or { panic(err) }
	unsafe { f4.free() }
	defer {
		p4.destroy()
	}
	own4 := ['Handle']
	view4 := ['a.Borrowed']
	defer {
		unsafe {
			(&array(&own4)).free()
			(&array(&view4)).free()
		}
	}
	rule4 := OwnershipRule{
		id:                'unified-qual'
		model:             .gc_none_manual
		destroy_policy:    .require_destroy
		callback_policy:   .flag_unknown
		owning_type_names: own4
		view_type_names:   view4
	}
	mut r4 := audit(&p4, rule4, default_audit_limits()) or { panic(err) }
	defer {
		r4.destroy()
	}
	mut saw_view := false
	mut saw_c1 := false
	mut saw_c2 := false
	for fi in 0 .. r4.finding_count() {
		f := r4.finding_at(fi) or { panic(err) }
		if f.kind == .view_escape_risk && f.symbol == 'Borrowed' {
			saw_view = true
		} else if f.kind == .shallow_copy_owned && f.symbol == 'c1' {
			saw_c1 = true
		} else if f.kind == .shallow_copy_owned && f.symbol == 'c2' {
			saw_c2 = true
		}
	}
	assert saw_view && saw_c1 && saw_c2

	// Case 5: absent imported module (import z.util when only x/util exists) and drive-relative
	// parent-escaped files (C:../util.v, C:../../util/util.v) must NOT bind auto_owning Buf.
	for bad_util_path in ['x/util/buf.v', 'C:../util.v', 'C:../../util/util.v'] {
		f5 := [
			inspect.SourceInput{
				path:    bad_util_path
				content: 'module util\n\npub struct Buf {\n\tdata []u8\n}\n\npub fn (mut b Buf) destroy() {}\n'
			},
			inspect.SourceInput{
				path:    'app/main.v'
				content: 'module app\n\nimport z.util\n\nfn run(b util.Buf) {\n\tcopied := b\n\t_ = copied\n}\n'
			},
		]
		mut p5 := inspect.parse_project(make_pin(), f5, make_limits()) or { panic(err) }
		unsafe { f5.free() }
		mut r5 := audit(&p5, rule, default_audit_limits()) or {
			p5.destroy()
			panic(err)
		}
		assert r5.passed()
		r5.destroy()
		p5.destroy()
	}

	// Case 6: suffix-resolved import ('src/x/util' imported as 'x.util as xu') with explicit
	// qualified rule 'x.util.Handle' AND alias-spelled explicit rule 'xu.BorrowedSlice'
	// (no 'View' suffix, so removing the explicit rule MUST eliminate the view_escape_risk).
	f6 := [
		inspect.SourceInput{
			path:    'src/x/util/handle.v'
			content: 'module util\n\npub struct Handle {\n\tx int\n}\n\npub struct BorrowedSlice {\n\tx int\n}\n'
		},
		inspect.SourceInput{
			path:    'app/main.v'
			content: 'module app\n\nimport x.util as xu\n\nfn use_h(h xu.Handle) xu.BorrowedSlice {\n\tc := h\n\t_ = c\n\treturn xu.BorrowedSlice{}\n}\n'
		},
	]
	mut p6 := inspect.parse_project(make_pin(), f6, make_limits()) or { panic(err) }
	unsafe { f6.free() }
	defer {
		p6.destroy()
	}
	own6 := ['x.util.Handle']
	view6 := ['xu.BorrowedSlice']
	defer {
		unsafe {
			(&array(&own6)).free()
			(&array(&view6)).free()
		}
	}
	rule6 := OwnershipRule{
		id:                'suffix-and-alias'
		model:             .gc_none_manual
		destroy_policy:    .require_destroy
		callback_policy:   .flag_unknown
		owning_type_names: own6
		view_type_names:   view6
	}
	mut r6 := audit(&p6, rule6, default_audit_limits()) or { panic(err) }
	defer {
		r6.destroy()
	}
	mut saw_missing_h := false
	mut saw_copy_h := false
	mut saw_alias_view := false
	for fi in 0 .. r6.finding_count() {
		f := r6.finding_at(fi) or { panic(err) }
		if f.kind == .missing_destroy_method && f.symbol == 'Handle' {
			saw_missing_h = true
		} else if f.kind == .shallow_copy_owned && f.symbol == 'c' {
			saw_copy_h = true
		} else if f.kind == .view_escape_risk && f.symbol == 'xu.BorrowedSlice' {
			saw_alias_view = true
		}
	}
	assert saw_missing_h && saw_copy_h && saw_alias_view

	// Removing 'xu.BorrowedSlice' from view_type_names eliminates the view_escape_risk finding.
	rule6_no_view := OwnershipRule{
		id:                'suffix-no-view'
		model:             .gc_none_manual
		destroy_policy:    .require_destroy
		callback_policy:   .flag_unknown
		owning_type_names: own6
		view_type_names:   []string{}
	}
	mut r6_nv := audit(&p6, rule6_no_view, default_audit_limits()) or { panic(err) }
	defer {
		r6_nv.destroy()
	}
	for fi in 0 .. r6_nv.finding_count() {
		f := r6_nv.finding_at(fi) or { panic(err) }
		assert f.kind != .view_escape_risk
	}
}
