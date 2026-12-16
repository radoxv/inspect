module effects

import base.errors
import inspect

fn scc_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn scc_limits(n int) inspect.SourceLimits {
	return inspect.SourceLimits{
		max_files:      32
		max_file_bytes: 4 * 1024 * 1024
		max_tokens:     n * 64 + 4096
		max_decls:      n * 2 + 256
		max_calls:      n * 8 + 512
		max_imports:    200
		max_body_facts: n * 4 + 512
		max_findings:   n * 2 + 256
	}
}

fn build_chain_source(n int) string {
	mut buf := []u8{cap: n * 44 + 32}
	unsafe { buf.flags.set(.noslices) }
	header := 'module chain\n\n'
	for i in 0 .. header.len {
		buf << header[i]
	}
	for i in 0 .. n - 1 {
		append_fn_chain_line(mut buf, i, i + 1)
	}
	append_unsafe_leaf_line(mut buf, n - 1)
	res := buf.bytestr()
	unsafe { buf.free() }
	return res
}

fn append_ascii(mut buf []u8, s string) {
	for i in 0 .. s.len {
		buf << s[i]
	}
}

fn append_int_ascii(mut buf []u8, v int) {
	if v == 0 {
		buf << `0`
		return
	}
	mut digits := []u8{cap: 16}
	unsafe { digits.flags.set(.noslices) }
	defer {
		unsafe { digits.free() }
	}
	mut x := v
	for x > 0 {
		digits << u8(`0` + (x % 10))
		x /= 10
	}
	for i := digits.len - 1; i >= 0; i-- {
		buf << digits[i]
	}
}

fn append_fn_chain_line(mut buf []u8, idx int, next_idx int) {
	append_ascii(mut buf, 'fn f_')
	append_int_ascii(mut buf, idx)
	append_ascii(mut buf, '() {\n\tf_')
	append_int_ascii(mut buf, next_idx)
	append_ascii(mut buf, '()\n}\n')
}

fn append_unsafe_leaf_line(mut buf []u8, idx int) {
	append_ascii(mut buf, 'fn f_')
	append_int_ascii(mut buf, idx)
	append_ascii(mut buf, '() {\n\tunsafe {\n\t\t_ = 1\n\t}\n}\n')
}

fn assert_reports_parity(a &EffectAuditReport, b &EffectAuditReport) ! {
	assert a.is_valid() && b.is_valid()
	assert !a.is_sound_effect_system() && !b.is_sound_effect_system()
	assert a.passed() == b.passed()
	assert a.function_count() == b.function_count()
	assert a.capability_count() == b.capability_count()
	assert a.unknown_edge_count() == b.unknown_edge_count()
	assert a.diagnostic_count() == b.diagnostic_count()
	for i in 0 .. a.function_count() {
		fa := a.function_at(i)!
		fb := b.function_at(i)!
		assert fa.decl_id == fb.decl_id
		assert fa.module_name == fb.module_name
		assert fa.receiver_type == fb.receiver_type
		assert fa.decl_name == fb.decl_name
		assert fa.direct.bits() == fb.direct.bits()
		assert fa.transitive.bits() == fb.transitive.bits()
		assert fa.has_unknown_edge == fb.has_unknown_edge
	}
	for i in 0 .. a.capability_count() {
		ca := a.capability_at(i)!
		cb := b.capability_at(i)!
		assert ca.decl_id == cb.decl_id
		assert ca.decl_name == cb.decl_name
		assert ca.capability == cb.capability
		assert ca.module_import == cb.module_import
		assert ca.span == cb.span
	}
	for i in 0 .. a.unknown_edge_count() {
		ua := a.unknown_edge_at(i)!
		ub := b.unknown_edge_at(i)!
		assert ua.caller_decl_id == ub.caller_decl_id
		assert ua.caller_name == ub.caller_name
		assert ua.callee_name == ub.callee_name
		assert ua.call_kind == ub.call_kind
		assert ua.reason == ub.reason
		assert ua.span == ub.span
	}
	for i in 0 .. a.diagnostic_count() {
		da := a.diagnostic_at(i)!
		db := b.diagnostic_at(i)!
		assert da.decl_id == db.decl_id
		assert da.decl_name == db.decl_name
		assert da.offending.bits() == db.offending.bits()
		assert da.message == db.message
		assert da.span == db.span
	}
}

fn test_scc_worklist_fail_closed_and_zero_accessors() {
	mut zero_rep := EffectAuditReport{}
	assert !zero_rep.is_valid()
	assert zero_rep.propagation_mode() == .unset
	assert zero_rep.scc_count() == 0
	assert zero_rep.worklist_steps() == 0
	assert !zero_rep.is_sound_effect_system()
	zero_rep.destroy()

	src := 'module m\n\nfn a() {\n\tb()\n}\n\nfn b() {\n\tc()\n}\n\nfn c() {\n\tunsafe {\n\t\t_ = 1\n\t}\n}\n'
	files := [
		inspect.SourceInput{
			path:    'm.v'
			content: src
		},
	]
	mut proj := inspect.parse_project(scc_pin(), files, scc_limits(16)) or { panic(err) }
	unsafe { files.free() }
	defer {
		proj.destroy()
	}
	mut cg := inspect.build_call_graph(&proj) or { panic(err) }
	defer {
		cg.destroy()
	}

	pol := EffectPolicy{
		mode:               .inventory_only
		unknown_policy:     .record_only
		max_fixpoint_iters: 1
		max_diagnostics:    16
		forbid_effects:     effect_none
	}

	// .unset PropagationMode fails closed with err_invalid_config.
	if mut r := audit_with_propagation(&proj, &cg, pol, .unset) {
		r.destroy()
		assert false, 'expected err_invalid_config for .unset PropagationMode'
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Uninitialized inputs fail closed with err_uninitialized.
	zero_proj := inspect.Project{}
	zero_cg := inspect.CallGraph{}
	if mut r := audit_with_propagation(&zero_proj, &zero_cg, pol, .scc_worklist) {
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	// Existing round_robin_fixpoint budget contract preserved: max_fixpoint_iters=1 fails on 2-hop chain.
	if mut r := audit_with_propagation(&proj, &cg, pol, .round_robin_fixpoint) {
		r.destroy()
		assert false, 'expected err_limit_exceeded on round_robin_fixpoint with max_fixpoint_iters=1'
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Same 2-hop chain succeeds in 1 condensation pass under .scc_worklist!
	mut rep := audit_with_propagation(&proj, &cg, pol, .scc_worklist) or { panic(err) }
	assert rep.is_valid()
	assert !rep.is_sound_effect_system()
	assert rep.propagation_mode() == .scc_worklist
	assert rep.fixpoint_iterations() == 1
	assert rep.scc_count() == 3
	assert rep.worklist_steps() == 3
	fa := rep.find_function('m', '', 'a') or { panic('missing a') }
	assert fa.transitive.has(.unsafe_fx)

	// Diagnostic limit still fails closed under .scc_worklist.
	if mut r := audit_with_propagation(&proj, &cg, EffectPolicy{
		mode:               .enforce_forbid_mask
		unknown_policy:     .record_only
		max_fixpoint_iters: 1
		max_diagnostics:    1
		forbid_effects:     effect_unsafe
	}, .scc_worklist)
	{
		r.destroy()
		assert false, 'expected err_limit_exceeded for max_diagnostics under scc_worklist'
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	rep.destroy()
	rep.destroy()
	assert !rep.is_valid()
	assert rep.propagation_mode() == .unset
	assert rep.scc_count() == 0
	assert rep.worklist_steps() == 0
}

fn test_scc_worklist_empty_and_pure_only_graphs() {
	// Project with 0 callable functions (only struct & enum).
	src_empty := 'module empty\n\npub struct Box {\npub:\n\tx int\n}\n\npub enum Kind {\n\tunset\n\ta\n}\n'
	f_empty := [
		inspect.SourceInput{
			path:    'empty.v'
			content: src_empty
		},
	]
	mut p_empty := inspect.parse_project(scc_pin(), f_empty, scc_limits(16)) or { panic(err) }
	unsafe { f_empty.free() }
	defer {
		p_empty.destroy()
	}
	mut cg_empty := inspect.build_call_graph(&p_empty) or { panic(err) }
	defer {
		cg_empty.destroy()
	}
	pol := EffectPolicy{
		mode:               .inventory_only
		unknown_policy:     .record_only
		max_fixpoint_iters: 16
		max_diagnostics:    16
		forbid_effects:     effect_none
	}
	mut r_empty := audit_with_propagation(&p_empty, &cg_empty, pol, .scc_worklist) or {
		panic(err)
	}
	defer {
		r_empty.destroy()
	}
	assert r_empty.function_count() == 0
	assert r_empty.scc_count() == 0
	assert r_empty.worklist_steps() == 0
	assert r_empty.fixpoint_iterations() == 1
	assert r_empty.passed()
	assert !r_empty.is_sound_effect_system()

	// Pure-only call graph: 3 SCCs, 0 active worklist steps.
	src_pure := 'module pure\n\nfn a(x int) int {\n\treturn b(x)\n}\n\nfn b(x int) int {\n\treturn c(x)\n}\n\nfn c(x int) int {\n\treturn x + 1\n}\n'
	f_pure := [
		inspect.SourceInput{
			path:    'pure.v'
			content: src_pure
		},
	]
	mut p_pure := inspect.parse_project(scc_pin(), f_pure, scc_limits(16)) or { panic(err) }
	unsafe { f_pure.free() }
	defer {
		p_pure.destroy()
	}
	mut cg_pure := inspect.build_call_graph(&p_pure) or { panic(err) }
	defer {
		cg_pure.destroy()
	}
	mut r_pure := audit_with_propagation(&p_pure, &cg_pure, pol, .scc_worklist) or { panic(err) }
	defer {
		r_pure.destroy()
	}
	assert r_pure.function_count() == 3
	assert r_pure.scc_count() == 3
	assert r_pure.worklist_steps() == 0
	assert r_pure.passed()
}

fn test_scc_worklist_cyclic_nested_sccs_and_all_effects_saturation() {
	src := 'module cyc\n\nimport os\nimport sync\n\ninterface Runner {\n\trun()\n}\n\nfn C.puts(s &char) int\n\n// SCC 1: 3-node cycle calling SCC 2 and self-looping\nfn a1(mut xs []int, r Runner) {\n\ta2(mut xs, r)\n\ta1(mut xs, r)\n}\n\nfn a2(mut xs []int, r Runner) {\n\ta3(mut xs, r)\n\tb1(mut xs, r)\n}\n\nfn a3(mut xs []int, r Runner) {\n\ta1(mut xs, r)\n}\n\n// SCC 2: figure-8 mutual recursion with multiple distinct effects\nfn b1(mut xs []int, r Runner) {\n\tb2(mut xs, r)\n\tunsafe {\n\t\t_ = 1\n\t}\n}\n\nfn b2(mut xs []int, r Runner) {\n\tb1(mut xs, r)\n\tb3(mut xs, r)\n\txs << 1\n}\n\nfn b3(mut xs []int, r Runner) {\n\tb2(mut xs, r)\n\tc_leaf(r)\n}\n\n// SCC 3: leaf combining IO, concurrency, FFI, and dynamic dispatch\nfn c_leaf(r Runner) {\n\t_ = os.read_file("x") or { "" }\n\t_ = sync.new_mutex()\n\tC.puts(0)\n\tr.run()\n}\n\n// Disjoint pure cycle\nfn p1() {\n\tp2()\n}\n\nfn p2() {\n\tp1()\n}\n'
	files := [
		inspect.SourceInput{
			path:    'cyc.v'
			content: src
		},
	]
	mut proj := inspect.parse_project(scc_pin(), files, scc_limits(64)) or { panic(err) }
	unsafe { files.free() }
	defer {
		proj.destroy()
	}
	mut cg := inspect.build_call_graph(&proj) or { panic(err) }
	defer {
		cg.destroy()
	}

	pol := EffectPolicy{
		mode:               .enforce_forbid_mask
		unknown_policy:     .treat_as_violation
		max_fixpoint_iters: 64
		max_diagnostics:    64
		forbid_effects:     effect_unsafe | effect_ffi | effect_io
	}

	mut rep_rr := audit(&proj, &cg, pol) or { panic(err) }
	defer {
		rep_rr.destroy()
	}
	mut rep_scc := audit_with_propagation(&proj, &cg, pol, .scc_worklist) or { panic(err) }
	defer {
		rep_scc.destroy()
	}

	assert_reports_parity(&rep_rr, &rep_scc) or { panic(err) }
	assert rep_rr.propagation_mode() == .round_robin_fixpoint
	assert rep_rr.scc_count() == 0
	assert rep_scc.propagation_mode() == .scc_worklist
	// 5 SCCs: {p1,p2}, {C.puts}, {c_leaf}, {b1,b2,b3}, {a1,a2,a3}
	assert rep_scc.scc_count() == 5
	assert rep_scc.fixpoint_iterations() == 1

	fa1 := rep_scc.find_function('cyc', '', 'a1') or { panic('missing a1') }
	// Truly saturated across all 7 effect bits (exercises early-exit path).
	assert fa1.transitive.bits() == effect_all_known_mask
	assert fa1.transitive.has(.unsafe_fx)
	assert fa1.transitive.has(.alloc_fx)
	assert fa1.transitive.has(.mut_state_fx)
	assert fa1.transitive.has(.io_fx)
	assert fa1.transitive.has(.ffi_fx)
	assert fa1.transitive.has(.concurrency_fx)
	assert fa1.transitive.has_unknown()

	fp1 := rep_scc.find_function('cyc', '', 'p1') or { panic('missing p1') }
	assert fp1.transitive.is_pure_observed()
}

fn test_scc_worklist_1000_node_chain_iterative_and_parity() {
	n := 1000
	src := build_chain_source(n)
	defer {
		unsafe { src.free() }
	}
	files := [
		inspect.SourceInput{
			path:    'chain1000.v'
			content: src
		},
	]
	mut proj := inspect.parse_project(scc_pin(), files, scc_limits(n)) or { panic(err) }
	unsafe { files.free() }
	defer {
		proj.destroy()
	}
	mut cg := inspect.build_call_graph(&proj) or { panic(err) }
	defer {
		cg.destroy()
	}

	// Converges with max_fixpoint_iters = 1 under .scc_worklist on a 1,000-node chain.
	mut rep_scc := audit_with_propagation(&proj, &cg, EffectPolicy{
		mode:               .inventory_only
		unknown_policy:     .record_only
		max_fixpoint_iters: 1
		max_diagnostics:    1024
		forbid_effects:     effect_none
	}, .scc_worklist) or { panic(err) }
	defer {
		rep_scc.destroy()
	}
	assert rep_scc.function_count() == n
	assert rep_scc.scc_count() == n
	assert rep_scc.worklist_steps() == n
	assert rep_scc.fixpoint_iterations() == 1
	for i in 0 .. n {
		f := rep_scc.function_at(i) or { panic(err) }
		assert f.transitive.bits() == effect_unsafe
	}

	// Verify 100% parity against round-robin fixpoint with generous budget.
	mut rep_rr := audit(&proj, &cg, EffectPolicy{
		mode:               .inventory_only
		unknown_policy:     .record_only
		max_fixpoint_iters: 1024
		max_diagnostics:    1024
		forbid_effects:     effect_none
	}) or { panic(err) }
	defer {
		rep_rr.destroy()
	}
	assert rep_rr.fixpoint_iterations() == n
	assert_reports_parity(&rep_rr, &rep_scc) or { panic(err) }
}
