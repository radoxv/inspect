module architecture

import base.errors
import inspect

fn arch_test_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn arch_test_source_limits() inspect.SourceLimits {
	return inspect.SourceLimits{
		max_files:      16
		max_file_bytes: 65536
		max_tokens:     4096
		max_decls:      256
		max_calls:      256
		max_imports:    64
		max_body_facts: 256
		max_findings:   64
	}
}

fn arch_test_graph_limits() GraphLimits {
	return GraphLimits{
		max_nodes:      32
		max_edges:      64
		max_cycles:     16
		max_violations: 32
	}
}

fn test_from_edges_acyclic_topological_and_transitive() ! {
	mods := ['leaf', 'app', 'mid']
	defer {
		unsafe { (&array(&mods)).free() }
	}
	edges := [
		DependencyEdge{
			from_module: 'app'
			to_module:   'mid'
		},
		DependencyEdge{
			from_module: 'mid'
			to_module:   'leaf'
		},
	]
	defer {
		unsafe { edges.free() }
	}
	mut g := from_edges(mods, edges, arch_test_graph_limits())!
	defer {
		g.destroy()
		g.destroy()
	}
	assert g.is_valid()
	assert g.node_count() == 3
	assert g.edge_count() == 2
	assert g.is_acyclic()
	assert g.cycle_count() == 0

	mut topo := g.topological_order()!
	defer {
		topo.destroy()
		topo.destroy()
	}
	assert topo.is_valid()
	assert topo.len() == 3
	assert topo.at(0)! == 'app'
	assert topo.at(1)! == 'mid'
	assert topo.at(2)! == 'leaf'

	if _ := topo.at(-1) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}
	if _ := topo.at(3) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}

	mut deps_app := g.transitive_deps('app')!
	defer {
		deps_app.destroy()
	}
	assert deps_app.len() == 2
	assert deps_app.at(0)! == 'leaf'
	assert deps_app.at(1)! == 'mid'

	mut deps_leaf := g.transitive_deps('leaf')!
	defer {
		deps_leaf.destroy()
	}
	assert deps_leaf.len() == 0
}

fn test_from_project_derives_graph_and_owns_memory() ! {
	inputs := [
		inspect.SourceInput{
			path:    'app.v'
			content: 'module app\nimport mid\nfn main() {}\n'
		},
		inspect.SourceInput{
			path:    'mid.v'
			content: 'module mid\nimport leaf\nfn helper() {}\n'
		},
		inspect.SourceInput{
			path:    'leaf.v'
			content: 'module leaf\nfn base() {}\n'
		},
	]
	defer {
		unsafe { inputs.free() }
	}
	mut proj := inspect.parse_project(arch_test_pin(), inputs, arch_test_source_limits())!
	mut g := from_project(&proj, arch_test_graph_limits())!
	proj.destroy()
	defer {
		g.destroy()
	}

	assert g.is_valid()
	assert g.node_count() == 3
	assert g.edge_count() == 2
	assert g.is_acyclic()

	mut topo := g.topological_order()!
	defer {
		topo.destroy()
	}
	assert topo.at(0)! == 'app'
	assert topo.at(1)! == 'mid'
	assert topo.at(2)! == 'leaf'
}

fn test_cyclic_graph_tarjan_and_self_loop() ! {
	mods := ['a', 'b']
	defer {
		unsafe { (&array(&mods)).free() }
	}
	edges := [
		DependencyEdge{
			from_module: 'a'
			to_module:   'b'
		},
		DependencyEdge{
			from_module: 'b'
			to_module:   'a'
		},
	]
	defer {
		unsafe { edges.free() }
	}
	mut g := from_edges(mods, edges, arch_test_graph_limits())!
	defer {
		g.destroy()
	}
	assert !g.is_acyclic()
	assert g.cycle_count() == 1
	c0 := g.cycle_at(0)!
	assert c0.modules.len == 3
	assert c0.modules[0] == 'a'
	assert c0.modules[1] == 'b'
	assert c0.modules[2] == 'a'

	if mut tl := g.topological_order() {
		tl.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_cycle_detected
		errors.destroy_error(err)
	}

	if _ := g.cycle_at(1) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}

	// Self-loop
	self_mods := ['x']
	defer {
		unsafe { (&array(&self_mods)).free() }
	}
	self_edges := [
		DependencyEdge{
			from_module: 'x'
			to_module:   'x'
		},
	]
	defer {
		unsafe { self_edges.free() }
	}
	mut g_self := from_edges(self_mods, self_edges, arch_test_graph_limits())!
	defer {
		g_self.destroy()
	}
	assert !g_self.is_acyclic()
	assert g_self.cycle_count() == 1
	cs := g_self.cycle_at(0)!
	assert cs.modules.len == 2
	assert cs.modules[0] == 'x'
	assert cs.modules[1] == 'x'
}

fn test_check_rules_deny_and_allow() ! {
	mods := ['app', 'core', 'mid', 'ui', 'leaf']
	defer {
		unsafe { (&array(&mods)).free() }
	}
	edges := [
		DependencyEdge{
			from_module: 'core'
			to_module:   'ui'
		},
		DependencyEdge{
			from_module: 'app'
			to_module:   'mid'
		},
		DependencyEdge{
			from_module: 'mid'
			to_module:   'leaf'
		},
	]
	defer {
		unsafe { edges.free() }
	}
	mut g := from_edges(mods, edges, arch_test_graph_limits())!
	defer {
		g.destroy()
	}

	rules_direct := [
		ArchitectureRule{
			id:          'no-core-to-ui'
			from_prefix: 'core'
			to_prefix:   'ui'
			action:      .deny
			scope:       .direct_only
			reason:      'core must not depend on ui'
		},
	]
	defer {
		unsafe { rules_direct.free() }
	}
	mut rep_direct := check_rules(&g, rules_direct, 8)!
	defer {
		rep_direct.destroy()
		rep_direct.destroy()
	}
	assert rep_direct.is_valid()
	assert !rep_direct.passed()
	assert rep_direct.violation_count() == 1
	v0 := rep_direct.violation_at(0)!
	assert v0.rule_id == 'no-core-to-ui'
	assert v0.from_module == 'core'
	assert v0.to_module == 'ui'

	rules_trans := [
		ArchitectureRule{
			id:          'no-trans-leaf'
			from_prefix: 'app'
			to_prefix:   'leaf'
			action:      .deny
			scope:       .transitive
			reason:      'app must not transitively reach leaf'
		},
	]
	defer {
		unsafe { rules_trans.free() }
	}
	mut rep_trans := check_rules(&g, rules_trans, 8)!
	defer {
		rep_trans.destroy()
	}
	assert !rep_trans.passed()
	assert rep_trans.violation_count() == 1
	vt := rep_trans.violation_at(0)!
	assert vt.rule_id == 'no-trans-leaf'
	assert vt.via_module == 'mid'

	rules_allow := [
		ArchitectureRule{
			id:          'core-only-leaf'
			from_prefix: 'core'
			to_prefix:   'leaf'
			action:      .allow
			scope:       .direct_only
			reason:      'core may only depend on leaf'
		},
	]
	defer {
		unsafe { rules_allow.free() }
	}
	mut rep_allow := check_rules(&g, rules_allow, 8)!
	defer {
		rep_allow.destroy()
	}
	assert !rep_allow.passed()
	assert rep_allow.violation_count() == 1
}

fn test_audit_unsafe_confinement_and_c_ffi() ! {
	inputs := [
		inspect.SourceInput{
			path:    'safe_mod.v'
			content: 'module safe_mod\nfn f() {\n\tunsafe { _ = 1 }\n}\n'
		},
		inspect.SourceInput{
			path:    'ffi_mod.v'
			content: 'module ffi_mod\nfn C.puts(s &char) int\nfn g() {\n\tC.puts(0)\n}\n'
		},
	]
	defer {
		unsafe { inputs.free() }
	}
	mut proj := inspect.parse_project(arch_test_pin(), inputs, arch_test_source_limits())!
	defer {
		proj.destroy()
	}

	allow1 := ['ffi_mod']
	defer {
		unsafe { (&array(&allow1)).free() }
	}
	mut rep := audit_unsafe(&proj, UnsafeAuditConfig{
		confinement:     .allowlist_only
		c_ffi_policy:    .forbid_c_ffi
		allowed_modules: allow1
		max_sites:       16
	})!
	defer {
		rep.destroy()
		rep.destroy()
	}
	assert rep.is_valid()
	assert !rep.claims_complete_safety()
	assert rep.total_sites() >= 2
	assert !rep.passed()
	assert rep.unconfined_count() >= 2

	allow2 := ['safe_mod', 'ffi_mod']
	defer {
		unsafe { (&array(&allow2)).free() }
	}
	mut rep_ok := audit_unsafe(&proj, UnsafeAuditConfig{
		confinement:     .allowlist_only
		c_ffi_policy:    .allow_c_ffi
		allowed_modules: allow2
		max_sites:       16
	})!
	defer {
		rep_ok.destroy()
	}
	assert rep_ok.passed()
	assert !rep_ok.claims_complete_safety()
}

fn test_negative_and_zero_value_fail_closed() ! {
	// Zero GraphLimits
	z_mods := ['a']
	defer {
		unsafe { (&array(&z_mods)).free() }
	}
	if mut g := from_edges(z_mods, [], GraphLimits{}) {
		g.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Empty modules
	if mut g := from_edges([]string{}, [], arch_test_graph_limits()) {
		g.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Duplicate modules
	dup_mods := ['a', 'a']
	defer {
		unsafe { (&array(&dup_mods)).free() }
	}
	if mut g := from_edges(dup_mods, [], arch_test_graph_limits()) {
		g.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Unknown edge module
	unk_mods := ['a']
	defer {
		unsafe { (&array(&unk_mods)).free() }
	}
	unk_edges := [
		DependencyEdge{
			from_module: 'a'
			to_module:   'missing'
		},
	]
	defer {
		unsafe { unk_edges.free() }
	}
	if mut g := from_edges(unk_mods, unk_edges, arch_test_graph_limits()) {
		g.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_unknown_module
		errors.destroy_error(err)
	}

	// Limit exceeded
	lim_mods := ['a', 'b']
	defer {
		unsafe { (&array(&lim_mods)).free() }
	}
	if mut g := from_edges(lim_mods, [], GraphLimits{
		max_nodes:      1
		max_edges:      4
		max_cycles:     4
		max_violations: 4
	})
	{
		g.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Uninitialized structs
	mut empty_g := DependencyGraph{}
	assert !empty_g.is_valid()
	assert !empty_g.is_acyclic()
	empty_g.destroy()
	if mut tl := empty_g.topological_order() {
		tl.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if mut td := empty_g.transitive_deps('a') {
		td.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	mut empty_list := ModuleList{}
	empty_list.destroy()
	if _ := empty_list.at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	mut empty_rep := ArchReport{}
	empty_rep.destroy()
	if _ := empty_rep.violation_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	mut empty_u := UnsafeAuditReport{}
	empty_u.destroy()
	assert !empty_u.claims_complete_safety()
	if _ := empty_u.site_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}

fn test_from_project_nested_module_cycle_and_self_import() ! {
	// Nested-module cycle: pkg/a/a.v (module a) imports pkg.b; pkg/b/b.v (module b) imports pkg.a
	nested_inputs := [
		inspect.SourceInput{
			path:    'pkg/a/a.v'
			content: 'module a\nimport pkg.b\nfn fa() {}\n'
		},
		inspect.SourceInput{
			path:    'pkg/b/b.v'
			content: 'module b\nimport pkg.a\nfn fb() {}\n'
		},
	]
	defer {
		unsafe { nested_inputs.free() }
	}
	mut p_nested := inspect.parse_project(arch_test_pin(), nested_inputs, arch_test_source_limits())!
	mut g_nested := from_project(&p_nested, arch_test_graph_limits())!
	p_nested.destroy()
	defer {
		g_nested.destroy()
	}
	assert !g_nested.is_acyclic()
	assert g_nested.cycle_count() >= 1
	if mut topo := g_nested.topological_order() {
		topo.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_cycle_detected
		errors.destroy_error(err)
	}

	// Self-import cycle through parse_project -> from_project
	self_inputs := [
		inspect.SourceInput{
			path:    'a.v'
			content: 'module a\nimport a\nfn f() {}\n'
		},
	]
	defer {
		unsafe { self_inputs.free() }
	}
	mut p_self := inspect.parse_project(arch_test_pin(), self_inputs, arch_test_source_limits())!
	mut g_self := from_project(&p_self, arch_test_graph_limits())!
	p_self.destroy()
	defer {
		g_self.destroy()
	}
	assert !g_self.is_acyclic()
	assert g_self.cycle_count() >= 1
	c0 := g_self.cycle_at(0)!
	assert c0.modules.len == 2
	assert c0.modules[0] == 'a' && c0.modules[1] == 'a'

	// Disconnected graph: one acyclic component (x -> y) + one cyclic component (c1 <-> c2)
	disc_mods := ['x', 'y', 'c1', 'c2']
	defer {
		unsafe { (&array(&disc_mods)).free() }
	}
	disc_edges := [
		DependencyEdge{
			from_module: 'x'
			to_module:   'y'
		},
		DependencyEdge{
			from_module: 'c1'
			to_module:   'c2'
		},
		DependencyEdge{
			from_module: 'c2'
			to_module:   'c1'
		},
	]
	defer {
		unsafe { disc_edges.free() }
	}
	mut g_disc := from_edges(disc_mods, disc_edges, arch_test_graph_limits())!
	defer {
		g_disc.destroy()
	}
	assert !g_disc.is_acyclic()
	assert g_disc.cycle_count() == 1
	if mut topo_d := g_disc.topological_order() {
		topo_d.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_cycle_detected
		errors.destroy_error(err)
	}
}

fn test_check_rules_grows_past_initial_64_violations_without_leak() ! {
	src_mods := ['a.m0', 'a.m1', 'a.m2', 'a.m3', 'a.m4', 'a.m5', 'a.m6', 'a.m7', 'a.m8', 'a.m9']
	dst_mods := ['b.m0', 'b.m1', 'b.m2', 'b.m3', 'b.m4', 'b.m5', 'b.m6', 'b.m7', 'b.m8', 'b.m9']
	defer {
		unsafe {
			(&array(&src_mods)).free()
			(&array(&dst_mods)).free()
		}
	}
	mut mods := []string{cap: 20}
	for s in src_mods {
		mods << s
	}
	for d in dst_mods {
		mods << d
	}
	defer {
		unsafe { (&array(&mods)).free() }
	}
	mut edges := []DependencyEdge{cap: 100}
	for s in src_mods {
		for d in dst_mods {
			edges << DependencyEdge{
				from_module: s
				to_module:   d
			}
		}
	}
	defer {
		unsafe { edges.free() }
	}
	mut g := from_edges(mods, edges, GraphLimits{
		max_nodes:      32
		max_edges:      128
		max_cycles:     16
		max_violations: 128
	})!
	defer {
		g.destroy()
	}
	rules := [
		ArchitectureRule{
			id:          'deny_a_to_b'
			from_prefix: 'a'
			to_prefix:   'b'
			action:      .deny
			scope:       .direct_only
		},
	]
	defer {
		unsafe { rules.free() }
	}
	mut rep := check_rules(&g, rules, 128)!
	defer {
		rep.destroy()
	}
	assert !rep.passed()
	assert rep.violation_count() == 100
	v0 := rep.violation_at(0)!
	assert v0.rule_id == 'deny_a_to_b'
	v99 := rep.violation_at(99)!
	assert v99.rule_id == 'deny_a_to_b'
}

fn test_from_project_dotdot_path_normalization_detects_cycle_and_rules() ! {
	inputs := [
		inspect.SourceInput{
			path:    'pkg/a/a.v'
			content: 'module a\nimport pkg.b\nfn fa() {}\n'
		},
		inspect.SourceInput{
			path:    'pkg/sub/../b/b.v'
			content: 'module b\nimport pkg.a\nfn fb() {}\n'
		},
	]
	defer {
		unsafe { inputs.free() }
	}
	mut proj := inspect.parse_project(arch_test_pin(), inputs, arch_test_source_limits())!
	mut g := from_project(&proj, arch_test_graph_limits())!
	proj.destroy()
	defer {
		g.destroy()
	}
	assert g.node_count() == 2
	assert !g.is_acyclic()
	assert g.cycle_count() == 1

	rules := [
		ArchitectureRule{
			id:          'deny_b_to_a'
			from_prefix: 'pkg.b'
			to_prefix:   'pkg.a'
			action:      .deny
			scope:       .direct_only
			reason:      'pkg.b must not import pkg.a'
		},
	]
	defer {
		unsafe { rules.free() }
	}
	mut rep := check_rules(&g, rules, 8)!
	defer {
		rep.destroy()
	}
	assert !rep.passed()
	assert rep.violation_count() == 1
	assert rep.violation_at(0)!.from_module == 'pkg.b'
	assert rep.violation_at(0)!.to_module == 'pkg.a'

	// Leading '..' above root preserves ordinary qualification without emitting '....',
	// and detects cycles across parent-prefixed paths.
	esc_inputs := [
		inspect.SourceInput{
			path:    '../pkg/a/a.v'
			content: 'module a\nimport pkg.b\nfn fa() {}\n'
		},
		inspect.SourceInput{
			path:    '../pkg/b/b.v'
			content: 'module b\nimport pkg.a\nfn fb() {}\n'
		},
	]
	defer {
		unsafe { esc_inputs.free() }
	}
	mut p_esc := inspect.parse_project(arch_test_pin(), esc_inputs, arch_test_source_limits())!
	mut g_esc := from_project(&p_esc, arch_test_graph_limits())!
	p_esc.destroy()
	defer {
		g_esc.destroy()
	}
	assert g_esc.node_count() == 2
	assert !g_esc.is_acyclic()
	assert g_esc.cycle_count() == 1

	// Windows drive root with '..' clamps at root and never leaks drive letter into module name.
	win_inputs := [
		inspect.SourceInput{
			path:    'C:\\..\\pkg\\a\\a.v'
			content: 'module a\nimport pkg.b\nfn fa() {}\n'
		},
		inspect.SourceInput{
			path:    'C:\\pkg\\sub\\..\\b\\b.v'
			content: 'module b\nimport pkg.a\nfn fb() {}\n'
		},
	]
	defer {
		unsafe { win_inputs.free() }
	}
	mut p_win := inspect.parse_project(arch_test_pin(), win_inputs, arch_test_source_limits())!
	mut g_win := from_project(&p_win, arch_test_graph_limits())!
	p_win.destroy()
	defer {
		g_win.destroy()
	}
	assert g_win.node_count() == 2
	assert !g_win.is_acyclic()
	assert g_win.cycle_count() == 1

	// Repeated POSIX root slashes ('///pkg/a/a.v') are POSIX absolute, NOT UNC,
	// so they still detect cycles with '/pkg/b/b.v'.
	posix_slash_inputs := [
		inspect.SourceInput{
			path:    '///pkg/a/a.v'
			content: 'module a\nimport pkg.b\nfn fa() {}\n'
		},
		inspect.SourceInput{
			path:    '/pkg/b/b.v'
			content: 'module b\nimport pkg.a\nfn fb() {}\n'
		},
	]
	defer {
		unsafe { posix_slash_inputs.free() }
	}
	mut p_ps := inspect.parse_project(arch_test_pin(), posix_slash_inputs, arch_test_source_limits())!
	mut g_ps := from_project(&p_ps, arch_test_graph_limits())!
	p_ps.destroy()
	defer {
		g_ps.destroy()
	}
	assert g_ps.node_count() == 2
	assert !g_ps.is_acyclic()

	// Physically distinct roots claiming the same canonical dotted module fail closed.
	clash_inputs := [
		inspect.SourceInput{
			path:    'C:/pkg/core/a.v'
			content: 'module core\nfn fa() {}\n'
		},
		inspect.SourceInput{
			path:    'D:/pkg/core/b.v'
			content: 'module core\nfn fb() {}\n'
		},
	]
	defer {
		unsafe { clash_inputs.free() }
	}
	mut p_clash := inspect.parse_project(arch_test_pin(), clash_inputs, arch_test_source_limits())!
	if mut g_clash := from_project(&p_clash, arch_test_graph_limits()) {
		g_clash.destroy()
		p_clash.destroy()
		assert false, 'expected distinct roots claiming same canonical module to fail closed'
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	p_clash.destroy()

	// Multiple `module main` entrypoints in distinct directories must still succeed and merge.
	multi_main_inputs := [
		inspect.SourceInput{
			path:    'cmd/a/main.v'
			content: 'module main\nfn main() {}\n'
		},
		inspect.SourceInput{
			path:    'cmd/b/main.v'
			content: 'module main\nfn main() {}\n'
		},
	]
	defer {
		unsafe { multi_main_inputs.free() }
	}
	mut p_mm := inspect.parse_project(arch_test_pin(), multi_main_inputs, arch_test_source_limits())!
	mut g_mm := from_project(&p_mm, arch_test_graph_limits())!
	p_mm.destroy()
	defer {
		g_mm.destroy()
	}
	assert g_mm.node_count() == 1 && g_mm.is_acyclic()

	// Suffix shortening must NOT rewrite vendor/x/util to x.util when an exact x/util exists.
	exact_vs_vendor := [
		inspect.SourceInput{
			path:    'x/util/a.v'
			content: 'module util\nfn fa() {}\n'
		},
		inspect.SourceInput{
			path:    'vendor/x/util/b.v'
			content: 'module util\nfn fb() {}\n'
		},
		inspect.SourceInput{
			path:    'app/main.v'
			content: 'module app\nimport x.util\nfn run() {}\n'
		},
	]
	defer {
		unsafe { exact_vs_vendor.free() }
	}
	mut p_ev := inspect.parse_project(arch_test_pin(), exact_vs_vendor, arch_test_source_limits())!
	mut g_ev := from_project(&p_ev, arch_test_graph_limits())!
	p_ev.destroy()
	defer {
		g_ev.destroy()
	}
	assert g_ev.node_count() == 3 && g_ev.is_acyclic()

	// Mixed import spellings (full `src.x.util` and suffix `x.util`) must resolve to one node
	// and detect cycles identically across all 6 input permutations.
	ms_util := inspect.SourceInput{
		path:    'src/x/util/a.v'
		content: 'module util\nimport app\nfn fa() {}\n'
	}
	ms_app := inspect.SourceInput{
		path:    'app/main.v'
		content: 'module app\nimport src.x.util\nfn run() {}\n'
	}
	ms_cli := inspect.SourceInput{
		path:    'client/main.v'
		content: 'module client\nimport x.util\nfn cli() {}\n'
	}
	ms_perms := [
		[ms_util, ms_app, ms_cli],
		[ms_util, ms_cli, ms_app],
		[ms_app, ms_util, ms_cli],
		[ms_app, ms_cli, ms_util],
		[ms_cli, ms_util, ms_app],
		[ms_cli, ms_app, ms_util],
	]
	defer {
		for perm in ms_perms {
			unsafe { perm.free() }
		}
		unsafe { ms_perms.free() }
	}
	for perm in ms_perms {
		mut p_ms := inspect.parse_project(arch_test_pin(), perm, arch_test_source_limits())!
		mut g_ms := from_project(&p_ms, arch_test_graph_limits()) or {
			p_ms.destroy()
			return err
		}
		p_ms.destroy()
		assert g_ms.node_count() == 3
		assert !g_ms.is_acyclic()
		assert g_ms.cycle_count() == 1
		g_ms.destroy()
	}
}

fn format_node_5(idx int) string {
	mut buf := []u8{len: 6, cap: 6}
	buf[0] = `m`
	mut v := idx
	for i := 5; i >= 1; i-- {
		buf[i] = u8(`0` + (v % 10))
		v /= 10
	}
	res := buf.bytestr()
	unsafe { buf.free() }
	return res
}

fn test_deep_cyclic_graph_iterative_tarjan_no_stack_overflow() ! {
	n := 15000
	mut mods := []string{cap: n}
	mut edges := []DependencyEdge{cap: n}
	defer {
		for m in mods {
			unsafe { m.free() }
		}
		unsafe {
			(&array(&mods)).free()
			edges.free()
		}
	}
	for i in 0 .. n {
		mods << format_node_5(i)
	}
	for i in 0 .. n {
		edges << DependencyEdge{
			from_module: mods[i]
			to_module:   mods[(i + 1) % n]
		}
	}
	mut g := from_edges(mods, edges, GraphLimits{
		max_nodes:      n + 16
		max_edges:      n + 16
		max_cycles:     8
		max_violations: 8
	})!
	defer {
		g.destroy()
	}
	assert !g.is_acyclic()
	assert g.cycle_count() == 1
	c0 := g.cycle_at(0)!
	assert c0.modules.len == n + 1
	assert c0.modules[0] == 'm00000'
	assert c0.modules[n] == 'm00000'
}
