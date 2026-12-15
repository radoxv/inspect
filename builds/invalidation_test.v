module builds

import base.errors
import inspect

fn inv_test_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn inv_test_limits() BuildGraphLimits {
	return BuildGraphLimits{
		max_targets:            64
		max_edges:              256
		max_inputs_per_target:  32
		max_outputs_per_target: 16
		max_flags_per_target:   16
	}
}

fn inv_test_digest(tag u8) inspect.Digest {
	data := [tag, u8(0x55), u8(0xaa)]
	defer {
		unsafe { data.free() }
	}
	return inspect.sha256_bytes(data)
}

fn make_target(name string, deps []string, inputs []BuildInput, gen_outs []string, gen_ins []string) BuildTargetSpec {
	return BuildTargetSpec{
		name:              name
		version:           '0.1.0'
		toolchain:         inv_test_pin()
		mode:              .gc_none_prod
		isolation:         .strict_hermetic
		flags:             []string{}
		deps:              deps
		inputs:            inputs
		generated_outputs: gen_outs
		generated_inputs:  gen_ins
	}
}

fn test_build_graph_zero_values_and_invalid_configs_fail_closed() {
	mut zero_g := BuildGraph{}
	assert !zero_g.is_valid()
	assert zero_g.target_count() == 0
	assert zero_g.edge_count() == 0
	zero_g.destroy()
	zero_g.destroy()

	if _ := zero_g.target_name_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if _ := zero_g.topo_order_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if _ := zero_g.reverse_dep_count('a') {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if _ := zero_g.reverse_dep_at('a', 0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if _ := zero_g.effective_digest('a') {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if mut p := plan_invalidation(&zero_g, InvalidationRequest{
		unknown_input_policy: .reject
	})
	{
		p.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	mut zero_p := InvalidationPlan{}
	assert !zero_p.is_valid()
	assert zero_p.invalidated_count() == 0
	assert zero_p.total_target_count() == 0
	assert zero_p.unchanged_count() == 0
	assert !zero_p.is_full_rebuild()
	assert !zero_p.contains('a')
	zero_p.destroy()
	zero_p.destroy()

	if _ := zero_p.target_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if _ := zero_p.entry_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	// Non-positive limits fail closed
	if _ := (BuildGraphLimits{}).validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Empty target slice fails closed
	if mut g := new_build_graph([]BuildTargetSpec{}, inv_test_limits()) {
		g.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
}

fn test_build_graph_rejects_cycles_unknown_targets_and_conflicts() {
	// 1. Self-dependency cycle
	self_deps := ['a']
	self_specs := [make_target('a', self_deps, []BuildInput{}, []string{}, []string{})]
	if mut g := new_build_graph(self_specs, inv_test_limits()) {
		g.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_cycle_detected
		errors.destroy_error(err)
	}
	unsafe {
		self_specs.free()
		(&array(&self_deps)).free()
	}

	// 2. 3-node cycle a -> b -> c -> a
	da := ['b']
	db := ['c']
	dc := ['a']
	cyc_specs := [
		make_target('a', da, []BuildInput{}, []string{}, []string{}),
		make_target('b', db, []BuildInput{}, []string{}, []string{}),
		make_target('c', dc, []BuildInput{}, []string{}, []string{}),
	]
	if mut g := new_build_graph(cyc_specs, inv_test_limits()) {
		g.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_cycle_detected
		errors.destroy_error(err)
	}
	unsafe {
		cyc_specs.free()
		(&array(&da)).free()
		(&array(&db)).free()
		(&array(&dc)).free()
	}

	// 3. Cycle through generated outputs/inputs (2-node, self-loop, and mixed 3-node)
	ga_out := ['gen/a.v']
	ga_in := ['gen/b.v']
	gb_out := ['gen/b.v']
	gb_in := ['gen/a.v']
	gcyc_specs := [
		make_target('ga', []string{}, []BuildInput{}, ga_out, ga_in),
		make_target('gb', []string{}, []BuildInput{}, gb_out, gb_in),
	]
	if mut g := new_build_graph(gcyc_specs, inv_test_limits()) {
		g.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_cycle_detected
		errors.destroy_error(err)
	}
	unsafe {
		gcyc_specs.free()
		(&array(&ga_out)).free()
		(&array(&ga_in)).free()
		(&array(&gb_out)).free()
		(&array(&gb_in)).free()
	}

	gself_out := ['gen/self.v']
	gself_in := ['gen/self.v']
	gself_specs := [
		make_target('gself', []string{}, []BuildInput{}, gself_out, gself_in),
	]
	if mut g := new_build_graph(gself_specs, inv_test_limits()) {
		g.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_cycle_detected
		errors.destroy_error(err)
	}
	unsafe {
		gself_specs.free()
		(&array(&gself_out)).free()
		(&array(&gself_in)).free()
	}

	// Mixed 3-node cycle: m1 (dep m2) -> m2 (gen_in m3.gen) -> m3 (dep m1, gen_out m3.gen)
	m1_d := ['m2']
	m2_gi := ['gen/m3.gen']
	m3_d := ['m1']
	m3_go := ['gen/m3.gen']
	mcyc_specs := [
		make_target('m1', m1_d, []BuildInput{}, []string{}, []string{}),
		make_target('m2', []string{}, []BuildInput{}, []string{}, m2_gi),
		make_target('m3', m3_d, []BuildInput{}, m3_go, []string{}),
	]
	if mut g := new_build_graph(mcyc_specs, inv_test_limits()) {
		g.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_cycle_detected
		errors.destroy_error(err)
	}
	unsafe {
		mcyc_specs.free()
		(&array(&m1_d)).free()
		(&array(&m2_gi)).free()
		(&array(&m3_d)).free()
		(&array(&m3_go)).free()
	}

	// 4. Unknown dependency target
	unk_d := ['nonexistent']
	unk_specs := [make_target('a', unk_d, []BuildInput{}, []string{}, []string{})]
	if mut g := new_build_graph(unk_specs, inv_test_limits()) {
		g.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_unknown_target
		errors.destroy_error(err)
	}
	unsafe {
		unk_specs.free()
		(&array(&unk_d)).free()
	}

	// 5. Generated input with no producer
	no_prod_in := ['gen/missing.v']
	np_specs := [make_target('a', []string{}, []BuildInput{}, []string{}, no_prod_in)]
	if mut g := new_build_graph(np_specs, inv_test_limits()) {
		g.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_unknown_input
		errors.destroy_error(err)
	}
	unsafe {
		np_specs.free()
		(&array(&no_prod_in)).free()
	}

	// 6. Duplicate generated_outputs across two targets
	dup_out_a := ['gen/shared.v']
	dup_out_b := ['gen/shared.v']
	dup_out_specs := [
		make_target('a', []string{}, []BuildInput{}, dup_out_a, []string{}),
		make_target('b', []string{}, []BuildInput{}, dup_out_b, []string{}),
	]
	if mut g := new_build_graph(dup_out_specs, inv_test_limits()) {
		g.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	unsafe {
		dup_out_specs.free()
		(&array(&dup_out_a)).free()
		(&array(&dup_out_b)).free()
	}

	// 7. Source BuildInput colliding with a generated output path
	col_out := ['gen/x.v']
	col_in := [BuildInput{
		path:     'gen/x.v'
		digest:   inv_test_digest(1)
		byte_len: 10
	}]
	col_specs := [
		make_target('gen', []string{}, []BuildInput{}, col_out, []string{}),
		make_target('app', []string{}, col_in, []string{}, []string{}),
	]
	if mut g := new_build_graph(col_specs, inv_test_limits()) {
		g.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	unsafe {
		col_specs.free()
		(&array(&col_out)).free()
		col_in.free()
	}

	// 8. Duplicate target names
	dup_t_specs := [
		make_target('dup', []string{}, []BuildInput{}, []string{}, []string{}),
		make_target('dup', []string{}, []BuildInput{}, []string{}, []string{}),
	]
	if mut g := new_build_graph(dup_t_specs, inv_test_limits()) {
		g.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	unsafe { dup_t_specs.free() }
}

fn test_invalidation_diamond_generated_inputs_and_unknown_policies() ! {
	// Diamond + generated input + disconnected target:
	//   core (in: core.v) -> lib_b (in: shared.v) -> app (gen_in: gen/schema.v, dep: lib_b, lib_c)
	//   core              -> lib_c (gen_out: gen/schema.v) -> app
	//   isolated (in: iso.v)
	in_core := [BuildInput{
		path:     'src/core.v'
		digest:   inv_test_digest(1)
		byte_len: 100
	}]
	in_b := [BuildInput{
		path:     'src/shared.v'
		digest:   inv_test_digest(2)
		byte_len: 200
	}]
	in_iso := [BuildInput{
		path:     'src/iso.v'
		digest:   inv_test_digest(3)
		byte_len: 50
	}]
	d_b := ['core']
	d_c := ['core']
	d_app := ['lib_b', 'lib_c']
	g_out_c := ['gen/schema.v']
	g_in_app := ['gen/schema.v']
	specs := [
		make_target('app', d_app, []BuildInput{}, []string{}, g_in_app),
		make_target('isolated', []string{}, in_iso, []string{}, []string{}),
		make_target('lib_c', d_c, []BuildInput{}, g_out_c, []string{}),
		make_target('lib_b', d_b, in_b, []string{}, []string{}),
		make_target('core', []string{}, in_core, []string{}, []string{}),
	]
	defer {
		unsafe {
			specs.free()
			in_core.free()
			in_b.free()
			in_iso.free()
			(&array(&d_b)).free()
			(&array(&d_c)).free()
			(&array(&d_app)).free()
			(&array(&g_out_c)).free()
			(&array(&g_in_app)).free()
		}
	}

	mut g := new_build_graph(specs, inv_test_limits())!
	defer {
		g.destroy()
		g.destroy()
	}
	assert g.is_valid()
	assert g.target_count() == 5
	// Edges: core->lib_b, core->lib_c, lib_b->app, lib_c->app (deduplicated with gen edge) = 4
	assert g.edge_count() == 4
	assert g.reverse_dep_count('core')! == 2
	assert g.reverse_dep_at('core', 0)! == 'lib_b'
	assert g.reverse_dep_at('core', 1)! == 'lib_c'
	// Full canonical topo order: core, isolated, lib_b, lib_c, app
	assert g.topo_order_at(0)! == 'core'
	assert g.topo_order_at(1)! == 'isolated'
	assert g.topo_order_at(2)! == 'lib_b'
	assert g.topo_order_at(3)! == 'lib_c'
	assert g.topo_order_at(4)! == 'app'

	// 1. No changes -> 0 invalidated
	mut empty_plan := plan_invalidation(&g, InvalidationRequest{
		unknown_input_policy: .reject
	})!
	defer {
		empty_plan.destroy()
	}
	assert empty_plan.invalidated_count() == 0
	assert empty_plan.unchanged_count() == 5
	assert !empty_plan.is_full_rebuild()

	// 2. Source change in core -> core, lib_b, lib_c, app (isolated untouched!)
	chg_core := ['src/core.v']
	defer {
		unsafe { (&array(&chg_core)).free() }
	}
	mut p_core := plan_invalidation(&g, InvalidationRequest{
		changed_inputs:       chg_core
		unknown_input_policy: .reject
	})!
	defer {
		p_core.destroy()
	}
	assert p_core.invalidated_count() == 4
	assert p_core.unchanged_count() == 1
	assert !p_core.is_full_rebuild()
	assert p_core.target_at(0)! == 'core'
	assert p_core.target_at(1)! == 'lib_b'
	assert p_core.target_at(2)! == 'lib_c'
	assert p_core.target_at(3)! == 'app'
	assert p_core.contains('core')
	assert p_core.contains('app')
	assert !p_core.contains('isolated')
	e0 := p_core.entry_at(0)!
	assert e0.reason == .input_changed

	// 3. Generated output path changed -> lib_c + app only (core, lib_b, isolated untouched!)
	chg_gen := ['gen/schema.v']
	defer {
		unsafe { (&array(&chg_gen)).free() }
	}
	mut p_gen := plan_invalidation(&g, InvalidationRequest{
		changed_inputs:       chg_gen
		unknown_input_policy: .reject
	})!
	defer {
		p_gen.destroy()
	}
	assert p_gen.invalidated_count() == 2
	assert p_gen.target_at(0)! == 'lib_c'
	assert p_gen.target_at(1)! == 'app'
	assert p_gen.entry_at(0)!.reason == .generated_input_changed
	assert p_gen.entry_at(1)!.reason == .generated_input_changed

	// 4. Unknown input under .reject fails closed (even with flags_changed: true!)
	chg_unk := ['untracked/secret.v']
	defer {
		unsafe { (&array(&chg_unk)).free() }
	}
	if mut bad := plan_invalidation(&g, InvalidationRequest{
		changed_inputs:       chg_unk
		flags_changed:        true
		unknown_input_policy: .reject
	})
	{
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_unknown_input
		errors.destroy_error(err)
	}

	// 5. Unknown target fails closed (even with toolchain_changed: true!)
	chg_bad_tgt := ['ghost']
	defer {
		unsafe { (&array(&chg_bad_tgt)).free() }
	}
	if mut bad := plan_invalidation(&g, InvalidationRequest{
		changed_targets:      chg_bad_tgt
		toolchain_changed:    true
		unknown_input_policy: .rebuild_all_conservative
	})
	{
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_unknown_target
		errors.destroy_error(err)
	}

	// 6. Unknown input under .rebuild_all_conservative rebuilds all 5 targets in canonical order
	mut p_cons := plan_invalidation(&g, InvalidationRequest{
		changed_inputs:       chg_unk
		unknown_input_policy: .rebuild_all_conservative
	})!
	defer {
		p_cons.destroy()
	}
	assert p_cons.is_full_rebuild()
	assert p_cons.invalidated_count() == 5
	assert p_cons.unchanged_count() == 0
	assert p_cons.target_at(0)! == 'core'
	assert p_cons.target_at(4)! == 'app'
	assert p_cons.entry_at(0)!.reason == .unknown_input_conservative

	// 7. Unset unknown_input_policy fails closed
	if mut bad := plan_invalidation(&g, InvalidationRequest{
		unknown_input_policy: .unset
	})
	{
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// 8. Global toolchain_changed rebuilds all targets
	mut p_tc := plan_invalidation(&g, InvalidationRequest{
		toolchain_changed:    true
		unknown_input_policy: .reject
	})!
	defer {
		p_tc.destroy()
	}
	assert p_tc.is_full_rebuild()
	assert p_tc.invalidated_count() == 5
	assert p_tc.entry_at(0)!.reason == .toolchain_changed
}

fn test_invalidation_diff_detects_removed_dep_flags_toolchain_and_added_target() ! {
	in_a := [BuildInput{
		path:     'a.v'
		digest:   inv_test_digest(10)
		byte_len: 10
	}]
	d_b_old := ['a', 'helper']
	d_b_new := ['a'] // 'helper' dependency removed!
	d_c := ['b']
	old_specs := [
		make_target('a', []string{}, in_a, []string{}, []string{}),
		make_target('helper', []string{}, []BuildInput{}, []string{}, []string{}),
		make_target('b', d_b_old, []BuildInput{}, []string{}, []string{}),
		make_target('c', d_c, []BuildInput{}, []string{}, []string{}),
		make_target('other', []string{}, []BuildInput{}, []string{}, []string{}),
	]
	new_specs := [
		make_target('a', []string{}, in_a, []string{}, []string{}),
		make_target('helper', []string{}, []BuildInput{}, []string{}, []string{}),
		make_target('b', d_b_new, []BuildInput{}, []string{}, []string{}),
		make_target('c', d_c, []BuildInput{}, []string{}, []string{}),
		make_target('other', []string{}, []BuildInput{}, []string{}, []string{}),
	]
	defer {
		unsafe {
			in_a.free()
			(&array(&d_b_old)).free()
			(&array(&d_b_new)).free()
			(&array(&d_c)).free()
			old_specs.free()
			new_specs.free()
		}
	}

	mut g_old := new_build_graph(old_specs, inv_test_limits())!
	defer {
		g_old.destroy()
	}
	mut g_new := new_build_graph(new_specs, inv_test_limits())!
	defer {
		g_new.destroy()
	}

	// Identical graph diff -> 0 invalidated
	mut same_plan := plan_invalidation_diff(&g_old, &g_old, []string{}, .reject)!
	defer {
		same_plan.destroy()
	}
	assert same_plan.invalidated_count() == 0

	// Removed dependency on 'b' -> invalidates 'b' (.dependency_changed) and 'c' (.transitive_dependent)
	mut diff_plan := plan_invalidation_diff(&g_old, &g_new, []string{}, .reject)!
	defer {
		diff_plan.destroy()
	}
	assert diff_plan.invalidated_count() == 2
	assert diff_plan.target_at(0)! == 'b'
	assert diff_plan.entry_at(0)!.reason == .dependency_changed
	assert diff_plan.target_at(1)! == 'c'
	assert diff_plan.entry_at(1)!.reason == .transitive_dependent
	assert !diff_plan.contains('a')
	assert !diff_plan.contains('helper')
	assert !diff_plan.contains('other')

	// Deleted file known to old_graph in extra_changed_inputs is NOT treated as unknown!
	in_del := [BuildInput{
		path:     'old_deleted.v'
		digest:   inv_test_digest(11)
		byte_len: 11
	}]
	old_del_specs := [
		make_target('a', []string{}, in_del, []string{}, []string{}),
		make_target('other', []string{}, []BuildInput{}, []string{}, []string{}),
	]
	new_del_specs := [
		make_target('a', []string{}, []BuildInput{}, []string{}, []string{}),
		make_target('other', []string{}, []BuildInput{}, []string{}, []string{}),
	]
	del_extra := ['old_deleted.v']
	defer {
		unsafe {
			in_del.free()
			old_del_specs.free()
			new_del_specs.free()
			(&array(&del_extra)).free()
		}
	}
	mut g_old_del := new_build_graph(old_del_specs, inv_test_limits())!
	defer {
		g_old_del.destroy()
	}
	mut g_new_del := new_build_graph(new_del_specs, inv_test_limits())!
	defer {
		g_new_del.destroy()
	}
	mut p_del := plan_invalidation_diff(&g_old_del, &g_new_del, del_extra, .reject)!
	defer {
		p_del.destroy()
	}
	assert p_del.invalidated_count() == 1
	assert p_del.target_at(0)! == 'a'
	assert p_del.entry_at(0)!.reason == .input_changed
	assert !p_del.contains('other')

	// Flag reorder, toolchain change, and added target in plan_invalidation_diff
	fl_ab := ['-O2', '-w']
	fl_ba := ['-w', '-O2']
	d_added := ['a']
	old_multi := [
		BuildTargetSpec{
			name:      'a'
			version:   '0.1.0'
			toolchain: inv_test_pin()
			mode:      .gc_none_prod
			isolation: .strict_hermetic
			flags:     fl_ab
		},
		make_target('tc_tgt', []string{}, []BuildInput{}, []string{}, []string{}),
	]
	new_multi := [
		BuildTargetSpec{
			name:      'a'
			version:   '0.1.0'
			toolchain: inv_test_pin()
			mode:      .gc_none_prod
			isolation: .strict_hermetic
			flags:     fl_ba
		},
		BuildTargetSpec{
			name:      'tc_tgt'
			version:   '0.1.0'
			toolchain: inspect.ToolchainPin{
				...inv_test_pin()
				c_compiler: 'clang'
			}
			mode:      .gc_none_prod
			isolation: .strict_hermetic
		},
		make_target('z_new', d_added, []BuildInput{}, []string{}, []string{}),
	]
	defer {
		unsafe {
			(&array(&fl_ab)).free()
			(&array(&fl_ba)).free()
			(&array(&d_added)).free()
			old_multi.free()
			new_multi.free()
		}
	}
	mut g_m_old := new_build_graph(old_multi, inv_test_limits())!
	defer {
		g_m_old.destroy()
	}
	mut g_m_new := new_build_graph(new_multi, inv_test_limits())!
	defer {
		g_m_new.destroy()
	}
	mut p_multi := plan_invalidation_diff(&g_m_old, &g_m_new, []string{}, .reject)!
	defer {
		p_multi.destroy()
	}
	assert p_multi.invalidated_count() == 3
	assert p_multi.entry_at(0)!.name == 'a'
	assert p_multi.entry_at(0)!.reason == .flags_changed
	assert p_multi.entry_at(1)!.name == 'tc_tgt'
	assert p_multi.entry_at(1)!.reason == .toolchain_changed
	assert p_multi.entry_at(2)!.name == 'z_new'
	assert p_multi.entry_at(2)!.reason == .target_added
}

fn test_build_graph_limits_boundaries_reason_determinism_and_ownership() ! {
	// 1. Representability ceiling fails closed with err_limit_exceeded
	if _ := (BuildGraphLimits{
		max_targets:            max_graph_targets + 1
		max_edges:              10
		max_inputs_per_target:  10
		max_outputs_per_target: 10
		max_flags_per_target:   10
	}).validate()
	{
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// 2. Exact boundary checks: max_targets=2, max_edges=1 (dedup explicit+gen!), combined max_inputs_per_target=2
	in_a := [BuildInput{
		path:     'src/a.v'
		digest:   inv_test_digest(1)
		byte_len: 10
	}]
	go_a := ['gen/a.v']
	in_b := [BuildInput{
		path:     'src/b.v'
		digest:   inv_test_digest(2)
		byte_len: 10
	}]
	gi_b := ['gen/a.v']
	d_b := ['a']
	fl_b := ['-prod']
	specs2 := [
		BuildTargetSpec{
			name:              'a'
			version:           '0.1.0'
			toolchain:         inv_test_pin()
			mode:              .gc_none_prod
			isolation:         .strict_hermetic
			inputs:            in_a
			generated_outputs: go_a
		},
		BuildTargetSpec{
			name:             'b'
			version:          '0.1.0'
			toolchain:        inv_test_pin()
			mode:             .gc_none_prod
			isolation:        .strict_hermetic
			flags:            fl_b
			deps:             d_b
			inputs:           in_b
			generated_inputs: gi_b
		},
	]
	defer {
		unsafe {
			in_a.free()
			(&array(&go_a)).free()
			in_b.free()
			(&array(&gi_b)).free()
			(&array(&d_b)).free()
			(&array(&fl_b)).free()
			specs2.free()
		}
	}

	exact_lim := BuildGraphLimits{
		max_targets:            2
		max_edges:              1
		max_inputs_per_target:  2
		max_outputs_per_target: 1
		max_flags_per_target:   1
	}
	mut g_exact := new_build_graph(specs2, exact_lim)!
	assert g_exact.target_count() == 2
	assert g_exact.edge_count() == 1

	// 3. Reason determinism across permuted changed_inputs on same target ('a' owns src/a.v AND produces gen/a.v)
	perm1 := ['src/a.v', 'gen/a.v']
	perm2 := ['gen/a.v', 'src/a.v']
	defer {
		unsafe {
			(&array(&perm1)).free()
			(&array(&perm2)).free()
		}
	}
	mut p1 := plan_invalidation(&g_exact, InvalidationRequest{
		changed_inputs:       perm1
		unknown_input_policy: .reject
	})!
	mut p2 := plan_invalidation(&g_exact, InvalidationRequest{
		changed_inputs:       perm2
		unknown_input_policy: .reject
	})!
	// Destroy graph BEFORE reading plans to verify independent ownership under LSan!
	g_exact.destroy()
	assert p1.invalidated_count() == 2 && p2.invalidated_count() == 2
	assert p1.entry_at(0)!.name == p2.entry_at(0)!.name
	assert p1.entry_at(0)!.reason == p2.entry_at(0)!.reason
	assert p1.entry_at(0)!.reason == .input_changed
	assert p1.entry_at(1)!.reason == p2.entry_at(1)!.reason
	p1.destroy()
	p1.destroy() // idempotent on populated plan
	p2.destroy()

	// 4. N+1 rejections fail closed cleanly under LSan rollback
	if mut bad := new_build_graph(specs2, BuildGraphLimits{
		...exact_lim
		max_targets: 1
	})
	{
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	if mut bad := new_build_graph(specs2, BuildGraphLimits{
		...exact_lim
		max_inputs_per_target: 1
	})
	{
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Exceed max_edges after partial allocation
	specs3 := [
		make_target('a', []string{}, []BuildInput{}, []string{}, []string{}),
		make_target('b', d_b, []BuildInput{}, []string{}, []string{}),
		make_target('c', d_b, []BuildInput{}, []string{}, []string{}),
	]
	defer {
		unsafe { specs3.free() }
	}
	if mut bad := new_build_graph(specs3, BuildGraphLimits{
		...exact_lim
		max_targets: 3
		max_edges:   1
	})
	{
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}
