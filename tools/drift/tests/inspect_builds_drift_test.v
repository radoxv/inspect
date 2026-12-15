module main

import base.errors
import drift_v
import inspect
import inspect.builds
import x.json2

fn drift_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn drift_limits() builds.BuildLimits {
	return builds.BuildLimits{
		max_deps:           16
		max_c_deps:         8
		max_inputs:         32
		max_flags:          16
		max_cache_entries:  16
		max_artifact_bytes: 65536
	}
}

fn drift_graph_limits() builds.BuildGraphLimits {
	return builds.BuildGraphLimits{
		max_targets:            32
		max_edges:              128
		max_inputs_per_target:  16
		max_outputs_per_target: 16
		max_flags_per_target:   16
	}
}

fn drift_make_target(name string, deps []string, inputs []builds.BuildInput, gen_outs []string, gen_ins []string) builds.BuildTargetSpec {
	return builds.BuildTargetSpec{
		name:              name
		version:           '0.1.0'
		toolchain:         drift_pin()
		mode:              .gc_none_prod
		isolation:         .strict_hermetic
		deps:              deps
		inputs:            inputs
		generated_outputs: gen_outs
		generated_inputs:  gen_ins
	}
}

fn drift_diamond_graph(d1 inspect.Digest, d2 inspect.Digest, d3 inspect.Digest) !builds.BuildGraph {
	d_app := ['lib_b', 'lib_c']
	gi_app := ['gen/schema.v']
	in_iso := [
		builds.BuildInput{
			path:     'src/iso.v'
			digest:   d3
			byte_len: 10
		},
	]
	d_c := ['core']
	go_c := ['gen/schema.v']
	d_b := ['core']
	in_b := [
		builds.BuildInput{
			path:     'src/b.v'
			digest:   d2
			byte_len: 20
		},
	]
	in_core := [
		builds.BuildInput{
			path:     'src/core.v'
			digest:   d1
			byte_len: 30
		},
	]
	specs := [
		drift_make_target('app', d_app, []builds.BuildInput{}, []string{}, gi_app),
		drift_make_target('isolated', []string{}, in_iso, []string{}, []string{}),
		drift_make_target('lib_c', d_c, []builds.BuildInput{}, go_c, []string{}),
		drift_make_target('lib_b', d_b, in_b, []string{}, []string{}),
		drift_make_target('core', []string{}, in_core, []string{}, []string{}),
	]
	defer {
		unsafe {
			(&array(&d_app)).free()
			(&array(&gi_app)).free()
			in_iso.free()
			(&array(&d_c)).free()
			(&array(&go_c)).free()
			(&array(&d_b)).free()
			in_b.free()
			in_core.free()
			specs.free()
		}
	}
	return builds.new_build_graph(specs, drift_graph_limits())
}

fn reason_name(r builds.InvalidationReason) string {
	return match r {
		.unset { 'unset' }
		.direct_target_change { 'direct_target_change' }
		.input_changed { 'input_changed' }
		.generated_input_changed { 'generated_input_changed' }
		.transitive_dependent { 'transitive_dependent' }
		.spec_changed { 'spec_changed' }
		.dependency_changed { 'dependency_changed' }
		.target_added { 'target_added' }
		.toolchain_changed { 'toolchain_changed' }
		.flags_changed { 'flags_changed' }
		.unknown_input_conservative { 'unknown_input_conservative' }
	}
}

fn run_builds_case(mut ctx drift_v.DriftContext, case_id string) ! {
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
	mut hex_out := ''
	mut observed_writes := []string{}

	d1 := inspect.sha256_bytes([u8(1), 2, 3])
	d2 := inspect.sha256_bytes([u8(4), 5, 6])
	d3 := inspect.sha256_bytes([u8(7), 8, 9])

	match op {
		'builds_plan_acyclic_canonical' {
			dep_leaf := builds.DepLock{
				name:           'leaf'
				repo_url:       'https://github.com/radoxv/leaf'
				version:        '0.1.0'
				commit_sha:     'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
				content_digest: d1
				deps:           []string{}
			}
			dep_root := builds.DepLock{
				name:           'root'
				repo_url:       'https://github.com/radoxv/root'
				version:        '0.2.0'
				commit_sha:     'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
				content_digest: d2
				deps:           ['leaf']
			}
			in_a := builds.BuildInput{
				path:     'a.v'
				digest:   d3
				byte_len: 10
			}
			in_b := builds.BuildInput{
				path:     'b.v'
				digest:   d1
				byte_len: 20
			}
			mut p1 := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .gc_none_prod
				isolation: .strict_hermetic
				flags:     ['-gc', 'none']
				deps:      [dep_root, dep_leaf]
				inputs:    [in_b, in_a]
			}, drift_limits())!
			defer {
				p1.destroy()
			}
			mut p2 := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .gc_none_prod
				isolation: .strict_hermetic
				flags:     ['-gc', 'none']
				deps:      [dep_leaf, dep_root]
				inputs:    [in_a, in_b]
			}, drift_limits())!
			defer {
				p2.destroy()
			}
			int_out = i64(p1.dep_count())
			o0 := p1.dep_order_at(0)!
			o1 := p1.dep_order_at(1)!
			text_out = '${o0}->${o1}'
			bool_out = p1.cache_key().equal(p2.cache_key())
			observed_writes = ['builds_state']
		}
		'builds_plan_flag_sensitivity' {
			base_spec := builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .gc_none_prod
				isolation: .strict_hermetic
				flags:     ['-gc', 'none']
			}
			mut p_base := builds.plan_build(base_spec, drift_limits())!
			defer {
				p_base.destroy()
			}
			mut p_flag := builds.plan_build(builds.BuildSpec{
				...base_spec
				flags: ['-gc', 'none', '-prod']
			}, drift_limits())!
			defer {
				p_flag.destroy()
			}
			mut p_cc := builds.plan_build(builds.BuildSpec{
				...base_spec
				toolchain: inspect.ToolchainPin{
					...drift_pin()
					c_compiler: 'clang'
				}
			}, drift_limits())!
			defer {
				p_cc.destroy()
			}
			bool_out = !p_base.cache_key().equal(p_flag.cache_key())
			bool_sec = !p_base.cache_key().equal(p_cc.cache_key())
			observed_writes = ['builds_state']
		}
		'builds_plan_bad_toolchain' {
			bad_pin := inspect.ToolchainPin{
				v_version:   '0.5.3'
				v_commit:    'invalid-commit'
				c_compiler:  'gcc'
				target_os:   'linux'
				target_arch: 'x86_64'
			}
			if mut p := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: bad_pin
				mode:      .debug
				isolation: .strict_hermetic
			}, drift_limits())
			{
				p.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'builds_plan_unpinned_dep' {
			if mut p := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .debug
				isolation: .strict_hermetic
				deps:      [
					builds.DepLock{
						name:           'bad'
						repo_url:       'https://github.com/radoxv/bad'
						version:        '0.1.0'
						commit_sha:     'short'
						content_digest: d1
					},
				]
			}, drift_limits())
			{
				p.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'builds_plan_cyclic_dep' {
			if mut p := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .debug
				isolation: .strict_hermetic
				deps:      [
					builds.DepLock{
						name:           'a'
						repo_url:       'https://github.com/radoxv/a'
						version:        '0.1.0'
						commit_sha:     'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
						content_digest: d1
						deps:           ['b']
					},
					builds.DepLock{
						name:           'b'
						repo_url:       'https://github.com/radoxv/b'
						version:        '0.1.0'
						commit_sha:     'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
						content_digest: d2
						deps:           ['a']
					},
				]
			}, drift_limits())
			{
				p.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'builds_cache_freeze_hit_and_deny' {
			mut p := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .gc_none_prod
				isolation: .strict_hermetic
			}, drift_limits())!
			defer {
				p.destroy()
			}
			mut cache := builds.new_cache(4, 4096, .read_write)!
			defer {
				cache.destroy()
			}
			payload := [u8(1), 2, 3, 4]
			mut art := builds.record_artifact(&p, mut cache, 'bin/app', payload)!
			defer {
				art.destroy()
			}
			cache.freeze()!
			if hit := builds.lookup(&p, mut cache) {
				bool_out = hit.payload_view == payload
			}
			mut tmp_cache := builds.new_cache(2, 4096, .disabled)!
			defer {
				tmp_cache.destroy()
			}
			alt_payload := [u8(9), 8, 7, 6]
			mut alt_art := builds.record_artifact(&p, mut tmp_cache, 'bin/app', alt_payload)!
			defer {
				alt_art.destroy()
			}
			if _ := cache.put(&alt_art) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(cache.len())
			int_sec = i64(cache.hits())
			if cache.misses() != 0 {
				bool_out = false
			}
			if post_hit := cache.get(p.cache_key()) {
				if post_hit.payload_view != payload {
					bool_out = false
				}
			} else {
				bool_out = false
			}
			if cache.len() != 1 || cache.hits() != 2 || cache.misses() != 0 {
				bool_out = false
			}
			observed_writes = ['builds_state']
		}
		'builds_cache_frame_roundtrip' {
			mut p := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .gc_none_prod
				isolation: .strict_hermetic
			}, drift_limits())!
			defer {
				p.destroy()
			}
			mut cache := builds.new_cache(2, 4096, .disabled)!
			defer {
				cache.destroy()
			}
			payload := [u8(0x10), 0x20, 0x30, 0x40]
			mut art := builds.record_artifact(&p, mut cache, 'bin/app', payload)!
			defer {
				art.destroy()
			}
			mut wire := []u8{len: 256}
			defer {
				unsafe { wire.free() }
			}
			n := builds.encode_entry_into(&art, mut wire)!
			mut dec := builds.decode_entry(wire[..n], 4096)!
			defer {
				dec.destroy()
			}
			bool_out = dec.digest().equal(art.digest()) && dec.cache_key().equal(art.cache_key())
				&& dec.payload_view() == payload
			observed_writes = ['builds_out']
		}
		'builds_cache_frame_corrupt' {
			mut p := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .gc_none_prod
				isolation: .strict_hermetic
			}, drift_limits())!
			defer {
				p.destroy()
			}
			mut cache := builds.new_cache(2, 4096, .disabled)!
			defer {
				cache.destroy()
			}
			payload := [u8(0x10), 0x20, 0x30, 0x40]
			mut art := builds.record_artifact(&p, mut cache, 'bin/app', payload)!
			defer {
				art.destroy()
			}
			mut wire := []u8{len: 256}
			defer {
				unsafe { wire.free() }
			}
			n := builds.encode_entry_into(&art, mut wire)!
			wire[n / 2] ^= u8(0x01)
			if mut bad := builds.decode_entry(wire[..n], 4096) {
				bad.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'builds_cache_encode_too_small' {
			mut p := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .gc_none_prod
				isolation: .strict_hermetic
			}, drift_limits())!
			defer {
				p.destroy()
			}
			mut cache := builds.new_cache(2, 4096, .disabled)!
			defer {
				cache.destroy()
			}
			payload := [u8(0x10), 0x20, 0x30, 0x40]
			mut art := builds.record_artifact(&p, mut cache, 'bin/app', payload)!
			defer {
				art.destroy()
			}
			mut dst := []u8{len: 8, init: u8(0x5a)}
			defer {
				unsafe { dst.free() }
			}
			orig_len := dst.len
			orig_bytes := dst.clone()
			defer {
				unsafe { orig_bytes.free() }
			}
			if _ := builds.encode_entry_into(&art, mut dst) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			mut untouched := dst.len == orig_len
			if untouched {
				for i in 0 .. orig_len {
					if dst[i] != orig_bytes[i] {
						untouched = false
						break
					}
				}
			}
			bool_out = untouched
		}
		'builds_plan_unset_mode' {
			if mut p := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .unset
				isolation: .strict_hermetic
			}, drift_limits())
			{
				p.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'builds_inv_reverse_closure' {
			mut g := drift_diamond_graph(d1, d2, d3)!
			defer {
				g.destroy()
			}
			chg := ['src/core.v']
			defer {
				unsafe { (&array(&chg)).free() }
			}
			mut plan := builds.plan_invalidation(&g, builds.InvalidationRequest{
				changed_inputs:       chg
				unknown_input_policy: .reject
			})!
			defer {
				plan.destroy()
			}
			int_out = i64(plan.invalidated_count())
			int_sec = i64(plan.unchanged_count())
			bool_out = plan.is_full_rebuild()
			bool_sec = !plan.contains('isolated')
			t0 := plan.target_at(0)!
			t1 := plan.target_at(1)!
			t2 := plan.target_at(2)!
			t3 := plan.target_at(3)!
			text_out = '${t0}->${t1}->${t2}->${t3}'
			observed_writes = ['builds_state']
		}
		'builds_inv_toolchain_change' {
			mut g := drift_diamond_graph(d1, d2, d3)!
			defer {
				g.destroy()
			}
			mut plan := builds.plan_invalidation(&g, builds.InvalidationRequest{
				toolchain_changed:    true
				unknown_input_policy: .reject
			})!
			defer {
				plan.destroy()
			}
			int_out = i64(plan.invalidated_count())
			int_sec = i64(plan.unchanged_count())
			bool_out = plan.is_full_rebuild()
			e0 := plan.entry_at(0)!
			text_out = reason_name(e0.reason).clone()
			observed_writes = ['builds_state']
		}
		'builds_inv_removed_dep' {
			db_old := ['a', 'helper']
			db_new := ['a']
			dc := ['b']
			sp_old := [
				drift_make_target('a', []string{}, []builds.BuildInput{}, []string{}, []string{}),
				drift_make_target('helper', []string{}, []builds.BuildInput{}, []string{},
					[]string{}),
				drift_make_target('b', db_old, []builds.BuildInput{}, []string{}, []string{}),
				drift_make_target('c', dc, []builds.BuildInput{}, []string{}, []string{}),
				drift_make_target('other', []string{}, []builds.BuildInput{}, []string{},
					[]string{}),
			]
			sp_new := [
				drift_make_target('a', []string{}, []builds.BuildInput{}, []string{}, []string{}),
				drift_make_target('helper', []string{}, []builds.BuildInput{}, []string{},
					[]string{}),
				drift_make_target('b', db_new, []builds.BuildInput{}, []string{}, []string{}),
				drift_make_target('c', dc, []builds.BuildInput{}, []string{}, []string{}),
				drift_make_target('other', []string{}, []builds.BuildInput{}, []string{},
					[]string{}),
			]
			defer {
				unsafe {
					(&array(&db_old)).free()
					(&array(&db_new)).free()
					(&array(&dc)).free()
					sp_old.free()
					sp_new.free()
				}
			}
			mut g_old := builds.new_build_graph(sp_old, drift_graph_limits())!
			defer {
				g_old.destroy()
			}
			mut g_new := builds.new_build_graph(sp_new, drift_graph_limits())!
			defer {
				g_new.destroy()
			}
			mut plan := builds.plan_invalidation_diff(&g_old, &g_new, []string{}, .reject)!
			defer {
				plan.destroy()
			}
			int_out = i64(plan.invalidated_count())
			int_sec = i64(plan.unchanged_count())
			t0 := plan.target_at(0)!
			t1 := plan.target_at(1)!
			text_out = '${t0}->${t1}'
			e0 := plan.entry_at(0)!
			bool_out = e0.reason == .dependency_changed
			observed_writes = ['builds_state']
		}
		'builds_inv_generated_input' {
			mut g := drift_diamond_graph(d1, d2, d3)!
			defer {
				g.destroy()
			}
			chg := ['gen/schema.v']
			defer {
				unsafe { (&array(&chg)).free() }
			}
			mut plan := builds.plan_invalidation(&g, builds.InvalidationRequest{
				changed_inputs:       chg
				unknown_input_policy: .reject
			})!
			defer {
				plan.destroy()
			}
			int_out = i64(plan.invalidated_count())
			int_sec = i64(plan.unchanged_count())
			t0 := plan.target_at(0)!
			t1 := plan.target_at(1)!
			text_out = '${t0}->${t1}'
			e1 := plan.entry_at(1)!
			bool_out = e1.reason == .generated_input_changed
			observed_writes = ['builds_state']
		}
		'builds_inv_unknown_conservative' {
			mut g := drift_diamond_graph(d1, d2, d3)!
			defer {
				g.destroy()
			}
			chg := ['external/untracked.v']
			defer {
				unsafe { (&array(&chg)).free() }
			}
			mut plan := builds.plan_invalidation(&g, builds.InvalidationRequest{
				changed_inputs:       chg
				unknown_input_policy: .rebuild_all_conservative
			})!
			defer {
				plan.destroy()
			}
			int_out = i64(plan.invalidated_count())
			int_sec = i64(plan.unchanged_count())
			bool_out = plan.is_full_rebuild()
			e0 := plan.entry_at(0)!
			text_out = reason_name(e0.reason).clone()
			observed_writes = ['builds_state']
		}
		'builds_inv_unknown_reject' {
			mut g := drift_diamond_graph(d1, d2, d3)!
			defer {
				g.destroy()
			}
			pre_targets := g.target_count()
			pre_edges := g.edge_count()
			chg := ['external/untracked.v']
			defer {
				unsafe { (&array(&chg)).free() }
			}
			if mut plan := builds.plan_invalidation(&g, builds.InvalidationRequest{
				changed_inputs:       chg
				unknown_input_policy: .reject
			})
			{
				plan.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			assert g.target_count() == pre_targets && g.edge_count() == pre_edges
		}
		'builds_inv_graph_cycle' {
			da := ['b']
			db := ['a']
			cyc := [
				drift_make_target('a', da, []builds.BuildInput{}, []string{}, []string{}),
				drift_make_target('b', db, []builds.BuildInput{}, []string{}, []string{}),
			]
			defer {
				unsafe {
					(&array(&da)).free()
					(&array(&db)).free()
					cyc.free()
				}
			}
			if mut g := builds.new_build_graph(cyc, drift_graph_limits()) {
				g.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'builds_inv_unknown_target' {
			mut g := drift_diamond_graph(d1, d2, d3)!
			defer {
				g.destroy()
			}
			pre_targets := g.target_count()
			pre_edges := g.edge_count()
			chg := ['nonexistent']
			defer {
				unsafe { (&array(&chg)).free() }
			}
			if mut plan := builds.plan_invalidation(&g, builds.InvalidationRequest{
				changed_targets:      chg
				unknown_input_policy: .reject
			})
			{
				plan.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			assert g.target_count() == pre_targets && g.edge_count() == pre_edges
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut frame_map := map[string]json2.Any{}
	if 'builds_state' !in observed_writes {
		frame_map['builds_state'] = json2.Any(0)
	}
	if 'builds_out' !in observed_writes {
		frame_map['builds_out'] = json2.Any(0)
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
	obs_map['hex_output'] = json2.Any(hex_out)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
			if text_out != '' {
				text_out.free()
			}
			if hex_out != '' {
				hex_out.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_inspect_builds_contract() ! {
	cases := [
		'plan-build-validates-dag-and-computes-canonical-key',
		'plan-build-flag-and-cc-change-alters-cache-key',
		'plan-build-invalid-toolchain-maps-local-error',
		'plan-build-unpinned-dependency-fails-closed',
		'plan-build-cyclic-dependencies-fails-closed',
		'cache-populated-freeze-serves-hit-and-rejects-overwrite-atomically',
		'cache-crc32c-frame-roundtrip-exact',
		'cache-crc32c-frame-corrupt-rejected-without-writes',
		'cache-encode-undersized-buffer-atomic',
		'plan-unset-mode-fails-closed',
		'invalidation-reverse-closure-canonical-topo',
		'invalidation-toolchain-change-rebuilds-all',
		'invalidation-diff-removed-dependency-propagates',
		'invalidation-generated-input-propagates',
		'invalidation-unknown-input-conservative-rebuilds-all',
		'invalidation-unknown-input-reject-fails-closed',
		'invalidation-graph-cycle-fails-closed',
		'invalidation-unknown-target-fails-closed',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'inspect-builds'
		test:     'tools.drift.tests.inspect_builds_drift_test#test_inspect_builds_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_builds_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
