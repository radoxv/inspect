module main

import base.errors
import drift_v
import inspect
import inspect.architecture
import x.json2

fn arch_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn arch_src_limits() inspect.SourceLimits {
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

fn arch_graph_limits() architecture.GraphLimits {
	return architecture.GraphLimits{
		max_nodes:      32
		max_edges:      64
		max_cycles:     16
		max_violations: 32
	}
}

fn join_with_arrow(items []string) string {
	if items.len == 0 {
		return ''
	}
	mut total := 0
	for i, s in items {
		total += s.len
		if i > 0 {
			total += 2
		}
	}
	mut buf := []u8{len: total}
	mut pos := 0
	for i, s in items {
		if i > 0 {
			buf[pos] = `-`
			buf[pos + 1] = `>`
			pos += 2
		}
		for j in 0 .. s.len {
			buf[pos] = s[j]
			pos++
		}
	}
	return unsafe { buf.bytestr() }
}

fn run_arch_case(mut ctx drift_v.DriftContext, case_id string) ! {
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

	match op {
		'arch_topo_acyclic' {
			mut g := architecture.from_edges(['app', 'mid', 'leaf'], [
				architecture.DependencyEdge{
					from_module: 'app'
					to_module:   'mid'
				},
				architecture.DependencyEdge{
					from_module: 'mid'
					to_module:   'leaf'
				},
			], arch_graph_limits())!
			defer {
				g.destroy()
			}
			bool_out = g.is_acyclic()
			mut topo := g.topological_order()!
			defer {
				topo.destroy()
			}
			int_out = i64(topo.len())
			mut items := []string{cap: topo.len()}
			defer {
				unsafe { (&array(&items)).free() }
			}
			for i in 0 .. topo.len() {
				items << topo.at(i)!
			}
			text_out = join_with_arrow(items)
			observed_writes = ['arch_state']
		}
		'arch_topo_cyclic' {
			mut g := architecture.from_edges(['a', 'b'], [
				architecture.DependencyEdge{
					from_module: 'a'
					to_module:   'b'
				},
				architecture.DependencyEdge{
					from_module: 'b'
					to_module:   'a'
				},
			], arch_graph_limits())!
			defer {
				g.destroy()
			}
			bool_out = g.is_acyclic()
			int_out = i64(g.cycle_count())
			if g.cycle_count() > 0 {
				c0 := g.cycle_at(0)!
				text_out = join_with_arrow(c0.modules)
			}
			if mut tl := g.topological_order() {
				tl.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'arch_rule_deny_direct' {
			mut g := architecture.from_edges(['core', 'ui'], [
				architecture.DependencyEdge{
					from_module: 'core'
					to_module:   'ui'
				},
			], arch_graph_limits())!
			defer {
				g.destroy()
			}
			mut rep := architecture.check_rules(&g, [
				architecture.ArchitectureRule{
					id:          'no-core-to-ui'
					from_prefix: 'core'
					to_prefix:   'ui'
					action:      .deny
					scope:       .direct_only
					reason:      'core cannot import ui'
				},
			], 16)!
			defer {
				rep.destroy()
			}
			bool_out = rep.passed()
			int_out = i64(rep.violation_count())
			if rep.violation_count() > 0 {
				v0 := rep.violation_at(0)!
				text_out = v0.rule_id.clone()
			}
			observed_writes = ['arch_state']
		}
		'arch_rule_deny_transitive' {
			mut g := architecture.from_edges(['app', 'mid', 'leaf'], [
				architecture.DependencyEdge{
					from_module: 'app'
					to_module:   'mid'
				},
				architecture.DependencyEdge{
					from_module: 'mid'
					to_module:   'leaf'
				},
			], arch_graph_limits())!
			defer {
				g.destroy()
			}
			mut rep := architecture.check_rules(&g, [
				architecture.ArchitectureRule{
					id:          'no-trans-leaf'
					from_prefix: 'app'
					to_prefix:   'leaf'
					action:      .deny
					scope:       .transitive
					reason:      'app cannot transitively depend on leaf'
				},
			], 16)!
			defer {
				rep.destroy()
			}
			bool_out = rep.passed()
			int_out = i64(rep.violation_count())
			if rep.violation_count() > 0 {
				v0 := rep.violation_at(0)!
				text_out = v0.rule_id.clone()
			}
			observed_writes = ['arch_state']
		}
		'arch_rule_unset_action' {
			mut g := architecture.from_edges(['a', 'b'], [
				architecture.DependencyEdge{
					from_module: 'a'
					to_module:   'b'
				},
			], arch_graph_limits())!
			defer {
				g.destroy()
			}
			if mut rep := architecture.check_rules(&g, [
				architecture.ArchitectureRule{
					id:          'bad-rule'
					from_prefix: 'a'
					to_prefix:   'b'
					action:      .unset
					scope:       .direct_only
					reason:      'unset action'
				},
			], 16)
			{
				rep.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'arch_transitive_unknown_module' {
			target := ctx.when_str(case_id, 'text_arg')!
			mut g := architecture.from_edges(['a', 'b'], [
				architecture.DependencyEdge{
					from_module: 'a'
					to_module:   'b'
				},
			], arch_graph_limits())!
			defer {
				g.destroy()
			}
			if mut td := g.transitive_deps(target) {
				td.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'arch_unsafe_audit_unconfined' {
			mut proj := inspect.parse_project(arch_pin(), [
				inspect.SourceInput{
					path:    'unconfined.v'
					content: 'module unconfined\nfn f() {\n\tunsafe { _ = 1 }\n}\n'
				},
			], arch_src_limits())!
			defer {
				proj.destroy()
			}
			mut rep := architecture.audit_unsafe(&proj, architecture.UnsafeAuditConfig{
				confinement:     .allowlist_only
				c_ffi_policy:    .forbid_c_ffi
				allowed_modules: ['confined_only']
				max_sites:       16
			})!
			defer {
				rep.destroy()
			}
			int_out = i64(rep.unconfined_count())
			bool_out = rep.passed()
			bool_sec = rep.claims_complete_safety()
			observed_writes = ['arch_state']
		}
		'arch_unsafe_canonical_ids' {
			mut proj := inspect.parse_project(arch_pin(), [
				inspect.SourceInput{ path: 'src/a/internal/a.c.v', content: 'module internal\nfn C.call()\nfn f() { unsafe { nil } }\n' },
				inspect.SourceInput{ path: 'b/internal/b.v', content: 'module internal\nfn f() { unsafe { nil } }\n' },
				inspect.SourceInput{ path: 'main.v', content: 'module main\nimport a.internal\n' },
			], arch_src_limits())!
			defer { proj.destroy() }
			mut rep := architecture.audit_unsafe(&proj, architecture.UnsafeAuditConfig{
				confinement:     .allowlist_only
				c_ffi_policy:    .allow_c_ffi
				allowed_modules: ['a.internal']
				max_sites:       3
			})!
			defer { rep.destroy() }
			int_out = i64(rep.unconfined_count())
			int_sec = i64(rep.total_sites())
			last := rep.site_at(2)!
			bool_out = rep.site_at(0)!.id == 0 && rep.site_at(1)!.id == 1 && last.id == 2
				&& proj.decl_at(last.enclosing_decl_id)!.name == 'C.call'
			observed_writes = ['arch_state']
		}
		'arch_unsafe_empty_allowlist' {
			mut proj := inspect.parse_project(arch_pin(), [
				inspect.SourceInput{
					path:    'a.v'
					content: 'module a\nfn f() {}\n'
				},
			], arch_src_limits())!
			defer {
				proj.destroy()
			}
			if mut rep := architecture.audit_unsafe(&proj, architecture.UnsafeAuditConfig{
				confinement:     .allowlist_only
				c_ffi_policy:    .forbid_c_ffi
				allowed_modules: []string{}
				max_sites:       16
			})
			{
				rep.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'arch_graph_uninitialized' {
			g := architecture.DependencyGraph{}
			if mut tl := g.topological_order() {
				tl.destroy()
				ok = true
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
	if 'arch_state' !in observed_writes {
		frame_map['arch_state'] = json2.Any(0)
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
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_inspect_architecture_contract() ! {
	cases := [
		'acyclic-dag-topological-order',
		'cyclic-graph-reports-cycle-and-rejects-topo',
		'deny-direct-rule-flags-forbidden-edge',
		'deny-transitive-rule-catches-indirect-path',
		'unset-rule-action-fails-closed',
		'unknown-module-transitive-deps-fails-closed',
		'unsafe-audit-flags-unconfined-module-and-disclaims-safety',
		'unsafe-audit-empty-allowlist-fails-closed',
		'unsafe-confinement-uses-canonical-module-and-site-ids',
		'uninitialized-graph-fails-closed',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'inspect-architecture'
		test:     'tools.drift.tests.inspect_architecture_drift_test#test_inspect_architecture_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_arch_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
