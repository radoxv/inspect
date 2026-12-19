module main

import base.errors
import drift_v
import inspect
import inspect.effects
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

fn drift_limits() inspect.SourceLimits {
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

fn drift_chain_src(n int) string {
	mut buf := []u8{cap: n * 48 + 32}
	unsafe { buf.flags.set(.noslices) }
	hdr := 'module chain\n\n'
	for i in 0 .. hdr.len {
		buf << hdr[i]
	}
	for i in 0 .. n - 1 {
		s := 'fn f_${i}() {\n\tf_${i + 1}()\n}\n'
		for k in 0 .. s.len {
			buf << s[k]
		}
		unsafe { s.free() }
	}
	tail := 'fn f_${n - 1}() {\n\tunsafe {\n\t\t_ = 1\n\t}\n}\n'
	for k in 0 .. tail.len {
		buf << tail[k]
	}
	unsafe { tail.free() }
	res := buf.bytestr()
	unsafe { buf.free() }
	return res
}

fn run_effects_case(mut ctx drift_v.DriftContext, case_id string) ! {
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
		'effects_set_union' {
			a := effects.new_effect_set(effects.effect_alloc)!
			b := effects.new_effect_set(effects.effect_io)!
			u := a.union_with(b)!
			bool_out = u.has(.alloc_fx)
			bool_sec = u.has(.io_fx)
		}
		'effects_set_invalid_bits' {
			if _ := effects.new_effect_set(u32(1) << 10) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'effects_audit_transitive_unsafe' {
			src := 'module m\n\nfn callee() {\n\tunsafe {\n\t\t_ = 1\n\t}\n}\n\nfn caller() {\n\tcallee()\n}\n'
			mut proj := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{
					path:    't.v'
					content: src
				},
			], drift_limits())!
			defer {
				proj.destroy()
			}
			mut cg := inspect.build_call_graph(&proj)!
			defer {
				cg.destroy()
			}
			mut rep := effects.audit(&proj, &cg, effects.EffectPolicy{
				mode:               .inventory_only
				unknown_policy:     .record_only
				max_fixpoint_iters: 32
				max_diagnostics:    32
				forbid_effects:     effects.effect_none
			})!
			defer {
				rep.destroy()
			}
			f_caller := rep.find_function('m', '', 'caller') or {
				return error('missing caller summary')
			}
			bool_out = f_caller.transitive.has(.unsafe_fx)
			bool_sec = rep.is_sound_effect_system()
			observed_writes = ['effects_state']
		}
		'effects_audit_unknown_edge' {
			src := 'module m\n\ninterface Runner {\n\trun()\n}\n\nfn entry(r Runner) {\n\tr.run()\n}\n'
			mut proj := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{
					path:    'u.v'
					content: src
				},
			], drift_limits())!
			defer {
				proj.destroy()
			}
			mut cg := inspect.build_call_graph(&proj)!
			defer {
				cg.destroy()
			}
			mut rep := effects.audit(&proj, &cg, effects.EffectPolicy{
				mode:               .inventory_only
				unknown_policy:     .record_only
				max_fixpoint_iters: 32
				max_diagnostics:    32
				forbid_effects:     effects.effect_none
			})!
			defer {
				rep.destroy()
			}
			f_entry := rep.find_function('m', '', 'entry') or {
				return error('missing entry summary')
			}
			int_out = i64(rep.unknown_edge_count())
			bool_out = f_entry.transitive.has_unknown()
			bool_sec = rep.is_sound_effect_system()
			observed_writes = ['effects_state']
		}
		'effects_audit_forbid_unsafe' {
			src := 'module m\n\nfn caller() {\n\tunsafe {\n\t\t_ = 1\n\t}\n}\n'
			mut proj := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{
					path:    'f.v'
					content: src
				},
			], drift_limits())!
			defer {
				proj.destroy()
			}
			mut cg := inspect.build_call_graph(&proj)!
			defer {
				cg.destroy()
			}
			mut rep := effects.audit(&proj, &cg, effects.EffectPolicy{
				mode:               .enforce_forbid_mask
				unknown_policy:     .record_only
				max_fixpoint_iters: 32
				max_diagnostics:    32
				forbid_effects:     effects.effect_unsafe
			})!
			defer {
				rep.destroy()
			}
			bool_out = rep.passed()
			int_out = i64(rep.diagnostic_count())
			if rep.diagnostic_count() > 0 {
				d0 := rep.diagnostic_at(0)!
				text_out = d0.decl_name.clone()
			}
			observed_writes = ['effects_state']
		}
		'effects_audit_pure_fn' {
			src := 'module m\n\nfn add(a int, b int) int {\n\treturn a + b\n}\n'
			mut proj := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{
					path:    'p.v'
					content: src
				},
			], drift_limits())!
			defer {
				proj.destroy()
			}
			mut cg := inspect.build_call_graph(&proj)!
			defer {
				cg.destroy()
			}
			mut rep := effects.audit(&proj, &cg, effects.EffectPolicy{
				mode:               .inventory_only
				unknown_policy:     .record_only
				max_fixpoint_iters: 32
				max_diagnostics:    32
				forbid_effects:     effects.effect_none
			})!
			defer {
				rep.destroy()
			}
			f_add := rep.find_function('m', '', 'add') or { return error('missing add summary') }
			bool_out = f_add.transitive.is_pure_observed()
			bool_sec = rep.is_sound_effect_system()
			observed_writes = ['effects_state']
		}
		'effects_audit_project_mismatch' {
			mut p1 := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{
					path:    'a.v'
					content: 'module a\nfn f() int {\n\treturn 1\n}\n'
				},
			], drift_limits())!
			defer {
				p1.destroy()
			}
			mut p2 := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{
					path:    'b.v'
					content: 'module b\nfn g() int {\n\treturn 2\n}\n'
				},
			], drift_limits())!
			defer {
				p2.destroy()
			}
			mut cg2 := inspect.build_call_graph(&p2)!
			defer {
				cg2.destroy()
			}
			if mut r := effects.audit(&p1, &cg2, effects.EffectPolicy{
				mode:               .inventory_only
				unknown_policy:     .record_only
				max_fixpoint_iters: 32
				max_diagnostics:    32
				forbid_effects:     effects.effect_none
			})
			{
				r.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'effects_audit_unset_mode' {
			mut proj := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{
					path:    'a.v'
					content: 'module a\nfn f() int {\n\treturn 1\n}\n'
				},
			], drift_limits())!
			defer {
				proj.destroy()
			}
			mut cg := inspect.build_call_graph(&proj)!
			defer {
				cg.destroy()
			}
			if mut r := effects.audit(&proj, &cg, effects.EffectPolicy{
				mode:               .unset
				unknown_policy:     .record_only
				max_fixpoint_iters: 32
				max_diagnostics:    32
				forbid_effects:     effects.effect_none
			})
			{
				r.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'effects_audit_unowned_unsafe' {
			mut proj := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{ path: 'm.v', content: 'module m\n__global g = unsafe { nil }\nfn f() {}\n' },
			], drift_limits())!
			defer { proj.destroy() }
			mut cg := inspect.build_call_graph(&proj)!
			defer { cg.destroy() }
			if mut report := effects.audit(&proj, &cg, effects.EffectPolicy{
				mode:               .inventory_only
				unknown_policy:     .record_only
				max_fixpoint_iters: 32
				max_diagnostics:    32
			}) {
				report.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'effects_canonical_lookup' {
			mut proj := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{ path: 'a/internal/a_nix.c.v', content: 'module internal\nfn f() {}\nfn variant() {}\n' },
				inspect.SourceInput{ path: 'a/internal/a_windows.c.v', content: 'module internal\nfn variant() {}\n' },
				inspect.SourceInput{ path: 'b/internal/b.v', content: 'module internal\nfn f() {}\n' },
			], drift_limits())!
			defer { proj.destroy() }
			mut cg := inspect.build_call_graph(&proj)!
			defer { cg.destroy() }
			mut report := effects.audit(&proj, &cg, effects.EffectPolicy{
				mode:               .inventory_only
				unknown_policy:     .record_only
				max_fixpoint_iters: 32
				max_diagnostics:    32
			})!
			defer { report.destroy() }
			f := report.find_function('a.internal', '', 'f') or { return error('missing canonical function') }
			text_out = f.canonical_module.clone()
			bool_out = report.find_function('a.internal', '', 'variant') == none
				&& report.find_function('internal', '', 'f') == none
				&& report.find_function('b.internal', '', 'f') != none
			observed_writes = ['effects_state']
		}
		'effects_public_unsafe_exposure' {
			src := 'module m\npub fn entry() { leaf() }\n@[unsafe]\nfn leaf() { external_call() }\n'
			mut proj := inspect.parse_project(drift_pin(), [inspect.SourceInput{ path: 'm.v', content: src }], drift_limits())!
			defer { proj.destroy() }
			mut cg := inspect.build_call_graph(&proj)!
			defer { cg.destroy() }
			mut report := effects.project_public_unsafe(&proj, &cg, effects.ExposureLimits{
				max_entries:       2
				max_witness_steps: 4
			})!
			defer { report.destroy() }
			baseline := report.baseline_text()!
			defer { unsafe { baseline.free() } }
			int_out = i64(report.len())
			if report.len() > 0 {
				int_sec = i64(report.at(0)!.witness.len)
			}
			diff := report.compare_baseline(baseline)!
			bool_out = diff.added == 0 && diff.removed == 0
			bool_sec = report.passed()
			observed_writes = ['effects_state']
		}
		'effects_audit_uninitialized' {
			zero_proj := inspect.Project{}
			zero_cg := inspect.CallGraph{}
			if mut r := effects.audit(&zero_proj, &zero_cg, effects.EffectPolicy{
				mode:               .inventory_only
				unknown_policy:     .record_only
				max_fixpoint_iters: 32
				max_diagnostics:    32
				forbid_effects:     effects.effect_none
			})
			{
				r.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'effects_scc_deep_chain' {
			n := 100
			src := drift_chain_src(n)
			defer {
				unsafe { src.free() }
			}
			mut proj := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{
					path:    'chain.v'
					content: src
				},
			], inspect.SourceLimits{
				max_files:      8
				max_file_bytes: 1048576
				max_tokens:     16384
				max_decls:      512
				max_calls:      1024
				max_imports:    64
				max_body_facts: 1024
				max_findings:   512
			})!
			defer {
				proj.destroy()
			}
			mut cg := inspect.build_call_graph(&proj)!
			defer {
				cg.destroy()
			}
			mut rep_scc := effects.audit_with_propagation(&proj, &cg, effects.EffectPolicy{
				mode:               .inventory_only
				unknown_policy:     .record_only
				max_fixpoint_iters: 1
				max_diagnostics:    256
				forbid_effects:     effects.effect_none
			}, .scc_worklist)!
			defer {
				rep_scc.destroy()
			}
			mut rep_rr := effects.audit(&proj, &cg, effects.EffectPolicy{
				mode:               .inventory_only
				unknown_policy:     .record_only
				max_fixpoint_iters: 256
				max_diagnostics:    256
				forbid_effects:     effects.effect_none
			})!
			defer {
				rep_rr.destroy()
			}
			mut parity := rep_scc.function_count() == n && rep_rr.function_count() == n
			if parity {
				for idx in 0 .. n {
					fs := rep_scc.function_at(idx)!
					fr := rep_rr.function_at(idx)!
					if fs.transitive.bits() != fr.transitive.bits()
						|| !fs.transitive.has(.unsafe_fx) {
						parity = false
						break
					}
				}
			}
			int_out = i64(rep_scc.fixpoint_iterations())
			int_sec = i64(rep_scc.scc_count())
			bool_out = parity
			bool_sec = rep_scc.is_sound_effect_system()
			observed_writes = ['effects_state']
		}
		'effects_scc_cyclic_parity' {
			src := 'module cyc\n\ninterface Runner {\n\trun()\n}\n\nfn a1(r Runner) {\n\ta2(r)\n}\n\nfn a2(r Runner) {\n\ta1(r)\n\tb1(r)\n}\n\nfn b1(r Runner) {\n\tb2(r)\n\tunsafe {\n\t\t_ = 1\n\t}\n}\n\nfn b2(r Runner) {\n\tb1(r)\n\tr.run()\n}\n\nfn p1() {\n\tp2()\n}\n\nfn p2() {\n\tp1()\n}\n'
			mut proj := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{
					path:    'cyc.v'
					content: src
				},
			], drift_limits())!
			defer {
				proj.destroy()
			}
			mut cg := inspect.build_call_graph(&proj)!
			defer {
				cg.destroy()
			}
			pol := effects.EffectPolicy{
				mode:               .enforce_forbid_mask
				unknown_policy:     .treat_as_violation
				max_fixpoint_iters: 64
				max_diagnostics:    64
				forbid_effects:     effects.effect_unsafe
			}
			mut rep_rr := effects.audit(&proj, &cg, pol)!
			defer {
				rep_rr.destroy()
			}
			mut rep_scc := effects.audit_with_propagation(&proj, &cg, pol, .scc_worklist)!
			defer {
				rep_scc.destroy()
			}
			mut parity := rep_rr.function_count() == rep_scc.function_count()
				&& rep_rr.unknown_edge_count() == rep_scc.unknown_edge_count()
				&& rep_rr.diagnostic_count() == rep_scc.diagnostic_count()
				&& rep_rr.passed() == rep_scc.passed()
			if parity {
				for idx in 0 .. rep_rr.function_count() {
					fr := rep_rr.function_at(idx)!
					fs := rep_scc.function_at(idx)!
					if fr.decl_id != fs.decl_id || fr.direct.bits() != fs.direct.bits()
						|| fr.transitive.bits() != fs.transitive.bits()
						|| fr.has_unknown_edge != fs.has_unknown_edge {
						parity = false
						break
					}
				}
			}
			int_out = i64(rep_scc.scc_count())
			bool_out = parity
			bool_sec = rep_scc.is_sound_effect_system()
			observed_writes = ['effects_state']
		}
		'effects_rr_budget_preserved' {
			src := 'module lim\n\nfn a() {\n\tb()\n}\n\nfn b() {\n\tc()\n}\n\nfn c() {\n\tunsafe {\n\t\t_ = 1\n\t}\n}\n'
			mut proj := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{
					path:    'lim.v'
					content: src
				},
			], drift_limits())!
			defer {
				proj.destroy()
			}
			mut cg := inspect.build_call_graph(&proj)!
			defer {
				cg.destroy()
			}
			if mut r := effects.audit(&proj, &cg, effects.EffectPolicy{
				mode:               .inventory_only
				unknown_policy:     .record_only
				max_fixpoint_iters: 1
				max_diagnostics:    16
				forbid_effects:     effects.effect_none
			})
			{
				r.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'effects_scc_unset_mode' {
			mut proj := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{
					path:    'u.v'
					content: 'module u\nfn f() {}\n'
				},
			], drift_limits())!
			defer {
				proj.destroy()
			}
			mut cg := inspect.build_call_graph(&proj)!
			defer {
				cg.destroy()
			}
			if mut r := effects.audit_with_propagation(&proj, &cg, effects.EffectPolicy{
				mode:               .inventory_only
				unknown_policy:     .record_only
				max_fixpoint_iters: 16
				max_diagnostics:    16
				forbid_effects:     effects.effect_none
			}, .unset)
			{
				r.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'effects_scc_diag_limit' {
			src := 'module lim\n\nfn a() {\n\tb()\n}\n\nfn b() {\n\tunsafe {\n\t\t_ = 1\n\t}\n}\n'
			mut proj := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{
					path:    'lim.v'
					content: src
				},
			], drift_limits())!
			defer {
				proj.destroy()
			}
			mut cg := inspect.build_call_graph(&proj)!
			defer {
				cg.destroy()
			}
			if mut r := effects.audit_with_propagation(&proj, &cg, effects.EffectPolicy{
				mode:               .enforce_forbid_mask
				unknown_policy:     .record_only
				max_fixpoint_iters: 16
				max_diagnostics:    1
				forbid_effects:     effects.effect_unsafe
			}, .scc_worklist)
			{
				r.destroy()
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
	if 'effects_state' !in observed_writes {
		frame_map['effects_state'] = json2.Any(0)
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

fn test_inspect_effects_contract() ! {
	cases := [
		'effect-set-union-preserves-flags',
		'effect-set-invalid-mask-fails-closed',
		'transitive-propagation-inherits-callee-unsafe-effect',
		'dynamic-or-ffi-call-records-unknown-edge',
		'forbid-effects-policy-triggers-diagnostic',
		'pure-function-observed-pure-still-disclaims-soundness',
		'mismatched-callgraph-project-digest-fails-closed',
		'unset-effect-mode-fails-closed',
		'uninitialized-project-fails-closed',
		'scc-worklist-deep-chain-converges-in-one-pass',
		'scc-worklist-cyclic-clusters-match-round-robin',
		'round-robin-budget-contract-preserved',
		'scc-worklist-unset-propagation-mode-fails-closed',
		'scc-worklist-diagnostic-limit-fails-closed',
		'reject-out-of-range-unsafe-owner',
		'function-lookup-rejects-ambiguous-identity',
		'public-unsafe-exposure-witness-and-ratchet',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'inspect-effects'
		test:     'tools.drift.tests.inspect_effects_drift_test#test_inspect_effects_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_effects_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
