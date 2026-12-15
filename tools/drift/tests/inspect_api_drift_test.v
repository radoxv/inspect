module main

import base.errors
import drift_v
import inspect
import inspect.api
import x.json2

fn api_drift_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn api_drift_source_limits() inspect.SourceLimits {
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

fn api_drift_limits() api.ApiLimits {
	return api.ApiLimits{
		max_symbols: 128
		max_changes: 128
	}
}

fn compat_name(c api.CompatLevel) string {
	return match c {
		.unset { 'unset' }
		.identical { 'identical' }
		.compatible_addition { 'compatible_addition' }
		.behavioral_risk { 'behavioral_risk' }
		.source_breaking { 'source_breaking' }
		.abi_breaking { 'abi_breaking' }
	}
}

fn run_api_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut int_out := i64(0)
	mut bool_out := false
	mut bool_sec := false
	mut text_out := ''
	mut observed_writes := []string{}

	match op {
		'api_extract_public_only' {
			src := 'module demo\n\n// add adds two ints.\npub fn add(a int, b int) int {\n\treturn a + b\n}\n\nfn hidden() int {\n\treturn 0\n}\n\n// Box holds v.\npub struct Box {\npub:\n\tv int\n}\n'
			mut proj := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'demo.v'
					content: src
				},
			], api_drift_source_limits())!
			defer {
				proj.destroy()
			}
			mut surf := api.extract_surface(&proj, api_drift_limits())!
			defer {
				surf.destroy()
			}
			int_out = i64(surf.symbol_count())
			d := surf.surface_digest()
			bool_out = d.is_valid() && surf.find_symbol('demo', '', 'hidden') == none
			observed_writes = ['api_state']
		}
		'api_diff_reflexive' {
			src := 'module demo\n\npub fn add(a int, b int) int {\n\treturn a + b\n}\n'
			mut proj := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'demo.v'
					content: src
				},
			], api_drift_source_limits())!
			defer {
				proj.destroy()
			}
			mut surf := api.extract_surface(&proj, api_drift_limits())!
			defer {
				surf.destroy()
			}
			mut d := api.diff_surfaces(&surf, &surf, api.DiffPolicy{
				strictness:  .source_and_abi
				max_changes: 32
			})!
			defer {
				d.destroy()
			}
			status = compat_name(d.overall_compat())
			int_out = i64(d.change_count())
			bool_out = d.is_source_compatible()
			bool_sec = d.is_abi_compatible() or { false }
			observed_writes = ['api_state']
		}
		'api_diff_removed_fn' {
			old_src := 'module demo\n\npub fn add(a int, b int) int {\n\treturn a + b\n}\n'
			new_src := 'module demo\n\npub fn sub(a int, b int) int {\n\treturn a - b\n}\n'
			mut p_old := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'demo.v'
					content: old_src
				},
			], api_drift_source_limits())!
			defer {
				p_old.destroy()
			}
			mut p_new := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'demo.v'
					content: new_src
				},
			], api_drift_source_limits())!
			defer {
				p_new.destroy()
			}
			mut s_old := api.extract_surface(&p_old, api_drift_limits())!
			defer {
				s_old.destroy()
			}
			mut s_new := api.extract_surface(&p_new, api_drift_limits())!
			defer {
				s_new.destroy()
			}
			mut d := api.diff_surfaces(&s_old, &s_new, api.DiffPolicy{
				strictness:  .source_and_abi
				max_changes: 32
			})!
			defer {
				d.destroy()
			}
			status = compat_name(d.overall_compat())
			if d.change_count() > 0 {
				ch := d.change_at(0)!
				text_out = ch.symbol_name.clone()
			}
			bool_out = d.is_source_compatible()
			bool_sec = d.is_abi_compatible() or { false }
			observed_writes = ['api_state']
		}
		'api_diff_reordered_fields_abi' {
			old_src := 'module demo\n\npub struct Packet {\npub:\n\ta u8\n\tb u64\n}\n'
			new_src := 'module demo\n\npub struct Packet {\npub:\n\tb u64\n\ta u8\n}\n'
			mut p_old := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'p.v'
					content: old_src
				},
			], api_drift_source_limits())!
			defer {
				p_old.destroy()
			}
			mut p_new := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'p.v'
					content: new_src
				},
			], api_drift_source_limits())!
			defer {
				p_new.destroy()
			}
			mut s_old := api.extract_surface(&p_old, api_drift_limits())!
			defer {
				s_old.destroy()
			}
			mut s_new := api.extract_surface(&p_new, api_drift_limits())!
			defer {
				s_new.destroy()
			}
			mut d := api.diff_surfaces(&s_old, &s_new, api.DiffPolicy{
				strictness:  .source_and_abi
				max_changes: 32
			})!
			defer {
				d.destroy()
			}
			status = compat_name(d.overall_compat())
			if d.change_count() > 0 {
				ch := d.change_at(0)!
				text_out = ch.symbol_name.clone()
			}
			bool_out = d.is_source_compatible()
			bool_sec = d.is_abi_compatible() or { false }
			observed_writes = ['api_state']
		}
		'api_diff_source_only' {
			old_src := 'module demo\n\npub struct Packet {\npub:\n\ta u8\n\tb u64\n}\n'
			new_src := 'module demo\n\npub struct Packet {\npub:\n\tb u64\n\ta u8\n}\n'
			mut p_old := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'p.v'
					content: old_src
				},
			], api_drift_source_limits())!
			defer {
				p_old.destroy()
			}
			mut p_new := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'p.v'
					content: new_src
				},
			], api_drift_source_limits())!
			defer {
				p_new.destroy()
			}
			mut s_old := api.extract_surface(&p_old, api_drift_limits())!
			defer {
				s_old.destroy()
			}
			mut s_new := api.extract_surface(&p_new, api_drift_limits())!
			defer {
				s_new.destroy()
			}
			mut d := api.diff_surfaces(&s_old, &s_new, api.DiffPolicy{
				strictness:  .source_only
				max_changes: 32
			})!
			defer {
				d.destroy()
			}
			bool_out = d.is_source_compatible()
			bool_sec = d.abi_checked()
			observed_writes = ['api_state']
		}
		'api_diff_added_fn' {
			old_src := 'module demo\n\npub fn add(a int, b int) int {\n\treturn a + b\n}\n'
			new_src := 'module demo\n\npub fn add(a int, b int) int {\n\treturn a + b\n}\n\npub fn mul(a int, b int) int {\n\treturn a * b\n}\n'
			mut p_old := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'demo.v'
					content: old_src
				},
			], api_drift_source_limits())!
			defer {
				p_old.destroy()
			}
			mut p_new := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'demo.v'
					content: new_src
				},
			], api_drift_source_limits())!
			defer {
				p_new.destroy()
			}
			mut s_old := api.extract_surface(&p_old, api_drift_limits())!
			defer {
				s_old.destroy()
			}
			mut s_new := api.extract_surface(&p_new, api_drift_limits())!
			defer {
				s_new.destroy()
			}
			mut d := api.diff_surfaces(&s_old, &s_new, api.DiffPolicy{
				strictness:  .source_and_abi
				max_changes: 32
			})!
			defer {
				d.destroy()
			}
			status = compat_name(d.overall_compat())
			bool_out = d.is_source_compatible()
			bool_sec = d.is_abi_compatible() or { false }
			observed_writes = ['api_state']
		}
		'api_check_enum_unset_rule' {
			src := 'module demo\n\npub enum Mode {\n\tfast\n\tsafe\n}\n'
			mut proj := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'e.v'
					content: src
				},
			], api_drift_source_limits())!
			defer {
				proj.destroy()
			}
			mut surf := api.extract_surface(&proj, api_drift_limits())!
			defer {
				surf.destroy()
			}
			mut rep := api.check_api(&surf, [
				api.ApiRule{
					id:       'enum-unset'
					version:  '1.0'
					kind:     .require_unset_enum_variant
					severity: .error_sev
					enabled:  true
				},
			], 16)!
			defer {
				rep.destroy()
			}
			bool_out = rep.passed()
			int_out = i64(rep.finding_count())
			if rep.finding_count() > 0 {
				f0 := rep.finding_at(0)!
				text_out = f0.rule_id.clone()
			}
			observed_writes = ['api_state']
		}
		'api_check_missing_doc_rule' {
			src := 'module demo\n\npub fn undoc() {}\n'
			mut proj := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'd.v'
					content: src
				},
			], api_drift_source_limits())!
			defer {
				proj.destroy()
			}
			mut surf := api.extract_surface(&proj, api_drift_limits())!
			defer {
				surf.destroy()
			}
			mut rep := api.check_api(&surf, [
				api.ApiRule{
					id:       'pub-doc'
					version:  '1.0'
					kind:     .require_pub_docs
					severity: .error_sev
					enabled:  true
				},
			], 16)!
			defer {
				rep.destroy()
			}
			bool_out = rep.passed()
			int_out = i64(rep.finding_count())
			if rep.finding_count() > 0 {
				f0 := rep.finding_at(0)!
				text_out = f0.rule_id.clone()
			}
			observed_writes = ['api_state']
		}
		'api_check_vlib_shadow_rule' {
			src := 'module log\n\n// info logs.\npub fn info() {}\n'
			mut proj := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'l.v'
					content: src
				},
			], api_drift_source_limits())!
			defer {
				proj.destroy()
			}
			mut surf := api.extract_surface(&proj, api_drift_limits())!
			defer {
				surf.destroy()
			}
			mut rep := api.check_api(&surf, [
				api.ApiRule{
					id:       'vlib-shadow'
					version:  '1.0'
					kind:     .forbid_vlib_shadow_name
					severity: .error_sev
					enabled:  true
				},
			], 16)!
			defer {
				rep.destroy()
			}
			bool_out = rep.passed()
			int_out = i64(rep.finding_count())
			if rep.finding_count() > 0 {
				f0 := rep.finding_at(0)!
				text_out = f0.rule_id.clone()
			}
			observed_writes = ['api_state']
		}
		'api_diff_unset_policy' {
			src := 'module demo\n\npub fn add(a int, b int) int {\n\treturn a + b\n}\n'
			mut proj := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'demo.v'
					content: src
				},
			], api_drift_source_limits())!
			defer {
				proj.destroy()
			}
			mut surf := api.extract_surface(&proj, api_drift_limits())!
			defer {
				surf.destroy()
			}
			if mut d := api.diff_surfaces(&surf, &surf, api.DiffPolicy{
				strictness:  .unset
				max_changes: 16
			})
			{
				d.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'api_rename_bounded_preserves_diff' {
			old_src := 'module demo\n\npub fn compute_sum(a int, b int) int {\n\treturn a + b\n}\n'
			new_src := 'module demo\n\npub fn compute_sums(a int, b int) int {\n\treturn a + b\n}\n'
			mut p_old := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'demo.v'
					content: old_src
				},
			], api_drift_source_limits())!
			defer {
				p_old.destroy()
			}
			mut p_new := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'demo.v'
					content: new_src
				},
			], api_drift_source_limits())!
			defer {
				p_new.destroy()
			}
			mut s_old := api.extract_surface(&p_old, api_drift_limits())!
			defer {
				s_old.destroy()
			}
			mut s_new := api.extract_surface(&p_new, api_drift_limits())!
			defer {
				s_new.destroy()
			}
			mut d_before := api.diff_surfaces(&s_old, &s_new, api.DiffPolicy{
				strictness:  .source_and_abi
				max_changes: 16
			})!
			defer {
				d_before.destroy()
			}
			mut rep := api.suggest_renames(&s_old, &s_new, api.RenamePolicy{
				max_distance:    2
				max_suggestions: 16
				match_policy:    .one_to_one_greedy
			})!
			defer {
				rep.destroy()
			}
			mut d_after := api.diff_surfaces(&s_old, &s_new, api.DiffPolicy{
				strictness:  .source_and_abi
				max_changes: 16
			})!
			defer {
				d_after.destroy()
			}
			int_out = i64(rep.suggestion_count())
			if rep.suggestion_count() > 0 {
				s0 := rep.suggestion_at(0)!
				text_out = '${s0.old_symbol}->${s0.new_symbol}'
			}
			mut diff_same := d_before.overall_compat() == .source_breaking
				&& d_before.overall_compat() == d_after.overall_compat()
				&& d_before.is_source_compatible() == d_after.is_source_compatible()
				&& !d_before.is_source_compatible()
				&& d_before.abi_checked() == d_after.abi_checked()
				&& d_before.is_abi_compatible() == d_after.is_abi_compatible()
				&& d_before.change_count() == d_after.change_count()
			if diff_same {
				for idx in 0 .. d_before.change_count() {
					cb := d_before.change_at(idx)!
					ca := d_after.change_at(idx)!
					if cb.kind != ca.kind || cb.compat != ca.compat
						|| cb.symbol_name != ca.symbol_name || cb.detail != ca.detail {
						diff_same = false
						break
					}
				}
			}
			bool_out = diff_same
			bool_sec = rep.is_complete_rename_proof()
			observed_writes = ['api_state']
		}
		'api_rename_prefilter_incompatible' {
			mut p_old := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'a.v'
					content: 'module mod_a\npub fn alpha(x int) int { return x }\npub struct Box {\npub:\n\tv int\n}\npub fn (b Box) reset() {}\n'
				},
			], api_drift_source_limits())!
			defer {
				p_old.destroy()
			}
			mut p_new := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'a.v'
					content: 'module mod_a\npub fn alpha2(x int, y int) int { return x + y }\npub fn alpha3(x int) (int, int) { return x, x }\npub struct Box {\npub:\n\tv int\n}\npub fn (b Other) resets() {}\n'
				},
				inspect.SourceInput{
					path:    'b.v'
					content: 'module mod_b\npub fn aloha(x int) int { return x }\n'
				},
			], api_drift_source_limits())!
			defer {
				p_new.destroy()
			}
			mut s_old := api.extract_surface(&p_old, api_drift_limits())!
			defer {
				s_old.destroy()
			}
			mut s_new := api.extract_surface(&p_new, api_drift_limits())!
			defer {
				s_new.destroy()
			}
			mut rep := api.suggest_renames(&s_old, &s_new, api.RenamePolicy{
				max_distance:    2
				max_suggestions: 16
				match_policy:    .one_to_one_greedy
			})!
			defer {
				rep.destroy()
			}
			int_out = i64(rep.suggestion_count())
			bool_out = rep.removed_count() > 0 && rep.added_count() > 0
			observed_writes = ['api_state']
		}
		'api_rename_greedy_tie' {
			old_src := 'module demo\npub fn foo1(x int) int { return x }\n'
			new_src := 'module demo\npub fn foo3(x int) int { return x }\npub fn foo2(x int) int { return x }\n'
			mut p_old := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'demo.v'
					content: old_src
				},
			], api_drift_source_limits())!
			defer {
				p_old.destroy()
			}
			mut p_new := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'demo.v'
					content: new_src
				},
			], api_drift_source_limits())!
			defer {
				p_new.destroy()
			}
			mut s_old := api.extract_surface(&p_old, api_drift_limits())!
			defer {
				s_old.destroy()
			}
			mut s_new := api.extract_surface(&p_new, api_drift_limits())!
			defer {
				s_new.destroy()
			}
			mut rep := api.suggest_renames(&s_old, &s_new, api.RenamePolicy{
				max_distance:    1
				max_suggestions: 16
				match_policy:    .one_to_one_greedy
			})!
			defer {
				rep.destroy()
			}
			int_out = i64(rep.suggestion_count())
			if rep.suggestion_count() > 0 {
				s0 := rep.suggestion_at(0)!
				text_out = '${s0.old_name}->${s0.new_name}'
				bool_out = s0.ambiguous
			}
			observed_writes = ['api_state']
		}
		'api_rename_strict_unique' {
			old_src := 'module demo\npub fn foo1(x int) int { return x }\n'
			new_src := 'module demo\npub fn foo3(x int) int { return x }\npub fn foo2(x int) int { return x }\n'
			mut p_old := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'demo.v'
					content: old_src
				},
			], api_drift_source_limits())!
			defer {
				p_old.destroy()
			}
			mut p_new := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'demo.v'
					content: new_src
				},
			], api_drift_source_limits())!
			defer {
				p_new.destroy()
			}
			mut s_old := api.extract_surface(&p_old, api_drift_limits())!
			defer {
				s_old.destroy()
			}
			mut s_new := api.extract_surface(&p_new, api_drift_limits())!
			defer {
				s_new.destroy()
			}
			mut rep := api.suggest_renames(&s_old, &s_new, api.RenamePolicy{
				max_distance:    1
				max_suggestions: 16
				match_policy:    .strict_unique_best
			})!
			defer {
				rep.destroy()
			}
			int_out = i64(rep.suggestion_count())
			bool_out = rep.ambiguous_count() == 1
			observed_writes = ['api_state']
		}
		'api_rename_utf8_distance' {
			res := api.bounded_levenshtein('café', 'cafe', 1)!
			int_out = i64(res.distance)
			bool_out = res.within_bound
			observed_writes = ['api_state']
		}
		'api_rename_invalid_policy' {
			src := 'module demo\npub fn add(a int, b int) int { return a + b }\n'
			mut proj := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'demo.v'
					content: src
				},
			], api_drift_source_limits())!
			defer {
				proj.destroy()
			}
			mut surf := api.extract_surface(&proj, api_drift_limits())!
			defer {
				surf.destroy()
			}
			if mut rep := api.suggest_renames(&surf, &surf, api.RenamePolicy{
				max_distance:    0
				max_suggestions: 8
				match_policy:    .one_to_one_greedy
			})
			{
				rep.destroy()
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
	if 'api_state' !in observed_writes {
		frame_map['api_state'] = json2.Any(0)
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
	obs_map['bool_output'] = json2.Any(bool_out)
	obs_map['bool_secondary'] = json2.Any(bool_sec)
	obs_map['text_output'] = json2.Any(text_out)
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

fn test_inspect_api_contract() ! {
	cases := [
		'extract-surface-captures-public-symbols-only',
		'diff-identical-surface-reflexive',
		'diff-removed-function-is-source-breaking',
		'diff-reordered-struct-fields-is-abi-breaking',
		'diff-source-only-leaves-abi-unchecked',
		'diff-added-function-is-compatible-addition',
		'api-rule-detects-missing-unset-enum',
		'api-rule-detects-missing-pub-doc',
		'api-rule-forbids-vlib-shadow-name',
		'diff-unset-strictness-fails-closed',
		'rename-suggest-bounded-preserves-api-diff',
		'rename-prefilter-blocks-incompatible-signatures',
		'rename-greedy-tie-break-canonical-and-ambiguous',
		'rename-strict-unique-suppresses-ambiguity',
		'rename-utf8-scalar-distance-exact',
		'rename-invalid-policy-fails-closed',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'inspect-api'
		test:     'tools.drift.tests.inspect_api_drift_test#test_inspect_api_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_api_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
