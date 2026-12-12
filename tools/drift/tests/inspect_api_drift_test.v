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
