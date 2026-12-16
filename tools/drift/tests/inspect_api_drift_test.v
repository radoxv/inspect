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
		'api_diff_cache_parity_hits' {
			v1_src := 'module demo\n\npub struct Packet {\npub:\n\ta u8\n\tb u64\n}\n\npub fn stable(x int) int {\n\treturn x\n}\n'
			v2_src := 'module demo\n\npub struct Packet {\npub:\n\tb u64\n\ta u8\n}\n\npub fn stable(x int) int {\n\treturn x\n}\n'
			v3_src := 'module demo\n\npub struct Packet {\npub:\n\tb u64\n\ta u8\n}\n\npub fn stable(x int) int {\n\treturn x\n}\n\npub fn extra() {}\n'
			mut p1 := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'd.v'
					content: v1_src
				},
			], api_drift_source_limits())!
			defer {
				p1.destroy()
			}
			mut p2 := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'd.v'
					content: v2_src
				},
			], api_drift_source_limits())!
			defer {
				p2.destroy()
			}
			mut p3 := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'd.v'
					content: v3_src
				},
			], api_drift_source_limits())!
			defer {
				p3.destroy()
			}
			mut s1 := api.extract_surface(&p1, api_drift_limits())!
			defer {
				s1.destroy()
			}
			mut s2 := api.extract_surface(&p2, api_drift_limits())!
			defer {
				s2.destroy()
			}
			mut s3 := api.extract_surface(&p3, api_drift_limits())!
			defer {
				s3.destroy()
			}
			pol := api.DiffPolicy{
				strictness:  .source_and_abi
				max_changes: 32
			}
			mut cache := api.new_diff_cache(api.DiffCacheConfig{
				max_entries:     32
				eviction_policy: .lru
			})!
			defer {
				cache.destroy()
			}
			mut r12 := api.diff_surfaces(&s1, &s2, pol)!
			defer {
				r12.destroy()
			}
			mut c12 := api.diff_surfaces_cached(&s1, &s2, pol, mut cache)!
			defer {
				c12.destroy()
			}
			mut r13 := api.diff_surfaces(&s1, &s3, pol)!
			defer {
				r13.destroy()
			}
			mut c13 := api.diff_surfaces_cached(&s1, &s3, pol, mut cache)!
			defer {
				c13.destroy()
			}
			mut same := r12.overall_compat() == c12.overall_compat()
				&& r12.is_source_compatible() == c12.is_source_compatible()
				&& r12.is_abi_compatible() == c12.is_abi_compatible()
				&& r12.change_count() == c12.change_count()
				&& r13.overall_compat() == c13.overall_compat()
				&& r13.is_source_compatible() == c13.is_source_compatible()
				&& r13.is_abi_compatible() == c13.is_abi_compatible()
				&& r13.change_count() == c13.change_count()
			if same {
				for idx in 0 .. r13.change_count() {
					a := r13.change_at(idx)!
					b := c13.change_at(idx)!
					if a.kind != b.kind || a.compat != b.compat || a.symbol_name != b.symbol_name
						|| a.detail != b.detail {
						same = false
						break
					}
				}
			}
			status = compat_name(c13.overall_compat())
			bool_out = same
			bool_sec = cache.hits() == 2
			observed_writes = ['api_state']
		}
		'api_diff_cache_eviction_order' {
			mut pa := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'a.v'
					content: 'module m\npub fn a(x int) int { return x }\n'
				},
			], api_drift_source_limits())!
			defer {
				pa.destroy()
			}
			mut pb := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'b.v'
					content: 'module m\npub fn b(x int) int { return x }\n'
				},
			], api_drift_source_limits())!
			defer {
				pb.destroy()
			}
			mut pc := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'c.v'
					content: 'module m\npub fn c(x int) int { return x }\n'
				},
			], api_drift_source_limits())!
			defer {
				pc.destroy()
			}
			mut sa := api.extract_surface(&pa, api_drift_limits())!
			defer {
				sa.destroy()
			}
			mut sb := api.extract_surface(&pb, api_drift_limits())!
			defer {
				sb.destroy()
			}
			mut sc := api.extract_surface(&pc, api_drift_limits())!
			defer {
				sc.destroy()
			}
			pol := api.DiffPolicy{
				strictness:  .source_and_abi
				max_changes: 16
			}
			mut fifo := api.new_diff_cache(api.DiffCacheConfig{
				max_entries:     2
				eviction_policy: .fifo
			})!
			defer {
				fifo.destroy()
			}
			mut d1 := api.diff_surfaces_cached(&sa, &sa, pol, mut fifo)!
			d1.destroy()
			mut d2 := api.diff_surfaces_cached(&sb, &sb, pol, mut fifo)!
			d2.destroy()
			mut d3 := api.diff_surfaces_cached(&sa, &sa, pol, mut fifo)!
			d3.destroy()
			mut d4 := api.diff_surfaces_cached(&sc, &sc, pol, mut fifo)!
			d4.destroy()
			fifo_ev := fifo.evictions()
			fifo_m0 := fifo.misses()
			mut d5 := api.diff_surfaces_cached(&sa, &sa, pol, mut fifo)!
			d5.destroy()
			fifo_evicted_a := fifo.misses() == fifo_m0 + 1

			mut lru := api.new_diff_cache(api.DiffCacheConfig{
				max_entries:     2
				eviction_policy: .lru
			})!
			defer {
				lru.destroy()
			}
			mut l1 := api.diff_surfaces_cached(&sa, &sa, pol, mut lru)!
			l1.destroy()
			mut l2 := api.diff_surfaces_cached(&sb, &sb, pol, mut lru)!
			l2.destroy()
			mut l3 := api.diff_surfaces_cached(&sa, &sa, pol, mut lru)!
			l3.destroy()
			mut l4 := api.diff_surfaces_cached(&sc, &sc, pol, mut lru)!
			l4.destroy()
			lru_ev := lru.evictions()
			lru_h0 := lru.hits()
			mut l5 := api.diff_surfaces_cached(&sa, &sa, pol, mut lru)!
			l5.destroy()
			lru_kept_a := lru.hits() == lru_h0 + 1

			int_out = i64(fifo_ev + lru_ev)
			bool_out = fifo_evicted_a && lru_kept_a
			observed_writes = ['api_state']
		}
		'api_diff_cache_key_isolation' {
			old_src := 'module demo\npub struct Packet {\npub:\n\ta u8\n\tb u64\n}\n'
			new_src := 'module demo\npub struct Packet {\npub:\n\tb u64\n\ta u8\n}\n'
			pin_alt := inspect.ToolchainPin{
				v_version:   '0.5.3'
				v_commit:    'c53fad0000000000000000000000000000000001'
				c_compiler:  'clang'
				target_os:   'darwin'
				target_arch: 'arm64'
			}
			mut p_o1 := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'p.v'
					content: old_src
				},
			], api_drift_source_limits())!
			defer {
				p_o1.destroy()
			}
			mut p_n1 := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'p.v'
					content: new_src
				},
			], api_drift_source_limits())!
			defer {
				p_n1.destroy()
			}
			mut p_o2 := inspect.parse_project(pin_alt, [
				inspect.SourceInput{
					path:    'p.v'
					content: old_src
				},
			], api_drift_source_limits())!
			defer {
				p_o2.destroy()
			}
			mut p_n2 := inspect.parse_project(pin_alt, [
				inspect.SourceInput{
					path:    'p.v'
					content: new_src
				},
			], api_drift_source_limits())!
			defer {
				p_n2.destroy()
			}
			mut s_o1 := api.extract_surface(&p_o1, api_drift_limits())!
			defer {
				s_o1.destroy()
			}
			mut s_n1 := api.extract_surface(&p_n1, api_drift_limits())!
			defer {
				s_n1.destroy()
			}
			mut s_o2 := api.extract_surface(&p_o2, api_drift_limits())!
			defer {
				s_o2.destroy()
			}
			mut s_n2 := api.extract_surface(&p_n2, api_drift_limits())!
			defer {
				s_n2.destroy()
			}
			mut cache := api.new_diff_cache(api.DiffCacheConfig{
				max_entries:     16
				eviction_policy: .lru
			})!
			defer {
				cache.destroy()
			}
			pol_src := api.DiffPolicy{
				strictness:  .source_only
				max_changes: 16
			}
			pol_abi := api.DiffPolicy{
				strictness:  .source_and_abi
				max_changes: 16
			}
			mut d_src := api.diff_surfaces_cached(&s_o1, &s_n1, pol_src, mut cache)!
			defer {
				d_src.destroy()
			}
			mut d_abi := api.diff_surfaces_cached(&s_o1, &s_n1, pol_abi, mut cache)!
			defer {
				d_abi.destroy()
			}
			m_before_alt := cache.misses()
			mut d_alt := api.diff_surfaces_cached(&s_o2, &s_n2, pol_abi, mut cache)!
			defer {
				d_alt.destroy()
			}
			bool_out = !d_src.abi_checked() && d_abi.abi_checked()
				&& d_abi.overall_compat() == .abi_breaking
			bool_sec = cache.misses() == m_before_alt + 1
				&& d_alt.overall_compat() == .abi_breaking
			observed_writes = ['api_state']
		}
		'api_diff_cache_max_changes' {
			old_src := 'module demo\npub struct Packet {\npub:\n\ta u8\n\tb u64\n}\npub fn calc(a int, b int) int { return a + b }\n'
			new_src := 'module demo\npub struct Packet {\npub:\n\tb u64\n\ta u8\n}\npub fn calc(a i64, b f64) u64 { return 0 }\n'
			mut p_old := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'd.v'
					content: old_src
				},
			], api_drift_source_limits())!
			defer {
				p_old.destroy()
			}
			mut p_new := inspect.parse_project(api_drift_pin(), [
				inspect.SourceInput{
					path:    'd.v'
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
			mut cache := api.new_diff_cache(api.DiffCacheConfig{
				max_entries:     16
				eviction_policy: .lru
			})!
			defer {
				cache.destroy()
			}
			mut tight_miss_rejected := false
			if mut d_t1 := api.diff_surfaces_cached(&s_old, &s_new, api.DiffPolicy{
				strictness:  .source_and_abi
				max_changes: 1
			}, mut cache)
			{
				d_t1.destroy()
			} else {
				tight_miss_rejected = errors.code_of(err) == api.err_limit_exceeded
					&& cache.len() == 0 && cache.hits() == 0 && cache.misses() == 0
				errors.destroy_error(err)
			}
			mut d_full := api.diff_surfaces_cached(&s_old, &s_new, api.DiffPolicy{
				strictness:  .source_and_abi
				max_changes: 32
			}, mut cache)!
			defer {
				d_full.destroy()
			}
			warm_hits := cache.hits()
			warm_misses := cache.misses()
			warm_len := cache.len()
			mut tight_hit_rejected := false
			if mut d_t2 := api.diff_surfaces_cached(&s_old, &s_new, api.DiffPolicy{
				strictness:  .source_and_abi
				max_changes: 2
			}, mut cache)
			{
				d_t2.destroy()
			} else {
				tight_hit_rejected = errors.code_of(err) == api.err_limit_exceeded
					&& cache.len() == warm_len && cache.hits() == warm_hits
					&& cache.misses() == warm_misses
				errors.destroy_error(err)
			}
			int_out = i64(d_full.change_count())
			bool_out = tight_miss_rejected && tight_hit_rejected
			observed_writes = ['api_state']
		}
		'api_diff_cache_invalid_config' {
			if mut c := api.new_diff_cache(api.DiffCacheConfig{
				max_entries:     16
				eviction_policy: .unset
			})
			{
				c.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'api_diff_cache_uninitialized' {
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
			mut zero_cache := api.DiffCache{}
			if mut d := api.diff_surfaces_cached(&surf, &surf, api.DiffPolicy{
				strictness:  .source_and_abi
				max_changes: 16
			}, mut zero_cache)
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
		'rename-suggest-bounded-preserves-api-diff',
		'rename-prefilter-blocks-incompatible-signatures',
		'rename-greedy-tie-break-canonical-and-ambiguous',
		'rename-strict-unique-suppresses-ambiguity',
		'rename-utf8-scalar-distance-exact',
		'rename-invalid-policy-fails-closed',
		'diff-cache-multi-version-exact-parity-and-hits',
		'diff-cache-fifo-vs-lru-eviction-deterministic',
		'diff-cache-isolates-strictness-and-toolchain-pin',
		'diff-cache-max-changes-fails-closed-no-partial-cache',
		'diff-cache-invalid-config-fails-closed',
		'diff-cache-uninitialized-fails-closed',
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
