module main

import base.errors
import drift_v
import inspect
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

fn run_core_case(mut ctx drift_v.DriftContext, case_id string) ! {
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
		'core_sha256_abc' {
			arg := ctx.when_str(case_id, 'text_arg')!
			arg_bytes := arg.bytes()
			d_abc := inspect.sha256_bytes(arg_bytes)
			unsafe { arg_bytes.free() }
			hex_out = d_abc.hex()!
			d_empty := inspect.sha256_bytes([]u8{})
			text_out = d_empty.hex()!
			d_rt := inspect.digest_from_hex(hex_out)!
			bool_out = d_abc.equal(d_rt)
			observed_writes = ['core_out']
		}
		'core_sha256_56_bytes' {
			arg := ctx.when_str(case_id, 'text_arg')!
			arg_bytes := arg.bytes()
			d := inspect.sha256_bytes(arg_bytes)
			unsafe { arg_bytes.free() }
			hex_out = d.hex()!
			observed_writes = ['core_out']
		}
		'core_digest_invalid_hex' {
			arg := ctx.when_str(case_id, 'text_arg')!
			if _ := inspect.digest_from_hex(arg) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'core_digest_format_too_small' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			d := inspect.sha256_bytes([]u8{})
			mut dst := []u8{len: lim, init: u8(0x5a)}
			defer {
				unsafe { dst.free() }
			}
			if _ := d.format_hex_into(mut dst) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			mut untouched := true
			for b in dst {
				if b != u8(0x5a) {
					untouched = false
					break
				}
			}
			bool_out = untouched
		}
		'core_parse_sample_project' {
			src := 'module demo\n\nimport base.errors\n\n// add adds two ints.\npub fn add(a int, b int) int {\n\tmut items := []int{cap: 2}\n\titems << a\n\treturn b\n}\n\nstruct Box {\n\tval int\n}\n'
			mut proj := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{
					path:    'demo.v'
					content: src
				},
			], drift_limits())!
			defer {
				proj.destroy()
			}
			int_out = i64(proj.decl_count())
			f0 := proj.file_at(0)!
			int_sec = i64(f0.imports.len)
			d0 := proj.decl_at(0)!
			text_out = '${d0.module_name}.${d0.name}'
			bool_out = proj.body_fact_count() > 0 && d0.span.line >= 1 && d0.span.col >= 1
				&& d0.span.start_byte <= d0.span.end_byte && d0.span.end_byte <= f0.byte_len
			observed_writes = ['core_state']
		}
		'core_parse_non_hex_commit' {
			bad_commit := ctx.when_str(case_id, 'text_arg')!
			pin := inspect.ToolchainPin{
				v_version:   '0.5.3'
				v_commit:    bad_commit
				c_compiler:  'gcc'
				target_os:   'linux'
				target_arch: 'x86_64'
			}
			if mut p := inspect.parse_project(pin, [
				inspect.SourceInput{
					path:    'a.v'
					content: 'module a\n'
				},
			], drift_limits())
			{
				p.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'core_parse_duplicate_path' {
			if mut p := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{
					path:    'dup.v'
					content: 'module a\n'
				},
				inspect.SourceInput{
					path:    'dup.v'
					content: 'module a\n'
				},
			], drift_limits())
			{
				p.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'core_parse_max_files_exceeded' {
			lim_files := int(ctx.when_int(case_id, 'int_limit')!)
			mut lim := drift_limits()
			lim = inspect.SourceLimits{
				max_files:      lim_files
				max_file_bytes: lim.max_file_bytes
				max_tokens:     lim.max_tokens
				max_decls:      lim.max_decls
				max_calls:      lim.max_calls
				max_imports:    lim.max_imports
				max_body_facts: lim.max_body_facts
				max_findings:   lim.max_findings
			}
			if mut p := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{
					path:    'a.v'
					content: 'module a\n'
				},
				inspect.SourceInput{
					path:    'b.v'
					content: 'module a\n'
				},
			], lim)
			{
				p.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'core_parse_unterminated_comment' {
			if mut p := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{
					path:    'bad.v'
					content: 'module a\n/* unterminated'
				},
			], drift_limits())
			{
				p.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'core_callgraph_dynamic_ffi' {
			src := 'module m\ninterface Runner {\n\trun()\n}\nfn entry(r Runner) {\n\tr.run()\n\tC.puts(0)\n}\n'
			mut proj := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{
					path:    'cg.v'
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
			int_out = i64(cg.unknown_edge_count())
			bool_out = cg.is_conservative_for_dynamic_dispatch()
			observed_writes = ['core_state']
		}
		'core_parse_unsafe_attributes' {
			src := 'module m\n@[packed; typedef]\nunion Pair { value int }\n@[unsafe]\n@[direct_array_access; manualfree]\nfn f() {}\n'
			mut proj := inspect.parse_project(drift_pin(), [inspect.SourceInput{ path: 'm.v', content: src }], drift_limits())!
			defer { proj.destroy() }
			pair := proj.decl_at(0)!
			f := proj.decl_at(1)!
			int_out = i64(int(pair.attributes.is_packed) + int(pair.attributes.is_typedef) +
				int(f.attributes.is_unsafe) + int(f.attributes.direct_array_access) + int(f.attributes.is_manualfree))
			bool_out = pair.kind == .struct_decl && pair.is_union && !f.is_union && !f.attributes.is_packed
			observed_writes = ['core_state']
		}
		'core_parse_unsafe_spans' {
			src := 'module m\nstruct S {\n p voidptr = unsafe { nil }\n}\nconst c = (\n unsafe { nil }\n)\nfn f() {\n unsafe { defer { unsafe { nil } } }\n}\n'
			mut proj := inspect.parse_project(drift_pin(), [inspect.SourceInput{ path: 'm.v', content: src }], drift_limits())!
			defer { proj.destroy() }
			int_out = i64(proj.unsafe_site_count())
			int_sec = i64(proj.fact_gaps_count())
			bool_out = proj.claims_complete_safety()
			for i in 0 .. proj.unsafe_site_count() {
				site := proj.unsafe_site_at(i)!
				owner := proj.decl_at(site.enclosing_decl_id)!
				if owner.kind == .const_decl {
					text_out = src[site.span.start_byte..site.span.end_byte]
					break
				}
			}
			observed_writes = ['core_state']
		}
		'core_parse_unbalanced' {
			src := ctx.when_str(case_id, 'text_arg')!
			if mut proj := inspect.parse_project(drift_pin(), [inspect.SourceInput{ path: 'm.v', content: src }], drift_limits()) {
				proj.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'core_classify_unsafe' {
			src := 'module m
fn f() {
	unsafe { x.free() }
	unsafe { nil }
	unsafe { x.flags.set(.noslices) }
	unsafe { &u8(x) }
	unsafe { C.work() }
	unsafe { _ = 1 }
}
'
			mut proj := inspect.parse_project(drift_pin(), [inspect.SourceInput{ path: 'm.v', content: src }], drift_limits())!
			defer { proj.destroy() }
			mut kinds := u64(0)
			for i in 0 .. proj.unsafe_site_count() {
				site := proj.unsafe_site_at(i)!
				if site.kind == .unsafe_block && site.idiom != .unset {
					bit := u64(1) << int(site.idiom)
					if kinds & bit == 0 {
						kinds |= bit
						int_out++
					}
					if site.is_benign {
						int_sec++
					}
				}
			}
			observed_writes = ['core_state']
		}
		'core_scan_unsafe_rule' {
			src := 'module m\nfn f() {\n\tunsafe {\n\t\t_ = 1\n\t}\n}\n'
			mut proj := inspect.parse_project(drift_pin(), [
				inspect.SourceInput{
					path:    'u.v'
					content: src
				},
			], drift_limits())!
			defer {
				proj.destroy()
			}
			cfg := inspect.ScanConfig{
				rules:            [
					inspect.RuleSpec{
						id:       'unsafe-audit'
						kind:     .unsafe_audit
						severity: .error_sev
						enabled:  true
					},
				]
				max_findings:     32
				fail_on_severity: .error_sev
			}
			mut rep := inspect.scan(&proj, cfg)!
			defer {
				rep.destroy()
			}
			int_out = i64(rep.finding_count())
			if rep.finding_count() > 0 {
				f0 := rep.finding_at(0)!
				text_out = f0.rule_id.clone()
			}
			bool_out = rep.passed()
			bool_sec = rep.is_complete_safety_proof()
			observed_writes = ['core_state']
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut frame_map := map[string]json2.Any{}
	if 'core_state' !in observed_writes {
		frame_map['core_state'] = json2.Any(0)
	}
	if 'core_out' !in observed_writes {
		frame_map['core_out'] = json2.Any(0)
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

fn test_inspect_core_contract() ! {
	cases := [
		'sha256-nist-empty-and-abc-vectors',
		'sha256-nist-56-byte-two-block-boundary',
		'digest-invalid-hex-fails-closed',
		'digest-format-undersized-buffer-atomic',
		'parse-project-extracts-decls-imports-body-facts-and-valid-spans',
		'parse-non-hex-toolchain-commit-fails-closed',
		'parse-duplicate-source-path-fails-closed',
		'parse-limit-exceeded-fails-closed',
		'parse-unterminated-block-comment-fails-closed',
		'callgraph-marks-dynamic-and-ffi-conservative',
		'scan-detects-unsafe-and-disclaims-complete-safety',
		'parse-unsafe-declaration-metadata',
		'parse-unsafe-full-spans',
		'parse-unbalanced-delimiters-fails-closed',
		'classify-unsafe-block-idioms',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'inspect-core'
		test:     'tools.drift.tests.inspect_core_drift_test#test_inspect_core_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_core_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
