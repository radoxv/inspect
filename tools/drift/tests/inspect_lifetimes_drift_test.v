module main

import base.errors
import drift_v
import inspect
import inspect.lifetimes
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

fn default_drift_rule() lifetimes.OwnershipRule {
	return lifetimes.OwnershipRule{
		id:                'drift-lifetimes'
		model:             .gc_none_manual
		destroy_policy:    .require_destroy
		callback_policy:   .flag_unknown
		owning_type_names: ['OwnedBuf']
		view_type_names:   ['BufView']
	}
}

fn default_drift_limits() lifetimes.LifetimeLimits {
	return lifetimes.LifetimeLimits{
		max_findings: 64
		max_sites:    64
	}
}

fn run_lifetimes_case(mut ctx drift_v.DriftContext, case_id string) ! {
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
		'lifetimes_audit_missing_destroy' {
			src := 'module m\n\nstruct OwnedBuf {\n\tptr voidptr\n}\n'
			files := [
				inspect.SourceInput{
					path:    'a.v'
					content: src
				},
			]
			mut proj := inspect.parse_project(drift_pin(), files, drift_limits())!
			unsafe { files.free() }
			defer {
				proj.destroy()
			}
			mut rep := lifetimes.audit(&proj, default_drift_rule(), default_drift_limits())!
			defer {
				rep.destroy()
			}
			bool_out = rep.passed()
			int_out = i64(rep.finding_count())
			if rep.finding_count() > 0 {
				f0 := rep.finding_at(0)!
				text_out = f0.symbol.clone()
			}
			observed_writes = ['lifetimes_state']
		}
		'lifetimes_audit_with_destroy' {
			src := 'module m\n\nstruct OwnedBuf {\n\tptr voidptr\n}\n\nfn (mut b OwnedBuf) destroy() {\n}\n'
			files := [
				inspect.SourceInput{
					path:    'b.v'
					content: src
				},
			]
			mut proj := inspect.parse_project(drift_pin(), files, drift_limits())!
			unsafe { files.free() }
			defer {
				proj.destroy()
			}
			mut rep := lifetimes.audit(&proj, default_drift_rule(), default_drift_limits())!
			defer {
				rep.destroy()
			}
			bool_out = rep.passed()
			int_out = i64(rep.finding_count())
			observed_writes = ['lifetimes_state']
		}
		'lifetimes_audit_view_escape' {
			src := 'module m\n\nstruct BufView {\n\tptr &u8\n}\n\nfn borrow_view() BufView {\n\treturn BufView{}\n}\n'
			files := [
				inspect.SourceInput{
					path:    'v.v'
					content: src
				},
			]
			mut proj := inspect.parse_project(drift_pin(), files, drift_limits())!
			unsafe { files.free() }
			defer {
				proj.destroy()
			}
			mut rep := lifetimes.audit(&proj, default_drift_rule(), default_drift_limits())!
			defer {
				rep.destroy()
			}
			int_out = i64(rep.escape_count())
			if rep.escape_count() > 0 {
				e0 := rep.escape_at(0)!
				text_out = e0.symbol.clone()
			}
			bool_out = rep.passed()
			observed_writes = ['lifetimes_state']
		}
		'lifetimes_audit_error_release_gap' {
			src := 'module m\n\nstruct OwnedBuf {\n\tptr voidptr\n}\n\nfn (mut b OwnedBuf) destroy() {\n}\n\nfn run(mut b OwnedBuf, fail bool) ! {\n\tif fail {\n\t\treturn error("boom")\n\t}\n\tb.destroy()\n}\n'
			files := [
				inspect.SourceInput{
					path:    'e.v'
					content: src
				},
			]
			mut proj := inspect.parse_project(drift_pin(), files, drift_limits())!
			unsafe { files.free() }
			defer {
				proj.destroy()
			}
			mut rep := lifetimes.audit(&proj, default_drift_rule(), default_drift_limits())!
			defer {
				rep.destroy()
			}
			int_out = i64(rep.finding_count())
			bool_out = rep.passed()
			observed_writes = ['lifetimes_state']
		}
		'lifetimes_audit_ptr_result' {
			src := 'module m\n\nstruct OwnedBuf {\n\tptr voidptr\n}\n\nfn (mut b OwnedBuf) destroy() {\n}\n\nfn (b &OwnedBuf) raw_ptr() !&u8 {\n\treturn error("nope")\n}\n'
			files := [
				inspect.SourceInput{
					path:    'p.v'
					content: src
				},
			]
			mut proj := inspect.parse_project(drift_pin(), files, drift_limits())!
			unsafe { files.free() }
			defer {
				proj.destroy()
			}
			mut rep := lifetimes.audit(&proj, default_drift_rule(), default_drift_limits())!
			defer {
				rep.destroy()
			}
			int_out = i64(rep.finding_count())
			bool_out = rep.passed()
			observed_writes = ['lifetimes_state']
		}
		'lifetimes_audit_callback_unknown' {
			src := 'module m\n\nfn ffi_call() {\n\tC.puts(0)\n}\n'
			files := [
				inspect.SourceInput{
					path:    'u.v'
					content: src
				},
			]
			mut proj := inspect.parse_project(drift_pin(), files, drift_limits())!
			unsafe { files.free() }
			defer {
				proj.destroy()
			}
			mut rep := lifetimes.audit(&proj, default_drift_rule(), default_drift_limits())!
			defer {
				rep.destroy()
			}
			int_out = i64(rep.unknown_count())
			bool_out = rep.passed()
			bool_sec = rep.has_false_negatives()
			observed_writes = ['lifetimes_state']
		}
		'lifetimes_audit_epistemic_flags' {
			src := 'module m\n\nfn ok_fn(x int) int {\n\treturn x\n}\n'
			files := [
				inspect.SourceInput{
					path:    'ep.v'
					content: src
				},
			]
			mut proj := inspect.parse_project(drift_pin(), files, drift_limits())!
			unsafe { files.free() }
			defer {
				proj.destroy()
			}
			mut rep := lifetimes.audit(&proj, default_drift_rule(), default_drift_limits())!
			defer {
				rep.destroy()
			}
			bool_out = rep.is_borrow_checker()
			bool_sec = rep.has_false_negatives()
			observed_writes = ['lifetimes_state']
		}
		'lifetimes_audit_unset_model' {
			src := 'module m\n\nfn f() int {\n\treturn 1\n}\n'
			files := [
				inspect.SourceInput{
					path:    'um.v'
					content: src
				},
			]
			mut proj := inspect.parse_project(drift_pin(), files, drift_limits())!
			unsafe { files.free() }
			defer {
				proj.destroy()
			}
			if mut rep := lifetimes.audit(&proj, lifetimes.OwnershipRule{
				id:                'unset-model'
				model:             .unset
				destroy_policy:    .require_destroy
				callback_policy:   .flag_unknown
				owning_type_names: []
				view_type_names:   []
			}, default_drift_limits())
			{
				rep.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'lifetimes_audit_uninitialized' {
			empty_proj := inspect.Project{}
			if mut rep := lifetimes.audit(&empty_proj, default_drift_rule(), default_drift_limits()) {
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
	if 'lifetimes_state' !in observed_writes {
		frame_map['lifetimes_state'] = json2.Any(0)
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

fn test_inspect_lifetimes_contract() ! {
	cases := [
		'owning-struct-missing-destroy-flagged',
		'owning-struct-with-destroy-passes-rule',
		'borrowed-view-returned-flags-escape-site',
		'missing-release-on-error-branch-flagged',
		'pointer-result-return-flagged',
		'callback-and-ffi-record-unknown-sites',
		'epistemic-flags-disclaim-borrow-checker',
		'unset-ownership-model-fails-closed',
		'uninitialized-project-fails-closed',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'inspect-lifetimes'
		test:     'tools.drift.tests.inspect_lifetimes_drift_test#test_inspect_lifetimes_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_lifetimes_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
