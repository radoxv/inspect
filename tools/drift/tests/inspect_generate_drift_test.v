module main

import base.errors
import codec.schema
import drift_v
import inspect
import inspect.api
import inspect.generate
import x.json2

fn gen_drift_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn gen_drift_source_limits() inspect.SourceLimits {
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

fn gen_drift_limits() generate.GenerateLimits {
	return generate.GenerateLimits{
		max_files:        8
		max_output_bytes: 65536
	}
}

fn str_has(haystack string, needle string) bool {
	if needle.len == 0 {
		return true
	}
	if needle.len > haystack.len {
		return false
	}
	limit := haystack.len - needle.len
	for i := 0; i <= limit; i++ {
		mut matched := true
		for j in 0 .. needle.len {
			if haystack[i + j] != needle[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

fn make_sample_scalar_schema() !schema.Schema {
	return schema.new_schema('Reading', schema.SchemaVersion{
		major: 1
		minor: 0
		patch: 0
	}, [
		schema.FieldSpec{
			id:          1
			name:        'id'
			kind:        .u32_t
			requirement: .required
		},
		schema.FieldSpec{
			id:          2
			name:        'value'
			kind:        .f64_t
			requirement: .required
		},
	], schema.SchemaLimits{
		max_fields:     16
		max_name_bytes: 64
	})
}

fn run_generate_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut int_out := i64(0)
	mut bool_out := false
	mut bool_sec := false
	mut text_out := ''
	mut observed_writes := []string{}

	match op {
		'gen_c_bindings' {
			mut s := make_sample_scalar_schema()!
			defer {
				s.destroy()
			}
			mut r1 := generate.generate_bindings(&s, .c_header, gen_drift_limits())!
			defer {
				r1.destroy()
			}
			mut r2 := generate.generate_bindings(&s, .c_header, gen_drift_limits())!
			defer {
				r2.destroy()
			}
			f1 := r1.file_at(0)!
			f2 := r2.file_at(0)!
			int_out = i64(r1.file_count())
			if str_has(f1.content, '_Static_assert') {
				text_out = '_Static_assert'
			}
			bool_out = f1.content == f2.content && f1.content_digest.equal(f2.content_digest)
			bool_sec = f1.provenance.schema_fingerprint != 0
			observed_writes = ['generate_state']
		}
		'gen_v_ffi_bindings' {
			mut s := make_sample_scalar_schema()!
			defer {
				s.destroy()
			}
			mut r1 := generate.generate_bindings(&s, .v_ffi_wrapper, gen_drift_limits())!
			defer {
				r1.destroy()
			}
			mut r2 := generate.generate_bindings(&s, .v_ffi_wrapper, gen_drift_limits())!
			defer {
				r2.destroy()
			}
			f1 := r1.file_at(0)!
			f2 := r2.file_at(0)!
			int_out = i64(r1.file_count())
			if str_has(f1.content, 'struct C.') {
				text_out = 'struct C.'
			}
			bool_out = f1.content == f2.content && f1.content_digest.equal(f2.content_digest)
			observed_writes = ['generate_state']
		}
		'gen_tests' {
			src := 'module demo\n\npub fn add(a int, b int) int {\n\treturn a + b\n}\n'
			mut proj := inspect.parse_project(gen_drift_pin(), [
				inspect.SourceInput{
					path:    'demo.v'
					content: src
				},
			], gen_drift_source_limits())!
			defer {
				proj.destroy()
			}
			mut surf := api.extract_surface(&proj, api.ApiLimits{
				max_symbols: 32
				max_changes: 32
			})!
			defer {
				surf.destroy()
			}
			mut r := generate.generate_tests(&surf, gen_drift_limits())!
			defer {
				r.destroy()
			}
			f0 := r.file_at(0)!
			int_out = i64(r.file_count())
			if str_has(f0.content, 'fn test_') {
				text_out = 'fn test_'
			}
			bool_out = f0.claims_complete_coverage
			bool_sec = f0.content_digest.is_valid()
			observed_writes = ['generate_state']
		}
		'gen_docs' {
			src := 'module demo\n\npub fn add(a int, b int) int {\n\treturn a + b\n}\n'
			mut proj := inspect.parse_project(gen_drift_pin(), [
				inspect.SourceInput{
					path:    'demo.v'
					content: src
				},
			], gen_drift_source_limits())!
			defer {
				proj.destroy()
			}
			mut surf := api.extract_surface(&proj, api.ApiLimits{
				max_symbols: 32
				max_changes: 32
			})!
			defer {
				surf.destroy()
			}
			mut r := generate.generate_docs(&surf, 'demo', gen_drift_limits())!
			defer {
				r.destroy()
			}
			f0 := r.file_at(0)!
			int_out = i64(r.file_count())
			if str_has(f0.content, '# demo') {
				text_out = '# demo'
			}
			bool_out = f0.provenance.source_digest.equal(surf.surface_digest())
			observed_writes = ['generate_state']
		}
		'gen_schema_struct' {
			src := 'module sensors\n\npub struct Reading {\n\tid u32\n\tvalue f64\n}\n'
			mut proj := inspect.parse_project(gen_drift_pin(), [
				inspect.SourceInput{
					path:    'sensors.v'
					content: src
				},
			], gen_drift_source_limits())!
			defer {
				proj.destroy()
			}
			mut s := generate.generate_schema(&proj, 'Reading', schema.SchemaVersion{
				major: 1
				minor: 0
				patch: 0
			}, schema.SchemaLimits{
				max_fields:     16
				max_name_bytes: 64
			})!
			defer {
				s.destroy()
			}
			int_out = i64(s.field_count())
			text_out = s.name().clone()
			bool_out = s.is_valid()
			observed_writes = ['generate_state']
		}
		'gen_schema_unsupported_type' {
			src := 'module sensors\n\nstruct Bad {\n\tptr voidptr\n}\n'
			mut proj := inspect.parse_project(gen_drift_pin(), [
				inspect.SourceInput{
					path:    'bad.v'
					content: src
				},
			], gen_drift_source_limits())!
			defer {
				proj.destroy()
			}
			if mut s := generate.generate_schema(&proj, 'Bad', schema.SchemaVersion{
				major: 1
				minor: 0
				patch: 0
			}, schema.SchemaLimits{
				max_fields:     16
				max_name_bytes: 64
			})
			{
				s.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'gen_schema_missing' {
			name_arg := ctx.when_str(case_id, 'text_arg')!
			src := 'module sensors\n\nstruct Present {\n\tid u32\n}\n'
			mut proj := inspect.parse_project(gen_drift_pin(), [
				inspect.SourceInput{
					path:    'present.v'
					content: src
				},
			], gen_drift_source_limits())!
			defer {
				proj.destroy()
			}
			if mut s := generate.generate_schema(&proj, name_arg, schema.SchemaVersion{
				major: 1
				minor: 0
				patch: 0
			}, schema.SchemaLimits{
				max_fields:     16
				max_name_bytes: 64
			})
			{
				s.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'gen_unset_target' {
			mut s := make_sample_scalar_schema()!
			defer {
				s.destroy()
			}
			if mut r := generate.generate_bindings(&s, .unset, gen_drift_limits()) {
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
	if 'generate_state' !in observed_writes {
		frame_map['generate_state'] = json2.Any(0)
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

fn test_inspect_generate_contract() ! {
	cases := [
		'generate-c-bindings-deterministic-with-layout-asserts',
		'generate-v-ffi-bindings-reproducible',
		'generate-tests-disclaims-complete-coverage',
		'generate-docs-emits-provenance-markdown',
		'generate-schema-from-struct-ast',
		'generate-schema-rejects-unsupported-field-type',
		'generate-schema-missing-struct-not-found',
		'generate-unset-target-fails-closed',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'inspect-generate'
		test:     'tools.drift.tests.inspect_generate_drift_test#test_inspect_generate_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_generate_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
