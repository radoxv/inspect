module generate

import base.errors
import codec.schema
import inspect
import inspect.api

fn sample_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn sample_source_limits() inspect.SourceLimits {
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

fn sample_gen_limits() GenerateLimits {
	return GenerateLimits{
		max_files:        8
		max_output_bytes: 65536
	}
}

fn str_contains(haystack string, needle string) bool {
	if needle == '' {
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

fn test_zero_value_and_invalid_inputs_fail_closed() {
	mut zero_res := GenerateResult{}
	assert !zero_res.is_valid()
	assert zero_res.file_count() == 0
	if _ := zero_res.file_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	zero_res.destroy()
	zero_res.destroy()
	assert !zero_res.is_valid()

	mut zero_schema := schema.Schema{}
	if mut r := generate_bindings(&zero_schema, .c_header, sample_gen_limits()) {
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	ver := schema.SchemaVersion{
		major: 1
		minor: 0
		patch: 0
	}
	slim := schema.SchemaLimits{
		max_fields:     16
		max_name_bytes: 64
	}
	mut s_fields := [
		schema.FieldSpec{
			id:          1
			name:        'x'
			kind:        .i32_t
			requirement: .required
		},
	]
	defer {
		unsafe { s_fields.free() }
	}
	mut s := schema.new_schema('Point', ver, s_fields, slim) or {
		assert false
		return
	}
	defer {
		s.destroy()
	}

	mut bad_targets := [TargetLang.unset, .v_tests, .markdown_docs, .codec_schema_v]
	defer {
		unsafe { bad_targets.free() }
	}
	for bad_target in bad_targets {
		if mut r := generate_bindings(&s, bad_target, sample_gen_limits()) {
			r.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_config
			errors.destroy_error(err)
		}
	}

	if mut r := generate_bindings(&s, .c_header, GenerateLimits{
		max_files:        0
		max_output_bytes: 1024
	})
	{
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	mut empty_fields := []schema.FieldSpec{}
	mut empty_s := schema.new_schema('Empty', ver, empty_fields, slim) or {
		assert false
		return
	}
	defer {
		empty_s.destroy()
	}
	if mut r := generate_bindings(&empty_s, .c_header, sample_gen_limits()) {
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	mut str_fields := [
		schema.FieldSpec{
			id:          1
			name:        'label'
			kind:        .string_t
			requirement: .required
		},
	]
	defer {
		unsafe { str_fields.free() }
	}
	mut str_s := schema.new_schema('Named', ver, str_fields, slim) or {
		assert false
		return
	}
	defer {
		str_s.destroy()
	}
	if mut r := generate_bindings(&str_s, .c_header, sample_gen_limits()) {
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_unsupported_type
		errors.destroy_error(err)
	}

	mut zero_surf := api.ApiSurface{}
	if mut r := generate_tests(&zero_surf, sample_gen_limits()) {
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if mut r := generate_docs(&zero_surf, 'demo', sample_gen_limits()) {
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	mut zero_proj := inspect.Project{}
	if mut gs := generate_schema(&zero_proj, 'Point', ver, slim) {
		gs.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}

fn test_generate_c_header_and_v_ffi_bindings() {
	ver := schema.SchemaVersion{
		major: 1
		minor: 2
		patch: 0
	}
	slim := schema.SchemaLimits{
		max_fields:     16
		max_name_bytes: 64
	}
	mut r_fields := [
		schema.FieldSpec{
			id:          1
			name:        'id'
			kind:        .u32_t
			requirement: .required
		},
		schema.FieldSpec{
			id:          2
			name:        'active'
			kind:        .bool_t
			requirement: .required
		},
		schema.FieldSpec{
			id:          3
			name:        'value'
			kind:        .f64_t
			requirement: .required
		},
	]
	defer {
		unsafe { r_fields.free() }
	}
	mut s := schema.new_schema('Reading', ver, r_fields, slim) or {
		assert false
		return
	}
	defer {
		s.destroy()
	}

	mut c_res := generate_bindings(&s, .c_header, sample_gen_limits()) or {
		assert false
		return
	}
	assert c_res.is_valid()
	assert c_res.file_count() == 1
	c_file := c_res.file_at(0) or {
		c_res.destroy()
		assert false
		return
	}
	assert c_file.path == 'reading_abi.h'
	assert !c_file.claims_complete_coverage
	assert c_file.content_digest.is_valid()
	assert c_file.provenance.source_digest.is_valid()
	assert !c_file.provenance.source_digest.equal(c_file.content_digest)
	assert c_file.provenance.generator_name == 'inspect.generate'
	assert c_file.provenance.generator_version == inspect.version
	assert c_file.provenance.schema_fingerprint != 0
	assert str_contains(c_file.content, '_Static_assert(sizeof(Reading) == 16,')
	assert str_contains(c_file.content, '_Static_assert(_Alignof(Reading) == 8,')
	assert str_contains(c_file.content, '_Static_assert(offsetof(Reading, id) == 0,')
	assert str_contains(c_file.content, '_Static_assert(offsetof(Reading, active) == 4,')
	assert str_contains(c_file.content, '_Static_assert(offsetof(Reading, value) == 8,')

	if _ := c_res.file_at(1) {
		c_res.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}
	c_res.destroy()
	c_res.destroy()
	assert !c_res.is_valid()

	mut v_res := generate_bindings(&s, .v_ffi_wrapper, sample_gen_limits()) or {
		assert false
		return
	}
	defer {
		v_res.destroy()
	}
	assert v_res.file_count() == 1
	v_file := v_res.file_at(0) or {
		assert false
		return
	}
	assert v_file.path == 'reading_ffi.v'
	assert !v_file.claims_complete_coverage
	assert str_contains(v_file.content, 'struct C.Reading')
	assert str_contains(v_file.content, 'id u32')
	assert str_contains(v_file.content, 'active u8')
	assert str_contains(v_file.content, 'value f64')

	if mut too_small := generate_bindings(&s, .c_header, GenerateLimits{
		max_files:        1
		max_output_bytes: 16
	})
	{
		too_small.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}

fn test_generate_tests_and_docs() {
	src := 'module demo\n\n// add sums two integers.\npub fn add(a int, b int) int {\n\treturn a + b\n}\n'
	mut inputs := [
		inspect.SourceInput{
			path:    'demo.v'
			content: src
		},
	]
	defer {
		unsafe { inputs.free() }
	}
	mut proj := inspect.parse_project(sample_pin(), inputs, sample_source_limits()) or {
		assert false
		return
	}
	defer {
		proj.destroy()
	}

	mut surf := api.extract_surface(&proj, api.ApiLimits{
		max_symbols: 32
		max_changes: 32
	}) or {
		assert false
		return
	}
	defer {
		surf.destroy()
	}

	mut t_res := generate_tests(&surf, sample_gen_limits()) or {
		assert false
		return
	}
	defer {
		t_res.destroy()
	}
	assert t_res.file_count() == 1
	tf := t_res.file_at(0) or {
		assert false
		return
	}
	assert tf.path == 'generated_api_test.v'
	assert !tf.claims_complete_coverage
	assert tf.content_digest.is_valid()
	assert tf.provenance.source_digest.equal(surf.surface_digest())
	assert str_contains(tf.content, 'fn test_demo_add_zero_value()')

	mut d_res := generate_docs(&surf, 'demo', sample_gen_limits()) or {
		assert false
		return
	}
	defer {
		d_res.destroy()
	}
	assert d_res.file_count() == 1
	df := d_res.file_at(0) or {
		assert false
		return
	}
	assert df.path == 'demo_api.md'
	assert !df.claims_complete_coverage
	assert str_contains(df.content, '# demo')
	assert str_contains(df.content, '| fn | add |')

	if mut empty_title := generate_docs(&surf, '', sample_gen_limits()) {
		empty_title.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if mut too_small := generate_tests(&surf, GenerateLimits{
		max_files:        1
		max_output_bytes: 8
	})
	{
		too_small.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}

fn test_generate_schema_ast_round_trip_and_negative() {
	src := 'module sensors\n\npub struct Reading {\n\tid u32\n\tvalue f64\n}\n\nstruct Bad {\n\tptr voidptr\n}\n'
	mut inputs := [
		inspect.SourceInput{
			path:    'sensors.v'
			content: src
		},
	]
	defer {
		unsafe { inputs.free() }
	}
	mut proj := inspect.parse_project(sample_pin(), inputs, sample_source_limits()) or {
		assert false
		return
	}
	defer {
		proj.destroy()
	}

	ver := schema.SchemaVersion{
		major: 1
		minor: 0
		patch: 0
	}
	slim := schema.SchemaLimits{
		max_fields:     16
		max_name_bytes: 64
	}
	mut s := generate_schema(&proj, 'Reading', ver, slim) or {
		assert false
		return
	}
	defer {
		s.destroy()
	}
	assert s.is_valid()
	assert s.name() == 'Reading'
	assert s.field_count() == 2
	f0 := s.field_at(0) or {
		assert false
		return
	}
	f1 := s.field_at(1) or {
		assert false
		return
	}
	assert f0.name == 'id' && f0.kind == .u32_t
	assert f1.name == 'value' && f1.kind == .f64_t

	mut c_res := generate_bindings(&s, .c_header, sample_gen_limits()) or {
		assert false
		return
	}
	defer {
		c_res.destroy()
	}
	assert c_res.file_count() == 1

	if mut bad_s := generate_schema(&proj, 'Bad', ver, slim) {
		bad_s.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_unsupported_type
		errors.destroy_error(err)
	}
	if mut miss_s := generate_schema(&proj, 'MissingStruct', ver, slim) {
		miss_s.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_not_found
		errors.destroy_error(err)
	}
	if mut empty_name := generate_schema(&proj, '', ver, slim) {
		empty_name.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if mut bad_ver := generate_schema(&proj, 'Reading', schema.SchemaVersion{}, slim) {
		bad_ver.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if mut bad_lim := generate_schema(&proj, 'Reading', ver, schema.SchemaLimits{}) {
		bad_lim.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
}

fn test_generate_schema_bytes_field_extraction() {
	src := 'module packets\n\npub struct Frame {\n\tid u64\n\tpayload []u8\n\ttag u32\n}\n'
	mut inputs := [
		inspect.SourceInput{
			path:    'packets.v'
			content: src
		},
	]
	defer {
		unsafe { inputs.free() }
	}
	mut proj := inspect.parse_project(sample_pin(), inputs, sample_source_limits()) or {
		assert false
		return
	}
	defer {
		proj.destroy()
	}
	mut s := generate_schema(&proj, 'Frame', schema.SchemaVersion{
		major: 1
		minor: 0
		patch: 0
	}, schema.SchemaLimits{
		max_fields:     16
		max_name_bytes: 64
	}) or {
		assert false
		return
	}
	defer {
		s.destroy()
	}
	assert s.field_count() == 3
	f0 := s.field_at(0) or {
		assert false
		return
	}
	f1 := s.field_at(1) or {
		assert false
		return
	}
	f2 := s.field_at(2) or {
		assert false
		return
	}
	assert f0.id == 1 && f0.name == 'id' && f0.kind == .u64_t
	assert f1.id == 2 && f1.name == 'payload' && f1.kind == .bytes_t
	assert f2.id == 3 && f2.name == 'tag' && f2.kind == .u32_t
}

fn test_generate_bindings_sanitizes_comments_digits_and_rejects_field_collisions() {
	ver := schema.SchemaVersion{
		major: 1
		minor: 0
		patch: 0
	}
	slim := schema.SchemaLimits{
		max_fields:     16
		max_name_bytes: 64
	}

	// 1) Comment breakout '*/' in schema name + digit-leading struct & field names
	mut tricky_fields := [
		schema.FieldSpec{
			id:          1
			name:        '1field'
			kind:        .u32_t
			requirement: .required
		},
	]
	defer {
		unsafe { tricky_fields.free() }
	}
	mut s_tricky := schema.new_schema('1Point*/int bad;/*', ver, tricky_fields, slim) or {
		assert false
		return
	}
	defer {
		s_tricky.destroy()
	}
	mut c_res := generate_bindings(&s_tricky, .c_header, sample_gen_limits()) or {
		assert false
		return
	}
	defer {
		c_res.destroy()
	}
	cf := c_res.file_at(0) or {
		assert false
		return
	}
	assert !str_contains(cf.content, '*/int bad;/*')
	assert str_contains(cf.content, 'typedef struct id_1Point')
	assert str_contains(cf.content, 'uint32_t id_1field;')
	assert str_contains(cf.content, 'offsetof(id_1Point')

	mut v_res := generate_bindings(&s_tricky, .v_ffi_wrapper, sample_gen_limits()) or {
		assert false
		return
	}
	defer {
		v_res.destroy()
	}
	vf := v_res.file_at(0) or {
		assert false
		return
	}
	assert str_contains(vf.content, 'pub struct C.id_1Point')
	assert str_contains(vf.content, '\tid_1field u32')

	// 2) Distinct field names that collide after identifier sanitization must fail closed
	mut col_fields := [
		schema.FieldSpec{
			id:          1
			name:        'a-b'
			kind:        .u32_t
			requirement: .required
		},
		schema.FieldSpec{
			id:          2
			name:        'a_b'
			kind:        .u32_t
			requirement: .required
		},
	]
	defer {
		unsafe { col_fields.free() }
	}
	mut s_col := schema.new_schema('Pair', ver, col_fields, slim) or {
		assert false
		return
	}
	defer {
		s_col.destroy()
	}
	if mut bad := generate_bindings(&s_col, .c_header, sample_gen_limits()) {
		bad.destroy()
		assert false, 'expected sanitized field collision to fail closed'
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if mut bad_v := generate_bindings(&s_col, .v_ffi_wrapper, sample_gen_limits()) {
		bad_v.destroy()
		assert false, 'expected sanitized field collision to fail closed in v_ffi_wrapper'
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// 3) Digit-prefixed field colliding with explicit id_ field must also fail closed
	mut dig_col_fields := [
		schema.FieldSpec{
			id:          1
			name:        '1x'
			kind:        .u32_t
			requirement: .required
		},
		schema.FieldSpec{
			id:          2
			name:        'id_1x'
			kind:        .u32_t
			requirement: .required
		},
	]
	defer {
		unsafe { dig_col_fields.free() }
	}
	mut s_dig_col := schema.new_schema('DigPair', ver, dig_col_fields, slim) or {
		assert false
		return
	}
	defer {
		s_dig_col.destroy()
	}
	if mut bad_d := generate_bindings(&s_dig_col, .c_header, sample_gen_limits()) {
		bad_d.destroy()
		assert false, 'expected digit-prefix collision to fail closed'
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// 4) C11 keywords, <stdint.h> macros, and C11 reserved '__*'/'_[A-Z]*' identifiers are
	//    escaped with id_, while valid C11 members ('type', '_pad', 'string', 'fn') remain
	//    unchanged in C headers and V keywords use '@<kw>' in V FFI wrappers.
	mut kw_fields := [
		schema.FieldSpec{
			id:          1
			name:        'switch'
			kind:        .u32_t
			requirement: .required
		},
		schema.FieldSpec{
			id:          2
			name:        'UINT32_MAX'
			kind:        .u32_t
			requirement: .required
		},
		schema.FieldSpec{
			id:          3
			name:        'fn'
			kind:        .u16_t
			requirement: .required
		},
		schema.FieldSpec{
			id:          4
			name:        '__reserved'
			kind:        .u8_t
			requirement: .required
		},
		schema.FieldSpec{
			id:          5
			name:        'type'
			kind:        .u32_t
			requirement: .required
		},
		schema.FieldSpec{
			id:          6
			name:        '_pad'
			kind:        .u8_t
			requirement: .required
		},
		schema.FieldSpec{
			id:          7
			name:        'string'
			kind:        .u32_t
			requirement: .required
		},
	]
	defer {
		unsafe { kw_fields.free() }
	}
	mut s_kw := schema.new_schema('struct', ver, kw_fields, slim) or {
		assert false
		return
	}
	defer {
		s_kw.destroy()
	}
	mut kw_c := generate_bindings(&s_kw, .c_header, sample_gen_limits()) or {
		assert false
		return
	}
	defer {
		kw_c.destroy()
	}
	kw_cf := kw_c.file_at(0) or {
		assert false
		return
	}
	assert str_contains(kw_cf.content, 'typedef struct id_struct {')
	assert str_contains(kw_cf.content, 'uint32_t id_switch;')
	assert str_contains(kw_cf.content, 'uint32_t id_UINT32_MAX;')
	assert str_contains(kw_cf.content, 'uint16_t fn;')
	assert str_contains(kw_cf.content, 'uint8_t id___reserved;')
	assert str_contains(kw_cf.content, 'uint32_t type;')
	assert str_contains(kw_cf.content, 'uint8_t _pad;')
	assert str_contains(kw_cf.content, 'uint32_t string;')

	mut kw_v := generate_bindings(&s_kw, .v_ffi_wrapper, sample_gen_limits()) or {
		assert false
		return
	}
	defer {
		kw_v.destroy()
	}
	kw_vf := kw_v.file_at(0) or {
		assert false
		return
	}
	assert str_contains(kw_vf.content, 'pub struct C.id_struct')
	assert str_contains(kw_vf.content, '\tid_switch u32')
	assert str_contains(kw_vf.content, '\t@fn u16')
	assert str_contains(kw_vf.content, '\t@type u32')
	assert str_contains(kw_vf.content, '\t_pad u8')
	assert str_contains(kw_vf.content, '\tstring u32')

	mut kw_col_fields := [
		schema.FieldSpec{
			id:          1
			name:        'switch'
			kind:        .u32_t
			requirement: .required
		},
		schema.FieldSpec{
			id:          2
			name:        'id_switch'
			kind:        .u32_t
			requirement: .required
		},
	]
	defer {
		unsafe { kw_col_fields.free() }
	}
	mut s_kw_col := schema.new_schema('KwPair', ver, kw_col_fields, slim) or {
		assert false
		return
	}
	defer {
		s_kw_col.destroy()
	}
	if mut bad_kw := generate_bindings(&s_kw_col, .c_header, sample_gen_limits()) {
		bad_kw.destroy()
		assert false, 'expected keyword-escape collision to fail closed'
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// 5) ByteWriter short-circuits cleanly on u64 budget boundary AND at max_int - 1
	//    (reserving 1 byte for bytestr() NUL terminator without signed int overflow).
	mut bw := ByteWriter{
		counting:  true
		has_limit: true
		max_bytes: 4
	}
	bw.write_str('abc')
	assert !bw.exceeded && bw.pos == 3
	bw.write_str('de')
	assert bw.exceeded && bw.pos == 3

	mut bw_lim := ByteWriter{
		counting:  true
		has_limit: true
		max_bytes: u64(max_int)
		pos:       u64(max_int) - 2
	}
	bw_lim.write_u8(`a`)
	assert !bw_lim.exceeded && bw_lim.pos == u64(max_int) - 1
	bw_lim.write_u8(`b`)
	assert bw_lim.exceeded && bw_lim.pos == u64(max_int) - 1
}
