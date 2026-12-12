module generate

import codec.schema
import inspect
import inspect.api

fn law_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn law_source_limits() inspect.SourceLimits {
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

fn law_gen_limits() GenerateLimits {
	return GenerateLimits{
		max_files:        8
		max_output_bytes: 65536
	}
}

fn law_contains(haystack string, needle string) bool {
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

fn test_law_byte_for_byte_determinism() {
	src := 'module lawmod\n\npub struct Packet {\n\tseq u32\n\tval f64\n}\n\npub fn check_packet(p Packet) bool {\n\treturn p.seq > 0\n}\n'
	mut inputs := [
		inspect.SourceInput{
			path:    'packet.v'
			content: src
		},
	]
	defer {
		unsafe { inputs.free() }
	}
	mut proj := inspect.parse_project(law_pin(), inputs, law_source_limits()) or {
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
	mut s := generate_schema(&proj, 'Packet', ver, slim) or {
		assert false
		return
	}
	defer {
		s.destroy()
	}

	mut c1 := generate_bindings(&s, .c_header, law_gen_limits()) or {
		assert false
		return
	}
	defer {
		c1.destroy()
	}
	mut c2 := generate_bindings(&s, .c_header, law_gen_limits()) or {
		assert false
		return
	}
	defer {
		c2.destroy()
	}
	cf1 := c1.file_at(0) or {
		assert false
		return
	}
	cf2 := c2.file_at(0) or {
		assert false
		return
	}
	assert cf1.path == cf2.path
	assert cf1.content == cf2.content
	assert cf1.content_digest.equal(cf2.content_digest)

	mut v1 := generate_bindings(&s, .v_ffi_wrapper, law_gen_limits()) or {
		assert false
		return
	}
	defer {
		v1.destroy()
	}
	mut v2 := generate_bindings(&s, .v_ffi_wrapper, law_gen_limits()) or {
		assert false
		return
	}
	defer {
		v2.destroy()
	}
	vf1 := v1.file_at(0) or {
		assert false
		return
	}
	vf2 := v2.file_at(0) or {
		assert false
		return
	}
	assert vf1.content == vf2.content
	assert vf1.content_digest.equal(vf2.content_digest)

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

	mut t1 := generate_tests(&surf, law_gen_limits()) or {
		assert false
		return
	}
	defer {
		t1.destroy()
	}
	mut t2 := generate_tests(&surf, law_gen_limits()) or {
		assert false
		return
	}
	defer {
		t2.destroy()
	}
	tf1 := t1.file_at(0) or {
		assert false
		return
	}
	tf2 := t2.file_at(0) or {
		assert false
		return
	}
	assert tf1.content == tf2.content
	assert tf1.content_digest.equal(tf2.content_digest)

	mut d1 := generate_docs(&surf, 'lawmod', law_gen_limits()) or {
		assert false
		return
	}
	defer {
		d1.destroy()
	}
	mut d2 := generate_docs(&surf, 'lawmod', law_gen_limits()) or {
		assert false
		return
	}
	defer {
		d2.destroy()
	}
	df1 := d1.file_at(0) or {
		assert false
		return
	}
	df2 := d2.file_at(0) or {
		assert false
		return
	}
	assert df1.content == df2.content
	assert df1.content_digest.equal(df2.content_digest)
}

struct OracleField {
	name  string
	size  u64
	align u64
	kind  schema.FieldKind
}

fn oracle_round_up(val u64, align u64) u64 {
	rem := val % align
	if rem == 0 {
		return val
	}
	return val + (align - rem)
}

fn u64_dec_matches(s string, start int, v u64) (bool, int) {
	mut tmp := [20]u8{}
	mut n := 0
	if v == 0 {
		tmp[0] = `0`
		n = 1
	} else {
		mut cur := v
		for cur > 0 {
			tmp[n] = u8(`0` + (cur % 10))
			n++
			cur /= 10
		}
	}
	if start + n > s.len {
		return false, 0
	}
	for i := 0; i < n; i++ {
		if s[start + i] != tmp[n - 1 - i] {
			return false, 0
		}
	}
	return true, start + n
}

fn str_at_eq(s string, start int, pat string) bool {
	if start + pat.len > s.len {
		return false
	}
	for i in 0 .. pat.len {
		if s[start + i] != pat[i] {
			return false
		}
	}
	return true
}

fn has_offset_assert(content string, struct_name string, field_name string, offset u64) bool {
	prefix := '_Static_assert(offsetof('
	mid1 := ', '
	mid2 := ') == '
	for i := 0; i < content.len; i++ {
		if !str_at_eq(content, i, prefix) {
			continue
		}
		mut pos := i + prefix.len
		if !str_at_eq(content, pos, struct_name) {
			continue
		}
		pos += struct_name.len
		if !str_at_eq(content, pos, mid1) {
			continue
		}
		pos += mid1.len
		if !str_at_eq(content, pos, field_name) {
			continue
		}
		pos += field_name.len
		if !str_at_eq(content, pos, mid2) {
			continue
		}
		pos += mid2.len
		matched, next_pos := u64_dec_matches(content, pos, offset)
		if matched && next_pos < content.len && content[next_pos] == `,` {
			return true
		}
	}
	return false
}

fn verify_c_header_against_oracle(struct_name string, oracle_fields []OracleField) {
	mut specs := []schema.FieldSpec{cap: oracle_fields.len}
	defer {
		unsafe { specs.free() }
	}
	for i, f in oracle_fields {
		specs << schema.FieldSpec{
			id:          u32(i + 1)
			name:        f.name
			kind:        f.kind
			requirement: .required
		}
	}
	mut s := schema.new_schema(struct_name, schema.SchemaVersion{
		major: 1
		minor: 0
		patch: 0
	}, specs, schema.SchemaLimits{
		max_fields:     32
		max_name_bytes: 64
	}) or {
		assert false
		return
	}
	defer {
		s.destroy()
	}

	mut res := generate_bindings(&s, .c_header, law_gen_limits()) or {
		assert false
		return
	}
	defer {
		res.destroy()
	}
	f0 := res.file_at(0) or {
		assert false
		return
	}

	mut cur := u64(0)
	mut max_align := u64(1)
	for f in oracle_fields {
		cur = oracle_round_up(cur, f.align)
		assert has_offset_assert(f0.content, struct_name, f.name, cur)
		cur += f.size
		if f.align > max_align {
			max_align = f.align
		}
	}
	total_size := oracle_round_up(cur, max_align)
	expected_size := '_Static_assert(sizeof(${struct_name}) == ${total_size},'
	expected_align := '_Static_assert(_Alignof(${struct_name}) == ${max_align},'
	assert law_contains(f0.content, expected_size)
	assert law_contains(f0.content, expected_align)
	unsafe {
		expected_size.free()
		expected_align.free()
	}
}

fn test_law_independent_c99_alignment_offset_oracle() {
	mut mixed_a := [
		OracleField{
			name:  'a'
			size:  1
			align: 1
			kind:  .u8_t
		},
		OracleField{
			name:  'b'
			size:  8
			align: 8
			kind:  .u64_t
		},
		OracleField{
			name:  'c'
			size:  2
			align: 2
			kind:  .u16_t
		},
		OracleField{
			name:  'd'
			size:  4
			align: 4
			kind:  .u32_t
		},
		OracleField{
			name:  'e'
			size:  1
			align: 1
			kind:  .bool_t
		},
	]
	defer {
		unsafe { mixed_a.free() }
	}
	verify_c_header_against_oracle('MixedA', mixed_a)

	mut mixed_b := [
		OracleField{
			name:  'x'
			size:  8
			align: 8
			kind:  .f64_t
		},
		OracleField{
			name:  'y'
			size:  1
			align: 1
			kind:  .i8_t
		},
		OracleField{
			name:  'z'
			size:  4
			align: 4
			kind:  .f32_t
		},
		OracleField{
			name:  'w'
			size:  2
			align: 2
			kind:  .i16_t
		},
	]
	defer {
		unsafe { mixed_b.free() }
	}
	verify_c_header_against_oracle('MixedB', mixed_b)
}

fn test_law_schema_field_mapping_fidelity() {
	src := 'module alltypes\n\npub struct AllScalars {\n\tb bool\n\ti1 i8\n\ti2 i16\n\ti4 i32\n\ti8v i64\n\tu1 u8\n\tu2 u16\n\tu4 u32\n\tu8v u64\n\tf4 f32\n\tf8 f64\n\ts string\n\tpayload []u8\n}\n'
	mut inputs := [
		inspect.SourceInput{
			path:    'all.v'
			content: src
		},
	]
	defer {
		unsafe { inputs.free() }
	}
	mut proj := inspect.parse_project(law_pin(), inputs, law_source_limits()) or {
		assert false
		return
	}
	defer {
		proj.destroy()
	}

	mut s := generate_schema(&proj, 'AllScalars', schema.SchemaVersion{
		major: 1
		minor: 0
		patch: 0
	}, schema.SchemaLimits{
		max_fields:     32
		max_name_bytes: 64
	}) or {
		assert false
		return
	}
	defer {
		s.destroy()
	}

	mut expected_names := [
		'b',
		'i1',
		'i2',
		'i4',
		'i8v',
		'u1',
		'u2',
		'u4',
		'u8v',
		'f4',
		'f8',
		's',
		'payload',
	]
	mut expected_kinds := [
		schema.FieldKind.bool_t,
		.i8_t,
		.i16_t,
		.i32_t,
		.i64_t,
		.u8_t,
		.u16_t,
		.u32_t,
		.u64_t,
		.f32_t,
		.f64_t,
		.string_t,
		.bytes_t,
	]
	defer {
		unsafe {
			(&array(&expected_names)).free()
			expected_kinds.free()
		}
	}
	assert s.field_count() == expected_kinds.len
	for i, ek in expected_kinds {
		fv := s.field_at(i) or {
			assert false
			return
		}
		assert fv.id == u32(i + 1)
		assert fv.name == expected_names[i]
		assert fv.kind == ek
	}
}
