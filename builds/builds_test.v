module builds

import base.errors
import codec
import inspect

fn make_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn make_limits() BuildLimits {
	return BuildLimits{
		max_deps:           16
		max_c_deps:         8
		max_inputs:         32
		max_flags:          16
		max_cache_entries:  16
		max_artifact_bytes: 65536
	}
}

fn sample_digest(tag u8) inspect.Digest {
	data := [tag, u8(0x42), u8(0x99)]
	defer {
		unsafe { data.free() }
	}
	return inspect.sha256_bytes(data)
}

fn test_plan_build_valid_dag_and_accessors() ! {
	d_leaf := sample_digest(1)
	d_root := sample_digest(2)
	d_inp := sample_digest(3)
	d_c := sample_digest(4)

	flags := ['-gc', 'none', '-prod']
	root_deps := ['leaf']
	deps := [
		DepLock{
			name:           'root'
			repo_url:       'https://github.com/radoxv/root'
			version:        '0.2.0'
			commit_sha:     'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
			content_digest: d_root
			deps:           root_deps
		},
		DepLock{
			name:           'leaf'
			repo_url:       'https://github.com/radoxv/leaf'
			version:        '0.1.0'
			commit_sha:     'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
			content_digest: d_leaf
			deps:           []string{}
		},
	]
	c_link := ['-lz']
	c_deps := [
		CDepPin{
			name:       'zlib'
			version:    '1.3.1'
			pkg_digest: d_c
			link_flags: c_link
		},
	]
	inputs := [
		BuildInput{
			path:     'src/main.v'
			digest:   d_inp
			byte_len: 128
		},
	]
	defer {
		unsafe {
			(&array(&flags)).free()
			(&array(&root_deps)).free()
			deps.free()
			(&array(&c_link)).free()
			c_deps.free()
			inputs.free()
		}
	}

	spec := BuildSpec{
		name:      'app'
		version:   '1.2.3'
		toolchain: make_pin()
		mode:      .gc_none_prod
		isolation: .strict_hermetic
		flags:     flags
		deps:      deps
		c_deps:    c_deps
		inputs:    inputs
	}

	mut plan := plan_build(spec, make_limits())!
	defer {
		plan.destroy()
		plan.destroy() // idempotent
	}
	assert plan.is_valid()
	assert plan.name() == 'app'
	assert plan.version() == '1.2.3'
	assert plan.mode() == .gc_none_prod
	assert plan.isolation() == .strict_hermetic
	assert plan.cache_key().is_valid()
	assert plan.dep_count() == 2
	assert plan.dep_order_at(0)! == 'leaf'
	assert plan.dep_order_at(1)! == 'root'
	assert plan.c_dep_count() == 1
	cd0 := plan.c_dep_at(0)!
	assert cd0.name == 'zlib'
	assert plan.input_count() == 1
	in0 := plan.input_at(0)!
	assert in0.path == 'src/main.v'
	assert plan.flag_count() == 3
	assert plan.flag_at(0)! == '-gc'
	assert plan.flag_at(2)! == '-prod'

	// Out-of-bounds checks
	if _ := plan.dep_order_at(2) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}
	if _ := plan.flag_at(-1) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}
}

fn test_plan_build_negative_cases() {
	// Invalid limits
	if mut p := plan_build(BuildSpec{
		name:      'a'
		version:   '1.0.0'
		toolchain: make_pin()
		mode:      .debug
		isolation: .pinned_env_only
	}, BuildLimits{})
	{
		p.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Bad toolchain mapped to 90601
	bad_pin := inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'not-hex'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
	if mut p := plan_build(BuildSpec{
		name:      'a'
		version:   '1.0.0'
		toolchain: bad_pin
		mode:      .debug
		isolation: .pinned_env_only
	}, make_limits())
	{
		p.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Unset mode
	if mut p := plan_build(BuildSpec{
		name:      'a'
		version:   '1.0.0'
		toolchain: make_pin()
		mode:      .unset
		isolation: .pinned_env_only
	}, make_limits())
	{
		p.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Unpinned dependency (short commit)
	unpinned_deps := [
		DepLock{
			name:           'x'
			repo_url:       'https://example.com/x'
			version:        '1.0.0'
			commit_sha:     'deadbeef'
			content_digest: sample_digest(1)
		},
	]
	if mut p := plan_build(BuildSpec{
		name:      'a'
		version:   '1.0.0'
		toolchain: make_pin()
		mode:      .debug
		isolation: .strict_hermetic
		deps:      unpinned_deps
	}, make_limits())
	{
		p.destroy()
		unsafe { unpinned_deps.free() }
		assert false
	} else {
		assert errors.code_of(err) == err_unpinned_dependency
		errors.destroy_error(err)
	}
	unsafe { unpinned_deps.free() }

	// Unknown dependency reference
	unk_sub := ['missing']
	unk_deps := [
		DepLock{
			name:           'x'
			repo_url:       'https://example.com/x'
			version:        '1.0.0'
			commit_sha:     'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
			content_digest: sample_digest(1)
			deps:           unk_sub
		},
	]
	if mut p := plan_build(BuildSpec{
		name:      'a'
		version:   '1.0.0'
		toolchain: make_pin()
		mode:      .debug
		isolation: .strict_hermetic
		deps:      unk_deps
	}, make_limits())
	{
		p.destroy()
		unsafe {
			unk_deps.free()
			(&array(&unk_sub)).free()
		}
		assert false
	} else {
		assert errors.code_of(err) == err_unknown_dependency
		errors.destroy_error(err)
	}
	unsafe {
		unk_deps.free()
		(&array(&unk_sub)).free()
	}

	// Cyclic dependencies
	cyc_a := ['b']
	cyc_b := ['a']
	cyc_deps := [
		DepLock{
			name:           'a'
			repo_url:       'https://example.com/a'
			version:        '1.0.0'
			commit_sha:     'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
			content_digest: sample_digest(1)
			deps:           cyc_a
		},
		DepLock{
			name:           'b'
			repo_url:       'https://example.com/b'
			version:        '1.0.0'
			commit_sha:     'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
			content_digest: sample_digest(2)
			deps:           cyc_b
		},
	]
	if mut p := plan_build(BuildSpec{
		name:      'a'
		version:   '1.0.0'
		toolchain: make_pin()
		mode:      .debug
		isolation: .strict_hermetic
		deps:      cyc_deps
	}, make_limits())
	{
		p.destroy()
		unsafe {
			cyc_deps.free()
			(&array(&cyc_a)).free()
			(&array(&cyc_b)).free()
		}
		assert false
	} else {
		assert errors.code_of(err) == err_cycle_detected
		errors.destroy_error(err)
	}
	unsafe {
		cyc_deps.free()
		(&array(&cyc_a)).free()
		(&array(&cyc_b)).free()
	}

	// Limit exceeded (flags)
	mut lim := make_limits()
	lim = BuildLimits{
		max_deps:           16
		max_c_deps:         8
		max_inputs:         32
		max_flags:          1
		max_cache_entries:  16
		max_artifact_bytes: 65536
	}
	too_many_flags := ['-g', '-prod']
	if mut p := plan_build(BuildSpec{
		name:      'a'
		version:   '1.0.0'
		toolchain: make_pin()
		mode:      .debug
		isolation: .strict_hermetic
		flags:     too_many_flags
	}, lim)
	{
		p.destroy()
		unsafe { (&array(&too_many_flags)).free() }
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	unsafe { (&array(&too_many_flags)).free() }
}

fn test_cache_freeze_hit_and_atomic_rejection() ! {
	flags := ['-prod']
	defer {
		unsafe { (&array(&flags)).free() }
	}
	spec := BuildSpec{
		name:      'svc'
		version:   '0.1.0'
		toolchain: make_pin()
		mode:      .release_prod
		isolation: .strict_hermetic
		flags:     flags
	}
	mut plan := plan_build(spec, make_limits())!
	defer {
		plan.destroy()
	}

	mut cache := new_cache(2, 1024, .read_write)!
	defer {
		cache.destroy()
		cache.destroy() // idempotent
	}
	assert cache.is_valid()
	assert cache.cap() == 2

	payload := [u8(`E`), `L`, `F`, 0, 1, 2, 3]
	defer {
		unsafe { payload.free() }
	}
	mut art := record_artifact(&plan, mut cache, 'bin/svc', payload)!
	defer {
		art.destroy()
		art.destroy() // idempotent
	}
	assert art.is_valid()
	assert art.byte_len() == 7
	assert !art.from_cache()
	assert cache.len() == 1

	// Freeze retains populated entries and serves hits, but rejects writes atomically
	cache.freeze()!
	assert cache.policy() == .read_only
	hit := lookup(&plan, mut cache) or {
		assert false
		return
	}
	assert hit.byte_len == 7
	assert hit.payload_view == payload
	assert cache.hits() == 1
	assert cache.misses() == 0

	// Denied overwrite leaves len, hits, misses untouched
	if _ := cache.put(&art) {
		assert false
	} else {
		assert errors.code_of(err) == err_cache_policy_denied
		errors.destroy_error(err)
	}
	assert cache.len() == 1
	assert cache.hits() == 1
	assert cache.misses() == 0
}

fn test_encode_decode_crc32c_frame_and_corrupt_rejection() ! {
	spec := BuildSpec{
		name:      'cli'
		version:   '2.0.0'
		toolchain: make_pin()
		mode:      .gc_none_debug
		isolation: .pinned_env_only
	}
	mut plan := plan_build(spec, make_limits())!
	defer {
		plan.destroy()
	}
	mut cache := new_cache(4, 4096, .disabled)!
	defer {
		cache.destroy()
	}
	payload := 'artifact-binary-bytes'.bytes()
	defer {
		unsafe { payload.free() }
	}
	mut art := record_artifact(&plan, mut cache, 'out/cli', payload)!
	defer {
		art.destroy()
	}

	// Undersized sentinel buffer atomicity
	mut tiny := []u8{len: 16, init: u8(0xa5)}
	defer {
		unsafe { tiny.free() }
	}
	if _ := encode_entry_into(&art, mut tiny) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	for b in tiny {
		assert b == u8(0xa5)
	}

	// Exact roundtrip
	mut wire := []u8{len: 512}
	defer {
		unsafe { wire.free() }
	}
	n := encode_entry_into(&art, mut wire)!
	assert n > 0
	mut dec := decode_entry(wire[..n], 4096)!
	defer {
		dec.destroy()
	}
	assert dec.is_valid()
	assert dec.name() == 'cli'
	assert dec.path() == 'out/cli'
	assert dec.digest().equal(art.digest())
	assert dec.cache_key().equal(art.cache_key())
	assert dec.payload_view() == payload

	mut aliased_wire := []u8{len: n + 1, init: u8(0xa5)}
	defer {
		unsafe { aliased_wire.free() }
	}
	aliased_data := &u8(aliased_wire.data)
	for i in 0 .. payload.len {
		aliased_wire[i] = payload[i]
	}
	for i in 0 .. art.art_name.len {
		aliased_wire[payload.len + i] = art.art_name[i]
	}
	aliased_art := BuildArtifact{
		...art
		art_name: unsafe { tos(aliased_data + payload.len, art.art_name.len) }
		payload:  unsafe { aliased_data.vbytes(payload.len) }
	}
	assert encode_entry_into(&aliased_art, mut aliased_wire)! == n
	assert aliased_wire[..n] == wire[..n]
	assert aliased_wire[n] == 0xa5

	// Bit-flip corruption rejected with err_digest_mismatch
	wire[n / 2] ^= u8(0x01)
	if mut bad := decode_entry(wire[..n], 4096) {
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_digest_mismatch
		errors.destroy_error(err)
	}
}

fn test_duplicate_inputs_cdeps_non_repro_and_metadata_bounds() ! {
	d1 := sample_digest(10)
	d2 := sample_digest(11)

	// Duplicate input path -> err_invalid_config (90601)
	dup_in := [
		BuildInput{
			path:     'src/a.v'
			digest:   d1
			byte_len: 10
		},
		BuildInput{
			path:     'src/a.v'
			digest:   d2
			byte_len: 20
		},
	]
	defer {
		unsafe { dup_in.free() }
	}
	if mut p := plan_build(BuildSpec{
		name:      'dup_in'
		version:   '1.0.0'
		toolchain: make_pin()
		mode:      .debug
		isolation: .strict_hermetic
		inputs:    dup_in
	}, make_limits())
	{
		p.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Duplicate C dependency name -> err_invalid_config (90601)
	dup_cd := [
		CDepPin{
			name:       'openssl'
			version:    '3.0.0'
			pkg_digest: d1
		},
		CDepPin{
			name:       'openssl'
			version:    '3.1.0'
			pkg_digest: d2
		},
	]
	defer {
		unsafe { dup_cd.free() }
	}
	if mut p := plan_build(BuildSpec{
		name:      'dup_cd'
		version:   '1.0.0'
		toolchain: make_pin()
		mode:      .debug
		isolation: .strict_hermetic
		c_deps:    dup_cd
	}, make_limits())
	{
		p.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Non-reproducible artifact under same cache_key -> err_digest_mismatch (90608)
	mut plan := plan_build(BuildSpec{
		name:      'repro'
		version:   '1.0.0'
		toolchain: make_pin()
		mode:      .gc_none_prod
		isolation: .strict_hermetic
	}, make_limits())!
	defer {
		plan.destroy()
	}
	mut cache := new_cache(4, 4096, .read_write)!
	defer {
		cache.destroy()
	}
	p1 := [u8(1), 2, 3]
	p2 := [u8(4), 5, 6]
	defer {
		unsafe {
			p1.free()
			p2.free()
		}
	}
	mut a1 := record_artifact(&plan, mut cache, 'bin/repro', p1)!
	defer {
		a1.destroy()
	}
	mut tmp_cache := new_cache(2, 4096, .disabled)!
	defer {
		tmp_cache.destroy()
	}
	mut a2 := record_artifact(&plan, mut tmp_cache, 'bin/repro', p2)!
	defer {
		a2.destroy()
	}
	if _ := cache.put(&a2) {
		assert false
	} else {
		assert errors.code_of(err) == err_digest_mismatch
		errors.destroy_error(err)
	}
	hit := cache.get(plan.cache_key()) or {
		assert false
		return
	}
	assert hit.payload_view == p1

	// Symmetric metadata bound -> err_limit_exceeded (90606)
	long_path := 'x'.repeat(int(max_cache_metadata_bytes) + 1)
	defer {
		unsafe { long_path.free() }
	}
	mut a_big_meta := record_artifact(&plan, mut tmp_cache, long_path, p1)!
	defer {
		a_big_meta.destroy()
	}
	mut big_dst := []u8{len: int(max_cache_metadata_bytes) + 256}
	defer {
		unsafe { big_dst.free() }
	}
	if _ := encode_entry_into(&a_big_meta, mut big_dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}

fn test_cache_grows_past_initial_64_capacity_without_leak() ! {
	mut cache := new_cache(128, 4096, .read_write)!
	defer {
		cache.destroy()
	}
	payload := [u8(0xAA), 0xBB, 0xCC, 0xDD]
	defer {
		unsafe { payload.free() }
	}
	mut first_key := inspect.Digest{}
	mut last_key := inspect.Digest{}
	for i in 0 .. 80 {
		mut name_bytes := []u8{len: 6, cap: 6}
		name_bytes[0] = `p`
		name_bytes[1] = `k`
		name_bytes[2] = `g`
		name_bytes[3] = `_`
		name_bytes[4] = u8(`0` + (i / 10))
		name_bytes[5] = u8(`0` + (i % 10))
		pkg_name := name_bytes.bytestr()
		unsafe { name_bytes.free() }
		mut plan := plan_build(BuildSpec{
			name:      pkg_name
			version:   '1.0.0'
			toolchain: make_pin()
			mode:      .gc_none_prod
			isolation: .strict_hermetic
		}, make_limits())!
		unsafe { pkg_name.free() }
		if i == 0 {
			first_key = plan.cache_key()
		}
		if i == 79 {
			last_key = plan.cache_key()
		}
		mut art := record_artifact(&plan, mut cache, 'bin/out', payload)!
		art.destroy()
		plan.destroy()
	}
	assert cache.len() == 80
	h0 := cache.get(first_key) or {
		assert false
		return
	}
	assert h0.payload_view == payload
	h79 := cache.get(last_key) or {
		assert false
		return
	}
	assert h79.payload_view == payload
}

fn build_forged_wire_frame(name string, path string, payload []u8) ![]u8 {
	key := sample_digest(77)
	dig := inspect.sha256_bytes(payload)
	inner_len := 84 + name.len + path.len + payload.len
	mut inner := []u8{len: inner_len}
	defer {
		unsafe { inner.free() }
	}
	inner[0] = u8(`R`)
	inner[1] = u8(`B`)
	inner[2] = u8(`L`)
	inner[3] = u8(`D`)
	inner[4] = u8(`0`)
	inner[5] = u8(`0`)
	inner[6] = u8(`0`)
	inner[7] = u8(`1`)
	kb := key.bytes()
	db := dig.bytes()
	for i in 0 .. 32 {
		inner[8 + i] = kb[i]
		inner[40 + i] = db[i]
	}
	mut pos := 72
	pos = write_len_str_into(mut inner, pos, name)
	pos = write_len_str_into(mut inner, pos, path)
	write_u32_le(mut inner, pos, u32(payload.len))
	pos += 4
	for i in 0 .. payload.len {
		inner[pos + i] = payload[i]
	}
	total_len := codec.frame_header_bytes + inner_len + codec.frame_checksum_bytes
	mut wire := []u8{len: total_len}
	lim := codec.Limits{
		max_frame_bytes:   u64(inner_len)
		max_nesting_depth: 1
		max_elements:      1
		max_string_bytes:  u64(inner_len) + 1
	}
	written := codec.encode_frame_into(mut wire, inner, .crc32c, lim) or {
		unsafe { wire.free() }
		return err
	}
	assert written == total_len
	return wire
}

fn test_decode_entry_rejects_empty_name_or_path_wire_frame() ! {
	payload := [u8(1), 2, 3]
	defer {
		unsafe { payload.free() }
	}
	mut wire_empty_name := build_forged_wire_frame('', 'bin/out', payload)!
	defer {
		unsafe { wire_empty_name.free() }
	}
	if mut bad := decode_entry(wire_empty_name, 4096) {
		bad.destroy()
		assert false, 'expected empty art_name wire frame to be rejected'
	} else {
		assert errors.code_of(err) == err_digest_mismatch
		errors.destroy_error(err)
	}

	mut wire_empty_path := build_forged_wire_frame('app', '', payload)!
	defer {
		unsafe { wire_empty_path.free() }
	}
	if mut bad := decode_entry(wire_empty_path, 4096) {
		bad.destroy()
		assert false, 'expected empty art_path wire frame to be rejected'
	} else {
		assert errors.code_of(err) == err_digest_mismatch
		errors.destroy_error(err)
	}

	// Direct encode-side validation checks: empty metadata and checked u64 frame length bounds.
	mut dst := []u8{len: 256}
	defer {
		unsafe { dst.free() }
	}
	empty_name_art := BuildArtifact{
		art_name:    ''
		art_path:    'bin/out'
		art_digest:  inspect.sha256_bytes(payload)
		key:         sample_digest(78)
		size:        u64(payload.len)
		payload:     payload
		initialized: true
	}
	if _ := encode_entry_into(&empty_name_art, mut dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	empty_path_art := BuildArtifact{
		art_name:    'app'
		art_path:    ''
		art_digest:  inspect.sha256_bytes(payload)
		key:         sample_digest(79)
		size:        u64(payload.len)
		payload:     payload
		initialized: true
	}
	if _ := encode_entry_into(&empty_path_art, mut dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _, _ := checked_encoded_frame_len(0, 3, 1) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _, _ := checked_encoded_frame_len(1, 1, max_int) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	if _, _ := checked_encoded_frame_len(1, 1, max_int - 90) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	// Exact representable ceiling: min(max_int - codec_overhead, max_u32) - 86 succeeds, +1 rejects.
	overhead := u64(codec.frame_header_bytes + codec.frame_checksum_bytes)
	max_inner := if u64(max_int) - overhead < u64(max_u32) {
		u64(max_int) - overhead
	} else {
		u64(max_u32)
	}
	max_payload := int(max_inner - u64(86))
	in_ok, tot_ok := checked_encoded_frame_len(1, 1, max_payload)!
	assert u64(in_ok) == max_inner
	assert u64(tot_ok) == max_inner + overhead
	if _, _ := checked_encoded_frame_len(1, 1, max_payload + 1) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}
