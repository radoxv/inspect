module main

import base.errors
import drift_v
import inspect
import inspect.builds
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

fn drift_limits() builds.BuildLimits {
	return builds.BuildLimits{
		max_deps:           16
		max_c_deps:         8
		max_inputs:         32
		max_flags:          16
		max_cache_entries:  16
		max_artifact_bytes: 65536
	}
}

fn run_builds_case(mut ctx drift_v.DriftContext, case_id string) ! {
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

	d1 := inspect.sha256_bytes([u8(1), 2, 3])
	d2 := inspect.sha256_bytes([u8(4), 5, 6])
	d3 := inspect.sha256_bytes([u8(7), 8, 9])

	match op {
		'builds_plan_acyclic_canonical' {
			dep_leaf := builds.DepLock{
				name:           'leaf'
				repo_url:       'https://github.com/radoxv/leaf'
				version:        '0.1.0'
				commit_sha:     'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
				content_digest: d1
				deps:           []string{}
			}
			dep_root := builds.DepLock{
				name:           'root'
				repo_url:       'https://github.com/radoxv/root'
				version:        '0.2.0'
				commit_sha:     'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
				content_digest: d2
				deps:           ['leaf']
			}
			in_a := builds.BuildInput{
				path:     'a.v'
				digest:   d3
				byte_len: 10
			}
			in_b := builds.BuildInput{
				path:     'b.v'
				digest:   d1
				byte_len: 20
			}
			mut p1 := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .gc_none_prod
				isolation: .strict_hermetic
				flags:     ['-gc', 'none']
				deps:      [dep_root, dep_leaf]
				inputs:    [in_b, in_a]
			}, drift_limits())!
			defer {
				p1.destroy()
			}
			mut p2 := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .gc_none_prod
				isolation: .strict_hermetic
				flags:     ['-gc', 'none']
				deps:      [dep_leaf, dep_root]
				inputs:    [in_a, in_b]
			}, drift_limits())!
			defer {
				p2.destroy()
			}
			int_out = i64(p1.dep_count())
			o0 := p1.dep_order_at(0)!
			o1 := p1.dep_order_at(1)!
			text_out = '${o0}->${o1}'
			bool_out = p1.cache_key().equal(p2.cache_key())
			observed_writes = ['builds_state']
		}
		'builds_plan_flag_sensitivity' {
			base_spec := builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .gc_none_prod
				isolation: .strict_hermetic
				flags:     ['-gc', 'none']
			}
			mut p_base := builds.plan_build(base_spec, drift_limits())!
			defer {
				p_base.destroy()
			}
			mut p_flag := builds.plan_build(builds.BuildSpec{
				...base_spec
				flags: ['-gc', 'none', '-prod']
			}, drift_limits())!
			defer {
				p_flag.destroy()
			}
			mut p_cc := builds.plan_build(builds.BuildSpec{
				...base_spec
				toolchain: inspect.ToolchainPin{
					...drift_pin()
					c_compiler: 'clang'
				}
			}, drift_limits())!
			defer {
				p_cc.destroy()
			}
			bool_out = !p_base.cache_key().equal(p_flag.cache_key())
			bool_sec = !p_base.cache_key().equal(p_cc.cache_key())
			observed_writes = ['builds_state']
		}
		'builds_plan_bad_toolchain' {
			bad_pin := inspect.ToolchainPin{
				v_version:   '0.5.3'
				v_commit:    'invalid-commit'
				c_compiler:  'gcc'
				target_os:   'linux'
				target_arch: 'x86_64'
			}
			if mut p := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: bad_pin
				mode:      .debug
				isolation: .strict_hermetic
			}, drift_limits())
			{
				p.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'builds_plan_unpinned_dep' {
			if mut p := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .debug
				isolation: .strict_hermetic
				deps:      [
					builds.DepLock{
						name:           'bad'
						repo_url:       'https://github.com/radoxv/bad'
						version:        '0.1.0'
						commit_sha:     'short'
						content_digest: d1
					},
				]
			}, drift_limits())
			{
				p.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'builds_plan_cyclic_dep' {
			if mut p := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .debug
				isolation: .strict_hermetic
				deps:      [
					builds.DepLock{
						name:           'a'
						repo_url:       'https://github.com/radoxv/a'
						version:        '0.1.0'
						commit_sha:     'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
						content_digest: d1
						deps:           ['b']
					},
					builds.DepLock{
						name:           'b'
						repo_url:       'https://github.com/radoxv/b'
						version:        '0.1.0'
						commit_sha:     'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
						content_digest: d2
						deps:           ['a']
					},
				]
			}, drift_limits())
			{
				p.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'builds_cache_freeze_hit_and_deny' {
			mut p := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .gc_none_prod
				isolation: .strict_hermetic
			}, drift_limits())!
			defer {
				p.destroy()
			}
			mut cache := builds.new_cache(4, 4096, .read_write)!
			defer {
				cache.destroy()
			}
			payload := [u8(1), 2, 3, 4]
			mut art := builds.record_artifact(&p, mut cache, 'bin/app', payload)!
			defer {
				art.destroy()
			}
			cache.freeze()!
			if hit := builds.lookup(&p, mut cache) {
				bool_out = hit.payload_view == payload
			}
			mut tmp_cache := builds.new_cache(2, 4096, .disabled)!
			defer {
				tmp_cache.destroy()
			}
			alt_payload := [u8(9), 8, 7, 6]
			mut alt_art := builds.record_artifact(&p, mut tmp_cache, 'bin/app', alt_payload)!
			defer {
				alt_art.destroy()
			}
			if _ := cache.put(&alt_art) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(cache.len())
			int_sec = i64(cache.hits())
			if cache.misses() != 0 {
				bool_out = false
			}
			if post_hit := cache.get(p.cache_key()) {
				if post_hit.payload_view != payload {
					bool_out = false
				}
			} else {
				bool_out = false
			}
			if cache.len() != 1 || cache.hits() != 2 || cache.misses() != 0 {
				bool_out = false
			}
			observed_writes = ['builds_state']
		}
		'builds_cache_frame_roundtrip' {
			mut p := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .gc_none_prod
				isolation: .strict_hermetic
			}, drift_limits())!
			defer {
				p.destroy()
			}
			mut cache := builds.new_cache(2, 4096, .disabled)!
			defer {
				cache.destroy()
			}
			payload := [u8(0x10), 0x20, 0x30, 0x40]
			mut art := builds.record_artifact(&p, mut cache, 'bin/app', payload)!
			defer {
				art.destroy()
			}
			mut wire := []u8{len: 256}
			defer {
				unsafe { wire.free() }
			}
			n := builds.encode_entry_into(&art, mut wire)!
			mut dec := builds.decode_entry(wire[..n], 4096)!
			defer {
				dec.destroy()
			}
			bool_out = dec.digest().equal(art.digest()) && dec.cache_key().equal(art.cache_key())
				&& dec.payload_view() == payload
			observed_writes = ['builds_out']
		}
		'builds_cache_frame_corrupt' {
			mut p := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .gc_none_prod
				isolation: .strict_hermetic
			}, drift_limits())!
			defer {
				p.destroy()
			}
			mut cache := builds.new_cache(2, 4096, .disabled)!
			defer {
				cache.destroy()
			}
			payload := [u8(0x10), 0x20, 0x30, 0x40]
			mut art := builds.record_artifact(&p, mut cache, 'bin/app', payload)!
			defer {
				art.destroy()
			}
			mut wire := []u8{len: 256}
			defer {
				unsafe { wire.free() }
			}
			n := builds.encode_entry_into(&art, mut wire)!
			wire[n / 2] ^= u8(0x01)
			if mut bad := builds.decode_entry(wire[..n], 4096) {
				bad.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'builds_cache_encode_too_small' {
			mut p := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .gc_none_prod
				isolation: .strict_hermetic
			}, drift_limits())!
			defer {
				p.destroy()
			}
			mut cache := builds.new_cache(2, 4096, .disabled)!
			defer {
				cache.destroy()
			}
			payload := [u8(0x10), 0x20, 0x30, 0x40]
			mut art := builds.record_artifact(&p, mut cache, 'bin/app', payload)!
			defer {
				art.destroy()
			}
			mut dst := []u8{len: 8, init: u8(0x5a)}
			defer {
				unsafe { dst.free() }
			}
			orig_len := dst.len
			orig_bytes := dst.clone()
			defer {
				unsafe { orig_bytes.free() }
			}
			if _ := builds.encode_entry_into(&art, mut dst) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			mut untouched := dst.len == orig_len
			if untouched {
				for i in 0 .. orig_len {
					if dst[i] != orig_bytes[i] {
						untouched = false
						break
					}
				}
			}
			bool_out = untouched
		}
		'builds_plan_unset_mode' {
			if mut p := builds.plan_build(builds.BuildSpec{
				name:      'app'
				version:   '1.0.0'
				toolchain: drift_pin()
				mode:      .unset
				isolation: .strict_hermetic
			}, drift_limits())
			{
				p.destroy()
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
	if 'builds_state' !in observed_writes {
		frame_map['builds_state'] = json2.Any(0)
	}
	if 'builds_out' !in observed_writes {
		frame_map['builds_out'] = json2.Any(0)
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

fn test_inspect_builds_contract() ! {
	cases := [
		'plan-build-validates-dag-and-computes-canonical-key',
		'plan-build-flag-and-cc-change-alters-cache-key',
		'plan-build-invalid-toolchain-maps-local-error',
		'plan-build-unpinned-dependency-fails-closed',
		'plan-build-cyclic-dependencies-fails-closed',
		'cache-populated-freeze-serves-hit-and-rejects-overwrite-atomically',
		'cache-crc32c-frame-roundtrip-exact',
		'cache-crc32c-frame-corrupt-rejected-without-writes',
		'cache-encode-undersized-buffer-atomic',
		'plan-unset-mode-fails-closed',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'inspect-builds'
		test:     'tools.drift.tests.inspect_builds_drift_test#test_inspect_builds_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_builds_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
