module builds

import base.errors
import check
import inspect

fn law_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn law_limits() BuildLimits {
	return BuildLimits{
		max_deps:           16
		max_c_deps:         8
		max_inputs:         32
		max_flags:          16
		max_cache_entries:  16
		max_artifact_bytes: 65536
	}
}

fn law_digest(tag u8) inspect.Digest {
	b := [tag, u8(0x13), u8(0x37)]
	defer {
		unsafe { b.free() }
	}
	return inspect.sha256_bytes(b)
}

fn test_law_cache_key_sensitivity_to_toolchain_flags_and_inputs() ! {
	d1 := law_digest(1)
	d2 := law_digest(2)
	d3 := law_digest(3)

	base_flags := ['-gc', 'none', '-prod']
	base_deps := [
		DepLock{
			name:           'dep_a'
			repo_url:       'https://github.com/radoxv/dep_a'
			version:        '0.1.0'
			commit_sha:     '1111111111111111111111111111111111111111'
			content_digest: d1
		},
	]
	base_inputs := [
		BuildInput{
			path:     'main.v'
			digest:   d2
			byte_len: 10
		},
	]
	extra_flags := ['-gc', 'none', '-prod', '-w']
	alt_deps := [
		DepLock{
			name:           'dep_a'
			repo_url:       'https://github.com/radoxv/dep_a'
			version:        '0.1.0'
			commit_sha:     '2222222222222222222222222222222222222222'
			content_digest: d1
		},
	]
	alt_inputs := [
		BuildInput{
			path:     'main.v'
			digest:   d3
			byte_len: 10
		},
	]
	defer {
		unsafe {
			(&array(&base_flags)).free()
			base_deps.free()
			base_inputs.free()
			(&array(&extra_flags)).free()
			alt_deps.free()
			alt_inputs.free()
		}
	}

	base_spec := BuildSpec{
		name:      'pkg'
		version:   '1.0.0'
		toolchain: law_pin()
		mode:      .gc_none_prod
		isolation: .strict_hermetic
		flags:     base_flags
		deps:      base_deps
		inputs:    base_inputs
	}

	mut p_base := plan_build(base_spec, law_limits())!
	defer {
		p_base.destroy()
	}

	// Mutating c_compiler changes cache_key
	mut p_cc := plan_build(BuildSpec{
		...base_spec
		toolchain: inspect.ToolchainPin{
			...law_pin()
			c_compiler: 'clang'
		}
	}, law_limits())!
	defer {
		p_cc.destroy()
	}
	assert !p_base.cache_key().equal(p_cc.cache_key())

	// Mutating v_version changes cache_key
	mut p_ver := plan_build(BuildSpec{
		...base_spec
		toolchain: inspect.ToolchainPin{
			...law_pin()
			v_version: '0.5.4'
		}
	}, law_limits())!
	defer {
		p_ver.destroy()
	}
	assert !p_base.cache_key().equal(p_ver.cache_key())

	// Mutating flags changes cache_key
	mut p_flag := plan_build(BuildSpec{
		...base_spec
		flags: extra_flags
	}, law_limits())!
	defer {
		p_flag.destroy()
	}
	assert !p_base.cache_key().equal(p_flag.cache_key())

	// Mutating mode changes cache_key
	mut p_mode := plan_build(BuildSpec{
		...base_spec
		mode: .release_prod
	}, law_limits())!
	defer {
		p_mode.destroy()
	}
	assert !p_base.cache_key().equal(p_mode.cache_key())

	// Mutating isolation changes cache_key
	mut p_iso := plan_build(BuildSpec{
		...base_spec
		isolation: .pinned_env_only
	}, law_limits())!
	defer {
		p_iso.destroy()
	}
	assert !p_base.cache_key().equal(p_iso.cache_key())

	// Mutating dep commit changes cache_key
	mut p_dep := plan_build(BuildSpec{
		...base_spec
		deps: alt_deps
	}, law_limits())!
	defer {
		p_dep.destroy()
	}
	assert !p_base.cache_key().equal(p_dep.cache_key())

	// Mutating input digest changes cache_key
	mut p_inp := plan_build(BuildSpec{
		...base_spec
		inputs: alt_inputs
	}, law_limits())!
	defer {
		p_inp.destroy()
	}
	assert !p_base.cache_key().equal(p_inp.cache_key())
}

fn test_law_cache_key_permutation_invariance_deps_and_inputs() ! {
	d1 := law_digest(10)
	d2 := law_digest(20)
	d3 := law_digest(30)
	d4 := law_digest(40)

	beta_deps := ['alpha']
	dep_a := DepLock{
		name:           'alpha'
		repo_url:       'https://github.com/radoxv/alpha'
		version:        '0.1.0'
		commit_sha:     '1111111111111111111111111111111111111111'
		content_digest: d1
		deps:           []string{}
	}
	dep_b := DepLock{
		name:           'beta'
		repo_url:       'https://github.com/radoxv/beta'
		version:        '0.2.0'
		commit_sha:     '2222222222222222222222222222222222222222'
		content_digest: d2
		deps:           beta_deps
	}
	in_a := BuildInput{
		path:     'a.v'
		digest:   d3
		byte_len: 11
	}
	in_b := BuildInput{
		path:     'b.v'
		digest:   d4
		byte_len: 22
	}

	deps1 := [dep_a, dep_b]
	deps2 := [dep_b, dep_a]
	ins1 := [in_a, in_b]
	ins2 := [in_b, in_a]
	defer {
		unsafe {
			(&array(&beta_deps)).free()
			deps1.free()
			deps2.free()
			ins1.free()
			ins2.free()
		}
	}

	mut p1 := plan_build(BuildSpec{
		name:      'app'
		version:   '1.0.0'
		toolchain: law_pin()
		mode:      .gc_none_prod
		isolation: .strict_hermetic
		deps:      deps1
		inputs:    ins1
	}, law_limits())!
	defer {
		p1.destroy()
	}

	mut p2 := plan_build(BuildSpec{
		name:      'app'
		version:   '1.0.0'
		toolchain: law_pin()
		mode:      .gc_none_prod
		isolation: .strict_hermetic
		deps:      deps2
		inputs:    ins2
	}, law_limits())!
	defer {
		p2.destroy()
	}

	assert p1.cache_key().equal(p2.cache_key())
	assert p1.dep_order_at(0)! == 'alpha'
	assert p2.dep_order_at(0)! == 'alpha'
	assert p1.dep_order_at(1)! == 'beta'
	assert p2.dep_order_at(1)! == 'beta'
}

fn run_frame_trial(plan &BuildPlan, mut cache BuildCache, payload []u8) ! {
	mut art := record_artifact(plan, mut cache, 'bin/out', payload)!
	defer {
		art.destroy()
	}
	mut wire := []u8{len: 512}
	defer {
		unsafe { wire.free() }
	}
	n := encode_entry_into(&art, mut wire)!

	mut dec := decode_entry(wire[..n], 4096)!
	assert dec.digest().equal(art.digest())
	assert dec.cache_key().equal(art.cache_key())
	assert dec.payload_view() == payload
	dec.destroy()

	// Flipping any byte in the encoded frame must fail closed with err_digest_mismatch
	for pos in 0 .. n {
		wire[pos] ^= u8(0x80)
		if mut bad := decode_entry(wire[..n], 4096) {
			bad.destroy()
			assert false
		} else {
			code := errors.code_of(err)
			errors.destroy_error(err)
			assert code == err_digest_mismatch || code == err_limit_exceeded
		}
		wire[pos] ^= u8(0x80)
	}
}

fn test_law_crc32c_frame_roundtrip_and_every_byte_flip_oracle() ! {
	seed := check.new_seed(906, 7, .xoshiro256ss_v1) or { panic(err) }
	mut rng := seed.rng() or { panic(err) }

	mut plan := plan_build(BuildSpec{
		name:      'framed'
		version:   '0.1.0'
		toolchain: law_pin()
		mode:      .gc_none_prod
		isolation: .strict_hermetic
	}, law_limits())!
	defer {
		plan.destroy()
	}
	mut cache := new_cache(2, 4096, .disabled)!
	defer {
		cache.destroy()
	}

	for trial in 0 .. 12 {
		plen := 1 + (trial * 7)
		mut payload := []u8{len: plen}
		for i in 0 .. plen {
			payload[i] = u8(rng.next_u64() or { panic(err) } & u64(0xff))
		}
		run_frame_trial(&plan, mut cache, payload) or {
			unsafe { payload.free() }
			return err
		}
		unsafe { payload.free() }
	}
}
