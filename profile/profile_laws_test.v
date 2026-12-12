module profile

import check
import inspect
import inspect.builds
import kernels.cpu

fn law_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn law_plan() !builds.BuildPlan {
	flags := ['-gc', 'none']
	defer {
		unsafe { (&array(&flags)).free() }
	}
	return builds.plan_build(builds.BuildSpec{
		name:      'profile_laws'
		version:   '0.1.0'
		toolchain: law_pin()
		mode:      .gc_none_prod
		isolation: .strict_hermetic
		flags:     flags
	}, builds.BuildLimits{
		max_deps:           8
		max_c_deps:         4
		max_inputs:         16
		max_flags:          8
		max_cache_entries:  8
		max_artifact_bytes: 65536
	})
}

fn test_law_select_target_never_picks_unsupported_feature_bits() ! {
	mut plan := law_plan()!
	defer {
		plan.destroy()
	}

	scalar_flags := ['-O2']
	sse_flags := ['-O2', '-msse4.2']
	avx2_flags := ['-O3', '-mavx2']
	avx512_flags := ['-O3', '-mavx512f']
	defer {
		unsafe {
			(&array(&scalar_flags)).free()
			(&array(&sse_flags)).free()
			(&array(&avx2_flags)).free()
			(&array(&avx512_flags)).free()
		}
	}

	cands := [
		TargetSpec{
			name:              'scalar'
			arch:              .amd64
			required_features: 0
			priority:          1
			opt_mode:          .baseline_o2
			cflags:            scalar_flags
		},
		TargetSpec{
			name:              'sse42'
			arch:              .amd64
			required_features: cpu.feature_bit(.sse42)
			priority:          5
			opt_mode:          .lto_thin
			cflags:            sse_flags
		},
		TargetSpec{
			name:              'avx2'
			arch:              .amd64
			required_features: cpu.feature_bit(.avx) | cpu.feature_bit(.avx2)
			priority:          10
			opt_mode:          .pgo_lto
			cflags:            avx2_flags
		},
		TargetSpec{
			name:              'avx512'
			arch:              .amd64
			required_features: cpu.feature_bit(.avx2) | cpu.feature_bit(.avx512f)
			priority:          20
			opt_mode:          .pgo_lto
			cflags:            avx512_flags
		},
	]
	defer {
		unsafe { cands.free() }
	}

	base_seed := check.new_seed(0x50524f46494c4501, 1, .xoshiro256ss_v1)!
	for trial := u64(0); trial < 32; trial++ {
		sub := base_seed.derive(trial)!
		mut rng := sub.rng()!
		raw_bits := rng.next_u64()! & cpu.known_feature_mask
		os_avx := (rng.next_u64()! & 1) == 1
		os_avx512 := (rng.next_u64()! & 1) == 1
		host := cpu.synthetic_features(.amd64, raw_bits, os_avx, os_avx512)

		mut chosen := select_target(&plan, host, cands, .require_scalar_fallback)!
		assert host.supports_mask(chosen.required_features())
		if chosen.required_features() == 0 {
			assert chosen.used_fallback()
		} else {
			assert !chosen.used_fallback()
		}
		if !host.has(.sse42) && (!os_avx || !host.has(.avx2)) {
			assert chosen.used_fallback()
			assert chosen.required_features() == 0
		}
		chosen.destroy()
	}
}

fn test_law_vectorization_ratio_bounds_and_missing_zero() ! {
	base_seed := check.new_seed(0x564543544f520002, 2, .xoshiro256ss_v1)!
	for trial := u64(0); trial < 24; trial++ {
		sub := base_seed.derive(trial)!
		mut rng := sub.rng()!
		vec_c := int(rng.next_u64()! % 25)
		miss_c := int(rng.next_u64()! % 25)
		rep := VectorizationReport{
			vec_count:   vec_c
			miss_count:  miss_c
			initialized: true
		}
		if vec_c + miss_c == 0 {
			assert rep.vectorization_ratio() == none
		} else {
			r := rep.vectorization_ratio() or {
				assert false
				0.0
			}
			assert r >= 0.0 && r <= 1.0
		}
	}
}

fn test_law_growth_ratio_sign_and_2p53_precision() ! {
	seed_bytes := [u8(0x42)]
	defer {
		unsafe { seed_bytes.free() }
	}
	d := inspect.sha256_bytes(seed_bytes)
	base_53 := u64(1) << 53
	secs_up := [
		SectionSize{
			name:       '.text'
			bytes:      base_53 + 1
			executable: true
		},
	]
	secs_eq := [
		SectionSize{
			name:       '.text'
			bytes:      base_53
			executable: true
		},
	]
	secs_dn := [
		SectionSize{
			name:       '.text'
			bytes:      base_53 - 1
			executable: true
		},
	]
	defer {
		unsafe {
			secs_up.free()
			secs_eq.free()
			secs_dn.free()
		}
	}

	mut r_up := analyze_code_size(d, secs_up, base_53, base_53 + 1024)!
	defer {
		r_up.destroy()
	}
	assert (r_up.growth_ratio() or { -1.0 }) > 0.0

	mut r_eq := analyze_code_size(d, secs_eq, base_53, base_53 + 1024)!
	defer {
		r_eq.destroy()
	}
	assert (r_eq.growth_ratio() or { -1.0 }) == 0.0

	mut r_dn := analyze_code_size(d, secs_dn, base_53, base_53 + 1024)!
	defer {
		r_dn.destroy()
	}
	assert (r_dn.growth_ratio() or { 1.0 }) < 0.0

	mut r_zero := analyze_code_size(d, secs_eq, 0, base_53 + 1024)!
	defer {
		r_zero.destroy()
	}
	assert r_zero.growth_ratio() == none
}
