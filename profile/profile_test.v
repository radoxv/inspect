module profile

import base.errors
import base.realtime
import bench
import bench.analysis
import inspect
import inspect.builds
import kernels.cpu
import math

fn make_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn make_build_limits() builds.BuildLimits {
	return builds.BuildLimits{
		max_deps:           8
		max_c_deps:         4
		max_inputs:         16
		max_flags:          8
		max_cache_entries:  8
		max_artifact_bytes: 65536
	}
}

fn make_test_plan() !builds.BuildPlan {
	flags := ['-gc', 'none']
	defer {
		unsafe { (&array(&flags)).free() }
	}
	return builds.plan_build(builds.BuildSpec{
		name:      'profile_pkg'
		version:   '0.1.0'
		toolchain: make_pin()
		mode:      .gc_none_prod
		isolation: .strict_hermetic
		flags:     flags
	}, make_build_limits())
}

fn make_env() !bench.Environment {
	return bench.synthetic_environment(bench.EnvironmentSpec{
		arch:             .amd64
		cpu_feature_bits: cpu.feature_bit(.sse42) | cpu.feature_bit(.avx2)
		logical_cores:    4
		physical_cores:   2
		physical_known:   true
		is_uniform:       true
		uniform_known:    true
		cache_line_bytes: 64
		cache_line_known: true
		pointer_bits:     64
		is_little_endian: true
		os_label:         'linux'
		toolchain_label:  'v-0.5.3-gcc'
		memory_mode:      realtime.MemoryMode.gc_none
		build_profile:    .release_prod
		clock_kind:       .os_monotonic
	})
}

fn make_summary(samples []f64) !analysis.DistributionSummary {
	return analysis.summarize(samples, analysis.SummaryConfig{
		quantile_method: .linear_r7
		outlier_policy:  .none
		trim_fraction:   0.0
	})
}

fn make_digest(tag u8) inspect.Digest {
	b := [tag, u8(0xab), u8(0xcd)]
	defer {
		unsafe { b.free() }
	}
	return inspect.sha256_bytes(b)
}

fn test_collect_profile_representative_and_errors() ! {
	mut plan := make_test_plan()!
	defer {
		plan.destroy()
	}
	env := make_env()!
	samples := [100.0, 110.0, 120.0, 130.0]
	defer {
		unsafe { samples.free() }
	}
	summary := make_summary(samples)!
	w_digest := make_digest(1)

	mut prof := collect_profile(&plan, WorkloadSpec{
		name:                    'hot_loop'
		workload_digest:         w_digest
		sample_count:            4
		env:                     env
		representative_attested: true
	}, .pgo_lto, summary)!
	assert prof.is_valid()
	assert prof.plan_cache_key().equal(plan.cache_key())
	assert prof.digest().is_valid()
	assert prof.mode() == .pgo_lto
	assert prof.is_representative()
	assert prof.p50_ns() == summary.p50
	prof.destroy()
	assert !prof.is_valid()
	prof.destroy()

	// Uninitialized BuildPlan fails closed with 90702.
	uninit_plan := builds.BuildPlan{}
	if mut p_bad := collect_profile(&uninit_plan, WorkloadSpec{
		name:                    'hot_loop'
		workload_digest:         w_digest
		sample_count:            4
		env:                     env
		representative_attested: true
	}, .pgo_use, summary)
	{
		p_bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	// Non-representative workload fails closed with 90703.
	if mut p_nr := collect_profile(&plan, WorkloadSpec{
		name:                    'hot_loop'
		workload_digest:         w_digest
		sample_count:            4
		env:                     env
		representative_attested: false
	}, .pgo_use, summary)
	{
		p_nr.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_non_representative
		errors.destroy_error(err)
	}

	// Invalid bench.Environment fails closed with 90703.
	if mut p_bad_env := collect_profile(&plan, WorkloadSpec{
		name:                    'hot_loop'
		workload_digest:         w_digest
		sample_count:            4
		env:                     bench.Environment{}
		representative_attested: true
	}, .pgo_use, summary)
	{
		p_bad_env.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_non_representative
		errors.destroy_error(err)
	}

	// Summary sample count mismatch fails closed with 90701.
	if mut p_cnt := collect_profile(&plan, WorkloadSpec{
		name:                    'hot_loop'
		workload_digest:         w_digest
		sample_count:            8
		env:                     env
		representative_attested: true
	}, .pgo_use, summary)
	{
		p_cnt.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Invalid summary (NaN / Inf / negative / invalid) fails closed with 90701.
	bad_summaries := [
		analysis.DistributionSummary{
			valid: false
			count: 4
			p50:   10.0
		},
		analysis.DistributionSummary{
			valid: true
			count: 4
			p50:   -1.0
		},
		analysis.DistributionSummary{
			valid: true
			count: 4
			p50:   math.nan()
		},
		analysis.DistributionSummary{
			valid: true
			count: 4
			p50:   math.inf(1)
		},
	]
	defer {
		unsafe { bad_summaries.free() }
	}
	for bs in bad_summaries {
		if mut p_bs := collect_profile(&plan, WorkloadSpec{
			name:                    'hot_loop'
			workload_digest:         w_digest
			sample_count:            4
			env:                     env
			representative_attested: true
		}, .baseline_o2, bs)
		{
			p_bs.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_config
			errors.destroy_error(err)
		}
	}
}

fn test_select_target_isa_fallback_and_portability() ! {
	mut plan := make_test_plan()!
	defer {
		plan.destroy()
	}
	scalar_flags := ['-O2']
	avx2_flags := ['-O3', '-mavx2']
	defer {
		unsafe {
			(&array(&scalar_flags)).free()
			(&array(&avx2_flags)).free()
		}
	}
	cands := [
		TargetSpec{
			name:              'scalar_baseline'
			arch:              .amd64
			required_features: 0
			priority:          1
			opt_mode:          .baseline_o2
			cflags:            scalar_flags
		},
		TargetSpec{
			name:              'avx2_fast'
			arch:              .amd64
			required_features: cpu.feature_bit(.avx) | cpu.feature_bit(.avx2)
			priority:          10
			opt_mode:          .pgo_lto
			cflags:            avx2_flags
		},
	]
	defer {
		unsafe { cands.free() }
	}

	baseline_host := cpu.synthetic_features(.amd64, 0, false, false)
	mut t_scalar := select_target(&plan, baseline_host, cands, .require_scalar_fallback)!
	assert t_scalar.is_valid()
	assert t_scalar.plan_cache_key().equal(plan.cache_key())
	assert t_scalar.name() == 'scalar_baseline'
	assert t_scalar.arch() == .amd64
	assert t_scalar.required_features() == 0
	assert t_scalar.opt_mode() == .baseline_o2
	assert t_scalar.cflag_count() == 1
	assert t_scalar.cflag_at(0)! == '-O2'
	assert t_scalar.used_fallback()
	if _ := t_scalar.cflag_at(1) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}
	t_scalar.destroy()
	assert !t_scalar.is_valid()
	t_scalar.destroy()
	if _ := t_scalar.cflag_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	avx2_host := cpu.synthetic_features(.amd64, cpu.feature_bit(.avx) | cpu.feature_bit(.avx2),
		true, false)
	mut t_avx2 := select_target(&plan, avx2_host, cands, .require_scalar_fallback)!
	defer {
		t_avx2.destroy()
	}
	assert t_avx2.name() == 'avx2_fast'
	assert !t_avx2.used_fallback()
	assert t_avx2.cflag_count() == 2
	assert t_avx2.cflag_at(1)! == '-mavx2'

	// Non-portable -march=native rejected with 90704.
	native_flags := ['-march=native']
	defer {
		unsafe { (&array(&native_flags)).free() }
	}
	native_cands := [
		TargetSpec{
			name:              'scalar_baseline'
			arch:              .amd64
			required_features: 0
			priority:          1
			opt_mode:          .baseline_o2
			cflags:            scalar_flags
		},
		TargetSpec{
			name:              'native_bad'
			arch:              .amd64
			required_features: cpu.feature_bit(.avx2)
			priority:          5
			opt_mode:          .pgo_use
			cflags:            native_flags
		},
	]
	defer {
		unsafe { native_cands.free() }
	}
	if mut t_nat := select_target(&plan, avx2_host, native_cands, .require_scalar_fallback) {
		t_nat.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_non_portable_flag
		errors.destroy_error(err)
	}

	// Scalar fallback with ISA-requiring flag rejected with 90704.
	bad_scalar_cands := [
		TargetSpec{
			name:              'scalar_bad'
			arch:              .amd64
			required_features: 0
			priority:          1
			opt_mode:          .baseline_o2
			cflags:            avx2_flags
		},
	]
	defer {
		unsafe { bad_scalar_cands.free() }
	}
	if mut t_bs := select_target(&plan, baseline_host, bad_scalar_cands, .require_scalar_fallback) {
		t_bs.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_non_portable_flag
		errors.destroy_error(err)
	}

	// Missing scalar fallback rejected with 90705.
	no_fallback_cands := [
		TargetSpec{
			name:              'avx2_only'
			arch:              .amd64
			required_features: cpu.feature_bit(.avx2)
			priority:          10
			opt_mode:          .pgo_lto
			cflags:            avx2_flags
		},
	]
	defer {
		unsafe { no_fallback_cands.free() }
	}
	if mut t_nf := select_target(&plan, avx2_host, no_fallback_cands, .require_scalar_fallback) {
		t_nf.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_missing_fallback
		errors.destroy_error(err)
	}
}

fn test_parse_vector_remarks_empty_and_populated() ! {
	pin := make_pin()
	mut empty_rep := parse_vector_remarks(pin, '', 16)!
	assert empty_rep.is_valid()
	assert empty_rep.remark_count() == 0
	assert empty_rep.vectorized_count() == 0
	assert empty_rep.missed_count() == 0
	assert empty_rep.vectorization_ratio() == none
	empty_rep.destroy()
	assert !empty_rep.is_valid()
	empty_rep.destroy()

	text := 'noise line without remark\nkernel.c:12:5: remark: vectorized loop (vectorization width: 4) [-Rpass=loop-vectorize]\r\nkernel.c:24:9: remark: loop not vectorized: unsafe dependency [-Rpass-missed=loop-vectorize]\nkernel.c:30:1: note: cost model analysis\n'
	mut rep := parse_vector_remarks(pin, text, 16)!
	defer {
		rep.destroy()
	}
	assert rep.is_valid()
	assert rep.remark_count() == 3
	assert rep.vectorized_count() == 1
	assert rep.missed_count() == 1
	ratio := rep.vectorization_ratio() or {
		assert false
		0.0
	}
	assert math.abs(ratio - 0.5) < 1e-12
	r0 := rep.remark_at(0)!
	assert r0.file == 'kernel.c'
	assert r0.line == 12
	assert r0.status == .vectorized
	r1 := rep.remark_at(1)!
	assert r1.line == 24
	assert r1.status == .missed
	r2 := rep.remark_at(2)!
	assert r2.status == .analysis_note

	if _ := rep.remark_at(3) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}

	if mut rep_lim := parse_vector_remarks(pin, text, 2) {
		rep_lim.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	bad_pin := inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'bad'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
	if mut rep_pin := parse_vector_remarks(bad_pin, '', 8) {
		rep_pin.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
}

fn test_analyze_code_size_budget_and_precision() ! {
	d := make_digest(9)
	secs := [
		SectionSize{
			name:       '.text'
			bytes:      40960
			executable: true
		},
		SectionSize{
			name:       '.rodata'
			bytes:      4096
			executable: false
		},
	]
	defer {
		unsafe { secs.free() }
	}
	mut rep := analyze_code_size(d, secs, 32768, 32768)!
	assert rep.is_valid()
	assert rep.text_bytes() == 40960
	assert rep.total_bytes() == 45056
	assert rep.exceeds_icache_budget()
	assert rep.section_count() == 2
	assert rep.section_at(0)!.name == '.text'
	g := rep.growth_ratio() or {
		assert false
		0.0
	}
	assert math.abs(g - 0.25) < 1e-12
	rep.destroy()
	assert !rep.is_valid()
	rep.destroy()

	// 2^53 precision test: (2^53 + 1 - 2^53) / 2^53 > 0.0.
	base_53 := u64(1) << 53
	secs_53 := [
		SectionSize{
			name:       '.text'
			bytes:      base_53 + 1
			executable: true
		},
	]
	defer {
		unsafe { secs_53.free() }
	}
	mut rep_53 := analyze_code_size(d, secs_53, base_53, base_53 + 1024)!
	defer {
		rep_53.destroy()
	}
	assert !rep_53.exceeds_icache_budget()
	g53 := rep_53.growth_ratio() or {
		assert false
		0.0
	}
	assert g53 > 0.0

	// Overflow fails closed with 90706.
	ovf_secs := [
		SectionSize{
			name:       '.text'
			bytes:      max_u64
			executable: true
		},
		SectionSize{
			name:       '.data'
			bytes:      1
			executable: false
		},
	]
	defer {
		unsafe { ovf_secs.free() }
	}
	if mut rep_ovf := analyze_code_size(d, ovf_secs, 1024, 4096) {
		rep_ovf.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}

fn test_scalar_baseline_allowlist_and_isa_rejection() ! {
	mut plan := make_test_plan()!
	defer {
		plan.destroy()
	}
	baseline_host := cpu.synthetic_features(.amd64, 0, false, false)

	// -msse4.1 and -march=znver4 must be rejected on scalar fallback candidates.
	for bad_flag in ['-msse4.1', '-march=znver4'] {
		bad_flags := ['-O2', bad_flag]
		bad_cands := [
			TargetSpec{
				name:              'scalar_bad'
				arch:              .amd64
				required_features: 0
				priority:          1
				opt_mode:          .baseline_o2
				cflags:            bad_flags
			},
		]
		if mut t := select_target(&plan, baseline_host, bad_cands, .require_scalar_fallback) {
			t.destroy()
			unsafe {
				bad_cands.free()
				(&array(&bad_flags)).free()
			}
			assert false
		} else {
			assert errors.code_of(err) == err_non_portable_flag
			errors.destroy_error(err)
		}
		unsafe {
			bad_cands.free()
			(&array(&bad_flags)).free()
		}
	}

	// -march=x86-64 and -mtune=generic are allowed on scalar fallback candidates.
	good_flags := ['-O2', '-march=x86-64', '-mtune=generic']
	good_cands := [
		TargetSpec{
			name:              'scalar_ok'
			arch:              .amd64
			required_features: 0
			priority:          1
			opt_mode:          .baseline_o2
			cflags:            good_flags
		},
	]
	defer {
		unsafe {
			good_cands.free()
			(&array(&good_flags)).free()
		}
	}
	mut t_ok := select_target(&plan, baseline_host, good_cands, .require_scalar_fallback)!
	defer {
		t_ok.destroy()
	}
	assert t_ok.name() == 'scalar_ok'
	assert t_ok.cflag_count() == 3
}

fn test_parse_vector_remarks_function_name() ! {
	pin := make_pin()
	text := 'foo.c:12:5: remark: loop vectorized in function \'sum_vec\'\nfoo.c:14:5: remark: loop vectorized in function "dot_prod"\nfoo.c:16:1: note: function scale_arr: not vectorized\n'
	mut rep := parse_vector_remarks(pin, text, 8)!
	defer {
		rep.destroy()
	}
	assert rep.remark_count() == 3
	assert rep.remark_at(0)!.function_name == 'sum_vec'
	assert rep.remark_at(1)!.function_name == 'dot_prod'
	assert rep.remark_at(2)!.function_name == 'scale_arr'
}

fn test_collect_profile_canonicalizes_negative_zero_and_compound_isa_flags() ! {
	mut plan := make_test_plan()!
	defer {
		plan.destroy()
	}
	env := bench.capture_environment(bench.EnvironmentConfig{
		os_label:        'linux'
		toolchain_label: 'v-0.5.3'
		memory_mode:     bench.compiled_memory_mode()
		build_profile:   .release_prod
		clock_kind:      .manual_virtual
		machine_tag:     'unit-node'
	})!
	w_digest := make_digest(21)
	wl := WorkloadSpec{
		name:                    'zero_p50'
		workload_digest:         w_digest
		sample_count:            4
		env:                     env
		representative_attested: true
	}
	mut p_pos := collect_profile(&plan, wl, .baseline_o2, analysis.DistributionSummary{
		valid: true
		count: 4
		p50:   0.0
	})!
	defer {
		p_pos.destroy()
	}
	mut p_neg := collect_profile(&plan, wl, .baseline_o2, analysis.DistributionSummary{
		valid: true
		count: 4
		p50:   math.copysign(0.0, -1.0)
	})!
	defer {
		p_neg.destroy()
	}
	assert p_pos.digest().equal(p_neg.digest())
	assert math.f64_bits(p_neg.p50_ns()) == u64(0)

	baseline_host := cpu.synthetic_features(.amd64, 0, false, false)
	for bad_flag in [' -mavx2', '-O3 -mavx2', '-O2 /arch:AVX2', '-O2 -arch:AVX2', '/clang:-mavx2',
		'-Wa,-mavx2', '-Xclang -target-feature -Xclang +avx2', '-march=armv8-a', '-m32', '\t-msse4.2'] {
		bad_flags := [bad_flag]
		bad_cands := [
			TargetSpec{
				name:              'scalar_bad'
				arch:              .amd64
				required_features: 0
				priority:          1
				opt_mode:          .baseline_o2
				cflags:            bad_flags
			},
		]
		if mut t := select_target(&plan, baseline_host, bad_cands, .require_scalar_fallback) {
			t.destroy()
			unsafe {
				bad_cands.free()
				(&array(&bad_flags)).free()
			}
			assert false
		} else {
			assert errors.code_of(err) == err_non_portable_flag
			errors.destroy_error(err)
		}
		unsafe {
			bad_cands.free()
			(&array(&bad_flags)).free()
		}
	}

	// Hyphen-prefixed -arch:native must be rejected even on specialized candidates.
	nat_dash := ['-arch:native']
	nat_dash_cands := [
		TargetSpec{
			name:              'scalar_ok'
			arch:              .amd64
			required_features: 0
			priority:          1
			opt_mode:          .baseline_o2
			cflags:            []string{}
		},
		TargetSpec{
			name:              'spec_bad'
			arch:              .amd64
			required_features: cpu.feature_bit(.avx2)
			priority:          10
			opt_mode:          .pgo_use
			cflags:            nat_dash
		},
	]
	if mut t_nd := select_target(&plan, baseline_host, nat_dash_cands, .require_scalar_fallback) {
		t_nd.destroy()
		unsafe {
			nat_dash_cands.free()
			(&array(&nat_dash)).free()
		}
		assert false
	} else {
		assert errors.code_of(err) == err_non_portable_flag
		errors.destroy_error(err)
	}
	unsafe {
		nat_dash_cands.free()
		(&array(&nat_dash)).free()
	}

	// Architecture-specific baseline allowlist permits -march=armv8-a on arm64 scalar fallback.
	arm64_host := cpu.synthetic_features(.arm64, 0, false, false)
	arm_flags := ['-O2', '-march=armv8-a']
	arm_cands := [
		TargetSpec{
			name:              'arm_scalar'
			arch:              .arm64
			required_features: 0
			priority:          1
			opt_mode:          .baseline_o2
			cflags:            arm_flags
		},
	]
	defer {
		unsafe {
			arm_cands.free()
			(&array(&arm_flags)).free()
		}
	}
	mut t_arm := select_target(&plan, arm64_host, arm_cands, .require_scalar_fallback)!
	defer {
		t_arm.destroy()
	}
	assert t_arm.used_fallback() && t_arm.arch() == .arm64

	// Architecture-specific baseline allowlist permits -m32 on .x86 and rejects -m64 on .x86.
	x86_host := cpu.synthetic_features(.x86, 0, false, false)
	x86_ok_flags := ['-O2', '-m32']
	x86_ok_cands := [
		TargetSpec{
			name:              'x86_scalar'
			arch:              .x86
			required_features: 0
			priority:          1
			opt_mode:          .baseline_o2
			cflags:            x86_ok_flags
		},
	]
	defer {
		unsafe {
			x86_ok_cands.free()
			(&array(&x86_ok_flags)).free()
		}
	}
	mut t_x86 := select_target(&plan, x86_host, x86_ok_cands, .require_scalar_fallback)!
	defer {
		t_x86.destroy()
	}
	assert t_x86.used_fallback() && t_x86.arch() == .x86

	x86_bad_flags := ['-m64']
	x86_bad_cands := [
		TargetSpec{
			name:              'x86_bad'
			arch:              .x86
			required_features: 0
			priority:          1
			opt_mode:          .baseline_o2
			cflags:            x86_bad_flags
		},
	]
	if mut t_xb := select_target(&plan, x86_host, x86_bad_cands, .require_scalar_fallback) {
		t_xb.destroy()
		unsafe {
			x86_bad_cands.free()
			(&array(&x86_bad_flags)).free()
		}
		assert false
	} else {
		assert errors.code_of(err) == err_non_portable_flag
		errors.destroy_error(err)
	}
	unsafe {
		x86_bad_cands.free()
		(&array(&x86_bad_flags)).free()
	}

	ok_flags := [' -m64 ', '-O2 -mtune=generic']
	ok_cands := [
		TargetSpec{
			name:              'scalar_ok'
			arch:              .amd64
			required_features: 0
			priority:          1
			opt_mode:          .baseline_o2
			cflags:            ok_flags
		},
	]
	defer {
		unsafe {
			ok_cands.free()
			(&array(&ok_flags)).free()
		}
	}
	mut t_ok := select_target(&plan, baseline_host, ok_cands, .require_scalar_fallback)!
	defer {
		t_ok.destroy()
	}
	assert t_ok.used_fallback()
}
