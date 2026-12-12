module main

import base.errors
import base.realtime
import bench
import bench.analysis
import drift_v
import inspect
import inspect.builds
import inspect.profile
import kernels.cpu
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

fn make_drift_plan() !builds.BuildPlan {
	flags := ['-gc', 'none']
	defer {
		unsafe { (&array(&flags)).free() }
	}
	return builds.plan_build(builds.BuildSpec{
		name:      'drift_profile_pkg'
		version:   '0.1.0'
		toolchain: drift_pin()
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

fn make_drift_env() !bench.Environment {
	return bench.synthetic_environment(bench.EnvironmentSpec{
		arch:             .amd64
		cpu_feature_bits: cpu.feature_bit(.avx2)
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

fn make_drift_summary() !analysis.DistributionSummary {
	samples := [10.0, 20.0, 30.0, 40.0]
	defer {
		unsafe { samples.free() }
	}
	return analysis.summarize(samples, analysis.SummaryConfig{
		quantile_method: .linear_r7
		outlier_policy:  .none
		trim_fraction:   0.0
	})
}

fn run_profile_case(mut ctx drift_v.DriftContext, case_id string) ! {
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

	mut plan := make_drift_plan()!
	defer {
		plan.destroy()
	}
	env := make_drift_env()!
	summary := make_drift_summary()!
	w_bytes := [u8(1), 2, 3]
	defer {
		unsafe { w_bytes.free() }
	}
	w_digest := inspect.sha256_bytes(w_bytes)

	match op {
		'profile_collect_representative' {
			mut p := profile.collect_profile(&plan, profile.WorkloadSpec{
				name:                    'hot_loop'
				workload_digest:         w_digest
				sample_count:            4
				env:                     env
				representative_attested: true
			}, .pgo_lto, summary)!
			defer {
				p.destroy()
			}
			bool_out = p.is_valid()
			bool_sec = p.is_representative() && p.plan_cache_key().equal(plan.cache_key())
			observed_writes = ['profile_state']
		}
		'profile_collect_non_representative' {
			if mut p := profile.collect_profile(&plan, profile.WorkloadSpec{
				name:                    'hot_loop'
				workload_digest:         w_digest
				sample_count:            4
				env:                     env
				representative_attested: false
			}, .pgo_use, summary)
			{
				p.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'profile_collect_count_mismatch' {
			if mut p := profile.collect_profile(&plan, profile.WorkloadSpec{
				name:                    'hot_loop'
				workload_digest:         w_digest
				sample_count:            8
				env:                     env
				representative_attested: true
			}, .pgo_use, summary)
			{
				p.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'profile_select_scalar_fallback' {
			sf := ['-O2']
			af := ['-O3', '-mavx2']
			defer {
				unsafe {
					(&array(&sf)).free()
					(&array(&af)).free()
				}
			}
			cands := [
				profile.TargetSpec{
					name:              'scalar_baseline'
					arch:              .amd64
					required_features: 0
					priority:          1
					opt_mode:          .baseline_o2
					cflags:            sf
				},
				profile.TargetSpec{
					name:              'avx2_fast'
					arch:              .amd64
					required_features: cpu.feature_bit(.avx) | cpu.feature_bit(.avx2)
					priority:          10
					opt_mode:          .pgo_lto
					cflags:            af
				},
			]
			defer {
				unsafe { cands.free() }
			}
			host := cpu.synthetic_features(.amd64, 0, false, false)
			mut t := profile.select_target(&plan, host, cands, .require_scalar_fallback)!
			defer {
				t.destroy()
			}
			bool_out = t.used_fallback()
			text_out = t.name().clone()
			observed_writes = ['profile_state']
		}
		'profile_select_avx2_supported' {
			sf := ['-O2']
			af := ['-O3', '-mavx2']
			defer {
				unsafe {
					(&array(&sf)).free()
					(&array(&af)).free()
				}
			}
			cands := [
				profile.TargetSpec{
					name:              'scalar_baseline'
					arch:              .amd64
					required_features: 0
					priority:          1
					opt_mode:          .baseline_o2
					cflags:            sf
				},
				profile.TargetSpec{
					name:              'avx2_fast'
					arch:              .amd64
					required_features: cpu.feature_bit(.avx) | cpu.feature_bit(.avx2)
					priority:          10
					opt_mode:          .pgo_lto
					cflags:            af
				},
			]
			defer {
				unsafe { cands.free() }
			}
			host := cpu.synthetic_features(.amd64, cpu.feature_bit(.avx) | cpu.feature_bit(.avx2),
				true, false)
			mut t := profile.select_target(&plan, host, cands, .require_scalar_fallback)!
			defer {
				t.destroy()
			}
			bool_out = t.used_fallback()
			text_out = t.name().clone()
			observed_writes = ['profile_state']
		}
		'profile_select_march_native_rejected' {
			sf := ['-O2']
			nf := ['-march=native']
			defer {
				unsafe {
					(&array(&sf)).free()
					(&array(&nf)).free()
				}
			}
			cands := [
				profile.TargetSpec{
					name:              'scalar_baseline'
					arch:              .amd64
					required_features: 0
					priority:          1
					opt_mode:          .baseline_o2
					cflags:            sf
				},
				profile.TargetSpec{
					name:              'native_bad'
					arch:              .amd64
					required_features: cpu.feature_bit(.avx2)
					priority:          10
					opt_mode:          .pgo_lto
					cflags:            nf
				},
			]
			defer {
				unsafe { cands.free() }
			}
			host := cpu.synthetic_features(.amd64, cpu.feature_bit(.avx2), true, false)
			if mut t := profile.select_target(&plan, host, cands, .require_scalar_fallback) {
				t.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'profile_select_scalar_with_avx2_flag' {
			af := ['-O3', '-mavx2']
			defer {
				unsafe { (&array(&af)).free() }
			}
			cands := [
				profile.TargetSpec{
					name:              'scalar_bad'
					arch:              .amd64
					required_features: 0
					priority:          1
					opt_mode:          .baseline_o2
					cflags:            af
				},
			]
			defer {
				unsafe { cands.free() }
			}
			host := cpu.synthetic_features(.amd64, 0, false, false)
			if mut t := profile.select_target(&plan, host, cands, .require_scalar_fallback) {
				t.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'profile_select_missing_fallback' {
			af := ['-O3', '-mavx2']
			defer {
				unsafe { (&array(&af)).free() }
			}
			cands := [
				profile.TargetSpec{
					name:              'avx2_only'
					arch:              .amd64
					required_features: cpu.feature_bit(.avx2)
					priority:          10
					opt_mode:          .pgo_lto
					cflags:            af
				},
			]
			defer {
				unsafe { cands.free() }
			}
			host := cpu.synthetic_features(.amd64, cpu.feature_bit(.avx2), true, false)
			if mut t := profile.select_target(&plan, host, cands, .require_scalar_fallback) {
				t.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'profile_vector_remarks_empty' {
			mut rep := profile.parse_vector_remarks(drift_pin(), '', 16)!
			defer {
				rep.destroy()
			}
			int_out = i64(rep.remark_count())
			bool_out = rep.vectorization_ratio() != none
			observed_writes = ['profile_state']
		}
		'profile_code_size_budget_overrun' {
			secs := [
				profile.SectionSize{
					name:       '.text'
					bytes:      40960
					executable: true
				},
				profile.SectionSize{
					name:       '.rodata'
					bytes:      4096
					executable: false
				},
			]
			defer {
				unsafe { secs.free() }
			}
			mut rep := profile.analyze_code_size(w_digest, secs, 32768, 32768)!
			defer {
				rep.destroy()
			}
			int_out = i64(rep.text_bytes())
			bool_out = rep.exceeds_icache_budget()

			base_53 := u64(1) << 53
			secs_53 := [
				profile.SectionSize{
					name:       '.text'
					bytes:      base_53 + 1
					executable: true
				},
			]
			defer {
				unsafe { secs_53.free() }
			}
			mut rep_53 := profile.analyze_code_size(w_digest, secs_53, base_53, base_53 + 1024)!
			defer {
				rep_53.destroy()
			}
			bool_sec = (rep_53.growth_ratio() or { 0.0 }) > 0.0
			observed_writes = ['profile_state']
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut frame_map := map[string]json2.Any{}
	if 'profile_state' !in observed_writes {
		frame_map['profile_state'] = json2.Any(0)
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

fn test_inspect_profile_contract() ! {
	cases := [
		'collect-profile-accepts-representative-workload-bound-to-plan',
		'collect-profile-rejects-non-representative-workload',
		'collect-profile-rejects-mismatched-summary-sample-count',
		'select-target-uses-scalar-fallback-on-baseline-cpu',
		'select-target-picks-specialized-isa-when-supported',
		'select-target-rejects-non-portable-march-native',
		'select-target-rejects-isa-flag-on-scalar-candidate',
		'select-target-requires-scalar-fallback-candidate',
		'vector-remarks-empty-yields-missing-ratio',
		'code-size-flags-icache-budget-overrun-and-large-precision',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'inspect-profile'
		test:     'tools.drift.tests.inspect_profile_drift_test#test_inspect_profile_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_profile_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
