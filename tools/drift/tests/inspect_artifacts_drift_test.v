module main

import base.clock
import base.errors
import codec.json as cjson
import drift_v
import inspect
import inspect.artifacts
import inspect.builds
import x.json2

fn drift_art_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn drift_art_build_limits() builds.BuildLimits {
	return builds.BuildLimits{
		max_deps:           16
		max_c_deps:         8
		max_inputs:         32
		max_flags:          16
		max_cache_entries:  16
		max_artifact_bytes: 65536
	}
}

fn drift_art_manifest_limits() artifacts.ManifestLimits {
	return artifacts.ManifestLimits{
		max_deps:   16
		max_inputs: 32
	}
}

fn drift_art_sbom_limits() artifacts.SbomLimits {
	return artifacts.SbomLimits{
		max_json_bytes: 65536
	}
}

fn make_drift_plan(name string, tag u8) !builds.BuildPlan {
	d_dep := inspect.sha256_bytes([u8(1), tag])
	d_c := inspect.sha256_bytes([u8(2), tag])
	d_inp := inspect.sha256_bytes([u8(3), tag])
	flags := ['-gc', 'none']
	deps := [
		builds.DepLock{
			name:           'leaf'
			repo_url:       'https://github.com/radoxv/leaf'
			version:        '0.1.0'
			commit_sha:     'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
			content_digest: d_dep
			deps:           []string{}
		},
	]
	c_deps := [
		builds.CDepPin{
			name:       'zlib'
			version:    '1.3.1'
			pkg_digest: d_c
			link_flags: []string{}
		},
	]
	inputs := [
		builds.BuildInput{
			path:     'src/main.v'
			digest:   d_inp
			byte_len: 64
		},
	]
	defer {
		unsafe {
			flags.free()
			deps.free()
			c_deps.free()
			inputs.free()
		}
	}
	return builds.plan_build(builds.BuildSpec{
		name:      name
		version:   '1.0.0'
		toolchain: drift_art_pin()
		mode:      .gc_none_prod
		isolation: .strict_hermetic
		flags:     flags
		deps:      deps
		c_deps:    c_deps
		inputs:    inputs
	}, drift_art_build_limits())
}

fn make_drift_artifact(plan &builds.BuildPlan, payload []u8) !builds.BuildArtifact {
	mut cache := builds.new_cache(8, 65536, .read_write)!
	defer {
		cache.destroy()
	}
	return builds.record_artifact(plan, mut cache, 'bin/app', payload)
}

fn repro_status_name(s artifacts.ReproStatus) string {
	return match s {
		.unset { 'unset' }
		.unverified { 'unverified' }
		.reproduced_match { 'reproduced_match' }
		.reproduced_mismatch { 'reproduced_mismatch' }
	}
}

fn run_artifacts_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut bool_out := false
	mut bool_sec := false
	mut text_out := ''
	mut observed_writes := []string{}

	match op {
		'artifacts_manifest_repro_match' {
			mut plan := make_drift_plan('demo', 1)!
			defer {
				plan.destroy()
			}
			payload := [u8(0x7f), `E`, `L`, `F`, 1, 2]
			defer {
				unsafe { payload.free() }
			}
			mut a1 := make_drift_artifact(&plan, payload)!
			mut a2 := make_drift_artifact(&plan, payload)!
			defer {
				a1.destroy()
				a2.destroy()
			}
			ts1 := clock.new_timestamp(1700000000, 0, 0, .utc_z, 0, .manual)!
			ts2 := clock.new_timestamp(1700003600, 0, 0, .utc_z, 0, .manual)!
			mut m1 := artifacts.build_manifest(&plan, &a1, 'https://example.com/demo', ts1,
				drift_art_manifest_limits())!
			mut m2 := artifacts.build_manifest(&plan, &a2, 'https://example.com/demo', ts2,
				drift_art_manifest_limits())!
			defer {
				m1.destroy()
				m2.destroy()
			}
			st := m1.verify_reproducibility(&m2)!
			status = repro_status_name(st)
			bool_out = m1.reproducibility_digest().equal(m2.reproducibility_digest())
			observed_writes = ['artifacts_state']
		}
		'artifacts_manifest_repro_mismatch' {
			mut plan := make_drift_plan('demo', 2)!
			defer {
				plan.destroy()
			}
			p1 := [u8(1), 2, 3]
			p2 := [u8(1), 2, 4]
			defer {
				unsafe {
					p1.free()
					p2.free()
				}
			}
			mut a1 := make_drift_artifact(&plan, p1)!
			mut a2 := make_drift_artifact(&plan, p2)!
			defer {
				a1.destroy()
				a2.destroy()
			}
			ts := clock.new_timestamp(1700000000, 0, 0, .utc_z, 0, .manual)!
			mut m1 := artifacts.build_manifest(&plan, &a1, 'https://example.com/demo', ts,
				drift_art_manifest_limits())!
			mut m2 := artifacts.build_manifest(&plan, &a2, 'https://example.com/demo', ts,
				drift_art_manifest_limits())!
			defer {
				m1.destroy()
				m2.destroy()
			}
			st := m1.verify_reproducibility(&m2)!
			status = repro_status_name(st)
			observed_writes = ['artifacts_state']
		}
		'artifacts_manifest_plan_mismatch' {
			mut plan_a := make_drift_plan('app_a', 1)!
			mut plan_b := make_drift_plan('app_b', 2)!
			defer {
				plan_a.destroy()
				plan_b.destroy()
			}
			payload := [u8(1), 2, 3]
			defer {
				unsafe { payload.free() }
			}
			mut art_b := make_drift_artifact(&plan_b, payload)!
			defer {
				art_b.destroy()
			}
			ts := clock.new_timestamp(1700000000, 0, 0, .utc_z, 0, .manual)!
			if mut m := artifacts.build_manifest(&plan_a, &art_b, 'https://example.com/a',
				ts, drift_art_manifest_limits())
			{
				m.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'artifacts_sbom_spdx_valid' {
			mut plan := make_drift_plan('spdx-app', 3)!
			defer {
				plan.destroy()
			}
			payload := [u8(4), 5, 6]
			defer {
				unsafe { payload.free() }
			}
			mut art := make_drift_artifact(&plan, payload)!
			defer {
				art.destroy()
			}
			ts := clock.new_timestamp(1700000000, 0, 0, .utc_z, 0, .manual)!
			mut m := artifacts.build_manifest(&plan, &art, 'https://example.com/spdx', ts,
				drift_art_manifest_limits())!
			defer {
				m.destroy()
			}
			mut doc := artifacts.export_sbom(&m, .spdx_2_3_json, drift_art_sbom_limits())!
			defer {
				doc.destroy()
			}
			jlim := cjson.JsonLimits{
				max_bytes:        65536
				max_depth:        32
				max_tokens:       10000
				max_string_bytes: 65536
				max_members:      10000
			}
			mut jdoc := cjson.parse(doc.json_bytes(), jlim, .reject)!
			defer {
				jdoc.destroy()
			}
			root := jdoc.root()!
			ver := root.get('spdxVersion') or { return error('missing spdxVersion') }
			text_out = ver.as_string()!
			pkgs := root.get('packages') or { return error('missing packages') }
			bool_out = pkgs.len() == 3
			bool_sec = doc.digest().is_valid()
			observed_writes = ['artifacts_state']
		}
		'artifacts_sbom_cyclonedx_valid' {
			mut plan := make_drift_plan('cdx-app', 4)!
			defer {
				plan.destroy()
			}
			payload := [u8(7), 8, 9]
			defer {
				unsafe { payload.free() }
			}
			mut art := make_drift_artifact(&plan, payload)!
			defer {
				art.destroy()
			}
			ts := clock.new_timestamp(1700000000, 0, 0, .utc_z, 0, .manual)!
			mut m := artifacts.build_manifest(&plan, &art, 'https://example.com/cdx', ts,
				drift_art_manifest_limits())!
			defer {
				m.destroy()
			}
			mut doc := artifacts.export_sbom(&m, .cyclonedx_1_5_json, drift_art_sbom_limits())!
			defer {
				doc.destroy()
			}
			jlim := cjson.JsonLimits{
				max_bytes:        65536
				max_depth:        32
				max_tokens:       10000
				max_string_bytes: 65536
				max_members:      10000
			}
			mut jdoc := cjson.parse(doc.json_bytes(), jlim, .reject)!
			defer {
				jdoc.destroy()
			}
			root := jdoc.root()!
			fmt_node := root.get('bomFormat') or { return error('missing bomFormat') }
			text_out = fmt_node.as_string()!
			comps := root.get('components') or { return error('missing components') }
			bool_out = comps.len() == 2
			bool_sec = doc.digest().is_valid()
			observed_writes = ['artifacts_state']
		}
		'artifacts_provenance_receipt_mismatch' {
			mut plan := make_drift_plan('prov-mm', 5)!
			defer {
				plan.destroy()
			}
			payload := [u8(1), 1, 1]
			defer {
				unsafe { payload.free() }
			}
			mut art := make_drift_artifact(&plan, payload)!
			defer {
				art.destroy()
			}
			ts := clock.new_timestamp(1700000000, 0, 0, .utc_z, 0, .manual)!
			mut m := artifacts.build_manifest(&plan, &art, 'https://example.com/p', ts,
				drift_art_manifest_limits())!
			defer {
				m.destroy()
			}
			wrong := inspect.sha256_bytes([u8(99)])
			if mut prov := artifacts.create_provenance(&m, 'builder://ci', 'inv-1', artifacts.SignatureReceipt{
				subject_digest: wrong
				status:         .verified_by_external_verifier
			}, artifacts.ReproReceipt{
				subject_digest: m.artifact_digest()
				status:         .reproduced_match
			})
			{
				prov.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'artifacts_provenance_signed_but_unreproducible' {
			mut plan := make_drift_plan('prov-unrepro', 6)!
			defer {
				plan.destroy()
			}
			payload := [u8(2), 2, 2]
			defer {
				unsafe { payload.free() }
			}
			mut art := make_drift_artifact(&plan, payload)!
			defer {
				art.destroy()
			}
			ts := clock.new_timestamp(1700000000, 0, 0, .utc_z, 0, .manual)!
			mut m := artifacts.build_manifest(&plan, &art, 'https://example.com/p', ts,
				drift_art_manifest_limits())!
			defer {
				m.destroy()
			}
			mut prov := artifacts.create_provenance(&m, 'builder://ci', 'inv-2', artifacts.SignatureReceipt{
				subject_digest: m.artifact_digest()
				status:         .verified_by_external_verifier
			}, artifacts.ReproReceipt{
				subject_digest: m.artifact_digest()
				status:         .reproduced_mismatch
			})!
			defer {
				prov.destroy()
			}
			allowed := ['builder://ci']
			defer {
				unsafe { allowed.free() }
			}
			chk := prov.verify(artifacts.TrustPolicy{
				builder_policy:      .allowlist_only
				allowed_builder_ids: allowed
				repro_policy:        .required
				sig_policy:          .required
				toolchain_policy:    .required
			})!
			bool_out = chk.passed
			bool_sec = chk.is_drift_release_gate
			observed_writes = ['artifacts_state']
		}
		'artifacts_provenance_valid_policy' {
			mut plan := make_drift_plan('prov-ok', 7)!
			defer {
				plan.destroy()
			}
			payload := [u8(3), 3, 3]
			defer {
				unsafe { payload.free() }
			}
			mut art := make_drift_artifact(&plan, payload)!
			defer {
				art.destroy()
			}
			ts := clock.new_timestamp(1700000000, 0, 0, .utc_z, 0, .manual)!
			mut m := artifacts.build_manifest(&plan, &art, 'https://example.com/p', ts,
				drift_art_manifest_limits())!
			defer {
				m.destroy()
			}
			mut prov := artifacts.create_provenance(&m, 'builder://ci', 'inv-3', artifacts.SignatureReceipt{
				subject_digest: m.artifact_digest()
				status:         .verified_by_external_verifier
			}, artifacts.ReproReceipt{
				subject_digest: m.artifact_digest()
				status:         .reproduced_match
			})!
			defer {
				prov.destroy()
			}
			allowed := ['builder://ci']
			defer {
				unsafe { allowed.free() }
			}
			chk := prov.verify(artifacts.TrustPolicy{
				builder_policy:      .allowlist_only
				allowed_builder_ids: allowed
				repro_policy:        .required
				sig_policy:          .required
				toolchain_policy:    .required
			})!
			bool_out = chk.passed
			bool_sec = chk.is_drift_release_gate || prov.is_drift_release_gate()
			observed_writes = ['artifacts_state']
		}
		'artifacts_trust_policy_zero' {
			if _ := (artifacts.TrustPolicy{}).validate() {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'artifacts_provenance_uninitialized' {
			uninit_m := artifacts.Manifest{}
			if mut prov := artifacts.create_provenance(&uninit_m, 'builder://ci', 'inv-0',
				artifacts.SignatureReceipt{
					subject_digest: inspect.sha256_bytes([u8(1)])
					status:         .unsigned
				}, artifacts.ReproReceipt{
					subject_digest: inspect.sha256_bytes([u8(1)])
					status:         .unverified
				})
			{
				prov.destroy()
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
	if 'artifacts_state' !in observed_writes {
		frame_map['artifacts_state'] = json2.Any(0)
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

fn test_inspect_artifacts_contract() ! {
	cases := [
		'manifest-reproducibility-matches-across-different-timestamps',
		'manifest-reproducibility-detects-digest-drift',
		'manifest-rejects-swapped-artifact-plan-mismatch',
		'export-spdx-json-valid-with-schema-fields',
		'export-cyclonedx-json-valid-with-schema-fields',
		'provenance-rejects-mismatched-receipt-subject-digest',
		'provenance-separates-reproducibility-from-signature',
		'provenance-passes-when-policy-satisfied-and-disclaims-drift-gate',
		'trust-policy-zero-value-fails-closed',
		'provenance-uninitialized-manifest-fails-closed',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'inspect-artifacts'
		test:     'tools.drift.tests.inspect_artifacts_drift_test#test_inspect_artifacts_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_artifacts_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
