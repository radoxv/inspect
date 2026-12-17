module artifacts

import base.clock
import base.errors
import codec.json as cjson
import inspect
import inspect.builds

fn art_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn art_build_limits() builds.BuildLimits {
	return builds.BuildLimits{
		max_deps:           16
		max_c_deps:         8
		max_inputs:         32
		max_flags:          16
		max_cache_entries:  16
		max_artifact_bytes: 65536
	}
}

fn art_manifest_limits() ManifestLimits {
	return ManifestLimits{
		max_deps:   16
		max_inputs: 32
	}
}

fn art_sbom_limits() SbomLimits {
	return SbomLimits{
		max_json_bytes: 65536
	}
}

fn make_sample_plan(pkg_name string, src_tag u8) !builds.BuildPlan {
	b1 := [u8(1), src_tag]
	b2 := [u8(2), src_tag]
	b3 := [u8(3), src_tag]
	d_dep := inspect.sha256_bytes(b1)
	d_c := inspect.sha256_bytes(b2)
	d_inp := inspect.sha256_bytes(b3)
	unsafe {
		b1.free()
		b2.free()
		b3.free()
	}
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
			(&array(&flags)).free()
			deps.free()
			c_deps.free()
			inputs.free()
		}
	}
	return builds.plan_build(builds.BuildSpec{
		name:      pkg_name
		version:   '1.0.0'
		toolchain: art_pin()
		mode:      .gc_none_prod
		isolation: .strict_hermetic
		flags:     flags
		deps:      deps
		c_deps:    c_deps
		inputs:    inputs
	}, art_build_limits())
}

fn make_sample_artifact(plan &builds.BuildPlan, payload []u8) !builds.BuildArtifact {
	mut cache := builds.new_cache(8, 65536, .read_write)!
	defer {
		cache.destroy()
	}
	return builds.record_artifact(plan, mut cache, 'bin/app', payload)
}

fn test_manifest_reproducibility_and_timestamps() ! {
	mut plan := make_sample_plan('demo', 1)!
	defer {
		plan.destroy()
	}
	payload := [u8(0x7f), `E`, `L`, `F`, 1, 2, 3, 4]
	defer {
		unsafe { payload.free() }
	}
	mut art1 := make_sample_artifact(&plan, payload)!
	mut art2 := make_sample_artifact(&plan, payload)!
	defer {
		art1.destroy()
		art2.destroy()
	}

	ts1 := clock.new_timestamp(1700000000, 0, 0, .utc_z, 0, .manual)!
	ts2 := clock.new_timestamp(1700003600, 500, 60, .fixed_offset, 3, .manual)!

	mut m1 := build_manifest(&plan, &art1, 'https://artifacts.example/demo-1.0.0', ts1,
		art_manifest_limits())!
	mut m2 := build_manifest(&plan, &art2, 'https://artifacts.example/demo-1.0.0', ts2,
		art_manifest_limits())!
	defer {
		m1.destroy()
		m1.destroy()
		m2.destroy()
	}

	assert m1.is_valid()
	assert m2.is_valid()
	assert m1.dep_count() == 1
	assert m1.c_dep_count() == 1
	assert m1.artifact_digest().equal(art1.digest())
	assert m1.cache_key().equal(plan.cache_key())
	assert m1.reproducibility_digest().equal(m2.reproducibility_digest())
	assert !m1.manifest_digest().equal(m2.manifest_digest())
	assert m1.verify_reproducibility(&m2)! == .reproduced_match

	diff_payload := [u8(0x7f), `E`, `L`, `F`, 9, 9, 9, 9]
	defer {
		unsafe { diff_payload.free() }
	}
	mut art_diff := make_sample_artifact(&plan, diff_payload)!
	defer {
		art_diff.destroy()
	}
	mut m_diff := build_manifest(&plan, &art_diff, 'https://artifacts.example/demo-1.0.0', ts1,
		art_manifest_limits())!
	defer {
		m_diff.destroy()
	}
	assert m1.verify_reproducibility(&m_diff)! == .reproduced_mismatch
}

fn test_manifest_rejects_swapped_artifact_and_invalid_inputs() ! {
	mut plan_a := make_sample_plan('app_a', 1)!
	mut plan_b := make_sample_plan('app_b', 2)!
	defer {
		plan_a.destroy()
		plan_b.destroy()
	}
	payload := [u8(1), 2, 3]
	defer {
		unsafe { payload.free() }
	}
	mut art_b := make_sample_artifact(&plan_b, payload)!
	defer {
		art_b.destroy()
	}
	ts := clock.new_timestamp(1700000000, 0, 0, .utc_z, 0, .manual)!

	if mut m := build_manifest(&plan_a, &art_b, 'https://artifacts.example/a', ts, art_manifest_limits()) {
		m.destroy()
		assert false, 'expected err_artifact_plan_mismatch'
	} else {
		assert errors.code_of(err) == err_artifact_plan_mismatch
		errors.destroy_error(err)
	}

	mut art_a := make_sample_artifact(&plan_a, payload)!
	defer {
		art_a.destroy()
	}
	if mut m := build_manifest(&plan_a, &art_a, '', ts, art_manifest_limits()) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if mut m := build_manifest(&plan_a, &art_a, 'https://x', clock.Timestamp{}, art_manifest_limits()) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if mut m := build_manifest(&plan_a, &art_a, 'https://x', ts, ManifestLimits{
		max_deps:   0
		max_inputs: 1
	})
	{
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if mut m := build_manifest(&plan_a, &art_a, 'https://x', ts, ManifestLimits{
		max_deps:   1
		max_inputs: 0
	})
	{
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	uninit_plan := builds.BuildPlan{}
	if mut m := build_manifest(&uninit_plan, &art_a, 'https://x', ts, art_manifest_limits()) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	if _ := (ArtifactRef{}).validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
}

fn test_export_sbom_spdx_and_cyclonedx() ! {
	mut plan := make_sample_plan('sbom-app', 5)!
	defer {
		plan.destroy()
	}
	payload := [u8(0xde), 0xad, 0xbe, 0xef]
	defer {
		unsafe { payload.free() }
	}
	mut art := make_sample_artifact(&plan, payload)!
	defer {
		art.destroy()
	}
	ts := clock.new_timestamp(1700000000, 0, 0, .utc_z, 0, .manual)!
	mut m := build_manifest(&plan, &art, 'https://artifacts.example/sbom-app', ts, art_manifest_limits())!
	defer {
		m.destroy()
	}

	mut spdx := export_sbom(&m, .spdx_2_3_json, art_sbom_limits())!
	defer {
		spdx.destroy()
		spdx.destroy()
	}
	assert spdx.is_valid()
	assert spdx.format() == .spdx_2_3_json
	assert spdx.digest().is_valid()

	jlim := cjson.JsonLimits{
		max_bytes:        65536
		max_depth:        32
		max_tokens:       10000
		max_string_bytes: 65536
		max_members:      10000
	}
	mut spdx_doc := cjson.parse(spdx.json_bytes(), jlim, .reject)!
	defer {
		spdx_doc.destroy()
	}
	spdx_root := spdx_doc.root()!
	spdx_ver := spdx_root.get('spdxVersion') or { return error('missing spdxVersion') }
	ver_str := spdx_ver.as_string()!
	defer {
		unsafe { ver_str.free() }
	}
	assert ver_str == 'SPDX-2.3'
	pkgs := spdx_root.get('packages') or { return error('missing packages') }
	assert pkgs.len() == 3
	rels := spdx_root.get('relationships') or { return error('missing relationships') }
	assert rels.len() == 3

	mut cdx := export_sbom(&m, .cyclonedx_1_5_json, art_sbom_limits())!
	defer {
		cdx.destroy()
		cdx.destroy()
	}
	assert cdx.is_valid()
	assert cdx.format() == .cyclonedx_1_5_json
	mut cdx_doc := cjson.parse(cdx.json_bytes(), jlim, .reject)!
	defer {
		cdx_doc.destroy()
	}
	cdx_root := cdx_doc.root()!
	bom_fmt := cdx_root.get('bomFormat') or { return error('missing bomFormat') }
	fmt_str := bom_fmt.as_string()!
	defer {
		unsafe { fmt_str.free() }
	}
	assert fmt_str == 'CycloneDX'
	comps := cdx_root.get('components') or { return error('missing components') }
	assert comps.len() == 2

	if mut bad := export_sbom(&m, .unset, art_sbom_limits()) {
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if mut bad := export_sbom(&m, .spdx_2_3_json, SbomLimits{ max_json_bytes: 0 }) {
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if mut bad := export_sbom(&m, .spdx_2_3_json, SbomLimits{ max_json_bytes: 32 }) {
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}

fn test_provenance_policy_and_slsa_export() ! {
	mut plan := make_sample_plan('prov-app', 7)!
	defer {
		plan.destroy()
	}
	payload := [u8(1), 2, 3, 4]
	defer {
		unsafe { payload.free() }
	}
	mut art := make_sample_artifact(&plan, payload)!
	defer {
		art.destroy()
	}
	ts := clock.new_timestamp(1700000000, 0, 0, .utc_z, 0, .manual)!
	mut m := build_manifest(&plan, &art, 'https://artifacts.example/prov-app', ts, art_manifest_limits())!
	defer {
		m.destroy()
	}

	b_other := [u8(99)]
	other_digest := inspect.sha256_bytes(b_other)
	unsafe { b_other.free() }
	if mut bad := create_provenance(&m, 'builder://ci', 'inv-1', SignatureReceipt{
		subject_digest: other_digest
		status:         .verified_by_external_verifier
	}, ReproReceipt{
		subject_digest: m.artifact_digest()
		status:         .reproduced_match
	})
	{
		bad.destroy()
		assert false, 'expected err_digest_mismatch'
	} else {
		assert errors.code_of(err) == err_digest_mismatch
		errors.destroy_error(err)
	}

	allowed := ['builder://ci']
	defer {
		unsafe { (&array(&allowed)).free() }
	}
	strict_policy := TrustPolicy{
		builder_policy:      .allowlist_only
		allowed_builder_ids: allowed
		repro_policy:        .required
		sig_policy:          .required
		toolchain_policy:    .required
	}

	// Signed but unreproducible MUST fail under repro_policy: .required.
	mut prov_unrepro := create_provenance(&m, 'builder://ci', 'inv-1', SignatureReceipt{
		subject_digest: m.artifact_digest()
		status:         .verified_by_external_verifier
	}, ReproReceipt{
		subject_digest: m.artifact_digest()
		status:         .reproduced_mismatch
	})!
	defer {
		prov_unrepro.destroy()
	}
	chk_unrepro := prov_unrepro.verify(strict_policy)!
	assert !chk_unrepro.passed
	assert !chk_unrepro.repro_ok
	assert chk_unrepro.sig_ok
	assert chk_unrepro.builder_ok
	assert chk_unrepro.toolchain_ok
	assert !chk_unrepro.is_drift_release_gate

	// Valid provenance passes and disclaims DRIFT gate.
	mut prov_ok := create_provenance(&m, 'builder://ci', 'inv-2', SignatureReceipt{
		subject_digest: m.artifact_digest()
		status:         .verified_by_external_verifier
	}, ReproReceipt{
		subject_digest: m.artifact_digest()
		status:         .reproduced_match
	})!
	defer {
		prov_ok.destroy()
		prov_ok.destroy()
	}
	assert prov_ok.is_valid()
	assert !prov_ok.is_drift_release_gate()
	chk_ok := prov_ok.verify(strict_policy)!
	assert chk_ok.passed
	assert chk_ok.repro_ok && chk_ok.sig_ok && chk_ok.builder_ok && chk_ok.toolchain_ok
	assert !chk_ok.is_drift_release_gate

	// SLSA JSON export validates strictly via codec.json.
	slsa := prov_ok.export_slsa_json(art_sbom_limits())!
	defer {
		unsafe { slsa.free() }
	}
	slsa_bytes := slsa.bytes()
	defer {
		unsafe { slsa_bytes.free() }
	}
	jlim := cjson.JsonLimits{
		max_bytes:        65536
		max_depth:        32
		max_tokens:       10000
		max_string_bytes: 65536
		max_members:      10000
	}
	mut slsa_doc := cjson.parse(slsa_bytes, jlim, .reject)!
	defer {
		slsa_doc.destroy()
	}
	slsa_root := slsa_doc.root()!
	stmt_type := slsa_root.get('_type') or { return error('missing _type') }
	stmt_str := stmt_type.as_string()!
	defer {
		unsafe { stmt_str.free() }
	}
	assert stmt_str == 'https://in-toto.io/Statement/v1'

	// invalid_signature always fails sig_ok even when sig_policy is .waived.
	mut prov_invsig := create_provenance(&m, 'builder://ci', 'inv-3', SignatureReceipt{
		subject_digest: m.artifact_digest()
		status:         .invalid_signature
	}, ReproReceipt{
		subject_digest: m.artifact_digest()
		status:         .reproduced_match
	})!
	defer {
		prov_invsig.destroy()
	}
	waived_sig_policy := TrustPolicy{
		builder_policy:      .any_non_empty
		allowed_builder_ids: []string{}
		repro_policy:        .required
		sig_policy:          .waived
		toolchain_policy:    .required
	}
	chk_invsig := prov_invsig.verify(waived_sig_policy)!
	assert !chk_invsig.passed
	assert !chk_invsig.sig_ok

	// TrustPolicy{} zero value fails closed with 90801.
	if _ := prov_ok.verify(TrustPolicy{}) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := (TrustPolicy{
		builder_policy:      .allowlist_only
		allowed_builder_ids: []string{}
		repro_policy:        .required
		sig_policy:          .required
		toolchain_policy:    .required
	}).validate()
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
}

fn test_provenance_waived_repro_rejects_mismatch_and_slsa_deps() ! {
	mut plan := make_sample_plan('waive-app', 11)!
	defer {
		plan.destroy()
	}
	payload := [u8(5), 6, 7, 8]
	defer {
		unsafe { payload.free() }
	}
	mut art := make_sample_artifact(&plan, payload)!
	defer {
		art.destroy()
	}
	ts := clock.new_timestamp(1700000000, 0, 0, .utc_z, 0, .manual)!
	mut m := build_manifest(&plan, &art, 'https://artifacts.example/waive-app', ts, art_manifest_limits())!
	defer {
		m.destroy()
	}

	waived_repro_policy := TrustPolicy{
		builder_policy:      .any_non_empty
		allowed_builder_ids: []string{}
		repro_policy:        .waived
		sig_policy:          .required
		toolchain_policy:    .required
	}

	// .unverified passes when repro_policy is .waived.
	mut prov_unv := create_provenance(&m, 'builder://ci', 'inv-unv', SignatureReceipt{
		subject_digest: m.artifact_digest()
		status:         .verified_by_external_verifier
	}, ReproReceipt{
		subject_digest: m.artifact_digest()
		status:         .unverified
	})!
	defer {
		prov_unv.destroy()
	}
	chk_unv := prov_unv.verify(waived_repro_policy)!
	assert chk_unv.passed
	assert chk_unv.repro_ok

	// .reproduced_mismatch NEVER passes even when repro_policy is .waived.
	mut prov_mis := create_provenance(&m, 'builder://ci', 'inv-mis', SignatureReceipt{
		subject_digest: m.artifact_digest()
		status:         .verified_by_external_verifier
	}, ReproReceipt{
		subject_digest: m.artifact_digest()
		status:         .reproduced_mismatch
	})!
	defer {
		prov_mis.destroy()
	}
	chk_mis := prov_mis.verify(waived_repro_policy)!
	assert !chk_mis.passed
	assert !chk_mis.repro_ok

	// SLSA JSON resolvedDependencies includes manifest V and C dependencies.
	slsa := prov_unv.export_slsa_json(art_sbom_limits())!
	defer {
		unsafe { slsa.free() }
	}
	slsa_bytes := slsa.bytes()
	defer {
		unsafe { slsa_bytes.free() }
	}
	jlim := cjson.JsonLimits{
		max_bytes:        65536
		max_depth:        32
		max_tokens:       10000
		max_string_bytes: 65536
		max_members:      10000
	}
	mut slsa_doc := cjson.parse(slsa_bytes, jlim, .reject)!
	defer {
		slsa_doc.destroy()
	}
	pred := slsa_doc.root()!.get('predicate') or { return error('missing predicate') }
	bdef := pred.get('buildDefinition') or { return error('missing buildDefinition') }
	rdeps := bdef.get('resolvedDependencies') or { return error('missing resolvedDependencies') }
	assert rdeps.len() == 2
	d0 := rdeps.at(0) or { return error('missing dep0') }
	d1 := rdeps.at(1) or { return error('missing dep1') }
	d0_name_val := d0.get('name') or { return error('missing dep0 name') }
	d1_name_val := d1.get('name') or { return error('missing dep1 name') }
	d0_name := d0_name_val.as_string()!
	d1_name := d1_name_val.as_string()!
	defer {
		unsafe {
			d0_name.free()
			d1_name.free()
		}
	}
	assert d0_name == 'leaf'
	assert d1_name == 'zlib'

	// Tiny max_json_bytes fails cleanly with 90803 and 0 leaks.
	if _ := prov_unv.export_slsa_json(SbomLimits{ max_json_bytes: 16 }) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}

fn test_cyclonedx_disambiguates_same_named_v_and_c_deps() ! {
	b1 := [u8(10), 20]
	b2 := [u8(30), 40]
	d_v := inspect.sha256_bytes(b1)
	d_c := inspect.sha256_bytes(b2)
	unsafe {
		b1.free()
		b2.free()
	}
	flags := ['-gc', 'none']
	deps := [
		builds.DepLock{
			name:           'zlib'
			repo_url:       'https://github.com/radoxv/zlib'
			version:        '1.3.1'
			commit_sha:     'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
			content_digest: d_v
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
	defer {
		unsafe {
			(&array(&flags)).free()
			deps.free()
			c_deps.free()
		}
	}
	mut plan := builds.plan_build(builds.BuildSpec{
		name:      'collide-app'
		version:   '1.0.0'
		toolchain: art_pin()
		mode:      .gc_none_prod
		isolation: .strict_hermetic
		flags:     flags
		deps:      deps
		c_deps:    c_deps
		inputs:    []builds.BuildInput{}
	}, art_build_limits())!
	defer {
		plan.destroy()
	}
	payload := [u8(42)]
	defer {
		unsafe { payload.free() }
	}
	mut art := make_sample_artifact(&plan, payload)!
	defer {
		art.destroy()
	}
	ts := clock.new_timestamp(1700000000, 0, 0, .utc_z, 0, .manual)!
	mut m := build_manifest(&plan, &art, 'https://artifacts.example/collide-app', ts, art_manifest_limits())!
	defer {
		m.destroy()
	}

	mut cdx := export_sbom(&m, .cyclonedx_1_5_json, art_sbom_limits())!
	defer {
		cdx.destroy()
	}
	jlim := cjson.JsonLimits{
		max_bytes:        65536
		max_depth:        32
		max_tokens:       10000
		max_string_bytes: 65536
		max_members:      10000
	}
	mut cdx_doc := cjson.parse(cdx.json_bytes(), jlim, .reject)!
	defer {
		cdx_doc.destroy()
	}
	comps := cdx_doc.root()!.get('components') or { return error('missing components') }
	assert comps.len() == 2
	c0 := comps.at(0) or { return error('missing comp0') }
	c1 := comps.at(1) or { return error('missing comp1') }
	ref0_val := c0.get('bom-ref') or { return error('missing ref0') }
	ref1_val := c1.get('bom-ref') or { return error('missing ref1') }
	ref0 := ref0_val.as_string()!
	ref1 := ref1_val.as_string()!
	defer {
		unsafe {
			ref0.free()
			ref1.free()
		}
	}
	assert ref0 == 'v:zlib@1.3.1'
	assert ref1 == 'c:zlib@1.3.1'

	// SPDX creator uses inspect.version.
	mut spdx := export_sbom(&m, .spdx_2_3_json, art_sbom_limits())!
	defer {
		spdx.destroy()
	}
	mut spdx_doc := cjson.parse(spdx.json_bytes(), jlim, .reject)!
	defer {
		spdx_doc.destroy()
	}
	cinfo := spdx_doc.root()!.get('creationInfo') or { return error('missing creationInfo') }
	creators := cinfo.get('creators') or { return error('missing creators') }
	cr0_val := creators.at(0) or { return error('missing creator0') }
	cr0 := cr0_val.as_string()!
	expected_creator := 'Tool: inspect.artifacts-' + inspect.version
	defer {
		unsafe {
			cr0.free()
			expected_creator.free()
		}
	}
	assert cr0 == expected_creator
}

fn indexed_label(prefix string, idx int) string {
	mut digits := [20]u8{}
	mut n := 0
	mut cur := idx
	if cur == 0 {
		digits[0] = `0`
		n = 1
	} else {
		for cur > 0 {
			digits[n] = u8(`0` + (cur % 10))
			cur /= 10
			n++
		}
	}
	mut buf := []u8{len: prefix.len + n}
	for i in 0 .. prefix.len {
		buf[i] = prefix[i]
	}
	for i in 0 .. n {
		buf[prefix.len + i] = digits[n - 1 - i]
	}
	res := buf.bytestr()
	unsafe { buf.free() }
	return res
}

fn test_large_sbom_and_slsa_exceeding_4096_bytes_and_limit() ! {
	n_v := 40
	n_c := 20
	seed_v := [u8(0x11), 0x22, 0x33]
	seed_c := [u8(0x44), 0x55, 0x66]
	seed_i := [u8(0x77), 0x88, 0x99]
	d_v := inspect.sha256_bytes(seed_v)
	d_c := inspect.sha256_bytes(seed_c)
	d_i := inspect.sha256_bytes(seed_i)
	unsafe {
		seed_v.free()
		seed_c.free()
		seed_i.free()
	}

	flags := ['-gc', 'none']
	mut deps := []builds.DepLock{cap: n_v}
	mut c_deps := []builds.CDepPin{cap: n_c}
	inputs := [
		builds.BuildInput{
			path:     'src/main.v'
			digest:   d_i
			byte_len: 128
		},
	]
	defer {
		for i in 0 .. deps.len {
			unsafe { deps[i].name.free() }
		}
		for i in 0 .. c_deps.len {
			unsafe { c_deps[i].name.free() }
		}
		unsafe {
			(&array(&flags)).free()
			deps.free()
			c_deps.free()
			inputs.free()
		}
	}
	for i in 0 .. n_v {
		deps << builds.DepLock{
			name:           indexed_label('vdep-component-pkg-', i)
			repo_url:       'https://github.com/radoxv/dep'
			version:        '1.2.3'
			commit_sha:     'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
			content_digest: d_v
			deps:           []string{}
		}
	}
	for i in 0 .. n_c {
		c_deps << builds.CDepPin{
			name:       indexed_label('cdep-native-lib-', i)
			version:    '2.4.6'
			pkg_digest: d_c
			link_flags: []string{}
		}
	}

	build_lim := builds.BuildLimits{
		max_deps:           64
		max_c_deps:         32
		max_inputs:         16
		max_flags:          16
		max_cache_entries:  16
		max_artifact_bytes: 65536
	}
	mut plan := builds.plan_build(builds.BuildSpec{
		name:      'large-sbom-app'
		version:   '3.1.4'
		toolchain: art_pin()
		mode:      .gc_none_prod
		isolation: .strict_hermetic
		flags:     flags
		deps:      deps
		c_deps:    c_deps
		inputs:    inputs
	}, build_lim)!
	defer {
		plan.destroy()
	}
	payload := [u8(0x7f), `E`, `L`, `F`, 0x02, 0x01, 0x01, 0x00]
	defer {
		unsafe { payload.free() }
	}
	mut art := make_sample_artifact(&plan, payload)!
	defer {
		art.destroy()
	}
	ts := clock.new_timestamp(1700000000, 0, 0, .utc_z, 0, .manual)!
	mut m := build_manifest(&plan, &art, 'https://artifacts.example/large-sbom-app-3.1.4', ts,
		ManifestLimits{
			max_deps:   64
			max_inputs: 16
		})!
	defer {
		m.destroy()
	}

	lim := SbomLimits{
		max_json_bytes: 65536
	}
	jlim := cjson.JsonLimits{
		max_bytes:        65536
		max_depth:        32
		max_tokens:       65536
		max_string_bytes: 65536
		max_members:      65536
	}

	// SPDX 2.3 JSON > 16 KiB exercises multiple JsonBuf reallocations past 4096 B.
	mut spdx := export_sbom(&m, .spdx_2_3_json, lim)!
	defer {
		spdx.destroy()
	}
	spdx_len := spdx.json_bytes().len
	assert spdx_len > 16384
	mut spdx_doc := cjson.parse(spdx.json_bytes(), jlim, .reject)!
	defer {
		spdx_doc.destroy()
	}
	spdx_root := spdx_doc.root()!
	spdx_pkgs := spdx_root.get('packages') or { return error('missing packages') }
	assert spdx_pkgs.len() == 1 + n_v + n_c
	spdx_rels := spdx_root.get('relationships') or { return error('missing relationships') }
	assert spdx_rels.len() == 1 + n_v + n_c

	// CycloneDX 1.5 JSON > 8 KiB exercises JsonBuf reallocations past 4096 B.
	mut cdx := export_sbom(&m, .cyclonedx_1_5_json, lim)!
	defer {
		cdx.destroy()
	}
	cdx_len := cdx.json_bytes().len
	assert cdx_len > 8192
	mut cdx_doc := cjson.parse(cdx.json_bytes(), jlim, .reject)!
	defer {
		cdx_doc.destroy()
	}
	cdx_comps := cdx_doc.root()!.get('components') or { return error('missing components') }
	assert cdx_comps.len() == n_v + n_c

	// SLSA Provenance JSON > 4096 B exercises JsonBuf reallocation past 4096 B.
	mut prov := create_provenance(&m, 'builder://ci-large', 'inv-large-1', SignatureReceipt{
		subject_digest: m.artifact_digest()
		status:         .verified_by_external_verifier
	}, ReproReceipt{
		subject_digest: m.artifact_digest()
		status:         .reproduced_match
	})!
	defer {
		prov.destroy()
	}
	slsa := prov.export_slsa_json(lim)!
	defer {
		unsafe { slsa.free() }
	}
	slsa_len := slsa.len
	assert slsa_len > 4096
	slsa_bytes := slsa.bytes()
	defer {
		unsafe { slsa_bytes.free() }
	}
	mut slsa_doc := cjson.parse(slsa_bytes, jlim, .reject)!
	defer {
		slsa_doc.destroy()
	}
	pred := slsa_doc.root()!.get('predicate') or { return error('missing predicate') }
	bdef := pred.get('buildDefinition') or { return error('missing buildDefinition') }
	rdeps := bdef.get('resolvedDependencies') or { return error('missing resolvedDependencies') }
	assert rdeps.len() == n_v + n_c

	// Exact max_json_bytes boundary succeeds for large SPDX document.
	mut spdx_exact := export_sbom(&m, .spdx_2_3_json, SbomLimits{
		max_json_bytes: u64(spdx_len)
	})!
	defer {
		spdx_exact.destroy()
	}
	assert spdx_exact.digest().equal(spdx.digest())

	// Fail-closed off-by-one and mid-growth limits (> 4096 B) must reject with 90803 and 0 leaks.
	if mut bad := export_sbom(&m, .spdx_2_3_json, SbomLimits{
		max_json_bytes: u64(spdx_len - 1)
	})
	{
		bad.destroy()
		assert false, 'expected err_limit_exceeded at spdx_len - 1'
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	if mut bad := export_sbom(&m, .spdx_2_3_json, SbomLimits{
		max_json_bytes: 5000
	})
	{
		bad.destroy()
		assert false, 'expected err_limit_exceeded at mid-growth 5000'
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	if mut bad := export_sbom(&m, .cyclonedx_1_5_json, SbomLimits{
		max_json_bytes: u64(cdx_len - 1)
	})
	{
		bad.destroy()
		assert false, 'expected err_limit_exceeded at cdx_len - 1'
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	if bad_slsa := prov.export_slsa_json(SbomLimits{
		max_json_bytes: u64(slsa_len - 1)
	})
	{
		unsafe { bad_slsa.free() }
		assert false, 'expected err_limit_exceeded at slsa_len - 1'
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}

fn test_sbom_and_slsa_deterministic_under_dependency_permutation() ! {
	ba := [u8(1), 2, 3]
	bz := [u8(4), 5, 6]
	bca := [u8(7), 8, 9]
	bcz := [u8(10), 11, 12]
	da := inspect.sha256_bytes(ba)
	dz := inspect.sha256_bytes(bz)
	dca := inspect.sha256_bytes(bca)
	dcz := inspect.sha256_bytes(bcz)
	unsafe {
		ba.free()
		bz.free()
		bca.free()
		bcz.free()
	}

	dep_a := builds.DepLock{
		name:           'alpha'
		repo_url:       'https://github.com/radoxv/alpha'
		version:        '1.0.0'
		commit_sha:     'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
		content_digest: da
		deps:           []string{}
	}
	dep_z := builds.DepLock{
		name:           'zeta'
		repo_url:       'https://github.com/radoxv/zeta'
		version:        '2.0.0'
		commit_sha:     'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
		content_digest: dz
		deps:           []string{}
	}
	cdep_a := builds.CDepPin{
		name:       'liba'
		version:    '1.0.0'
		pkg_digest: dca
		link_flags: []string{}
	}
	cdep_z := builds.CDepPin{
		name:       'libz'
		version:    '2.0.0'
		pkg_digest: dcz
		link_flags: []string{}
	}

	deps_az := [dep_a, dep_z]
	deps_za := [dep_z, dep_a]
	cdeps_az := [cdep_a, cdep_z]
	cdeps_za := [cdep_z, cdep_a]
	flags := ['-gc', 'none']
	payload := [u8(0xca), 0xfe, 0xba, 0xbe]
	defer {
		unsafe {
			deps_az.free()
			deps_za.free()
			cdeps_az.free()
			cdeps_za.free()
			(&array(&flags)).free()
			payload.free()
		}
	}

	mut plan_az := builds.plan_build(builds.BuildSpec{
		name:      'perm-app'
		version:   '1.0.0'
		toolchain: art_pin()
		mode:      .gc_none_prod
		isolation: .strict_hermetic
		flags:     flags
		deps:      deps_az
		c_deps:    cdeps_az
		inputs:    []builds.BuildInput{}
	}, art_build_limits())!
	defer {
		plan_az.destroy()
	}
	mut plan_za := builds.plan_build(builds.BuildSpec{
		name:      'perm-app'
		version:   '1.0.0'
		toolchain: art_pin()
		mode:      .gc_none_prod
		isolation: .strict_hermetic
		flags:     flags
		deps:      deps_za
		c_deps:    cdeps_za
		inputs:    []builds.BuildInput{}
	}, art_build_limits())!
	defer {
		plan_za.destroy()
	}

	mut art_az := make_sample_artifact(&plan_az, payload)!
	defer {
		art_az.destroy()
	}
	mut art_za := make_sample_artifact(&plan_za, payload)!
	defer {
		art_za.destroy()
	}
	ts := clock.new_timestamp(1700000000, 0, 0, .utc_z, 0, .manual)!
	mut man_az := build_manifest(&plan_az, &art_az, 'https://artifacts.example/perm-app', ts,
		art_manifest_limits())!
	defer {
		man_az.destroy()
	}
	mut man_za := build_manifest(&plan_za, &art_za, 'https://artifacts.example/perm-app', ts,
		art_manifest_limits())!
	defer {
		man_za.destroy()
	}
	assert man_az.reproducibility_digest().equal(man_za.reproducibility_digest())
	assert man_az.manifest_digest().equal(man_za.manifest_digest())

	mut spdx_az := export_sbom(&man_az, .spdx_2_3_json, art_sbom_limits())!
	defer {
		spdx_az.destroy()
	}
	mut spdx_za := export_sbom(&man_za, .spdx_2_3_json, art_sbom_limits())!
	defer {
		spdx_za.destroy()
	}
	assert spdx_az.digest().equal(spdx_za.digest())
	assert spdx_az.json_bytes() == spdx_za.json_bytes()

	mut cdx_az := export_sbom(&man_az, .cyclonedx_1_5_json, art_sbom_limits())!
	defer {
		cdx_az.destroy()
	}
	mut cdx_za := export_sbom(&man_za, .cyclonedx_1_5_json, art_sbom_limits())!
	defer {
		cdx_za.destroy()
	}
	assert cdx_az.digest().equal(cdx_za.digest())
	assert cdx_az.json_bytes() == cdx_za.json_bytes()

	mut prov_az := create_provenance(&man_az, 'builder://ci', 'inv-p', SignatureReceipt{
		subject_digest: man_az.artifact_digest()
		status:         .verified_by_external_verifier
	}, ReproReceipt{
		subject_digest: man_az.artifact_digest()
		status:         .reproduced_match
	})!
	defer {
		prov_az.destroy()
	}
	mut prov_za := create_provenance(&man_za, 'builder://ci', 'inv-p', SignatureReceipt{
		subject_digest: man_za.artifact_digest()
		status:         .verified_by_external_verifier
	}, ReproReceipt{
		subject_digest: man_za.artifact_digest()
		status:         .reproduced_match
	})!
	defer {
		prov_za.destroy()
	}
	slsa_az := prov_az.export_slsa_json(art_sbom_limits())!
	defer {
		unsafe { slsa_az.free() }
	}
	slsa_za := prov_za.export_slsa_json(art_sbom_limits())!
	defer {
		unsafe { slsa_za.free() }
	}
	assert slsa_az == slsa_za
}
