module artifacts

import base.clock
import codec.json as cjson
import inspect
import inspect.builds

fn laws_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn laws_build_limits() builds.BuildLimits {
	return builds.BuildLimits{
		max_deps:           16
		max_c_deps:         8
		max_inputs:         32
		max_flags:          16
		max_cache_entries:  16
		max_artifact_bytes: 65536
	}
}

fn test_law_sbom_and_slsa_determinism_with_json_special_chars() ! {
	b1 := [u8(10), 20]
	b2 := [u8(30), 40]
	d_dep := inspect.sha256_bytes(b1)
	d_inp := inspect.sha256_bytes(b2)
	unsafe {
		b1.free()
		b2.free()
	}
	flags := ['-gc', 'none']
	deps := [
		builds.DepLock{
			name:           'dep"with\\special\n\t\x07chars'
			repo_url:       'https://example.com/dep'
			version:        '1.0.0'
			commit_sha:     'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
			content_digest: d_dep
			deps:           []string{}
		},
	]
	inputs := [
		builds.BuildInput{
			path:     'main.v'
			digest:   d_inp
			byte_len: 10
		},
	]
	defer {
		unsafe {
			(&array(&flags)).free()
			deps.free()
			inputs.free()
		}
	}
	mut plan := builds.plan_build(builds.BuildSpec{
		name:      'pkg"quoted\\name\nline'
		version:   '2.0.0\tbeta'
		toolchain: laws_pin()
		mode:      .gc_none_prod
		isolation: .strict_hermetic
		flags:     flags
		deps:      deps
		c_deps:    []builds.CDepPin{}
		inputs:    inputs
	}, laws_build_limits())!
	defer {
		plan.destroy()
	}

	mut cache := builds.new_cache(4, 65536, .read_write)!
	defer {
		cache.destroy()
	}
	payload := [u8(1), 2, 3, 4, 5]
	defer {
		unsafe { payload.free() }
	}
	mut art := builds.record_artifact(&plan, mut cache, 'bin/pkg', payload)!
	defer {
		art.destroy()
	}

	ts := clock.new_timestamp(1700001234, 0, 0, .utc_z, 0, .manual)!
	mut m := build_manifest(&plan, &art, 'https://example.com/a"b\\c\nd', ts, ManifestLimits{
		max_deps:   16
		max_inputs: 32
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
		max_tokens:       10000
		max_string_bytes: 65536
		max_members:      10000
	}

	mut spdx1 := export_sbom(&m, .spdx_2_3_json, lim)!
	mut spdx2 := export_sbom(&m, .spdx_2_3_json, lim)!
	defer {
		spdx1.destroy()
		spdx2.destroy()
	}
	assert spdx1.digest().equal(spdx2.digest())
	assert spdx1.json_bytes() == spdx2.json_bytes()
	mut spdx_doc := cjson.parse(spdx1.json_bytes(), jlim, .reject)!
	spdx_doc.destroy()

	mut cdx1 := export_sbom(&m, .cyclonedx_1_5_json, lim)!
	mut cdx2 := export_sbom(&m, .cyclonedx_1_5_json, lim)!
	defer {
		cdx1.destroy()
		cdx2.destroy()
	}
	assert cdx1.digest().equal(cdx2.digest())
	assert cdx1.json_bytes() == cdx2.json_bytes()
	mut cdx_doc := cjson.parse(cdx1.json_bytes(), jlim, .reject)!
	cdx_doc.destroy()

	mut prov := create_provenance(&m, 'builder"id\\1', 'inv\tid\x01', SignatureReceipt{
		subject_digest: m.artifact_digest()
		status:         .verified_by_external_verifier
	}, ReproReceipt{
		subject_digest: m.artifact_digest()
		status:         .reproduced_match
	})!
	defer {
		prov.destroy()
	}
	slsa1 := prov.export_slsa_json(lim)!
	slsa2 := prov.export_slsa_json(lim)!
	defer {
		unsafe {
			slsa1.free()
			slsa2.free()
		}
	}
	assert slsa1 == slsa2
	slsa_bytes := slsa1.bytes()
	defer {
		unsafe { slsa_bytes.free() }
	}
	mut slsa_doc := cjson.parse(slsa_bytes, jlim, .reject)!
	slsa_doc.destroy()
}

fn test_law_reproducibility_and_signature_orthogonality() ! {
	b_inp := [u8(77)]
	d_inp := inspect.sha256_bytes(b_inp)
	unsafe { b_inp.free() }
	inputs := [
		builds.BuildInput{
			path:     'a.v'
			digest:   d_inp
			byte_len: 4
		},
	]
	defer {
		unsafe { inputs.free() }
	}
	mut plan := builds.plan_build(builds.BuildSpec{
		name:      'ortho'
		version:   '0.1.0'
		toolchain: laws_pin()
		mode:      .gc_none_prod
		isolation: .strict_hermetic
		flags:     []string{}
		deps:      []builds.DepLock{}
		c_deps:    []builds.CDepPin{}
		inputs:    inputs
	}, laws_build_limits())!
	defer {
		plan.destroy()
	}
	mut cache := builds.new_cache(4, 65536, .read_write)!
	defer {
		cache.destroy()
	}
	payload := [u8(42)]
	defer {
		unsafe { payload.free() }
	}
	mut art := builds.record_artifact(&plan, mut cache, 'bin/ortho', payload)!
	defer {
		art.destroy()
	}
	ts := clock.new_timestamp(1700000000, 0, 0, .utc_z, 0, .manual)!
	mut m := build_manifest(&plan, &art, 'https://example.com/ortho', ts, ManifestLimits{
		max_deps:   8
		max_inputs: 8
	})!
	defer {
		m.destroy()
	}

	repro_statuses := [ReproStatus.unverified, .reproduced_match, .reproduced_mismatch]
	sig_statuses := [SignatureStatus.unsigned, .verified_by_external_verifier, .invalid_signature]
	defer {
		unsafe {
			repro_statuses.free()
			sig_statuses.free()
		}
	}

	policy := TrustPolicy{
		builder_policy:      .any_non_empty
		allowed_builder_ids: []string{}
		repro_policy:        .required
		sig_policy:          .required
		toolchain_policy:    .required
	}

	for rs in repro_statuses {
		for ss in sig_statuses {
			mut p := create_provenance(&m, 'builder://x', 'inv-x', SignatureReceipt{
				subject_digest: m.artifact_digest()
				status:         ss
			}, ReproReceipt{
				subject_digest: m.artifact_digest()
				status:         rs
			})!
			chk := p.verify(policy)!
			assert chk.repro_ok == (rs == .reproduced_match)
			assert chk.sig_ok == (ss == .verified_by_external_verifier)
			assert chk.passed == (chk.repro_ok && chk.sig_ok && chk.builder_ok
				&& chk.toolchain_ok)
			assert !chk.is_drift_release_gate
			assert !p.is_drift_release_gate()
			p.destroy()
		}
	}
}
