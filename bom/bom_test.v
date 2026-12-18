module bom

import base.errors
import codec.json as cjson

const fixture_bom_38 = '{"schema_version":1,"organization":"radoxv","provenance_notes":{"attested_category":"slsa-github-actions","categories":{"slsa-github-actions":"Published by reusable v-library-release.yml with GitHub Actions SLSA v1 build provenance attestation.","pre-release-workflow":"Historical release published prior to shared v-library-release.yml adoption; tag and tarball digest preserved without retroactive re-tagging.","manual-reproducible-upload":"Historical release whose initial automated workflow failed on dated CHANGELOG.md headings prior to v-library-release.yml@v1.0.2; assets uploaded from tools/package.sh without retroactive re-tagging."}},"libraries":[{"repo":"radoxv/ai","module":"ai","tag":"v0.3.1","dependencies":["app","base","codec","collections","compute","embedded","inspect","kernels","linalg","memory","observe","search","security","state","storage","tensor"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/app","module":"app","tag":"v0.4.1","dependencies":["base","codec","collections","flow","inspect","kernels","memory","observe","search","security","state"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/base","module":"base","tag":"v0.3.1","dependencies":[],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/bench","module":"bench","tag":"v0.4.1","dependencies":["base","check","kernels","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/calendar","module":"calendar","tag":"v0.1.1","dependencies":["base","kernels","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/check","module":"check","tag":"v0.3.1","dependencies":["base","kernels","memory","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/codec","module":"codec","tag":"v0.3.1","dependencies":["base","kernels","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/collections","module":"collections","tag":"v0.3.1","dependencies":["base","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/compute","module":"compute","tag":"v0.2.1","dependencies":["base","kernels","memory","tensor"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/currency","module":"currency","tag":"v0.1.1","dependencies":["base","kernels"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/edge_demo","module":"edge_demo","tag":"v0.1.2","dependencies":["base","bench","check","codec","collections","embedded","energy","flow","inspect","kernels","linalg","memory","observations","observe","otlphttp","security","simulation","state","storage","syncdata","tasks","tensor","wire"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/embedded","module":"embedded","tag":"v0.3.1","dependencies":["base","codec","collections","kernels","memory","storage","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/energy","module":"energy","tag":"v0.3.1","dependencies":["base","bench","check","embedded","flow","kernels","linalg","observe","security","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/flow","module":"flow","tag":"v0.3.1","dependencies":["base","collections","kernels","memory","storage","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/geometry","module":"geometry","tag":"v0.3.1","dependencies":["base","codec","collections","kernels","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/inspect","module":"inspect","tag":"v0.3.1","dependencies":["base","bench","codec","kernels","memory","state"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/iot","module":"iot","tag":"v0.3.1","dependencies":["base","codec","flow","inspect","memory","observations","observe","security","state","storage","syncdata","wire"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/kernels","module":"kernels","tag":"v0.4.2","dependencies":["base","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/linalg","module":"linalg","tag":"v0.2.2","dependencies":["base","kernels","memory","tensor"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/mcpbridge","module":"mcpbridge","tag":"v0.1.1","dependencies":["ai","base","schemabridge"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/memory","module":"memory","tag":"v0.3.2","dependencies":["base"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/observations","module":"observations","tag":"v0.3.1","dependencies":["base","kernels"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/observe","module":"observe","tag":"v0.3.1","dependencies":["base"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/otlphttp","module":"otlphttp","tag":"v0.1.1","dependencies":["base","codec","observe","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/quantum","module":"quantum","tag":"v0.2.1","dependencies":["base","codec","collections","kernels","linalg","memory","observe","security","tensor","wire"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/query","module":"query","tag":"v0.3.1","dependencies":["base","codec","collections","flow","kernels","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/robotics","module":"robotics","tag":"v0.4.1","dependencies":["ai","base","codec","collections","geometry","inspect","iot","kernels","memory","observations","observe","security","simulation","state","storage","wire"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/schemabridge","module":"schemabridge","tag":"v0.1.1","dependencies":["base","codec"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/science","module":"science","tag":"v0.3.1","dependencies":["base","collections","inspect","kernels","linalg","memory","observe","tensor"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/search","module":"search","tag":"v0.3.1","dependencies":["base","codec","collections","kernels","memory","storage","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/security","module":"security","tag":"v0.2.2","dependencies":["base","codec","inspect","kernels","memory","observe","storage"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/simulation","module":"simulation","tag":"v0.2.1","dependencies":["base","codec","collections","kernels","memory","state","storage","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/state","module":"state","tag":"v0.2.1","dependencies":["base","codec","collections","kernels","memory","storage","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/storage","module":"storage","tag":"v0.2.1","dependencies":["base","codec","collections","kernels","memory","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/syncdata","module":"syncdata","tag":"v0.3.1","dependencies":["base","codec","collections","inspect","kernels","memory","security","simulation","state","storage"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/tasks","module":"tasks","tag":"v0.3.1","dependencies":["base","collections","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/tensor","module":"tensor","tag":"v0.2.1","dependencies":["base","kernels","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/wire","module":"wire","tag":"v0.3.1","dependencies":["base","codec","embedded","flow","inspect","memory","observe","security","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"}]}'

const fixture_policy_38 = '{"schema_version":1,"require_full_installed_coverage":true,"require_full_exercised_coverage":false,"historical_attestation_exceptions":[]}'

const fixture_smoke_38 = '{"schema_version":1,"job_name":"smoke","scenarios":[{"name":"base","root_modules":["base"],"exercised_modules":["base"]},{"name":"storage-query","root_modules":["storage","query"],"exercised_modules":["base","codec","collections","flow","query","storage"]},{"name":"tensor-linalg-science","root_modules":["tensor","linalg","science"],"exercised_modules":["base","kernels","linalg","science","tensor"]},{"name":"ai","root_modules":["ai","app","compute","memory","search","state"],"exercised_modules":["ai","app","base","codec","collections","compute","flow","inspect","kernels","memory","observe","search","security","state","storage","tensor"]},{"name":"robotics","root_modules":["robotics"],"exercised_modules":["base","codec","geometry","inspect","iot","kernels","observations","observe","robotics","security","simulation","storage"]},{"name":"energy","root_modules":["energy"],"exercised_modules":["base","bench","check","embedded","energy","flow","kernels","observe","security","tasks"]},{"name":"quantum","root_modules":["quantum"],"exercised_modules":["base","collections","kernels","observe","quantum","wire"]},{"name":"calendar-currency-bridges","root_modules":["calendar","currency","otlphttp","schemabridge"],"exercised_modules":["base","calendar","codec","currency","kernels","observe","otlphttp","schemabridge"]},{"name":"edge-mcp","root_modules":["mcpbridge","edge_demo"],"exercised_modules":["base","codec","edge_demo","mcpbridge","observe","schemabridge","syncdata"]}]}'

const fixture_bom_32 = '{"schema_version":1,"organization":"radoxv","provenance_notes":{"attested_category":"slsa-github-actions","categories":{"slsa-github-actions":"Published by reusable v-library-release.yml with GitHub Actions SLSA v1 build provenance attestation.","pre-release-workflow":"Historical release published prior to shared v-library-release.yml adoption; tag and tarball digest preserved without retroactive re-tagging.","manual-reproducible-upload":"Historical release whose initial automated workflow failed on dated CHANGELOG.md headings prior to v-library-release.yml@v1.0.2; assets uploaded from tools/package.sh without retroactive re-tagging."}},"libraries":[{"repo":"radoxv/ai","module":"ai","tag":"v0.1.3","dependencies":["app","base","codec","collections","compute","embedded","inspect","kernels","linalg","memory","observe","search","security","state","storage","tensor"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/app","module":"app","tag":"v0.2.0","dependencies":["base","codec","collections","flow","inspect","kernels","memory","observe","search","security","state"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/base","module":"base","tag":"v0.2.3","dependencies":[],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/bench","module":"bench","tag":"v0.2.0","dependencies":["base","check","kernels","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/check","module":"check","tag":"v0.1.0","dependencies":["base","kernels","memory","tasks"],"slsa_attested":false,"provenance":"pre-release-workflow"},{"repo":"radoxv/codec","module":"codec","tag":"v0.1.1","dependencies":["base","kernels","memory"],"slsa_attested":false,"provenance":"pre-release-workflow"},{"repo":"radoxv/collections","module":"collections","tag":"v0.1.1","dependencies":["base","memory"],"slsa_attested":false,"provenance":"pre-release-workflow"},{"repo":"radoxv/compute","module":"compute","tag":"v0.1.0","dependencies":["base","kernels","memory","tensor"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/embedded","module":"embedded","tag":"v0.1.1","dependencies":["base","codec","collections","kernels","memory","storage","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/energy","module":"energy","tag":"v0.1.0","dependencies":["base","bench","check","embedded","flow","kernels","linalg","observe","security","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/flow","module":"flow","tag":"v0.1.2","dependencies":["base","collections","kernels","memory","storage","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/geometry","module":"geometry","tag":"v0.1.0","dependencies":["base","codec","collections","kernels","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/inspect","module":"inspect","tag":"v0.1.2","dependencies":["base","bench","codec","kernels","memory","state"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/iot","module":"iot","tag":"v0.1.3","dependencies":["base","codec","flow","inspect","memory","observations","observe","security","state","storage","syncdata","wire"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/kernels","module":"kernels","tag":"v0.2.1","dependencies":["base","memory"],"slsa_attested":false,"provenance":"manual-reproducible-upload"},{"repo":"radoxv/linalg","module":"linalg","tag":"v0.1.0","dependencies":["base","kernels","memory","tensor"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/memory","module":"memory","tag":"v0.2.0","dependencies":["base"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/observations","module":"observations","tag":"v0.1.0","dependencies":["base","kernels"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/observe","module":"observe","tag":"v0.1.0","dependencies":["base"],"slsa_attested":false,"provenance":"pre-release-workflow"},{"repo":"radoxv/quantum","module":"quantum","tag":"v0.1.0","dependencies":["base","codec","collections","kernels","linalg","memory","observe","security","tensor","wire"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/query","module":"query","tag":"v0.1.0","dependencies":["base","codec","collections","flow","kernels","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/robotics","module":"robotics","tag":"v0.2.0","dependencies":["ai","base","codec","collections","geometry","inspect","iot","kernels","memory","observations","observe","security","simulation","state","storage","wire"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/science","module":"science","tag":"v0.1.1","dependencies":["base","collections","inspect","kernels","linalg","memory","observe","tensor"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/search","module":"search","tag":"v0.1.0","dependencies":["base","codec","collections","kernels","memory","storage","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/security","module":"security","tag":"v0.1.0","dependencies":["base","codec","inspect","kernels","memory","observe","storage"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/simulation","module":"simulation","tag":"v0.1.0","dependencies":["base","codec","collections","kernels","memory","state","storage","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/state","module":"state","tag":"v0.1.0","dependencies":["base","codec","collections","kernels","memory","storage","tasks"],"slsa_attested":false,"provenance":"pre-release-workflow"},{"repo":"radoxv/storage","module":"storage","tag":"v0.1.4","dependencies":["base","codec","collections","kernels","memory","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/syncdata","module":"syncdata","tag":"v0.1.0","dependencies":["base","codec","collections","inspect","kernels","memory","security","simulation","state","storage"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/tasks","module":"tasks","tag":"v0.1.1","dependencies":["base","collections","memory"],"slsa_attested":false,"provenance":"pre-release-workflow"},{"repo":"radoxv/tensor","module":"tensor","tag":"v0.1.0","dependencies":["base","kernels","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/wire","module":"wire","tag":"v0.1.1","dependencies":["base","codec","embedded","flow","inspect","memory","observe","security","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"}]}'

const fixture_policy_32 = '{"schema_version":1,"require_full_installed_coverage":true,"require_full_exercised_coverage":false,"historical_attestation_exceptions":[{"module":"check","tag":"v0.1.0","provenance":"pre-release-workflow","reason":"Historical release published prior to shared v-library-release.yml adoption; retained without retroactive re-tagging."},{"module":"codec","tag":"v0.1.1","provenance":"pre-release-workflow","reason":"Historical release published prior to shared v-library-release.yml adoption; retained without retroactive re-tagging."},{"module":"collections","tag":"v0.1.1","provenance":"pre-release-workflow","reason":"Historical release published prior to shared v-library-release.yml adoption; retained without retroactive re-tagging."},{"module":"kernels","tag":"v0.2.1","provenance":"manual-reproducible-upload","reason":"Historical release uploaded from tools/package.sh prior to dated CHANGELOG.md fix in v-library-release.yml@v1.0.2."},{"module":"observe","tag":"v0.1.0","provenance":"pre-release-workflow","reason":"Historical release published prior to shared v-library-release.yml adoption; retained without retroactive re-tagging."},{"module":"state","tag":"v0.1.0","provenance":"pre-release-workflow","reason":"Historical release published prior to shared v-library-release.yml adoption; retained without retroactive re-tagging."},{"module":"tasks","tag":"v0.1.1","provenance":"pre-release-workflow","reason":"Historical release published prior to shared v-library-release.yml adoption; retained without retroactive re-tagging."}]}'

const fixture_smoke_32 = '{"schema_version":1,"job_name":"smoke","scenarios":[{"name":"base","root_modules":["base"],"exercised_modules":["base"]},{"name":"storage-query","root_modules":["storage","query"],"exercised_modules":["base","codec","collections","flow","query","storage"]},{"name":"tensor-linalg-science","root_modules":["tensor","linalg","science"],"exercised_modules":["base","kernels","linalg","science","tensor"]},{"name":"ai","root_modules":["ai"],"exercised_modules":["ai","base","codec"]},{"name":"robotics","root_modules":["robotics"],"exercised_modules":["base","codec","geometry","inspect","iot","kernels","observations","observe","robotics","security","simulation","storage"]},{"name":"energy","root_modules":["energy"],"exercised_modules":["base","bench","check","embedded","energy","flow","kernels","observe","security","tasks"]},{"name":"quantum","root_modules":["quantum"],"exercised_modules":["base","collections","kernels","observe","quantum","wire"]}]}'

fn default_test_limits() BomLimits {
	return BomLimits{
		max_nodes:       128
		max_edges:       1024
		max_scenarios:   32
		max_exceptions:  64
		max_json_bytes:  262144
		max_diagnostics: 256
	}
}

fn str_view_bytes(s string) []u8 {
	if s == '' {
		return []u8{}
	}
	return unsafe { s.str.vbytes(s.len) }
}

fn check_bool_view_true(v cjson.JsonView) ! {
	b := v.as_bool()!
	assert b == true
}

fn check_str_slice_eq(actual []string, expected string) {
	mut idx := 0
	mut start := 0
	for i := 0; i <= expected.len; i++ {
		if i == expected.len || expected[i] == `,` {
			assert idx < actual.len
			assert actual[idx].len == i - start
			for j in 0 .. (i - start) {
				assert actual[idx][j] == expected[start + j]
			}
			idx++
			start = i + 1
		}
	}
	assert idx == actual.len
}

fn test_oracle_38_library_ecosystem_snapshot() ! {
	lim := default_test_limits()
	mut manifest := parse_manifest_json(str_view_bytes(fixture_bom_38), lim)!
	defer {
		manifest.destroy()
	}
	mut policy := parse_policy_json(str_view_bytes(fixture_policy_38), lim)!
	defer {
		policy.destroy()
	}
	mut smoke := parse_smoke_matrix_json(str_view_bytes(fixture_smoke_38), lim)!
	defer {
		smoke.destroy()
	}

	assert manifest.is_valid()
	assert manifest.library_count() == 38
	assert manifest.direct_edge_count() == 237
	assert manifest.manifest_digest().is_valid()
	assert policy.is_valid() && policy.is_loaded()
	assert smoke.is_valid() && smoke.scenario_count() == 9

	opts := AnalysisOptions{
		attestation_mode:        .strict
		installed_coverage_gate: .enforce_required
		exercised_coverage_gate: .enforce_required
		inputs:                  ReportInputs{
			bom_source:      'versions.json'
			workflow_source: 'clean-room-smoke.yml'
			policy_source:   'coverage-policy.json'
		}
	}
	mut rep := analyze(&manifest, &policy, &smoke, opts, lim)!
	defer {
		rep.destroy()
	}

	assert rep.is_valid()
	assert rep.passed()
	rep.verify_gate()!
	assert rep.signature_check() == .not_run
	assert !rep.verifies_cryptographic_signatures()
	assert !rep.is_drift_release_gate()

	gm := rep.graph_metrics()
	assert gm.acyclic && gm.complete && gm.has_dag_metrics
	assert gm.nodes_count == 38
	assert gm.direct_edges_count == 237
	assert gm.transitive_pairs_count == 337
	assert gm.max_dag_depth == 10
	assert rep.missing_dependency_count() == 0
	assert rep.shortest_cycle().len == 0
	assert rep.shortest_cycle_text() == ''

	att := rep.attestation_summary()
	assert att.mode == .strict
	assert att.signature_check == .not_run
	assert att.policy_loaded
	assert att.declared_attested_count == 38
	assert att.declared_unattested_count == 0
	assert att.has_chain_metrics
	assert att.all_positive_chains_count == 38
	assert att.chains_with_unattested_count == 0
	assert att.accepted_historical_count == 0
	assert att.unexpected_unattested_count == 0
	assert att.stale_policy_exceptions_count == 0

	sm := rep.smoke_summary()
	assert sm.scenario_count == 9
	assert sm.require_full_installed && sm.require_full_exercised
	assert sm.total_modules == 38
	assert sm.has_installed_union
	assert sm.installed_union_count == 38
	assert sm.missing_installed_count == 0
	assert sm.installed_only_union_count == 0
	assert sm.exercised_union_count == 38
	assert sm.missing_exercised_count == 0

	// Strict JSON serialization + codec.json validation parity check.
	js := rep.to_json(lim.max_json_bytes)!
	defer {
		unsafe { js.free() }
	}
	mut jdoc := cjson.parse(str_view_bytes(js), cjson.JsonLimits{
		max_bytes:        lim.max_json_bytes
		max_depth:        16
		max_tokens:       100000
		max_string_bytes: lim.max_json_bytes
		max_members:      10000
	}, .reject)!
	defer {
		jdoc.destroy()
	}
	root := jdoc.root()!
	ok_v := root.get('ok') or { return error('missing ok') }
	check_bool_view_true(ok_v)!
	g_v := root.get('graph') or { return error('missing graph') }
	tp_v := g_v.get('transitive_pairs_count') or { return error('missing transitive_pairs_count') }
	assert tp_v.as_i64()! == 337
	md_v := g_v.get('max_depth') or { return error('missing max_depth') }
	assert md_v.as_i64()! == 10
	a_v := root.get('attestations') or { return error('missing attestations') }
	sc_v := a_v.get('signature_check') or { return error('missing signature_check') }
	sc_s := sc_v.as_string()!
	defer {
		unsafe { sc_s.free() }
	}
	assert sc_s == 'not_run'
	inp_v := root.get('inputs') or { return error('missing inputs') }
	sj_v := inp_v.get('smoke_job') or { return error('missing inputs.smoke_job') }
	sj_s := sj_v.as_string()!
	defer {
		unsafe { sj_s.free() }
	}
	assert sj_s == 'smoke'
	pol_v := inp_v.get('policy') or { return error('missing inputs.policy') }
	pol_s := pol_v.as_string()!
	defer {
		unsafe { pol_s.free() }
	}
	assert pol_s == 'coverage-policy.json'
}

fn test_oracle_32_library_rv04_historical_snapshot() ! {
	lim := default_test_limits()
	mut manifest := parse_manifest_json(str_view_bytes(fixture_bom_32), lim)!
	defer {
		manifest.destroy()
	}
	mut policy := parse_policy_json(str_view_bytes(fixture_policy_32), lim)!
	defer {
		policy.destroy()
	}
	mut smoke := parse_smoke_matrix_json(str_view_bytes(fixture_smoke_32), lim)!
	defer {
		smoke.destroy()
	}

	// Informative mode with pinned 7 historical exceptions and policy smoke gates (installed=true, exercised=false).
	mut rep := analyze(&manifest, &policy, &smoke, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, lim)!
	defer {
		rep.destroy()
	}

	assert rep.passed()
	rep.verify_gate()!

	gm := rep.graph_metrics()
	assert gm.nodes_count == 32
	assert gm.direct_edges_count == 200
	assert gm.transitive_pairs_count == 273
	assert gm.max_dag_depth == 10

	att := rep.attestation_summary()
	assert att.declared_attested_count == 25
	assert att.declared_unattested_count == 7
	assert att.all_positive_chains_count == 2
	assert att.chains_with_unattested_count == 30
	assert att.accepted_historical_count == 7
	assert att.unexpected_unattested_count == 0
	assert att.stale_policy_exceptions_count == 0

	pos := rep.all_positive_chains()
	assert pos.len == 2 && pos[0] == 'base' && pos[1] == 'memory'

	// Verify RV04 per-module chains & shortest paths to unattested exceptions.
	tensor_ch := rep.find_module_chain('tensor') or { return error('missing tensor chain') }
	assert tensor_ch.transitive_dep_count == 3
	assert tensor_ch.self_attested == true
	assert tensor_ch.all_flags == false
	assert tensor_ch.signature_check == .not_run
	assert tensor_ch.unattested_paths.len == 1
	assert tensor_ch.unattested_paths[0].target_module == 'kernels'
	assert tensor_ch.unattested_paths[0].hops == 1
	assert tensor_ch.unattested_paths[0].path_text == 'tensor -> kernels'

	obs_ch := rep.find_module_chain('observe') or { return error('missing observe chain') }
	assert obs_ch.transitive_dep_count == 1
	assert obs_ch.self_attested == false
	assert obs_ch.all_flags == false
	assert obs_ch.unattested_paths.len == 1
	assert obs_ch.unattested_paths[0].target_module == 'observe'
	assert obs_ch.unattested_paths[0].hops == 0
	assert obs_ch.unattested_paths[0].path_text == 'observe'

	insp_ch := rep.find_module_chain('inspect') or { return error('missing inspect chain') }
	assert insp_ch.transitive_dep_count == 10
	assert insp_ch.all_flags == false
	assert insp_ch.unattested_paths.len == 6
	assert insp_ch.unattested_paths[0].target_module == 'check'
	assert insp_ch.unattested_paths[0].path_text == 'inspect -> bench -> check'
	assert insp_ch.unattested_paths[1].target_module == 'codec'
	assert insp_ch.unattested_paths[1].path_text == 'inspect -> codec'
	assert insp_ch.unattested_paths[2].target_module == 'collections'
	assert insp_ch.unattested_paths[2].path_text == 'inspect -> state -> collections'
	assert insp_ch.unattested_paths[3].target_module == 'kernels'
	assert insp_ch.unattested_paths[3].path_text == 'inspect -> kernels'
	assert insp_ch.unattested_paths[4].target_module == 'state'
	assert insp_ch.unattested_paths[4].path_text == 'inspect -> state'
	assert insp_ch.unattested_paths[5].target_module == 'tasks'
	assert insp_ch.unattested_paths[5].path_text == 'inspect -> state -> tasks'

	sm := rep.smoke_summary()
	assert sm.scenario_count == 7
	assert sm.installed_union_count == 32
	assert sm.missing_installed_count == 0
	assert sm.exercised_union_count == 26
	assert sm.missing_exercised_count == 6
	miss_ex := rep.missing_exercised()
	check_str_slice_eq(miss_ex, 'app,compute,memory,search,state,syncdata')

	// Strict attestation mode MUST fail closed even with all 7 pinned in policy.
	mut rep_strict := analyze(&manifest, &policy, &smoke, AnalysisOptions{
		attestation_mode:        .strict
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, lim)!
	defer {
		rep_strict.destroy()
	}
	assert !rep_strict.passed()
	assert rep_strict.diagnostic_count() == 1
	d0 := rep_strict.diagnostic_at(0)!
	assert d0.kind == .strict_attestation_failed
	if _ := rep_strict.verify_gate() {
		assert false
	} else {
		assert errors.code_of(err) == err_gate_failed
		errors.destroy_error(err)
	}

	// Requiring full exercised coverage MUST fail closed on the 26/32 historical smoke matrix.
	mut rep_ex := analyze(&manifest, &policy, &smoke, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .enforce_required
	}, lim)!
	defer {
		rep_ex.destroy()
	}
	assert !rep_ex.passed()
	assert rep_ex.diagnostic_count() == 1
	dx := rep_ex.diagnostic_at(0)!
	assert dx.kind == .incomplete_exercised_coverage
}

fn test_negative_cycle_and_missing_dependency_fixtures() ! {
	lim := default_test_limits()
	// 1. Cycle fixture with competing 4-cycle (a->b->d->e->a) and shorter 3-cycle (a->c->b->a -> shortest is a->b->c->a? Let's test a->b->c->a vs a->d->e->f->a).
	cycle_json := '{"schema_version":1,"organization":"acme","libraries":[' +
		'{"module":"alpha","tag":"v1.0.0","dependencies":["beta","delta"],"slsa_attested":true,"provenance":"ci"},' +
		'{"module":"beta","tag":"v1.0.0","dependencies":["gamma"],"slsa_attested":true,"provenance":"ci"},' +
		'{"module":"gamma","tag":"v1.0.0","dependencies":["alpha"],"slsa_attested":true,"provenance":"ci"},' +
		'{"module":"delta","tag":"v1.0.0","dependencies":["epsilon"],"slsa_attested":true,"provenance":"ci"},' +
		'{"module":"epsilon","tag":"v1.0.0","dependencies":["zeta"],"slsa_attested":true,"provenance":"ci"},' +
		'{"module":"zeta","tag":"v1.0.0","dependencies":["alpha"],"slsa_attested":true,"provenance":"ci"}' +
		']}'
	mut m_cyc := parse_manifest_json(str_view_bytes(cycle_json), lim)!
	mut pol := no_policy()
	mut smoke := empty_smoke_matrix()
	defer {
		m_cyc.destroy()
		pol.destroy()
		smoke.destroy()
	}
	opts := AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}
	mut rep_cyc := analyze(&m_cyc, &pol, &smoke, opts, lim)!
	defer {
		rep_cyc.destroy()
	}
	assert !rep_cyc.passed()
	assert !rep_cyc.is_acyclic()
	assert rep_cyc.is_complete()
	assert !rep_cyc.graph_metrics().has_dag_metrics
	check_str_slice_eq(rep_cyc.shortest_cycle(), 'alpha,beta,gamma,alpha')
	assert rep_cyc.shortest_cycle_text() == 'alpha -> beta -> gamma -> alpha'
	assert rep_cyc.module_chain_count() == 0
	if _ := rep_cyc.verify_gate() {
		assert false
	} else {
		assert errors.code_of(err) == err_cycle_detected
		errors.destroy_error(err)
	}
	cyc_js := rep_cyc.to_json(lim.max_json_bytes)!
	defer {
		unsafe { cyc_js.free() }
	}
	assert cyc_js.contains('"shortest_cycle_text":"alpha -> beta -> gamma -> alpha"')
	assert cyc_js.contains('"transitive_pairs_count":null')
	assert cyc_js.contains('"module_chains":null')

	// Self-loop is length-1 shortest cycle.
	self_json := '{"schema_version":1,"libraries":[{"module":"loop","tag":"v0.1.0","dependencies":["loop"],"slsa_attested":true,"provenance":"ci"}]}'
	mut m_self := parse_manifest_json(str_view_bytes(self_json), lim)!
	defer {
		m_self.destroy()
	}
	mut rep_self := analyze(&m_self, &pol, &smoke, opts, lim)!
	defer {
		rep_self.destroy()
	}
	assert !rep_self.is_acyclic()
	check_str_slice_eq(rep_self.shortest_cycle(), 'loop,loop')
	assert rep_self.shortest_cycle_text() == 'loop -> loop'

	// 2. Missing dependency fixture with readable diagnostic path.
	missing_json := '{"schema_version":1,"organization":"acme","libraries":[' +
		'{"module":"core","tag":"v0.1.0","dependencies":[],"slsa_attested":true,"provenance":"ci"},' +
		'{"module":"service","tag":"v0.1.0","dependencies":["core","ghost_lib"],"slsa_attested":true,"provenance":"ci"}' +
		']}'
	mut m_miss := parse_manifest_json(str_view_bytes(missing_json), lim)!
	defer {
		m_miss.destroy()
	}
	mut rep_miss := analyze(&m_miss, &pol, &smoke, opts, lim)!
	defer {
		rep_miss.destroy()
	}
	assert !rep_miss.passed()
	assert rep_miss.is_acyclic()
	assert !rep_miss.is_complete()
	assert !rep_miss.graph_metrics().has_dag_metrics
	assert rep_miss.missing_dependency_count() == 1
	md0 := rep_miss.missing_dependency_at(0)!
	assert md0.module_name == 'service'
	assert md0.missing_dependency == 'ghost_lib'
	assert md0.path_text == 'service -> ghost_lib'
	if _ := rep_miss.verify_gate() {
		assert false
	} else {
		assert errors.code_of(err) == err_missing_dependency
		errors.destroy_error(err)
	}
	miss_js := rep_miss.to_json(lim.max_json_bytes)!
	defer {
		unsafe { miss_js.free() }
	}
	assert miss_js.contains('"path_text":"service -> ghost_lib"')
}

fn test_policy_exceptions_pinned_unexpected_stale_and_strict() ! {
	lim := default_test_limits()
	bom_json := '{"schema_version":1,"organization":"custom_org","provenance_notes":{"attested_category":"signed","categories":{"signed":"SLSA signed","legacy":"Historical"}},"libraries":[' +
		'{"module":"alpha","tag":"v0.2.0","dependencies":[],"slsa_attested":true,"provenance":"signed"},' +
		'{"module":"beta","tag":"v0.1.0","dependencies":["alpha"],"slsa_attested":false,"provenance":"legacy"},' +
		'{"module":"gamma","tag":"v0.1.5","dependencies":["beta"],"slsa_attested":false,"provenance":"legacy"}' +
		']}'
	mut m := parse_manifest_json(str_view_bytes(bom_json), lim)!
	mut smoke := empty_smoke_matrix()
	defer {
		m.destroy()
		smoke.destroy()
	}

	// Case A: beta pinned exactly, gamma has wrong tag -> 1 accepted, 1 unexpected -> FAIL.
	pol_mismatch := '{"schema_version":1,"require_full_installed_coverage":false,"require_full_exercised_coverage":false,"historical_attestation_exceptions":[' +
		'{"module":"beta","tag":"v0.1.0","provenance":"legacy","reason":"grandfathered"},' +
		'{"module":"gamma","tag":"v0.1.4","provenance":"legacy","reason":"old pin"}' +
		']}'
	mut p_mm := parse_policy_json(str_view_bytes(pol_mismatch), lim)!
	defer {
		p_mm.destroy()
	}
	mut r_mm := analyze(&m, &p_mm, &smoke, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, lim)!
	defer {
		r_mm.destroy()
	}
	assert !r_mm.passed()
	assert r_mm.accepted_exception_count() == 1
	assert r_mm.unexpected_unattested_count() == 1
	acc0 := r_mm.accepted_exception_at(0)!
	assert acc0.module_name == 'beta' && acc0.reason == 'grandfathered'
	un0 := r_mm.unexpected_unattested_at(0)!
	assert un0.module_name == 'gamma' && un0.detail.contains('policy pins v0.1.4')

	// Case B: stale exception (alpha is now_attested) -> passes in informative, fails in strict.
	pol_stale_att := '{"schema_version":1,"require_full_installed_coverage":false,"require_full_exercised_coverage":false,"historical_attestation_exceptions":[' +
		'{"module":"alpha","tag":"v0.1.0","provenance":"legacy"},' +
		'{"module":"beta","tag":"v0.1.0","provenance":"legacy"},' +
		'{"module":"gamma","tag":"v0.1.5","provenance":"legacy"}' +
		']}'
	mut p_sa := parse_policy_json(str_view_bytes(pol_stale_att), lim)!
	defer {
		p_sa.destroy()
	}
	mut r_sa_info := analyze(&m, &p_sa, &smoke, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, lim)!
	defer {
		r_sa_info.destroy()
	}
	assert r_sa_info.passed()
	assert r_sa_info.stale_exception_count() == 1
	st0 := r_sa_info.stale_exception_at(0)!
	assert st0.module_name == 'alpha' && st0.status == .now_attested && st0.current_tag == 'v0.2.0'

	mut r_sa_strict := analyze(&m, &p_sa, &smoke, AnalysisOptions{
		attestation_mode:        .strict
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, lim)!
	defer {
		r_sa_strict.destroy()
	}
	assert !r_sa_strict.passed()
	assert r_sa_strict.diagnostic_count() == 2 // stale now_attested + strict unattested

	// Case C: stale exception removed_from_bom -> fails closed even in informative mode.
	pol_removed := '{"schema_version":1,"require_full_installed_coverage":false,"require_full_exercised_coverage":false,"historical_attestation_exceptions":[' +
		'{"module":"beta","tag":"v0.1.0","provenance":"legacy"},' +
		'{"module":"gamma","tag":"v0.1.5","provenance":"legacy"},' +
		'{"module":"retired_mod","tag":"v0.1.0","provenance":"legacy"}' +
		']}'
	mut p_rem := parse_policy_json(str_view_bytes(pol_removed), lim)!
	defer {
		p_rem.destroy()
	}
	mut r_rem := analyze(&m, &p_rem, &smoke, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, lim)!
	defer {
		r_rem.destroy()
	}
	assert !r_rem.passed()
	assert r_rem.stale_exception_count() == 1
	st_rem := r_rem.stale_exception_at(0)!
	assert st_rem.module_name == 'retired_mod' && st_rem.status == .removed_from_bom
}

fn test_smoke_coverage_incomplete_outside_closure_and_unknown() ! {
	lim := default_test_limits()
	bom_json := '{"schema_version":1,"libraries":[' +
		'{"module":"core","tag":"v0.1.0","dependencies":[],"slsa_attested":true,"provenance":"ci"},' +
		'{"module":"mid","tag":"v0.1.0","dependencies":["core"],"slsa_attested":true,"provenance":"ci"},' +
		'{"module":"leaf","tag":"v0.1.0","dependencies":["core"],"slsa_attested":true,"provenance":"ci"}' +
		']}'
	mut m := parse_manifest_json(str_view_bytes(bom_json), lim)!
	mut pol := no_policy()
	defer {
		m.destroy()
		pol.destroy()
	}

	// 1. Exercised module outside installed closure ('leaf' is not in mid's transitive closure {mid, core}).
	sm_outside_json := '{"schema_version":1,"job_name":"smoke","scenarios":[{"name":"bad-closure","root_modules":["mid"],"exercised_modules":["core","leaf"]}]}'
	mut sm_out := parse_smoke_matrix_json(str_view_bytes(sm_outside_json), lim)!
	defer {
		sm_out.destroy()
	}
	mut r_out := analyze(&m, &pol, &sm_out, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .enforce_required
		exercised_coverage_gate: .from_policy
	}, lim)!
	defer {
		r_out.destroy()
	}
	assert !r_out.passed()
	assert r_out.diagnostic_count() == 2 // exercised_outside_installed + incomplete_installed_coverage
	assert r_out.diagnostic_at(0)!.kind == .exercised_outside_installed
	assert r_out.diagnostic_at(1)!.kind == .incomplete_installed_coverage
	check_str_slice_eq(r_out.missing_installed(), 'leaf')

	// 2. Unknown root and unknown exercised module.
	sm_unk_json := '{"schema_version":1,"scenarios":[{"name":"unk","root_modules":["ghost_root"],"exercised_modules":["ghost_ex"]}]}'
	mut sm_unk := parse_smoke_matrix_json(str_view_bytes(sm_unk_json), lim)!
	defer {
		sm_unk.destroy()
	}
	mut r_unk := analyze(&m, &pol, &sm_unk, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, lim)!
	defer {
		r_unk.destroy()
	}
	assert !r_unk.passed()
	assert r_unk.diagnostic_at(0)!.kind == .unknown_smoke_root
	assert r_unk.diagnostic_at(1)!.kind == .unknown_smoke_exercised
	sc0 := r_unk.scenario_coverage_at(0)!
	assert !sc0.has_installed
}

fn test_parser_fail_closed_zero_values_limits_and_json_atomicity() ! {
	lim := default_test_limits()

	// Duplicate JSON key rejected.
	dup_key := '{"schema_version":1,"schema_version":1,"libraries":[{"module":"a","tag":"v0.1.0","dependencies":[],"slsa_attested":true,"provenance":"ci"}]}'
	if mut m := parse_manifest_json(str_view_bytes(dup_key), lim) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_json_invalid
		errors.destroy_error(err)
	}

	// Non-standard JSON constant (NaN) rejected.
	nan_json := '{"schema_version":NaN,"libraries":[]}'
	if mut m := parse_manifest_json(str_view_bytes(nan_json), lim) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_json_invalid
		errors.destroy_error(err)
	}

	// Float schema_version (1.0) rejected.
	flt_ver := '{"schema_version":1.0,"libraries":[{"module":"a","tag":"v0.1.0","dependencies":[],"slsa_attested":true,"provenance":"ci"}]}'
	if mut m := parse_manifest_json(str_view_bytes(flt_ver), lim) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_schema
		errors.destroy_error(err)
	}

	// Policy unknown top-level key rejected.
	unk_pol := '{"schema_version":1,"require_full_installed_coverage":true,"require_full_exercised_coverage":false,"historical_attestation_exceptions":[],"extra":1}'
	if mut p := parse_policy_json(str_view_bytes(unk_pol), lim) {
		p.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_schema
		errors.destroy_error(err)
	}

	// Policy unknown exception key rejected.
	unk_exc := '{"schema_version":1,"require_full_installed_coverage":true,"require_full_exercised_coverage":false,"historical_attestation_exceptions":[{"module":"a","tag":"v0.1.0","provenance":"p","bogus":true}]}'
	if mut p := parse_policy_json(str_view_bytes(unk_exc), lim) {
		p.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_schema
		errors.destroy_error(err)
	}

	// Provenance mismatch (slsa_attested=true with non-attested category) rejected.
	prov_bad := '{"schema_version":1,"provenance_notes":{"attested_category":"signed","categories":{"signed":"s","legacy":"l"}},"libraries":[{"module":"a","tag":"v0.1.0","dependencies":[],"slsa_attested":true,"provenance":"legacy"}]}'
	if mut m := parse_manifest_json(str_view_bytes(prov_bad), lim) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_schema
		errors.destroy_error(err)
	}

	// Duplicate module and duplicate dependency rejected.
	dup_mod := '{"schema_version":1,"libraries":[{"module":"a","tag":"v0.1.0","dependencies":[],"slsa_attested":true,"provenance":"ci"},{"module":"a","tag":"v0.1.0","dependencies":[],"slsa_attested":true,"provenance":"ci"}]}'
	if mut m := parse_manifest_json(str_view_bytes(dup_mod), lim) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_duplicate_entry
		errors.destroy_error(err)
	}
	dup_dep := '{"schema_version":1,"libraries":[{"module":"a","tag":"v0.1.0","dependencies":["b","b"],"slsa_attested":true,"provenance":"ci"}]}'
	if mut m := parse_manifest_json(str_view_bytes(dup_dep), lim) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_duplicate_entry
		errors.destroy_error(err)
	}

	// Zero-value inputs and .unset options fail closed; destroy() is idempotent.
	mut zero_m := BomManifest{}
	mut zero_p := CoveragePolicy{}
	mut zero_s := SmokeMatrix{}
	mut zero_r := BomReport{}
	assert !zero_m.is_valid() && !zero_p.is_valid() && !zero_s.is_valid() && !zero_r.is_valid()
	assert !zero_r.passed() && zero_r.signature_check() == .unset
	zero_m.destroy()
	zero_p.destroy()
	zero_s.destroy()
	zero_r.destroy()

	if _ := (BomLimits{}).validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := (AnalysisOptions{}).validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if mut r := analyze(&zero_m, &zero_p, &zero_s, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, lim)
	{
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if _ := zero_r.verify_gate() {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	// to_json_into error atomicity: undersized destination leaves sentinel bytes untouched.
	mut m_ok := parse_manifest_json(str_view_bytes('{"schema_version":1,"libraries":[{"module":"a","tag":"v0.1.0","dependencies":[],"slsa_attested":true,"provenance":"ci"}]}'),
		lim)!
	mut p_ok := no_policy()
	mut s_ok := empty_smoke_matrix()
	defer {
		m_ok.destroy()
		p_ok.destroy()
		s_ok.destroy()
	}
	mut rep := analyze(&m_ok, &p_ok, &s_ok, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, lim)!
	defer {
		rep.destroy()
	}

	mut small_buf := []u8{len: 16, init: u8(0xAA)}
	defer {
		unsafe { small_buf.free() }
	}
	if _ := rep.to_json_into(mut small_buf, lim.max_json_bytes) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	for b in small_buf {
		assert b == u8(0xAA)
	}

	// Tight max_json_bytes limit fails closed with err_limit_exceeded.
	if s := rep.to_json(16) {
		unsafe { s.free() }
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Idempotent double destroy.
	rep.destroy()
	rep.destroy()
	assert !rep.is_valid()
}

fn check_diag_capacity_case(deps65 []string, diag_n int, pol &CoveragePolicy, sm &SmokeMatrix, lim BomLimits) ! {
	mut sub_deps := []string{cap: diag_n}
	defer {
		unsafe { (&array(&sub_deps)).free() }
	}
	for k in 0 .. diag_n {
		sub_deps << deps65[k]
	}
	d_libs := [
		LibrarySpec{
			module_name:   'a'
			tag:           'v0.1.0'
			dependencies:  sub_deps
			slsa_attested: true
			provenance:    'ci'
		},
	]
	defer {
		unsafe { d_libs.free() }
	}
	mut dm := new_manifest(ManifestSpec{
		schema_version: bom_schema_version
		libraries:      d_libs
	}, lim)!
	defer {
		dm.destroy()
	}
	mut dr := analyze(&dm, pol, sm, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, BomLimits{
		max_nodes:       16
		max_edges:       128
		max_scenarios:   8
		max_exceptions:  8
		max_json_bytes:  262144
		max_diagnostics: diag_n
	})!
	defer {
		dr.destroy()
	}
	assert dr.diagnostic_count() == diag_n
	// Verify exact capacity cap: diag_n == 1 -> cap 1, 64 -> cap 64, 65 -> cap 65 (clamped to max_diagnostics).
	assert dr.diagnostics.cap == diag_n
}

fn test_round1_regressions_provenance_unicode_cycles_limits_and_multiword() ! {
	lim := default_test_limits()

	// 1. Explicitly empty provenance_notes MUST fail closed (JSON & structured).
	empty_pn := '{"schema_version":1,"provenance_notes":{"attested_category":"","categories":{}},"libraries":[{"module":"a","tag":"v1.0.0","dependencies":[],"slsa_attested":true,"provenance":"arbitrary"}]}'
	if mut m := parse_manifest_json(str_view_bytes(empty_pn), lim) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_schema
		errors.destroy_error(err)
	}
	single_lib := [
		LibrarySpec{
			module_name:   'a'
			tag:           'v1.0.0'
			dependencies:  []string{}
			slsa_attested: true
			provenance:    'arbitrary'
		},
	]
	defer {
		unsafe { single_lib.free() }
	}
	if mut m := new_manifest(ManifestSpec{
		schema_version:       bom_schema_version
		has_provenance_notes: true
		libraries:            single_lib
	}, lim)
	{
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_schema
		errors.destroy_error(err)
	}

	// 2. Unicode whitespace-only provenance/category/scenario names MUST fail closed.
	unicode_ws_cases := [
		'{"schema_version":1,"libraries":[{"module":"a","tag":"v1.0.0","dependencies":[],"slsa_attested":true,"provenance":"\\u00a0"}]}',
		'{"schema_version":1,"libraries":[{"module":"a","tag":"v1.0.0","dependencies":[],"slsa_attested":true,"provenance":"\\u2003\\u3000"}]}',
		'{"schema_version":1,"libraries":[{"module":"a","tag":"v1.0.0","dependencies":[],"slsa_attested":true,"provenance":"\\u001c\\u0085"}]}',
		'{"schema_version":1,"provenance_notes":{"attested_category":"\\u00a0","categories":{"\\u00a0":"desc"}},"libraries":[{"module":"a","tag":"v1.0.0","dependencies":[],"slsa_attested":true,"provenance":"\\u00a0"}]}',
	]
	defer {
		unsafe { (&array(&unicode_ws_cases)).free() }
	}
	for raw in unicode_ws_cases {
		if mut m := parse_manifest_json(str_view_bytes(raw), lim) {
			m.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_schema
			errors.destroy_error(err)
		}
	}
	// Structured constructor also rejects NBSP-only provenance while preserving non-blank with leading NBSP.
	nbsp_lib := [
		LibrarySpec{
			module_name:   'a'
			tag:           'v1.0.0'
			dependencies:  []string{}
			slsa_attested: true
			provenance:    '\u00a0'
		},
	]
	defer {
		unsafe { nbsp_lib.free() }
	}
	if mut m := new_manifest(ManifestSpec{
		schema_version: bom_schema_version
		libraries:      nbsp_lib
	}, lim)
	{
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_schema
		errors.destroy_error(err)
	}

	// 3. Escaped & UTF-16 surrogate category keys/values + escaped duplicate key rejection.
	esc_bom := '{"schema_version":1,"provenance_notes":{"attested_category":"ci\\n\\"ok\\"","categories":{"ci\\n\\"ok\\"":"valid \\\\ \\u0041 \\uD83D\\uDE00","legacy":"old"}},"libraries":[{"module":"a","tag":"v1.0.0","dependencies":[],"slsa_attested":true,"provenance":"ci\\n\\"ok\\""}]}'
	mut m_esc := parse_manifest_json(str_view_bytes(esc_bom), lim)!
	defer {
		m_esc.destroy()
	}
	assert m_esc.attested_category() == 'ci\n"ok"'
	dup_esc_key := '{"schema_version":1,"\\u006cibraries":[],"libraries":[{"module":"a","tag":"v1.0.0","dependencies":[],"slsa_attested":true,"provenance":"ci"}]}'
	if mut m := parse_manifest_json(str_view_bytes(dup_esc_key), lim) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_json_invalid
		errors.destroy_error(err)
	}

	// 4. Equal-length cycle lexicographical tie-breaking + combined missing dep & cycle.
	tie_json := '{"schema_version":1,"libraries":[' +
		'{"module":"alpha","tag":"v1.0.0","dependencies":["delta","beta","ghost_missing"],"slsa_attested":true,"provenance":"ci"},' +
		'{"module":"beta","tag":"v1.0.0","dependencies":["epsilon"],"slsa_attested":true,"provenance":"ci"},' +
		'{"module":"gamma","tag":"v1.0.0","dependencies":["alpha"],"slsa_attested":true,"provenance":"ci"},' +
		'{"module":"delta","tag":"v1.0.0","dependencies":["gamma"],"slsa_attested":true,"provenance":"ci"},' +
		'{"module":"epsilon","tag":"v1.0.0","dependencies":["alpha"],"slsa_attested":true,"provenance":"ci"}' +
		']}'
	mut m_tie := parse_manifest_json(str_view_bytes(tie_json), lim)!
	defer {
		m_tie.destroy()
	}
	mut pol_empty := no_policy()
	defer {
		pol_empty.destroy()
	}
	mut sm_empty := empty_smoke_matrix()
	defer {
		sm_empty.destroy()
	}
	mut r_tie := analyze(&m_tie, &pol_empty, &sm_empty, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, lim)!
	defer {
		r_tie.destroy()
	}
	assert !r_tie.is_complete() && !r_tie.is_acyclic()
	assert r_tie.missing_dependency_count() == 1
	assert r_tie.missing_dependency_at(0)!.path_text == 'alpha -> ghost_missing'
	// Competing 3-cycles: alpha->beta->epsilon->alpha vs alpha->delta->gamma->alpha -> lex smallest wins!
	assert r_tie.shortest_cycle_text() == 'alpha -> beta -> epsilon -> alpha'
	assert r_tie.diagnostic_count() == 2

	// 5. Exact Python diagnostic formatting parity for removed/stale policy and unknown smoke.
	b1 := '{"schema_version":1,"libraries":[{"module":"alpha","tag":"v0.2.0","dependencies":[],"slsa_attested":true,"provenance":"ci"}]}'
	mut m1 := parse_manifest_json(str_view_bytes(b1), lim)!
	defer {
		m1.destroy()
	}
	p_rem_stale := '{"schema_version":1,"require_full_installed_coverage":false,"require_full_exercised_coverage":false,"historical_attestation_exceptions":[{"module":"alpha","tag":"v0.1.0","provenance":"legacy"},{"module":"retired","tag":"v0.1.0","provenance":"legacy"}]}'
	mut pr_st := parse_policy_json(str_view_bytes(p_rem_stale), lim)!
	defer {
		pr_st.destroy()
	}
	sm_unk_str := '{"schema_version":1,"scenarios":[{"name":"unk","root_modules":["ghost_root"],"exercised_modules":["ghost_ex"]}]}'
	mut sm_u := parse_smoke_matrix_json(str_view_bytes(sm_unk_str), lim)!
	defer {
		sm_u.destroy()
	}
	mut r_diag := analyze(&m1, &pr_st, &sm_u, AnalysisOptions{
		attestation_mode:        .strict
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, lim)!
	defer {
		r_diag.destroy()
	}
	assert r_diag.diagnostic_count() == 4
	assert r_diag.diagnostic_at(0)!.detail == "Strict attestation gate: stale policy exception for 'alpha' (now attested at v0.2.0)"
	assert r_diag.diagnostic_at(1)!.detail == "Policy historical_attestation_exceptions references module 'retired' not present in BOM"
	assert r_diag.diagnostic_at(2)!.detail == "Smoke scenario 'unk' references unknown BOM root module(s): ['ghost_root']"
	assert r_diag.diagnostic_at(3)!.detail == "Smoke scenario 'unk' references unknown BOM exercised module(s): ['ghost_ex']"

	// 6. All BomLimits boundaries including max_diagnostics rollback, path budget, and scenario max_nodes recheck.
	tight_diag_lim := BomLimits{
		max_nodes:       128
		max_edges:       1024
		max_scenarios:   32
		max_exceptions:  64
		max_json_bytes:  262144
		max_diagnostics: 1
	}
	if mut r := analyze(&m1, &pr_st, &sm_u, AnalysisOptions{
		attestation_mode:        .strict
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, tight_diag_lim)
	{
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Tighter max_nodes in analyze() rechecks pre-built SmokeMatrix scenario arrays.
	sm_two_roots := '{"schema_version":1,"scenarios":[{"name":"s","root_modules":["alpha","beta"],"exercised_modules":["alpha"]}]}'
	mut sm_tr := parse_smoke_matrix_json(str_view_bytes(sm_two_roots), lim)!
	defer {
		sm_tr.destroy()
	}
	tight_node_lim := BomLimits{
		max_nodes:       1
		max_edges:       16
		max_scenarios:   8
		max_exceptions:  8
		max_json_bytes:  65536
		max_diagnostics: 32
	}
	if mut r := analyze(&m1, &pol_empty, &sm_tr, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, tight_node_lim)
	{
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// max_nodes, max_edges, max_scenarios, max_exceptions limits on constructors.
	if mut m := parse_manifest_json(str_view_bytes(tie_json), BomLimits{
		max_nodes:       2
		max_edges:       64
		max_scenarios:   8
		max_exceptions:  8
		max_json_bytes:  65536
		max_diagnostics: 32
	})
	{
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	if mut m := parse_manifest_json(str_view_bytes(tie_json), BomLimits{
		max_nodes:       16
		max_edges:       2
		max_scenarios:   8
		max_exceptions:  8
		max_json_bytes:  65536
		max_diagnostics: 32
	})
	{
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	if mut p := parse_policy_json(str_view_bytes(p_rem_stale), BomLimits{
		max_nodes:       16
		max_edges:       16
		max_scenarios:   8
		max_exceptions:  1
		max_json_bytes:  65536
		max_diagnostics: 32
	})
	{
		p.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	if mut s := parse_smoke_matrix_json(str_view_bytes(fixture_smoke_38), BomLimits{
		max_nodes:       64
		max_edges:       64
		max_scenarios:   2
		max_exceptions:  8
		max_json_bytes:  65536
		max_diagnostics: 32
	})
	{
		s.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Path-materialization budget bounds unattested chains inside analyze() cleanly (0 leaks).
	chain4 := '{"schema_version":1,"libraries":[' +
		'{"module":"n0","tag":"v0.1.0","dependencies":["n1"],"slsa_attested":false,"provenance":"legacy"},' +
		'{"module":"n1","tag":"v0.1.0","dependencies":["n2"],"slsa_attested":false,"provenance":"legacy"},' +
		'{"module":"n2","tag":"v0.1.0","dependencies":["n3"],"slsa_attested":false,"provenance":"legacy"},' +
		'{"module":"n3","tag":"v0.1.0","dependencies":[],"slsa_attested":false,"provenance":"legacy"}' +
		']}'
	mut m_ch4 := parse_manifest_json(str_view_bytes(chain4), lim)!
	defer {
		m_ch4.destroy()
	}
	if mut r := analyze(&m_ch4, &pol_empty, &sm_empty, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, BomLimits{
		max_nodes:       16
		max_edges:       16
		max_scenarios:   8
		max_exceptions:  8
		max_json_bytes:  64
		max_diagnostics: 32
	})
	{
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// to_json_into error atomicity on BOTH err_buffer_too_small AND err_limit_exceeded.
	mut r_ok1 := analyze(&m1, &pol_empty, &sm_empty, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, lim)!
	defer {
		r_ok1.destroy()
	}
	mut big_sentinel := []u8{len: 4096, init: u8(0x55)}
	defer {
		unsafe { big_sentinel.free() }
	}
	if _ := r_ok1.to_json_into(mut big_sentinel, 32) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	for b in big_sentinel {
		assert b == u8(0x55)
	}

	// 7. Smoke parser negative coverage (unknown keys, duplicates, empty arrays, float version).
	bad_smokes := [
		'{"schema_version":1.0,"scenarios":[{"name":"a","root_modules":["a"],"exercised_modules":["a"]}]}',
		'{"schema_version":1,"extra":true,"scenarios":[{"name":"a","root_modules":["a"],"exercised_modules":["a"]}]}',
		'{"schema_version":1,"scenarios":[{"name":"a","root_modules":["a"],"exercised_modules":["a"],"extra":1}]}',
		'{"schema_version":1,"scenarios":[]}',
		'{"schema_version":1,"scenarios":[{"name":"\\u00a0","root_modules":["a"],"exercised_modules":["a"]}]}',
		'{"schema_version":1,"scenarios":[{"name":"a","root_modules":[],"exercised_modules":["a"]}]}',
		'{"schema_version":1,"scenarios":[{"name":"a","root_modules":["a"],"exercised_modules":[]}]}',
	]
	defer {
		unsafe { (&array(&bad_smokes)).free() }
	}
	for raw in bad_smokes {
		if mut s := parse_smoke_matrix_json(str_view_bytes(raw), lim) {
			s.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_schema
			errors.destroy_error(err)
		}
	}
	dup_smokes := [
		'{"schema_version":1,"scenarios":[{"name":"a","root_modules":["x"],"exercised_modules":["x"]},{"name":"a","root_modules":["x"],"exercised_modules":["x"]}]}',
		'{"schema_version":1,"scenarios":[{"name":"a","root_modules":["x","x"],"exercised_modules":["x"]}]}',
		'{"schema_version":1,"scenarios":[{"name":"a","root_modules":["x"],"exercised_modules":["x","x"]}]}',
	]
	defer {
		unsafe { (&array(&dup_smokes)).free() }
	}
	for raw in dup_smokes {
		if mut s := parse_smoke_matrix_json(str_view_bytes(raw), lim) {
			s.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_duplicate_entry
			errors.destroy_error(err)
		}
	}

	// 8. Multi-word bitset test (n = 70 nodes crossing 63/64/65 boundary).
	n70 := 70
	mut names70 := []string{cap: n70}
	mut specs70 := []LibrarySpec{cap: n70}
	defer {
		for mut sp in specs70 {
			unsafe { (&array(&sp.dependencies)).free() }
		}
		unsafe { specs70.free() }
		for nm in names70 {
			unsafe { nm.free() }
		}
		unsafe { (&array(&names70)).free() }
	}
	for i in 0 .. n70 {
		mut nb := []u8{len: 4}
		nb[0] = `m`
		nb[1] = u8(`0` + (i / 100))
		nb[2] = u8(`0` + ((i / 10) % 10))
		nb[3] = u8(`0` + (i % 10))
		nm := nb.bytestr()
		unsafe { nb.free() }
		names70 << nm
	}
	for i in 0 .. n70 {
		mut deps := []string{cap: 1}
		if i + 1 < n70 {
			deps << names70[i + 1]
		}
		specs70 << LibrarySpec{
			module_name:   names70[i]
			tag:           'v0.1.0'
			dependencies:  deps
			slsa_attested: i != n70 - 1
			provenance:    if i != n70 - 1 { 'signed' } else { 'legacy' }
		}
	}
	mut m70 := new_manifest(ManifestSpec{
		schema_version: bom_schema_version
		libraries:      specs70
	}, lim)!
	defer {
		m70.destroy()
	}
	mut r70 := analyze(&m70, &pol_empty, &sm_empty, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, lim)!
	defer {
		r70.destroy()
	}
	gm70 := r70.graph_metrics()
	assert gm70.nodes_count == 70
	assert gm70.direct_edges_count == 69
	assert gm70.transitive_pairs_count == 70 * 69 / 2
	assert gm70.max_dag_depth == 69
	ch0 := r70.find_module_chain('m000') or { return error('missing m000') }
	assert ch0.transitive_dep_count == 69
	assert !ch0.all_flags && ch0.unattested_paths.len == 1
	assert ch0.unattested_paths[0].target_module == 'm069'
	assert ch0.unattested_paths[0].hops == 69

	// 9. Non-printable ASCII control byte in scenario name matches Python repr (\x01).
	sm_ctl_json := '{"schema_version":1,"scenarios":[{"name":"a\\u0001","root_modules":["ghost_r"],"exercised_modules":["alpha"]}]}'
	mut sm_ctl := parse_smoke_matrix_json(str_view_bytes(sm_ctl_json), lim)!
	defer {
		sm_ctl.destroy()
	}
	mut r_ctl := analyze(&m1, &pol_empty, &sm_ctl, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, lim)!
	defer {
		r_ctl.destroy()
	}
	assert r_ctl.diagnostic_at(0)!.detail == "Smoke scenario 'a\\x01' references unknown BOM root module(s): ['ghost_r']"

	// 10. ReportBudget bounds missing-dep identifier amplification before excessive allocation,
	//     and exact-boundary singleton unattested budget accepts at exact cost and rejects at cost-1.
	long_mod := 'a' + 'b'.repeat(255)
	defer {
		unsafe { long_mod.free() }
	}
	mut miss_deps16 := []string{cap: 16}
	defer {
		for d in miss_deps16 {
			unsafe { d.free() }
		}
		unsafe { (&array(&miss_deps16)).free() }
	}
	for i in 0 .. 16 {
		mut mb := []u8{len: 4}
		mb[0] = `g`
		mb[1] = `d`
		mb[2] = u8(`0` + (i / 10))
		mb[3] = u8(`0` + (i % 10))
		miss_deps16 << mb.bytestr()
		unsafe { mb.free() }
	}
	amp_libs := [
		LibrarySpec{
			module_name:   long_mod
			tag:           'v0.1.0'
			dependencies:  miss_deps16
			slsa_attested: true
			provenance:    'ci'
		},
	]
	defer {
		unsafe { amp_libs.free() }
	}
	mut m_amp := new_manifest(ManifestSpec{
		schema_version: bom_schema_version
		libraries:      amp_libs
	}, lim)!
	defer {
		m_amp.destroy()
	}
	// Each of 16 missing deps clones long_mod 4x (~1 KiB/dep -> ~16 KiB); budget 2048 fails closed with 0 leaks.
	if mut r := analyze(&m_amp, &pol_empty, &sm_empty, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, BomLimits{
		max_nodes:       16
		max_edges:       32
		max_scenarios:   8
		max_exceptions:  8
		max_json_bytes:  2048
		max_diagnostics: 64
	})
	{
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Exact-boundary check for 1-node unattested BOM:
	// retained cost = declared_unattested (sizeof(string)+2) + module_chains (sizeof(ModuleChainOwned)+2)
	//               + unattested_paths (sizeof(UnattestedPathView)+sizeof(string)+6)
	//               + missing_installed (sizeof(string)+2) + missing_exercised (sizeof(string)+2)
	exact_cost := u64(sizeof(ModuleChainOwned)) + u64(sizeof(UnattestedPathView)) +
		u64(4) * u64(sizeof(string)) + u64(14)
	mut m_s1 := parse_manifest_json(str_view_bytes('{"schema_version":1,"libraries":[{"module":"a","tag":"v0.1.0","dependencies":[],"slsa_attested":false,"provenance":"legacy"}]}'),
		lim)!
	defer {
		m_s1.destroy()
	}
	if mut r := analyze(&m_s1, &pol_empty, &sm_empty, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, BomLimits{
		max_nodes:       16
		max_edges:       16
		max_scenarios:   8
		max_exceptions:  8
		max_json_bytes:  exact_cost - 1
		max_diagnostics: 16
	})
	{
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	mut r_exact := analyze(&m_s1, &pol_empty, &sm_empty, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, BomLimits{
		max_nodes:       16
		max_edges:       16
		max_scenarios:   8
		max_exceptions:  8
		max_json_bytes:  exact_cost
		max_diagnostics: 16
	})!
	defer {
		r_exact.destroy()
	}
	assert r_exact.passed()

	// 11. Partial multi-path rollback inside build_module_chain_for_node (admits declared_unattested +
	//     module_chains + n0's 4-slot paths[] + first 2 paths [n0] and [n0->n1], rejects on 3rd path [n0->n1->n2]).
	//     n0..n3 are 2-byte names ('n0'..'n3' => len+1 = 3 each):
	//     - declared_unattested: 4*sizeof(string) + 4*3
	//     - module_chains backing: 4*sizeof(ModuleChainOwned)
	//     - n0 module_name: 3
	//     - n0 paths[] backing: 4*sizeof(UnattestedPathView)
	//     - path 0 (n0, singleton): sizeof(string) + 3*3
	//     - path 1 (n0 -> n1, 2 nodes, 1 hop): 2*sizeof(string) + 4 + 2 + 4 + 4 + 1 + 3 = 2*sizeof(string) + 18
	partial_path_budget := u64(4) * u64(sizeof(ModuleChainOwned)) +
		u64(4) * u64(sizeof(UnattestedPathView)) + u64(7) * u64(sizeof(string)) + u64(42)
	if mut r := analyze(&m_ch4, &pol_empty, &sm_empty, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, BomLimits{
		max_nodes:       16
		max_edges:       16
		max_scenarios:   8
		max_exceptions:  8
		max_json_bytes:  partial_path_budget
		max_diagnostics: 32
	})
	{
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// 12. Diagnostic lazy exact-capacity boundaries (0, 1, 64, 65 diagnostics) under LSan.
	assert r_exact.diagnostics.cap == 0
	mut deps65 := []string{cap: 65}
	defer {
		for d in deps65 {
			unsafe { d.free() }
		}
		unsafe { (&array(&deps65)).free() }
	}
	for i in 0 .. 65 {
		mut mb := []u8{len: 4}
		mb[0] = `x`
		mb[1] = `d`
		mb[2] = u8(`0` + (i / 10))
		mb[3] = u8(`0` + (i % 10))
		deps65 << mb.bytestr()
		unsafe { mb.free() }
	}
	check_diag_capacity_case(deps65, 1, &pol_empty, &sm_empty, lim)!
	check_diag_capacity_case(deps65, 64, &pol_empty, &sm_empty, lim)!
	check_diag_capacity_case(deps65, 65, &pol_empty, &sm_empty, lim)!

	// 13. Large mismatched policy provenance fails closed BEFORE diagnostic formatting.
	big_prov := 'p' + 'q'.repeat(1023)
	defer {
		unsafe { big_prov.free() }
	}
	big_excs := [
		HistoricalExceptionSpec{
			module_name: 'a'
			tag:         'v0.1.0'
			provenance:  big_prov
			reason:      'old'
		},
	]
	defer {
		unsafe { big_excs.free() }
	}
	mut big_pol := new_policy(PolicySpec{
		schema_version:                    policy_schema_version
		require_full_installed_coverage:   false
		require_full_exercised_coverage:   false
		historical_attestation_exceptions: big_excs
	}, lim)!
	defer {
		big_pol.destroy()
	}
	if mut r := analyze(&m_s1, &big_pol, &sm_empty, AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}, BomLimits{
		max_nodes:       16
		max_edges:       16
		max_scenarios:   8
		max_exceptions:  8
		max_json_bytes:  1024
		max_diagnostics: 16
	})
	{
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// 14. organization accepts string or JSON null, and rejects non-string/non-null.
	org_null := '{"schema_version":1,"organization":null,"libraries":[{"module":"a","tag":"v0.1.0","dependencies":[],"slsa_attested":true,"provenance":"ci"}]}'
	mut m_onull := parse_manifest_json(str_view_bytes(org_null), lim)!
	defer {
		m_onull.destroy()
	}
	assert m_onull.organization() == ''
	org_int := '{"schema_version":1,"organization":123,"libraries":[{"module":"a","tag":"v0.1.0","dependencies":[],"slsa_attested":true,"provenance":"ci"}]}'
	if mut m := parse_manifest_json(str_view_bytes(org_int), lim) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_schema
		errors.destroy_error(err)
	}
}
