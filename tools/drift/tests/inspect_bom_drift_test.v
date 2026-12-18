module main

import base.errors
import codec.json as cjson
import drift_v
import inspect.bom
import x.json2

const drift_bom_38 = '{"schema_version":1,"organization":"radoxv","provenance_notes":{"attested_category":"slsa-github-actions","categories":{"slsa-github-actions":"Published by reusable v-library-release.yml with GitHub Actions SLSA v1 build provenance attestation.","pre-release-workflow":"Historical release published prior to shared v-library-release.yml adoption; tag and tarball digest preserved without retroactive re-tagging.","manual-reproducible-upload":"Historical release whose initial automated workflow failed on dated CHANGELOG.md headings prior to v-library-release.yml@v1.0.2; assets uploaded from tools/package.sh without retroactive re-tagging."}},"libraries":[{"repo":"radoxv/ai","module":"ai","tag":"v0.3.1","dependencies":["app","base","codec","collections","compute","embedded","inspect","kernels","linalg","memory","observe","search","security","state","storage","tensor"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/app","module":"app","tag":"v0.4.1","dependencies":["base","codec","collections","flow","inspect","kernels","memory","observe","search","security","state"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/base","module":"base","tag":"v0.3.1","dependencies":[],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/bench","module":"bench","tag":"v0.4.1","dependencies":["base","check","kernels","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/calendar","module":"calendar","tag":"v0.1.1","dependencies":["base","kernels","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/check","module":"check","tag":"v0.3.1","dependencies":["base","kernels","memory","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/codec","module":"codec","tag":"v0.3.1","dependencies":["base","kernels","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/collections","module":"collections","tag":"v0.3.1","dependencies":["base","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/compute","module":"compute","tag":"v0.2.1","dependencies":["base","kernels","memory","tensor"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/currency","module":"currency","tag":"v0.1.1","dependencies":["base","kernels"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/edge_demo","module":"edge_demo","tag":"v0.1.2","dependencies":["base","bench","check","codec","collections","embedded","energy","flow","inspect","kernels","linalg","memory","observations","observe","otlphttp","security","simulation","state","storage","syncdata","tasks","tensor","wire"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/embedded","module":"embedded","tag":"v0.3.1","dependencies":["base","codec","collections","kernels","memory","storage","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/energy","module":"energy","tag":"v0.3.1","dependencies":["base","bench","check","embedded","flow","kernels","linalg","observe","security","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/flow","module":"flow","tag":"v0.3.1","dependencies":["base","collections","kernels","memory","storage","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/geometry","module":"geometry","tag":"v0.3.1","dependencies":["base","codec","collections","kernels","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/inspect","module":"inspect","tag":"v0.3.1","dependencies":["base","bench","codec","kernels","memory","state"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/iot","module":"iot","tag":"v0.3.1","dependencies":["base","codec","flow","inspect","memory","observations","observe","security","state","storage","syncdata","wire"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/kernels","module":"kernels","tag":"v0.4.2","dependencies":["base","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/linalg","module":"linalg","tag":"v0.2.2","dependencies":["base","kernels","memory","tensor"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/mcpbridge","module":"mcpbridge","tag":"v0.1.1","dependencies":["ai","base","schemabridge"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/memory","module":"memory","tag":"v0.3.2","dependencies":["base"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/observations","module":"observations","tag":"v0.3.1","dependencies":["base","kernels"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/observe","module":"observe","tag":"v0.3.1","dependencies":["base"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/otlphttp","module":"otlphttp","tag":"v0.1.1","dependencies":["base","codec","observe","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/quantum","module":"quantum","tag":"v0.2.1","dependencies":["base","codec","collections","kernels","linalg","memory","observe","security","tensor","wire"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/query","module":"query","tag":"v0.3.1","dependencies":["base","codec","collections","flow","kernels","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/robotics","module":"robotics","tag":"v0.4.1","dependencies":["ai","base","codec","collections","geometry","inspect","iot","kernels","memory","observations","observe","security","simulation","state","storage","wire"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/schemabridge","module":"schemabridge","tag":"v0.1.1","dependencies":["base","codec"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/science","module":"science","tag":"v0.3.1","dependencies":["base","collections","inspect","kernels","linalg","memory","observe","tensor"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/search","module":"search","tag":"v0.3.1","dependencies":["base","codec","collections","kernels","memory","storage","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/security","module":"security","tag":"v0.2.2","dependencies":["base","codec","inspect","kernels","memory","observe","storage"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/simulation","module":"simulation","tag":"v0.2.1","dependencies":["base","codec","collections","kernels","memory","state","storage","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/state","module":"state","tag":"v0.2.1","dependencies":["base","codec","collections","kernels","memory","storage","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/storage","module":"storage","tag":"v0.2.1","dependencies":["base","codec","collections","kernels","memory","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/syncdata","module":"syncdata","tag":"v0.3.1","dependencies":["base","codec","collections","inspect","kernels","memory","security","simulation","state","storage"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/tasks","module":"tasks","tag":"v0.3.1","dependencies":["base","collections","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/tensor","module":"tensor","tag":"v0.2.1","dependencies":["base","kernels","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/wire","module":"wire","tag":"v0.3.1","dependencies":["base","codec","embedded","flow","inspect","memory","observe","security","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"}]}'

const drift_policy_38 = '{"schema_version":1,"require_full_installed_coverage":true,"require_full_exercised_coverage":false,"historical_attestation_exceptions":[]}'

const drift_smoke_38 = '{"schema_version":1,"job_name":"smoke","scenarios":[{"name":"base","root_modules":["base"],"exercised_modules":["base"]},{"name":"storage-query","root_modules":["storage","query"],"exercised_modules":["base","codec","collections","flow","query","storage"]},{"name":"tensor-linalg-science","root_modules":["tensor","linalg","science"],"exercised_modules":["base","kernels","linalg","science","tensor"]},{"name":"ai","root_modules":["ai","app","compute","memory","search","state"],"exercised_modules":["ai","app","base","codec","collections","compute","flow","inspect","kernels","memory","observe","search","security","state","storage","tensor"]},{"name":"robotics","root_modules":["robotics"],"exercised_modules":["base","codec","geometry","inspect","iot","kernels","observations","observe","robotics","security","simulation","storage"]},{"name":"energy","root_modules":["energy"],"exercised_modules":["base","bench","check","embedded","energy","flow","kernels","observe","security","tasks"]},{"name":"quantum","root_modules":["quantum"],"exercised_modules":["base","collections","kernels","observe","quantum","wire"]},{"name":"calendar-currency-bridges","root_modules":["calendar","currency","otlphttp","schemabridge"],"exercised_modules":["base","calendar","codec","currency","kernels","observe","otlphttp","schemabridge"]},{"name":"edge-mcp","root_modules":["mcpbridge","edge_demo"],"exercised_modules":["base","codec","edge_demo","mcpbridge","observe","schemabridge","syncdata"]}]}'

const drift_bom_32 = '{"schema_version":1,"organization":"radoxv","provenance_notes":{"attested_category":"slsa-github-actions","categories":{"slsa-github-actions":"Published by reusable v-library-release.yml with GitHub Actions SLSA v1 build provenance attestation.","pre-release-workflow":"Historical release published prior to shared v-library-release.yml adoption; tag and tarball digest preserved without retroactive re-tagging.","manual-reproducible-upload":"Historical release whose initial automated workflow failed on dated CHANGELOG.md headings prior to v-library-release.yml@v1.0.2; assets uploaded from tools/package.sh without retroactive re-tagging."}},"libraries":[{"repo":"radoxv/ai","module":"ai","tag":"v0.1.3","dependencies":["app","base","codec","collections","compute","embedded","inspect","kernels","linalg","memory","observe","search","security","state","storage","tensor"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/app","module":"app","tag":"v0.2.0","dependencies":["base","codec","collections","flow","inspect","kernels","memory","observe","search","security","state"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/base","module":"base","tag":"v0.2.3","dependencies":[],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/bench","module":"bench","tag":"v0.2.0","dependencies":["base","check","kernels","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/check","module":"check","tag":"v0.1.0","dependencies":["base","kernels","memory","tasks"],"slsa_attested":false,"provenance":"pre-release-workflow"},{"repo":"radoxv/codec","module":"codec","tag":"v0.1.1","dependencies":["base","kernels","memory"],"slsa_attested":false,"provenance":"pre-release-workflow"},{"repo":"radoxv/collections","module":"collections","tag":"v0.1.1","dependencies":["base","memory"],"slsa_attested":false,"provenance":"pre-release-workflow"},{"repo":"radoxv/compute","module":"compute","tag":"v0.1.0","dependencies":["base","kernels","memory","tensor"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/embedded","module":"embedded","tag":"v0.1.1","dependencies":["base","codec","collections","kernels","memory","storage","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/energy","module":"energy","tag":"v0.1.0","dependencies":["base","bench","check","embedded","flow","kernels","linalg","observe","security","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/flow","module":"flow","tag":"v0.1.2","dependencies":["base","collections","kernels","memory","storage","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/geometry","module":"geometry","tag":"v0.1.0","dependencies":["base","codec","collections","kernels","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/inspect","module":"inspect","tag":"v0.1.2","dependencies":["base","bench","codec","kernels","memory","state"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/iot","module":"iot","tag":"v0.1.3","dependencies":["base","codec","flow","inspect","memory","observations","observe","security","state","storage","syncdata","wire"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/kernels","module":"kernels","tag":"v0.2.1","dependencies":["base","memory"],"slsa_attested":false,"provenance":"manual-reproducible-upload"},{"repo":"radoxv/linalg","module":"linalg","tag":"v0.1.0","dependencies":["base","kernels","memory","tensor"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/memory","module":"memory","tag":"v0.2.0","dependencies":["base"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/observations","module":"observations","tag":"v0.1.0","dependencies":["base","kernels"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/observe","module":"observe","tag":"v0.1.0","dependencies":["base"],"slsa_attested":false,"provenance":"pre-release-workflow"},{"repo":"radoxv/quantum","module":"quantum","tag":"v0.1.0","dependencies":["base","codec","collections","kernels","linalg","memory","observe","security","tensor","wire"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/query","module":"query","tag":"v0.1.0","dependencies":["base","codec","collections","flow","kernels","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/robotics","module":"robotics","tag":"v0.2.0","dependencies":["ai","base","codec","collections","geometry","inspect","iot","kernels","memory","observations","observe","security","simulation","state","storage","wire"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/science","module":"science","tag":"v0.1.1","dependencies":["base","collections","inspect","kernels","linalg","memory","observe","tensor"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/search","module":"search","tag":"v0.1.0","dependencies":["base","codec","collections","kernels","memory","storage","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/security","module":"security","tag":"v0.1.0","dependencies":["base","codec","inspect","kernels","memory","observe","storage"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/simulation","module":"simulation","tag":"v0.1.0","dependencies":["base","codec","collections","kernels","memory","state","storage","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/state","module":"state","tag":"v0.1.0","dependencies":["base","codec","collections","kernels","memory","storage","tasks"],"slsa_attested":false,"provenance":"pre-release-workflow"},{"repo":"radoxv/storage","module":"storage","tag":"v0.1.4","dependencies":["base","codec","collections","kernels","memory","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/syncdata","module":"syncdata","tag":"v0.1.0","dependencies":["base","codec","collections","inspect","kernels","memory","security","simulation","state","storage"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/tasks","module":"tasks","tag":"v0.1.1","dependencies":["base","collections","memory"],"slsa_attested":false,"provenance":"pre-release-workflow"},{"repo":"radoxv/tensor","module":"tensor","tag":"v0.1.0","dependencies":["base","kernels","memory"],"slsa_attested":true,"provenance":"slsa-github-actions"},{"repo":"radoxv/wire","module":"wire","tag":"v0.1.1","dependencies":["base","codec","embedded","flow","inspect","memory","observe","security","tasks"],"slsa_attested":true,"provenance":"slsa-github-actions"}]}'

const drift_policy_32 = '{"schema_version":1,"require_full_installed_coverage":true,"require_full_exercised_coverage":false,"historical_attestation_exceptions":[{"module":"check","tag":"v0.1.0","provenance":"pre-release-workflow","reason":"Historical release published prior to shared v-library-release.yml adoption; retained without retroactive re-tagging."},{"module":"codec","tag":"v0.1.1","provenance":"pre-release-workflow","reason":"Historical release published prior to shared v-library-release.yml adoption; retained without retroactive re-tagging."},{"module":"collections","tag":"v0.1.1","provenance":"pre-release-workflow","reason":"Historical release published prior to shared v-library-release.yml adoption; retained without retroactive re-tagging."},{"module":"kernels","tag":"v0.2.1","provenance":"manual-reproducible-upload","reason":"Historical release uploaded from tools/package.sh prior to dated CHANGELOG.md fix in v-library-release.yml@v1.0.2."},{"module":"observe","tag":"v0.1.0","provenance":"pre-release-workflow","reason":"Historical release published prior to shared v-library-release.yml adoption; retained without retroactive re-tagging."},{"module":"state","tag":"v0.1.0","provenance":"pre-release-workflow","reason":"Historical release published prior to shared v-library-release.yml adoption; retained without retroactive re-tagging."},{"module":"tasks","tag":"v0.1.1","provenance":"pre-release-workflow","reason":"Historical release published prior to shared v-library-release.yml adoption; retained without retroactive re-tagging."}]}'

const drift_smoke_32 = '{"schema_version":1,"job_name":"smoke","scenarios":[{"name":"base","root_modules":["base"],"exercised_modules":["base"]},{"name":"storage-query","root_modules":["storage","query"],"exercised_modules":["base","codec","collections","flow","query","storage"]},{"name":"tensor-linalg-science","root_modules":["tensor","linalg","science"],"exercised_modules":["base","kernels","linalg","science","tensor"]},{"name":"ai","root_modules":["ai"],"exercised_modules":["ai","base","codec"]},{"name":"robotics","root_modules":["robotics"],"exercised_modules":["base","codec","geometry","inspect","iot","kernels","observations","observe","robotics","security","simulation","storage"]},{"name":"energy","root_modules":["energy"],"exercised_modules":["base","bench","check","embedded","energy","flow","kernels","observe","security","tasks"]},{"name":"quantum","root_modules":["quantum"],"exercised_modules":["base","collections","kernels","observe","quantum","wire"]}]}'

fn drift_bom_limits() bom.BomLimits {
	return bom.BomLimits{
		max_nodes:       128
		max_edges:       1024
		max_scenarios:   32
		max_exceptions:  64
		max_json_bytes:  262144
		max_diagnostics: 256
	}
}

fn drift_bytes(s string) []u8 {
	if s == '' {
		return []u8{}
	}
	return unsafe { s.str.vbytes(s.len) }
}

fn sig_status_name(s bom.SignatureCheckStatus) string {
	return match s {
		.unset { 'unset' }
		.not_run { 'not_run' }
	}
}

fn diag_kind_name(k bom.DiagnosticKind) string {
	return match k {
		.unset { 'unset' }
		.missing_dependency { 'missing_dependency' }
		.dependency_cycle { 'dependency_cycle' }
		.unexpected_unattested { 'unexpected_unattested' }
		.stale_policy_exception { 'stale_policy_exception' }
		.strict_attestation_failed { 'strict_attestation_failed' }
		.unknown_smoke_root { 'unknown_smoke_root' }
		.unknown_smoke_exercised { 'unknown_smoke_exercised' }
		.exercised_outside_installed { 'exercised_outside_installed' }
		.incomplete_installed_coverage { 'incomplete_installed_coverage' }
		.incomplete_exercised_coverage { 'incomplete_exercised_coverage' }
	}
}

fn run_bom_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut int_out := 0
	mut int_sec := 0
	mut bool_out := false
	mut bool_sec := false
	mut text_out := ''
	mut observed_writes := []string{}
	mut writes_transferred := false
	defer {
		unsafe {
			if err_code != '' {
				err_code.free()
			}
			if text_out != '' {
				text_out.free()
			}
			if !writes_transferred && observed_writes.cap > 0 {
				(&array(&observed_writes)).free()
			}
		}
	}
	lim := drift_bom_limits()

	match op {
		'bom_snapshot_38_strict' {
			mut m := bom.parse_manifest_json(drift_bytes(drift_bom_38), lim)!
			defer {
				m.destroy()
			}
			mut p := bom.parse_policy_json(drift_bytes(drift_policy_38), lim)!
			defer {
				p.destroy()
			}
			mut s := bom.parse_smoke_matrix_json(drift_bytes(drift_smoke_38), lim)!
			defer {
				s.destroy()
			}
			mut rep := bom.analyze(&m, &p, &s, bom.AnalysisOptions{
				attestation_mode:        .strict
				installed_coverage_gate: .enforce_required
				exercised_coverage_gate: .enforce_required
			}, lim)!
			defer {
				rep.destroy()
			}
			rep.verify_gate()!
			js := rep.to_json(lim.max_json_bytes)!
			defer {
				unsafe { js.free() }
			}
			mut jdoc := cjson.parse(drift_bytes(js), cjson.JsonLimits{
				max_bytes:        lim.max_json_bytes
				max_depth:        16
				max_tokens:       100000
				max_string_bytes: lim.max_json_bytes
				max_members:      10000
			}, .reject)!
			jdoc.destroy()
			gm := rep.graph_metrics()
			status = sig_status_name(rep.signature_check())
			int_out = gm.transitive_pairs_count
			int_sec = gm.max_dag_depth
			bool_out = rep.passed() && rep.smoke_summary().installed_union_count == 38
				&& rep.smoke_summary().exercised_union_count == 38
			bool_sec = rep.verifies_cryptographic_signatures() || rep.is_drift_release_gate()
			observed_writes = ['bom_state']
		}
		'bom_snapshot_32_rv04' {
			mut m := bom.parse_manifest_json(drift_bytes(drift_bom_32), lim)!
			defer {
				m.destroy()
			}
			mut p := bom.parse_policy_json(drift_bytes(drift_policy_32), lim)!
			defer {
				p.destroy()
			}
			mut s := bom.parse_smoke_matrix_json(drift_bytes(drift_smoke_32), lim)!
			defer {
				s.destroy()
			}
			mut rep := bom.analyze(&m, &p, &s, bom.AnalysisOptions{
				attestation_mode:        .informative
				installed_coverage_gate: .from_policy
				exercised_coverage_gate: .from_policy
			}, lim)!
			defer {
				rep.destroy()
			}
			gm := rep.graph_metrics()
			att := rep.attestation_summary()
			tensor_ch := rep.find_module_chain('tensor') or { return error('missing tensor chain') }
			status = sig_status_name(tensor_ch.signature_check)
			int_out = gm.transitive_pairs_count
			int_sec = att.all_positive_chains_count
			bool_out = rep.passed() && att.accepted_historical_count == 7
				&& gm.nodes_count == 32 && gm.direct_edges_count == 200
			bool_sec = tensor_ch.all_flags
			text_out = tensor_ch.unattested_paths[0].path_text.clone()
			observed_writes = ['bom_state']
		}
		'bom_cycle_minimal_path' {
			cyc_json := '{"schema_version":1,"libraries":[{"module":"alpha","tag":"v1.0.0","dependencies":["beta","delta"],"slsa_attested":true,"provenance":"ci"},{"module":"beta","tag":"v1.0.0","dependencies":["gamma"],"slsa_attested":true,"provenance":"ci"},{"module":"gamma","tag":"v1.0.0","dependencies":["alpha"],"slsa_attested":true,"provenance":"ci"},{"module":"delta","tag":"v1.0.0","dependencies":["epsilon"],"slsa_attested":true,"provenance":"ci"},{"module":"epsilon","tag":"v1.0.0","dependencies":["alpha"],"slsa_attested":true,"provenance":"ci"}]}'
			mut m := bom.parse_manifest_json(drift_bytes(cyc_json), lim)!
			mut p := bom.no_policy()
			mut s := bom.empty_smoke_matrix()
			defer {
				m.destroy()
				p.destroy()
				s.destroy()
			}
			mut rep := bom.analyze(&m, &p, &s, bom.AnalysisOptions{
				attestation_mode:        .informative
				installed_coverage_gate: .from_policy
				exercised_coverage_gate: .from_policy
			}, lim)!
			defer {
				rep.destroy()
			}
			bool_out = rep.is_acyclic()
			text_out = rep.shortest_cycle_text().clone()
			observed_writes = ['bom_state']
			if _ := rep.verify_gate() {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'bom_missing_dep_path' {
			miss_json := '{"schema_version":1,"libraries":[{"module":"core","tag":"v0.1.0","dependencies":[],"slsa_attested":true,"provenance":"ci"},{"module":"service","tag":"v0.1.0","dependencies":["core","ghost_lib"],"slsa_attested":true,"provenance":"ci"}]}'
			mut m := bom.parse_manifest_json(drift_bytes(miss_json), lim)!
			mut p := bom.no_policy()
			mut s := bom.empty_smoke_matrix()
			defer {
				m.destroy()
				p.destroy()
				s.destroy()
			}
			mut rep := bom.analyze(&m, &p, &s, bom.AnalysisOptions{
				attestation_mode:        .informative
				installed_coverage_gate: .from_policy
				exercised_coverage_gate: .from_policy
			}, lim)!
			defer {
				rep.destroy()
			}
			bool_out = rep.is_complete()
			md0 := rep.missing_dependency_at(0)!
			text_out = md0.path_text.clone()
			observed_writes = ['bom_state']
			if _ := rep.verify_gate() {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'bom_strict_rejects_unattested' {
			mut m := bom.parse_manifest_json(drift_bytes(drift_bom_32), lim)!
			defer {
				m.destroy()
			}
			mut p := bom.parse_policy_json(drift_bytes(drift_policy_32), lim)!
			defer {
				p.destroy()
			}
			mut s := bom.parse_smoke_matrix_json(drift_bytes(drift_smoke_32), lim)!
			defer {
				s.destroy()
			}
			mut rep := bom.analyze(&m, &p, &s, bom.AnalysisOptions{
				attestation_mode:        .strict
				installed_coverage_gate: .from_policy
				exercised_coverage_gate: .from_policy
			}, lim)!
			defer {
				rep.destroy()
			}
			status = sig_status_name(rep.signature_check())
			bool_out = rep.passed()
			observed_writes = ['bom_state']
			if _ := rep.verify_gate() {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'bom_policy_tag_mismatch' {
			b_json := '{"schema_version":1,"libraries":[{"module":"beta","tag":"v0.1.5","dependencies":[],"slsa_attested":false,"provenance":"legacy"}]}'
			p_json := '{"schema_version":1,"require_full_installed_coverage":false,"require_full_exercised_coverage":false,"historical_attestation_exceptions":[{"module":"beta","tag":"v0.1.4","provenance":"legacy"}]}'
			mut m := bom.parse_manifest_json(drift_bytes(b_json), lim)!
			defer {
				m.destroy()
			}
			mut p := bom.parse_policy_json(drift_bytes(p_json), lim)!
			defer {
				p.destroy()
			}
			mut s := bom.empty_smoke_matrix()
			defer {
				s.destroy()
			}
			mut rep := bom.analyze(&m, &p, &s, bom.AnalysisOptions{
				attestation_mode:        .informative
				installed_coverage_gate: .from_policy
				exercised_coverage_gate: .from_policy
			}, lim)!
			defer {
				rep.destroy()
			}
			int_out = rep.unexpected_unattested_count()
			bool_out = rep.passed()
			observed_writes = ['bom_state']
			if _ := rep.verify_gate() {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'bom_policy_stale_modes' {
			b_json := '{"schema_version":1,"libraries":[{"module":"alpha","tag":"v0.2.0","dependencies":[],"slsa_attested":true,"provenance":"ci"}]}'
			p_att := '{"schema_version":1,"require_full_installed_coverage":false,"require_full_exercised_coverage":false,"historical_attestation_exceptions":[{"module":"alpha","tag":"v0.1.0","provenance":"legacy"}]}'
			p_rem := '{"schema_version":1,"require_full_installed_coverage":false,"require_full_exercised_coverage":false,"historical_attestation_exceptions":[{"module":"retired","tag":"v0.1.0","provenance":"legacy"}]}'
			mut m := bom.parse_manifest_json(drift_bytes(b_json), lim)!
			defer {
				m.destroy()
			}
			mut pa := bom.parse_policy_json(drift_bytes(p_att), lim)!
			defer {
				pa.destroy()
			}
			mut pr := bom.parse_policy_json(drift_bytes(p_rem), lim)!
			defer {
				pr.destroy()
			}
			mut s := bom.empty_smoke_matrix()
			defer {
				s.destroy()
			}
			mut r_info := bom.analyze(&m, &pa, &s, bom.AnalysisOptions{
				attestation_mode:        .informative
				installed_coverage_gate: .from_policy
				exercised_coverage_gate: .from_policy
			}, lim)!
			defer {
				r_info.destroy()
			}
			mut r_strict := bom.analyze(&m, &pa, &s, bom.AnalysisOptions{
				attestation_mode:        .strict
				installed_coverage_gate: .from_policy
				exercised_coverage_gate: .from_policy
			}, lim)!
			defer {
				r_strict.destroy()
			}
			mut r_rem := bom.analyze(&m, &pr, &s, bom.AnalysisOptions{
				attestation_mode:        .informative
				installed_coverage_gate: .from_policy
				exercised_coverage_gate: .from_policy
			}, lim)!
			defer {
				r_rem.destroy()
			}
			bool_out = r_info.passed() && r_info.stale_exception_count() == 1
			bool_sec = r_strict.passed() || r_rem.passed()
			observed_writes = ['bom_state']
		}
		'bom_smoke_outside_closure' {
			b_json := '{"schema_version":1,"libraries":[{"module":"core","tag":"v0.1.0","dependencies":[],"slsa_attested":true,"provenance":"ci"},{"module":"mid","tag":"v0.1.0","dependencies":["core"],"slsa_attested":true,"provenance":"ci"},{"module":"leaf","tag":"v0.1.0","dependencies":["core"],"slsa_attested":true,"provenance":"ci"}]}'
			s_json := '{"schema_version":1,"scenarios":[{"name":"bad","root_modules":["mid"],"exercised_modules":["core","leaf"]}]}'
			mut m := bom.parse_manifest_json(drift_bytes(b_json), lim)!
			defer {
				m.destroy()
			}
			mut p := bom.no_policy()
			defer {
				p.destroy()
			}
			mut s := bom.parse_smoke_matrix_json(drift_bytes(s_json), lim)!
			defer {
				s.destroy()
			}
			mut rep := bom.analyze(&m, &p, &s, bom.AnalysisOptions{
				attestation_mode:        .informative
				installed_coverage_gate: .from_policy
				exercised_coverage_gate: .from_policy
			}, lim)!
			defer {
				rep.destroy()
			}
			bool_out = rep.passed()
			d0 := rep.diagnostic_at(0)!
			text_out = diag_kind_name(d0.kind).clone()
			observed_writes = ['bom_state']
			if _ := rep.verify_gate() {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'bom_parse_duplicate_key' {
			dup := '{"schema_version":1,"schema_version":1,"libraries":[{"module":"a","tag":"v0.1.0","dependencies":[],"slsa_attested":true,"provenance":"ci"}]}'
			if mut m := bom.parse_manifest_json(drift_bytes(dup), lim) {
				m.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'bom_policy_unknown_key' {
			unk := '{"schema_version":1,"require_full_installed_coverage":true,"require_full_exercised_coverage":false,"historical_attestation_exceptions":[],"unexpected":1}'
			if mut p := bom.parse_policy_json(drift_bytes(unk), lim) {
				p.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'bom_zero_inputs_fail_closed' {
			zero_m := bom.BomManifest{}
			zero_p := bom.CoveragePolicy{}
			zero_s := bom.SmokeMatrix{}
			bool_out = zero_m.is_valid() || zero_p.is_valid() || zero_s.is_valid()
			if mut rep := bom.analyze(&zero_m, &zero_p, &zero_s, bom.AnalysisOptions{
				attestation_mode:        .informative
				installed_coverage_gate: .from_policy
				exercised_coverage_gate: .from_policy
			}, lim)
			{
				rep.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'bom_unset_options_fail_closed' {
			mut m := bom.parse_manifest_json(drift_bytes('{"schema_version":1,"libraries":[{"module":"a","tag":"v0.1.0","dependencies":[],"slsa_attested":true,"provenance":"ci"}]}'),
				lim)!
			defer {
				m.destroy()
			}
			mut p := bom.no_policy()
			defer {
				p.destroy()
			}
			mut s := bom.empty_smoke_matrix()
			defer {
				s.destroy()
			}
			mut all_rejected := true
			// Verify each individual .unset enum discriminant fails closed with err_invalid_config (91101).
			unset_cases := [
				bom.AnalysisOptions{
					attestation_mode:        .unset
					installed_coverage_gate: .from_policy
					exercised_coverage_gate: .from_policy
				},
				bom.AnalysisOptions{
					attestation_mode:        .informative
					installed_coverage_gate: .unset
					exercised_coverage_gate: .from_policy
				},
				bom.AnalysisOptions{
					attestation_mode:        .informative
					installed_coverage_gate: .from_policy
					exercised_coverage_gate: .unset
				},
			]
			defer {
				unsafe { unset_cases.free() }
			}
			for uc in unset_cases {
				if mut r := bom.analyze(&m, &p, &s, uc, lim) {
					r.destroy()
					all_rejected = false
				} else {
					if errors.code_of(err) != bom.err_invalid_config {
						all_rejected = false
					}
					if ok {
						ok = false
						err_code = '${errors.code_of(err)}'
						category = errors.code_name(errors.category_of(err))
					}
					errors.destroy_error(err)
				}
			}
			bool_out = all_rejected
		}
		'bom_json_into_undersized_atomic' {
			mut m := bom.parse_manifest_json(drift_bytes('{"schema_version":1,"libraries":[{"module":"a","tag":"v0.1.0","dependencies":[],"slsa_attested":true,"provenance":"ci"}]}'),
				lim)!
			mut p := bom.no_policy()
			mut s := bom.empty_smoke_matrix()
			defer {
				m.destroy()
				p.destroy()
				s.destroy()
			}
			mut rep := bom.analyze(&m, &p, &s, bom.AnalysisOptions{
				attestation_mode:        .informative
				installed_coverage_gate: .from_policy
				exercised_coverage_gate: .from_policy
			}, lim)!
			defer {
				rep.destroy()
			}
			mut dst := []u8{len: 16, init: u8(0xAA)}
			defer {
				unsafe { dst.free() }
			}
			if _ := rep.to_json_into(mut dst, lim.max_json_bytes) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
				mut untouched := true
				for b in dst {
					if b != u8(0xAA) {
						untouched = false
						break
					}
				}
				bool_out = untouched
			}
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut frame_map := map[string]json2.Any{}
	defer {
		unsafe { frame_map.free() }
	}
	if 'bom_state' !in observed_writes {
		frame_map['bom_state'] = json2.Any(0)
	}
	if frame_map.len > 0 {
		frame_json := json2.Any(frame_map).json_str()
		defer {
			unsafe { frame_json.free() }
		}
		ctx.check_frame(case_id, frame_json)!
	}

	mut obs_map := map[string]json2.Any{}
	defer {
		unsafe { obs_map.free() }
	}
	obs_map['ok'] = json2.Any(ok)
	obs_map['error_code'] = json2.Any(err_code)
	obs_map['category'] = json2.Any(category)
	obs_map['status'] = json2.Any(status)
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['int_secondary'] = json2.Any(int_sec)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs_map['bool_secondary'] = json2.Any(bool_sec)
	obs_map['text_output'] = json2.Any(text_out)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe { obs.free() }
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		writes_transferred = true
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_inspect_bom_contract() ! {
	cases := [
		'snapshot-38-graph-and-strict-smoke-pass',
		'historical-32-rv04-attestation-chains-and-shortest-paths',
		'cycle-fixture-fails-closed-with-minimal-path',
		'missing-dependency-fails-closed-with-diagnostic-path',
		'strict-attestations-rejects-pinned-unattested-module',
		'unexpected-unattested-tag-mismatch-fails-closed',
		'stale-policy-exception-now-attested-vs-removed',
		'smoke-exercised-outside-installed-closure-fails-closed',
		'parser-rejects-duplicate-json-keys-fail-closed',
		'policy-parser-rejects-unknown-key-fail-closed',
		'zero-value-inputs-fail-closed',
		'unset-analysis-options-fail-closed',
		'to-json-into-undersized-buffer-error-atomic',
	]
	defer {
		unsafe { (&array(&cases)).free() }
	}
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'inspect-bom'
		test:     'tools.drift.tests.inspect_bom_drift_test#test_inspect_bom_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_bom_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
