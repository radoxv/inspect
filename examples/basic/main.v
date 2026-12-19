module main

import base.clock
import base.errors
import bench
import bench.analysis
import codec.schema
import inspect
import inspect.api
import inspect.architecture
import inspect.artifacts
import inspect.bom
import inspect.builds
import inspect.effects
import inspect.generate
import inspect.lifetimes
import inspect.profile
import inspect.proof
import inspect.spec
import kernels.cpu
import state

fn run_tour() ! {
	assert inspect.version == '0.5.0'

	// 1. Core inspect: SHA-256 digest, ToolchainPin, parse_project, CallGraph, scan
	pin := inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad065b549fcb50406f59aeea1b1c320541af'
		c_compiler:  'gcc-13'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
	lim := inspect.SourceLimits{
		max_files:      8
		max_file_bytes: 65536
		max_tokens:     4096
		max_decls:      128
		max_calls:      256
		max_imports:    64
		max_body_facts: 256
		max_findings:   64
	}
	files := [
		inspect.SourceInput{
			path:    'demo/demo.v'
			content: 'module demo\nimport base.errors\n// Reading stores a sensor observation.\npub struct Reading {\npub:\n\tid u64\n\tval f64\n}\n// add sums two integers.\npub fn add(a int, b int) int {\n\treturn a + b\n}\n'
		},
	]
	defer {
		unsafe { files.free() }
	}
	mut proj := inspect.parse_project(pin, files, lim)!
	defer {
		proj.destroy()
	}
	mut cg := inspect.build_call_graph(&proj)!
	defer {
		cg.destroy()
	}
	assert cg.is_conservative_for_dynamic_dispatch()

	rules := [
		inspect.RuleSpec{
			id:       'unsafe-audit'
			kind:     .unsafe_audit
			severity: .warning
			enabled:  true
		},
	]
	defer {
		unsafe { rules.free() }
	}
	mut scan_rep := inspect.scan(&proj, inspect.ScanConfig{
		rules:            rules
		max_findings:     32
		fail_on_severity: .error_sev
	})!
	defer {
		scan_rep.destroy()
	}
	assert scan_rep.passed() && !scan_rep.is_complete_safety_proof()

	// 2. Architecture: dependency DAG & unsafe audit
	mut dep_graph := architecture.from_project(&proj, architecture.GraphLimits{
		max_nodes:      32
		max_edges:      64
		max_cycles:     8
		max_violations: 32
	})!
	defer {
		dep_graph.destroy()
	}
	assert dep_graph.is_acyclic()

	// 3. API: surface extraction & reflexive diff
	mut surf := api.extract_surface(&proj, api.ApiLimits{
		max_symbols: 64
		max_changes: 64
	})!
	defer {
		surf.destroy()
	}
	mut diff := api.diff_surfaces(&surf, &surf, api.DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 64
	})!
	defer {
		diff.destroy()
	}
	abi_ok := diff.is_abi_compatible() or { false }
	assert diff.overall_compat() == .identical && diff.abi_checked() && abi_ok

	// 4. Effects & 5. Lifetimes
	mut fx_rep := effects.audit(&proj, &cg, effects.EffectPolicy{
		mode:               .inventory_only
		unknown_policy:     .record_only
		max_fixpoint_iters: 32
		max_diagnostics:    32
		forbid_effects:     effects.effect_none
	})!
	defer {
		fx_rep.destroy()
	}
	assert !fx_rep.is_sound_effect_system()

	mut lt_rep := lifetimes.audit(&proj, lifetimes.OwnershipRule{
		id:              'manual-gc-none'
		model:           .gc_none_manual
		destroy_policy:  .require_destroy
		callback_policy: .flag_unknown
	}, lifetimes.LifetimeLimits{
		max_findings: 32
		max_sites:    64
	})!
	defer {
		lt_rep.destroy()
	}
	assert !lt_rep.is_borrow_checker() && lt_rep.has_false_negatives()

	// 6. Generate: AST -> codec.schema.Schema -> C bindings
	mut s := generate.generate_schema(&proj, 'Reading', schema.SchemaVersion{
		major: 1
	}, schema.SchemaLimits{
		max_fields:     32
		max_name_bytes: 64
	})!
	defer {
		s.destroy()
	}
	mut gen_res := generate.generate_bindings(&s, .c_header, generate.GenerateLimits{
		max_files:        4
		max_output_bytes: 65536
	})!
	defer {
		gen_res.destroy()
	}
	assert gen_res.file_count() == 1

	// 7. Builds, 8. Profile, 9. Artifacts
	src_bytes := [u8(`a`), `b`, `c`]
	defer {
		unsafe { src_bytes.free() }
	}
	src_digest := inspect.sha256_bytes(src_bytes)
	inputs := [
		builds.BuildInput{
			path:     'demo/demo.v'
			digest:   src_digest
			byte_len: u64(src_bytes.len)
		},
	]
	defer {
		unsafe { inputs.free() }
	}
	flags := ['-gc', 'none']
	defer {
		unsafe { (&array(&flags)).free() }
	}
	bspec := builds.BuildSpec{
		name:      'demo'
		version:   '0.1.0'
		toolchain: pin
		mode:      .gc_none_prod
		isolation: .strict_hermetic
		flags:     flags
		inputs:    inputs
	}
	mut plan := builds.plan_build(bspec, builds.BuildLimits{
		max_deps:           16
		max_c_deps:         8
		max_inputs:         32
		max_flags:          16
		max_cache_entries:  16
		max_artifact_bytes: 1048576
	})!
	defer {
		plan.destroy()
	}
	mut cache := builds.new_cache(8, 1048576, .read_write)!
	defer {
		cache.destroy()
	}
	mut art := builds.record_artifact(&plan, mut cache, 'demo.bin', src_bytes)!
	defer {
		art.destroy()
	}

	env := bench.capture_environment(bench.EnvironmentConfig{
		os_label:        'linux'
		toolchain_label: 'v-gcc'
		memory_mode:     bench.compiled_memory_mode()
		build_profile:   .release_prod
		clock_kind:      .manual_virtual
		machine_tag:     'tour'
	})!
	obs := [100.0, 102.0, 101.0, 99.0, 100.0]
	defer {
		unsafe { obs.free() }
	}
	summary := analysis.summarize(obs, analysis.SummaryConfig{
		quantile_method: .linear_r7
		outlier_policy:  .tukey_iqr
		trim_fraction:   0.0
	})!
	mut prof := profile.collect_profile(&plan, profile.WorkloadSpec{
		name:                    'demo_workload'
		workload_digest:         src_digest
		sample_count:            5
		env:                     env
		representative_attested: true
	}, .pgo_use, summary)!
	defer {
		prof.destroy()
	}
	candidates := [
		profile.TargetSpec{
			name:              'scalar'
			arch:              .amd64
			required_features: 0
			priority:          1
			opt_mode:          .baseline_o2
		},
	]
	defer {
		unsafe { candidates.free() }
	}
	mut tgt := profile.select_target(&plan, cpu.synthetic_features(.amd64, 0, false, false),
		candidates, .require_scalar_fallback)!
	defer {
		tgt.destroy()
	}
	assert tgt.used_fallback()

	ts := clock.parse('2026-12-11T00:00:00Z')!
	mut man := artifacts.build_manifest(&plan, &art, 'pkg:generic/demo@0.1.0', ts, artifacts.ManifestLimits{
		max_deps:   16
		max_inputs: 32
	})!
	defer {
		man.destroy()
	}
	mut sbom := artifacts.export_sbom(&man, .spdx_2_3_json, artifacts.SbomLimits{
		max_json_bytes: 65536
	})!
	defer {
		sbom.destroy()
	}
	assert sbom.digest().is_valid()

	// 10. Spec & 11. Proof
	init_ids := [u64(0)]
	defer {
		unsafe { init_ids.free() }
	}
	states := [
		spec.ModelState{
			id:       0
			revision: state.new_revision(0)
			label:    'idle'
			values:   []i64{}
		},
		spec.ModelState{
			id:       1
			revision: state.new_revision(1)
			label:    'done'
			values:   []i64{}
		},
	]
	defer {
		unsafe { states.free() }
	}
	edges := [
		spec.TransitionEdge{
			from_state: 0
			action:     'finish'
			to_state:   1
		},
	]
	defer {
		unsafe { edges.free() }
	}
	props := [
		spec.PropertySpec{
			name:        'rev_bounded'
			kind:        .safety
			expr_text:   'rev <= 1'
			description: 'revision stays <= 1'
			predicate:   fn (s &spec.ModelState, _ voidptr) bool {
				return s.revision.value() <= 1
			}
		},
	]
	defer {
		unsafe { props.free() }
	}
	mut model := spec.new_model('demo_spec', 1, init_ids, states, edges, props, spec.ModelLimits{
		max_states:      16
		max_transitions: 32
		max_properties:  8
	})!
	defer {
		model.destroy()
	}
	mut exp := spec.check_model(&model, spec.BoundPolicy{
		max_states:      16
		max_depth:       8
		max_transitions: 32
		search_order:    .bfs
		revision_policy: .require_non_decreasing
	})!
	defer {
		exp.destroy()
	}
	assert exp.verdict() == .passed_bounded && !exp.is_universal_proof()

	subject_commit := '1111111111111111111111111111111111111111'
	obligs := [
		proof.Obligation{
			id:          'ob-1'
			kind:        .postcondition
			expr_format: .smtlib2
			symbol:      'demo.add'
			expr:        '(= (+ a b) (+ b a))'
			domain_note: 'integer addition'
		},
	]
	defer {
		unsafe { obligs.free() }
	}
	mut pspec := proof.new_proof_spec('demo_proof', subject_commit, model.model_digest(),
		obligs, proof.ProofLimits{
			max_obligations:                16
			max_assumptions_per_obligation: 8
		})!
	defer {
		pspec.destroy()
	}
	pobs := [
		proof.ProverObservation{
			obligation_id:  'ob-1'
			spec_digest:    pspec.spec_digest()
			prover_name:    'z3'
			prover_version: '4.13.0'
			verdict:        .proved
			elapsed_ms:     12
		},
	]
	defer {
		unsafe { pobs.free() }
	}
	mut prep := proof.evaluate(&pspec, pobs, proof.ProofPolicy{
		assumption_policy: .require_all_discharged
		commit_pin_policy: .require_hex40_pin
		max_observations:  16
	})!
	defer {
		prep.destroy()
	}
	assert prep.is_verified() && !prep.is_drift_release_gate()

	// 12. BOM: dependency DAG, declarative attestation chains & smoke coverage
	bom_src := '{"schema_version":1,"organization":"example","libraries":[{"module":"core","tag":"v0.1.0","dependencies":[],"slsa_attested":true,"provenance":"ci"},{"module":"app","tag":"v0.1.0","dependencies":["core"],"slsa_attested":true,"provenance":"ci"}]}'
	bom_bytes := unsafe { bom_src.str.vbytes(bom_src.len) }
	bom_lim := bom.BomLimits{
		max_nodes:       16
		max_edges:       32
		max_scenarios:   8
		max_exceptions:  8
		max_json_bytes:  16384
		max_diagnostics: 32
	}
	mut bom_man := bom.parse_manifest_json(bom_bytes, bom_lim)!
	defer {
		bom_man.destroy()
	}
	mut bom_pol := bom.no_policy()
	defer {
		bom_pol.destroy()
	}
	smoke_src := '{"schema_version":1,"job_name":"smoke","scenarios":[{"name":"app","root_modules":["app"],"exercised_modules":["app","core"]}]}'
	smoke_bytes := unsafe { smoke_src.str.vbytes(smoke_src.len) }
	mut bom_smoke := bom.parse_smoke_matrix_json(smoke_bytes, bom_lim)!
	defer {
		bom_smoke.destroy()
	}
	mut bom_rep := bom.analyze(&bom_man, &bom_pol, &bom_smoke, bom.AnalysisOptions{
		attestation_mode:        .strict
		installed_coverage_gate: .enforce_required
		exercised_coverage_gate: .enforce_required
	}, bom_lim)!
	defer {
		bom_rep.destroy()
	}
	assert bom_rep.passed() && bom_rep.signature_check() == .not_run
		&& !bom_rep.verifies_cryptographic_signatures() && !bom_rep.is_drift_release_gate()
	bom_json := bom_rep.to_json(bom_lim.max_json_bytes)!
	defer {
		unsafe { bom_json.free() }
	}
	assert bom_json.len > 0
	println('inspect tour ok')
}

fn main() {
	run_tour() or {
		errors.destroy_error(err)
		eprintln('inspect basic example failed')
		exit(1)
	}
}
