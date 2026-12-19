module effects

import base.errors
import inspect

fn exposure_test_project(files []inspect.SourceInput) !inspect.Project {
	return inspect.parse_project(inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}, files, inspect.SourceLimits{
		max_files:      1
		max_file_bytes: 1024
		max_tokens:     512
		max_decls:      32
		max_calls:      32
		max_imports:    32
		max_body_facts: 32
		max_findings:   32
	})
}

fn test_public_unsafe_witnesses_and_ratchet() ! {
	files := [
		inspect.SourceInput{
			path:    'm.v'
			content: 'module m\npub fn clean() { _ = unsafe { nil } }\npub fn entry() { middle() }\nfn middle() {\n\tleaf()\n\texternally_supplied()\n}\n@[unsafe]\npub fn leaf() { unsafe { _ = 1 } }\n'
		},
	]
	defer { unsafe { files.free() } }
	mut p := exposure_test_project(files)!
	defer { p.destroy() }
	mut graph := inspect.build_call_graph(&p)!
	defer { graph.destroy() }
	limits := ExposureLimits{
		max_entries:       2
		max_witness_steps: 5
	}
	mut report := project_public_unsafe(&p, &graph, limits)!
	defer { report.destroy() }
	assert report.len() == 2 && !report.passed()
	known := report.at(0)!
	unknown := report.at(1)!
	assert known.decl_name == 'entry' && unknown.decl_name == 'entry'
	assert known.effect == .unsafe_fx && unknown.effect == .unknown_fx
	assert known.witness.len == 3 && unknown.witness.len == 2
	assert p.decl_at(known.witness[0])!.name == 'entry'
	assert p.decl_at(known.witness[1])!.name == 'middle'
	assert p.decl_at(known.witness[2])!.name == 'leaf'
	assert unknown.witness[1] == known.witness[1]
	assert unknown.terminal_span.line == 6

	baseline := report.baseline_text()!
	defer { unsafe { baseline.free() } }
	unchanged := report.compare_baseline(baseline)!
	assert unchanged.added == 0 && unchanged.removed == 0
	growth := report.compare_baseline(exposure_baseline_header)!
	assert growth.added == 2 && growth.removed == 0
	if _ := report.compare_baseline('invalid baseline') {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if mut rejected := project_public_unsafe(&p, &graph, ExposureLimits{
		max_entries:       2
		max_witness_steps: 4
	}) {
		rejected.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}

fn test_public_ffi_and_uncertain_calls_remain_exposed() ! {
	files := [
		inspect.SourceInput{
			path:    'bridge.c.v'
			content: 'module m\nfn C.bridge()\npub fn entry() {\n\tunsafe { C.bridge() }\n}\n'
		},
	]
	defer { unsafe { files.free() } }
	mut p := exposure_test_project(files)!
	defer { p.destroy() }
	mut graph := inspect.build_call_graph(&p)!
	defer { graph.destroy() }
	mut report := project_public_unsafe(&p, &graph, ExposureLimits{
		max_entries:       4
		max_witness_steps: 4
	})!
	defer { report.destroy() }
	assert report.len() == 3
	assert report.at(0)!.effect == .unsafe_fx
	assert report.at(1)!.effect == .ffi_fx
	assert report.at(2)!.effect == .unknown_fx
}

fn test_public_exposure_preserves_contextual_and_unresolved_calls() ! {
	files := [
		inspect.SourceInput{
			path:    'm.v'
			content: 'module m\nstruct Guard {}\nfn (mut g Guard) lock() { unsafe { _ = 1 } }\npub fn acquire(mut g Guard) { g.lock() }\npub fn indexed(mut vals []Guard) { unsafe { vals[0].free() } }\nfn generic[T]() {}\npub fn specialized() { generic[int]() }\n'
		},
	]
	defer { unsafe { files.free() } }
	mut p := exposure_test_project(files)!
	defer { p.destroy() }
	mut graph := inspect.build_call_graph(&p)!
	defer { graph.destroy() }
	mut report := project_public_unsafe(&p, &graph, ExposureLimits{
		max_entries:       8
		max_witness_steps: 8
	})!
	defer { report.destroy() }
	mut resolved := false
	mut indexed := false
	mut specialized := false
	for i in 0 .. report.len() {
		entry := report.at(i)!
		assert !(entry.decl_name == 'indexed' && entry.effect == .unsafe_fx)
		if entry.decl_name == 'acquire' && entry.effect == .unsafe_fx {
			assert entry.witness.len == 2
			assert p.decl_at(entry.witness[1])!.name == 'lock'
			resolved = true
		} else if entry.decl_name == 'indexed' && entry.effect == .unknown_fx {
			indexed = true
		} else if entry.decl_name == 'specialized' && entry.effect == .unknown_fx {
			specialized = true
		}
	}
	assert resolved && indexed && specialized
}

fn test_noncallable_sites_are_counted_and_fail_closed_in_projection() ! {
	files := [
		inspect.SourceInput{
			path:    'm.v'
			content: 'module m\nstruct Record {\n value int = unsafe { C.initializer() }\n}\n'
		},
	]
	defer { unsafe { files.free() } }
	mut p := exposure_test_project(files)!
	defer { p.destroy() }
	mut graph := inspect.build_call_graph(&p)!
	defer { graph.destroy() }
	mut summary := audit(&p, &graph, EffectPolicy{
		mode:               .inventory_only
		unknown_policy:     .record_only
		max_fixpoint_iters: 4
		max_diagnostics:    4
	})!
	defer { summary.destroy() }
	mut report := project_public_unsafe(&p, &graph, ExposureLimits{
		max_entries:       4
		max_witness_steps: 4
	})!
	defer { report.destroy() }
	assert summary.noncallable_site_count() == 2
	assert report.noncallable_site_count() == 2 && report.len() == 0 && !report.passed()
}
