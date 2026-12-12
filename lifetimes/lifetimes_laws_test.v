module lifetimes

import check
import inspect

fn law_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn law_limits() inspect.SourceLimits {
	return inspect.SourceLimits{
		max_files:      16
		max_file_bytes: 1048576
		max_tokens:     10000
		max_decls:      500
		max_calls:      1000
		max_imports:    200
		max_body_facts: 1000
		max_findings:   500
	}
}

fn test_law_adding_destroy_eliminates_missing_destroy_finding() {
	models := [OwnershipModel.gc_none_manual, OwnershipModel.hybrid_checked]
	defer {
		unsafe { models.free() }
	}
	for m in models {
		rule := OwnershipRule{
			id:                'law-destroy'
			model:             m
			destroy_policy:    .require_destroy
			callback_policy:   .flag_unknown
			owning_type_names: ['Res']
			view_type_names:   []
		}
		defer {
			unsafe { rule.owning_type_names.free() }
		}
		limits := LifetimeLimits{
			max_findings: 32
			max_sites:    32
		}

		src_without := 'module laws\n\nstruct Res {\n\tdata []u8\n}\n'
		f_without := [
			inspect.SourceInput{
				path:    'without.v'
				content: src_without
			},
		]
		mut p_without := inspect.parse_project(law_pin(), f_without, law_limits()) or {
			panic(err)
		}
		unsafe { f_without.free() }
		mut r_without := audit(&p_without, rule, limits) or { panic(err) }
		assert !r_without.passed()
		assert r_without.finding_count() == 1
		fw := r_without.finding_at(0) or { panic(err) }
		assert fw.kind == .missing_destroy_method
		r_without.destroy()
		p_without.destroy()

		src_with := 'module laws\n\nstruct Res {\n\tdata []u8\n}\n\nfn (mut r Res) destroy() {\n}\n'
		f_with := [
			inspect.SourceInput{
				path:    'with.v'
				content: src_with
			},
		]
		mut p_with := inspect.parse_project(law_pin(), f_with, law_limits()) or { panic(err) }
		unsafe { f_with.free() }
		mut r_with := audit(&p_with, rule, limits) or { panic(err) }
		assert r_with.passed()
		assert r_with.finding_count() == 0
		r_with.destroy()
		p_with.destroy()
	}
}

fn test_law_adding_defer_fixes_missing_release_on_error() {
	rule := OwnershipRule{
		id:                'law-defer'
		model:             .gc_none_manual
		destroy_policy:    .require_destroy
		callback_policy:   .flag_unknown
		owning_type_names: ['Handle']
		view_type_names:   []
	}
	defer {
		unsafe { rule.owning_type_names.free() }
	}
	limits := LifetimeLimits{
		max_findings: 32
		max_sites:    32
	}

	src_direct := 'module laws\n\nstruct Handle {\n\tfd int\n}\n\nfn (mut h Handle) destroy() {\n}\n\nfn run(mut h Handle, err_out bool) ! {\n\tif err_out {\n\t\treturn error("fail")\n\t}\n\th.destroy()\n}\n'
	f_direct := [
		inspect.SourceInput{
			path:    'direct.v'
			content: src_direct
		},
	]
	mut p_direct := inspect.parse_project(law_pin(), f_direct, law_limits()) or { panic(err) }
	unsafe { f_direct.free() }
	mut r_direct := audit(&p_direct, rule, limits) or { panic(err) }
	assert !r_direct.passed()
	assert r_direct.release_path_count() == 1
	rp_direct := r_direct.release_path_at(0) or { panic(err) }
	assert rp_direct.released_on_normal && !rp_direct.released_on_error
	fd := r_direct.finding_at(0) or { panic(err) }
	assert fd.kind == .missing_release_on_error
	r_direct.destroy()
	p_direct.destroy()

	src_defer := 'module laws\n\nstruct Handle {\n\tfd int\n}\n\nfn (mut h Handle) destroy() {\n}\n\nfn run(mut h Handle, err_out bool) ! {\n\tdefer {\n\t\th.destroy()\n\t}\n\tif err_out {\n\t\treturn error("fail")\n\t}\n}\n'
	f_defer := [
		inspect.SourceInput{
			path:    'defer.v'
			content: src_defer
		},
	]
	mut p_defer := inspect.parse_project(law_pin(), f_defer, law_limits()) or { panic(err) }
	unsafe { f_defer.free() }
	mut r_defer := audit(&p_defer, rule, limits) or { panic(err) }
	assert r_defer.passed()
	assert r_defer.release_path_count() == 1
	rp_defer := r_defer.release_path_at(0) or { panic(err) }
	assert rp_defer.released_on_normal && rp_defer.released_on_error
	r_defer.destroy()
	p_defer.destroy()
}

fn test_law_epistemic_non_borrow_checker_invariant() {
	src := 'module laws\n\nstruct Box {\n\tx int\n}\n\nfn id(b Box) Box {\n\treturn b\n}\n'
	files := [
		inspect.SourceInput{
			path:    'epistemic.v'
			content: src
		},
	]
	mut proj := inspect.parse_project(law_pin(), files, law_limits()) or { panic(err) }
	unsafe { files.free() }
	defer {
		proj.destroy()
	}

	models := [OwnershipModel.gc_default, OwnershipModel.gc_none_manual, OwnershipModel.hybrid_checked]
	destroy_pols := [DestroyCheckPolicy.require_destroy, DestroyCheckPolicy.skip_destroy_check]
	cb_pols := [CallbackAuditPolicy.flag_unknown, CallbackAuditPolicy.ignore_unknown]
	defer {
		unsafe {
			models.free()
			destroy_pols.free()
			cb_pols.free()
		}
	}

	seed := check.new_seed(904, 7, .xoshiro256ss_v1) or { panic(err) }
	mut rng := seed.rng() or { panic(err) }

	for _ in 0 .. 24 {
		m := models[int(rng.next_u64() or { panic(err) } % u64(models.len))]
		dp := destroy_pols[int(rng.next_u64() or { panic(err) } % u64(destroy_pols.len))]
		cp := cb_pols[int(rng.next_u64() or { panic(err) } % u64(cb_pols.len))]

		mut rep := audit(&proj, OwnershipRule{
			id:                'law-epistemic'
			model:             m
			destroy_policy:    dp
			callback_policy:   cp
			owning_type_names: []
			view_type_names:   []
		}, LifetimeLimits{
			max_findings: 32
			max_sites:    32
		}) or { panic(err) }
		assert !rep.is_borrow_checker()
		assert rep.has_false_negatives()
		rep.destroy()
	}
}
