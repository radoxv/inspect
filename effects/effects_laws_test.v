module effects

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

fn test_law_effect_set_lattice_properties() {
	seed := check.new_seed(42, 11, .xoshiro256ss_v1) or { panic(err) }
	mut rng := seed.rng() or { panic(err) }
	empty := new_effect_set(effect_none) or { panic(err) }

	for _ in 0 .. 100 {
		ma := u32(rng.next_u64() or { panic(err) }) & effect_all_known_mask
		mb := u32(rng.next_u64() or { panic(err) }) & effect_all_known_mask
		mc := u32(rng.next_u64() or { panic(err) }) & effect_all_known_mask

		a := new_effect_set(ma) or { panic(err) }
		b := new_effect_set(mb) or { panic(err) }
		c := new_effect_set(mc) or { panic(err) }

		// Commutativity: A U B == B U A
		ab := a.union_with(b) or { panic(err) }
		ba := b.union_with(a) or { panic(err) }
		assert ab.bits() == ba.bits()

		// Associativity: (A U B) U C == A U (B U C)
		ab_c := ab.union_with(c) or { panic(err) }
		bc := b.union_with(c) or { panic(err) }
		a_bc := a.union_with(bc) or { panic(err) }
		assert ab_c.bits() == a_bc.bits()

		// Idempotence: A U A == A
		aa := a.union_with(a) or { panic(err) }
		assert aa.bits() == a.bits()

		// Identity: A U 0 == A
		a0 := a.union_with(empty) or { panic(err) }
		assert a0.bits() == a.bits()
	}
}

fn test_law_monotone_fixpoint_soundness_oracle() {
	src := 'module laws\n\nimport os\n\ninterface Worker {\n\twork()\n}\n\nfn pure_leaf(x int) int {\n\treturn x\n}\n\nfn io_leaf() {\n\t_ = os.read_file("a") or { "" }\n}\n\nfn unsafe_leaf() {\n\tunsafe {\n\t\t_ = 1\n\t}\n}\n\nfn dyn_caller(w Worker) {\n\tw.work()\n}\n\nfn mid(w Worker) {\n\tunsafe_leaf()\n\tdyn_caller(w)\n}\n\nfn top(w Worker) {\n\tmid(w)\n\tio_leaf()\n\t_ = pure_leaf(1)\n}\n'
	files := [
		inspect.SourceInput{
			path:    'laws.v'
			content: src
		},
	]
	mut proj := inspect.parse_project(law_pin(), files, law_limits()) or { panic(err) }
	unsafe { files.free() }
	defer {
		proj.destroy()
	}
	mut cg := inspect.build_call_graph(&proj) or { panic(err) }
	defer {
		cg.destroy()
	}
	mut rep := audit(&proj, &cg, EffectPolicy{
		mode:               .inventory_only
		unknown_policy:     .record_only
		max_fixpoint_iters: 64
		max_diagnostics:    64
		forbid_effects:     effect_none
	}) or { panic(err) }
	defer {
		rep.destroy()
	}

	assert !rep.is_sound_effect_system()

	// Oracle 1: direct subset of transitive for every function
	mut id_to_idx := []int{len: proj.decl_count(), init: -1}
	defer {
		unsafe { id_to_idx.free() }
	}
	for i in 0 .. rep.function_count() {
		f := rep.function_at(i) or { panic(err) }
		assert (f.direct.bits() & f.transitive.bits()) == f.direct.bits()
		id_to_idx[f.decl_id] = i
	}

	// Oracle 2: for every resolved edge u -> v, transitive(v) subset of transitive(u)
	for i in 0 .. cg.edge_count() {
		e := cg.edge_at(i) or { panic(err) }
		if e.callee_decl_id >= 0 && e.caller_decl_id >= 0 {
			u_idx := id_to_idx[e.caller_decl_id]
			v_idx := id_to_idx[e.callee_decl_id]
			if u_idx >= 0 && v_idx >= 0 {
				caller_fx := rep.function_at(u_idx) or { panic(err) }
				callee_fx := rep.function_at(v_idx) or { panic(err) }
				assert (callee_fx.transitive.bits() & caller_fx.transitive.bits()) == callee_fx.transitive.bits()
			}
		}
	}

	// Oracle 3: every UnknownEdge implies effect_unknown in caller transitive & has_unknown_edge
	for i in 0 .. rep.unknown_edge_count() {
		ue := rep.unknown_edge_at(i) or { panic(err) }
		u_idx := id_to_idx[ue.caller_decl_id]
		assert u_idx >= 0
		caller_fx := rep.function_at(u_idx) or { panic(err) }
		assert caller_fx.has_unknown_edge
		assert caller_fx.transitive.has_unknown()
	}
}
