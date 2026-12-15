module builds

import check
import inspect

fn inv_law_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn inv_law_limits() BuildGraphLimits {
	return BuildGraphLimits{
		max_targets:            256
		max_edges:              4096
		max_inputs_per_target:  16
		max_outputs_per_target: 16
		max_flags_per_target:   16
	}
}

fn inv_law_name(idx int) string {
	d2 := u8(`0` + (idx / 100) % 10)
	d1 := u8(`0` + (idx / 10) % 10)
	d0 := u8(`0` + idx % 10)
	buf := [u8(`t`), `_`, d2, d1, d0]
	defer {
		unsafe { buf.free() }
	}
	return buf.bytestr()
}

// Independent brute-force O(V * (V + E)) reverse transitive closure oracle.
// Operates strictly on raw (v -> deps[v]) adjacency matrix without touching CSR.
fn oracle_bruteforce_closure(v_count int, adj_dep [][]bool, seeds []bool) []bool {
	mut dirty := []bool{len: v_count}
	for i in 0 .. v_count {
		dirty[i] = seeds[i]
	}
	for _ in 0 .. v_count {
		mut changed := false
		for v in 0 .. v_count {
			if dirty[v] {
				continue
			}
			for u in 0 .. v_count {
				if adj_dep[v][u] && dirty[u] {
					dirty[v] = true
					changed = true
					break
				}
			}
		}
		if !changed {
			break
		}
	}
	return dirty
}

// Independent brute-force O(V^3) lexicographic topological sort oracle over dirty subset.
// Compares actual target names (independent of DAG topological indices!) so reversed
// lexical-vs-dependency orders (e.g. z -> a) are strictly tested.
fn oracle_bruteforce_canonical_topo(v_count int, names []string, adj_dep [][]bool, dirty []bool) []int {
	mut count := 0
	for i in 0 .. v_count {
		if dirty[i] {
			count++
		}
	}
	mut placed := []bool{len: v_count}
	defer {
		unsafe { placed.free() }
	}
	mut order := []int{cap: count}
	for _ in 0 .. count {
		mut pick := -1
		for v in 0 .. v_count {
			if !dirty[v] || placed[v] {
				continue
			}
			mut ready := true
			for u in 0 .. v_count {
				if dirty[u] && adj_dep[v][u] && !placed[u] {
					ready = false
					break
				}
			}
			if ready && (pick < 0 || names[v] < names[pick]) {
				pick = v
			}
		}
		assert pick >= 0
		placed[pick] = true
		order << pick
	}
	return order
}

fn free_bool_matrix(mut m [][]bool) {
	for i in 0 .. m.len {
		unsafe { m[i].free() }
	}
	unsafe { (&array(&m)).free() }
}

fn make_prefixed_path(prefix string, name string, suffix string) string {
	mut buf := []u8{len: prefix.len + name.len + suffix.len}
	defer {
		unsafe { buf.free() }
	}
	mut pos := 0
	for i in 0 .. prefix.len {
		buf[pos] = prefix[i]
		pos++
	}
	for i in 0 .. name.len {
		buf[pos] = name[i]
		pos++
	}
	for i in 0 .. suffix.len {
		buf[pos] = suffix[i]
		pos++
	}
	return buf.bytestr()
}

fn clone_clean_models(src []CleanTargetModel) []CleanTargetModel {
	return src.clone()
}

fn verify_dag_against_oracle(v_count int, label_perm []int, adj_dep [][]bool, input_perm []int, seed_list []int) ! {
	mut names := []string{cap: v_count}
	for i in 0 .. v_count {
		names << inv_law_name(label_perm[i])
	}
	defer {
		for s in names {
			unsafe { s.free() }
		}
		unsafe { (&array(&names)).free() }
	}

	mut dep_lists := [][]string{len: v_count}
	for v in 0 .. v_count {
		mut dl := []string{cap: v_count}
		for u in 0 .. v_count {
			if adj_dep[v][u] {
				dl << clone_str(names[u])
			}
		}
		dep_lists[v] = dl
	}
	defer {
		for i in 0 .. v_count {
			unsafe { dep_lists[i].free() }
		}
		unsafe { (&array(&dep_lists)).free() }
	}

	mut specs := []BuildTargetSpec{cap: v_count}
	for idx in input_perm {
		specs << BuildTargetSpec{
			name:      names[idx]
			version:   '0.1.0'
			toolchain: inv_law_pin()
			mode:      .gc_none_prod
			isolation: .strict_hermetic
			deps:      dep_lists[idx]
		}
	}
	defer {
		unsafe { (&array(&specs)).free() }
	}

	mut graph := new_build_graph(specs, inv_law_limits())!
	defer {
		graph.destroy()
	}

	// Verify full-graph canonical topological order against independent brute-force oracle.
	mut all_true := []bool{len: v_count, init: true}
	defer {
		unsafe { all_true.free() }
	}
	oracle_full := oracle_bruteforce_canonical_topo(v_count, names, adj_dep, all_true)
	defer {
		unsafe { oracle_full.free() }
	}
	for k in 0 .. v_count {
		assert graph.topo_order_at(k)! == names[oracle_full[k]]
	}

	mut seeds_bool := []bool{len: v_count}
	defer {
		unsafe { seeds_bool.free() }
	}
	mut changed_names := []string{cap: seed_list.len}
	for s in seed_list {
		seeds_bool[s] = true
		changed_names << clone_str(names[s])
	}
	defer {
		unsafe { changed_names.free() }
	}

	mut plan := plan_invalidation(&graph, InvalidationRequest{
		changed_targets:      changed_names
		unknown_input_policy: .reject
	})!
	defer {
		plan.destroy()
	}

	oracle_dirty := oracle_bruteforce_closure(v_count, adj_dep, seeds_bool)
	defer {
		unsafe { oracle_dirty.free() }
	}
	oracle_order := oracle_bruteforce_canonical_topo(v_count, names, adj_dep, oracle_dirty)
	defer {
		unsafe { oracle_order.free() }
	}

	assert plan.invalidated_count() == oracle_order.len
	assert plan.unchanged_count() == v_count - oracle_order.len
	for v in 0 .. v_count {
		assert plan.contains(names[v]) == oracle_dirty[v]
	}
	for k in 0 .. oracle_order.len {
		assert plan.target_at(k)! == names[oracle_order[k]]
	}
}

fn test_law_induced_vs_filtered_canonical_topo_counterexample() ! {
	// Explicit counterexample distinguishing induced G[S] canonical topo order from
	// filtered full-graph order:
	//   z (no deps) -> a (deps: [z]); b (no deps)
	// Full canonical order: [b, z, a] (filtered to {a, b} would be [b, a])
	// Induced canonical order of G[{a, b}] (where z is untouched): [a, b]!
	d_a := ['z']
	specs := [
		BuildTargetSpec{
			name:      'a'
			version:   '0.1.0'
			toolchain: inv_law_pin()
			mode:      .gc_none_prod
			isolation: .strict_hermetic
			deps:      d_a
		},
		BuildTargetSpec{
			name:      'b'
			version:   '0.1.0'
			toolchain: inv_law_pin()
			mode:      .gc_none_prod
			isolation: .strict_hermetic
		},
		BuildTargetSpec{
			name:      'z'
			version:   '0.1.0'
			toolchain: inv_law_pin()
			mode:      .gc_none_prod
			isolation: .strict_hermetic
		},
	]
	chg := ['b', 'a']
	defer {
		unsafe {
			(&array(&d_a)).free()
			specs.free()
			(&array(&chg)).free()
		}
	}
	mut g := new_build_graph(specs, inv_law_limits())!
	defer {
		g.destroy()
	}
	assert g.topo_order_at(0)! == 'b'
	assert g.topo_order_at(1)! == 'z'
	assert g.topo_order_at(2)! == 'a'

	mut p := plan_invalidation(&g, InvalidationRequest{
		changed_targets:      chg
		unknown_input_policy: .reject
	})!
	defer {
		p.destroy()
	}
	assert p.invalidated_count() == 2
	assert p.target_at(0)! == 'a'
	assert p.target_at(1)! == 'b'
	assert p.entry_at(0)!.reason == .direct_target_change
	assert p.entry_at(1)!.reason == .direct_target_change
}

fn test_law_bruteforce_closure_and_canonical_topo_oracle_sparse_dense_diamond_disconnected() ! {
	seed := check.new_seed(90673, 1, .xoshiro256ss_v1) or { panic(err) }
	mut rng := seed.rng() or { panic(err) }

	// 1. Sparse, dense, and disconnected random DAGs with INDEPENDENT random label
	// permutations (so lexical order conflicts with topological order) and permuted insertion order.
	densities := [10, 40, 0]
	defer {
		unsafe { densities.free() }
	}
	for d_idx, pct in densities {
		v_count := 24
		mut adj := [][]bool{len: v_count}
		for i in 0 .. v_count {
			adj[i] = []bool{len: v_count}
		}
		if pct > 0 {
			for v in 1 .. v_count {
				for u in 0 .. v {
					r := int(rng.next_u64() or { panic(err) } % u64(100))
					if r < pct {
						adj[v][u] = true
					}
				}
			}
		} else {
			for comp in 0 .. 3 {
				base := comp * 8
				adj[base + 1][base] = true
				adj[base + 2][base] = true
				adj[base + 3][base + 1] = true
				adj[base + 3][base + 2] = true
				adj[base + 4][base + 3] = true
				adj[base + 5][base + 3] = true
				adj[base + 6][base + 4] = true
				adj[base + 6][base + 5] = true
				adj[base + 7][base + 6] = true
			}
		}

		// Random label permutation decouples topological index from lexical name order!
		mut label_perm := []int{len: v_count, init: index}
		for i := v_count - 1; i > 0; i-- {
			j := int(rng.next_u64() or { panic(err) } % u64(i + 1))
			tmp := label_perm[i]
			label_perm[i] = label_perm[j]
			label_perm[j] = tmp
		}

		mut input_perm := []int{len: v_count, init: index}
		for i := v_count - 1; i > 0; i-- {
			j := int(rng.next_u64() or { panic(err) } % u64(i + 1))
			tmp := input_perm[i]
			input_perm[i] = input_perm[j]
			input_perm[j] = tmp
		}

		for trial in 0 .. 6 {
			n_seeds := 1 + ((trial + d_idx) % 4)
			mut s_list := []int{cap: n_seeds}
			for _ in 0 .. n_seeds {
				s_list << int(rng.next_u64() or { panic(err) } % u64(v_count))
			}
			verify_dag_against_oracle(v_count, label_perm, adj, input_perm, s_list) or {
				unsafe {
					s_list.free()
					label_perm.free()
					input_perm.free()
				}
				free_bool_matrix(mut adj)
				return err
			}
			unsafe { s_list.free() }
		}
		unsafe {
			label_perm.free()
			input_perm.free()
		}
		free_bool_matrix(mut adj)
	}

	// 2. Deep diamond lattice with reversed lexical labels (prerequisites have larger names!)
	v_dia := 15
	mut dia_adj := [][]bool{len: v_dia}
	for i in 0 .. v_dia {
		dia_adj[i] = []bool{len: v_dia}
	}
	for layer in 1 .. 5 {
		for c in 0 .. 3 {
			v := layer * 3 + c
			for p in 0 .. 3 {
				u := (layer - 1) * 3 + p
				dia_adj[v][u] = true
			}
		}
	}
	mut rev_labels := []int{len: v_dia}
	mut rev_perm := []int{len: v_dia}
	for i in 0 .. v_dia {
		rev_labels[i] = v_dia - 1 - i
		rev_perm[i] = v_dia - 1 - i
	}
	dia_seeds := [1, 7]
	verify_dag_against_oracle(v_dia, rev_labels, dia_adj, rev_perm, dia_seeds) or {
		unsafe {
			dia_seeds.free()
			rev_labels.free()
			rev_perm.free()
		}
		free_bool_matrix(mut dia_adj)
		return err
	}
	unsafe {
		dia_seeds.free()
		rev_labels.free()
		rev_perm.free()
	}
	free_bool_matrix(mut dia_adj)
}

// Independent non-circular clean-build oracle model:
// Directly simulates reproducible compilation of every target from raw source bytes,
// compiler strings, flags, explicit dep names, and produced artifact bytes — without
// consulting BuildGraph.self_digest or effective_digest.
struct CleanTargetModel {
	name      string
	compiler  string
	flags_raw string
	src_raw   string
	deps      []int
	gen_deps  []int
}

fn oracle_clean_build_all(models []CleanTargetModel) []inspect.Digest {
	// Models are listed in dependency order (prereqs have smaller indices).
	mut out := []inspect.Digest{len: models.len}
	for i in 0 .. models.len {
		m := models[i]
		mut buf := []u8{cap: 128}
		unsafe { buf.flags.set(.noslices) }
		for b in m.name {
			buf << b
		}
		buf << u8(`|`)
		for b in m.compiler {
			buf << b
		}
		buf << u8(`|`)
		for b in m.flags_raw {
			buf << b
		}
		buf << u8(`|`)
		for b in m.src_raw {
			buf << b
		}
		buf << u8(`|`)
		for d in m.deps {
			buf << u8(`D`)
			for b in models[d].name {
				buf << b
			}
			raw := out[d].bytes()
			for k in 0 .. 32 {
				buf << raw[k]
			}
		}
		for gd in m.gen_deps {
			buf << u8(`G`)
			for b in models[gd].name {
				buf << b
			}
			raw := out[gd].bytes()
			for k in 0 .. 32 {
				buf << raw[k]
			}
		}
		out[i] = inspect.sha256_bytes(buf)
		unsafe { buf.free() }
	}
	return out
}

fn build_graph_from_clean_models(models []CleanTargetModel) !BuildGraph {
	n := models.len
	mut specs := []BuildTargetSpec{cap: n}
	mut dep_arrs := [][]string{len: n}
	mut flag_arrs := [][]string{len: n}
	mut inp_arrs := [][]BuildInput{len: n}
	mut gout_arrs := [][]string{len: n}
	mut gin_arrs := [][]string{len: n}
	defer {
		for i in 0 .. n {
			unsafe {
				dep_arrs[i].free()
				flag_arrs[i].free()
				for k in 0 .. inp_arrs[i].len {
					inp_arrs[i][k].path.free()
				}
				inp_arrs[i].free()
				gout_arrs[i].free()
				gin_arrs[i].free()
			}
		}
		unsafe {
			(&array(&dep_arrs)).free()
			(&array(&flag_arrs)).free()
			(&array(&inp_arrs)).free()
			(&array(&gout_arrs)).free()
			(&array(&gin_arrs)).free()
			specs.free()
		}
	}

	for i in 0 .. n {
		m := models[i]
		mut ds := []string{cap: m.deps.len}
		for d in m.deps {
			ds << clone_str(models[d].name)
		}
		dep_arrs[i] = ds

		mut fs := []string{cap: 1}
		if m.flags_raw != '' {
			fs << clone_str(m.flags_raw)
		}
		flag_arrs[i] = fs

		mut src_bytes := []u8{len: m.src_raw.len}
		for k in 0 .. m.src_raw.len {
			src_bytes[k] = m.src_raw[k]
		}
		src_dig := inspect.sha256_bytes(src_bytes)
		unsafe { src_bytes.free() }
		mut inps := []BuildInput{cap: 1}
		inps << BuildInput{
			path:     make_prefixed_path('src/', m.name, '.v')
			digest:   src_dig
			byte_len: u64(m.src_raw.len)
		}
		inp_arrs[i] = inps

		mut gouts := []string{cap: 1}
		gouts << make_prefixed_path('gen/', m.name, '.gen')
		gout_arrs[i] = gouts

		mut gins := []string{cap: m.gen_deps.len}
		for gd in m.gen_deps {
			gins << make_prefixed_path('gen/', models[gd].name, '.gen')
		}
		gin_arrs[i] = gins

		specs << BuildTargetSpec{
			name:              m.name
			version:           '1.0.0'
			toolchain:         inspect.ToolchainPin{
				v_version:   '0.5.3'
				v_commit:    'c53fad0000000000000000000000000000000001'
				c_compiler:  m.compiler
				target_os:   'linux'
				target_arch: 'x86_64'
			}
			mode:              .gc_none_prod
			isolation:         .strict_hermetic
			flags:             flag_arrs[i]
			deps:              dep_arrs[i]
			inputs:            inp_arrs[i]
			generated_outputs: gout_arrs[i]
			generated_inputs:  gin_arrs[i]
		}
	}
	return new_build_graph(specs, inv_law_limits())
}

fn test_law_non_circular_clean_build_oracle_zero_false_negatives() ! {
	// Baseline 6-target graph:
	// 0: base_lib
	// 1: codegen (dep: base_lib, produces gen/codegen.gen)
	// 2: core    (dep: base_lib, gen_in: gen/codegen.gen)
	// 3: helper  (independent)
	// 4: service (dep: core, helper)
	// 5: sidecar (dep: helper)
	d1 := [0]
	d2 := [0]
	g2 := [1]
	d4 := [2, 3]
	d4_removed := [2] // helper removed!
	d5 := [3]
	d5_added := [3, 0] // base_lib added!
	defer {
		unsafe {
			d1.free()
			d2.free()
			g2.free()
			d4.free()
			d4_removed.free()
			d5.free()
			d5_added.free()
		}
	}

	base_models := [
		CleanTargetModel{
			name:      'base_lib'
			compiler:  'gcc'
			flags_raw: '-O2'
			src_raw:   'v1-base'
		},
		CleanTargetModel{
			name:      'codegen'
			compiler:  'gcc'
			flags_raw: '-O2'
			src_raw:   'v1-gen'
			deps:      d1
		},
		CleanTargetModel{
			name:      'core'
			compiler:  'gcc'
			flags_raw: '-O2'
			src_raw:   'v1-core'
			deps:      d2
			gen_deps:  g2
		},
		CleanTargetModel{
			name:      'helper'
			compiler:  'gcc'
			flags_raw: '-O2'
			src_raw:   'v1-helper'
		},
		CleanTargetModel{
			name:      'service'
			compiler:  'gcc'
			flags_raw: '-O2'
			src_raw:   'v1-svc'
			deps:      d4
		},
		CleanTargetModel{
			name:      'sidecar'
			compiler:  'gcc'
			flags_raw: '-O2'
			src_raw:   'v1-side'
			deps:      d5
		},
	]
	defer {
		unsafe { base_models.free() }
	}
	base_art := oracle_clean_build_all(base_models)
	defer {
		unsafe { base_art.free() }
	}
	mut g_base := build_graph_from_clean_models(base_models)!
	defer {
		g_base.destroy()
	}

	// Mutation scenarios:
	// 0: generated producer source edit (codegen -> core -> service)
	// 1: toolchain change on helper (helper -> service, sidecar)
	// 2: flag change on core (core -> service)
	// 3: removed dependency on service (service only)
	// 4: added dependency on sidecar (sidecar only)
	for scenario in 0 .. 5 {
		mut mut_models := clone_clean_models(base_models)
		match scenario {
			0 {
				mut_models[1] = CleanTargetModel{
					...mut_models[1]
					src_raw: 'v2-gen-updated'
				}
			}
			1 {
				mut_models[3] = CleanTargetModel{
					...mut_models[3]
					compiler: 'clang'
				}
			}
			2 {
				mut_models[2] = CleanTargetModel{
					...mut_models[2]
					flags_raw: '-O3'
				}
			}
			3 {
				mut_models[4] = CleanTargetModel{
					...mut_models[4]
					deps: d4_removed
				}
			}
			else {
				mut_models[5] = CleanTargetModel{
					...mut_models[5]
					deps: d5_added
				}
			}
		}
		mut_art := oracle_clean_build_all(mut_models)
		mut g_mut := build_graph_from_clean_models(mut_models) or {
			unsafe {
				mut_art.free()
				mut_models.free()
			}
			return err
		}
		mut plan := plan_invalidation_diff(&g_base, &g_mut, []string{}, .reject) or {
			g_mut.destroy()
			unsafe {
				mut_art.free()
				mut_models.free()
			}
			return err
		}
		for i in 0 .. mut_models.len {
			actually_changed := !base_art[i].equal(mut_art[i])
			assert plan.contains(mut_models[i].name) == actually_changed
		}
		plan.destroy()
		g_mut.destroy()
		unsafe {
			mut_art.free()
			mut_models.free()
		}
	}

	// Scenario 5: unknown external input under conservative policy rebuilds 100% of targets
	unk := ['external/untracked.h']
	defer {
		unsafe { (&array(&unk)).free() }
	}
	mut p_unk := plan_invalidation_diff(&g_base, &g_base, unk, .rebuild_all_conservative)!
	defer {
		p_unk.destroy()
	}
	assert p_unk.is_full_rebuild()
	assert p_unk.invalidated_count() == base_models.len
}
