module bom

import base.errors
import check
import codec.json as cjson

fn law_bom_limits() BomLimits {
	return BomLimits{
		max_nodes:       64
		max_edges:       512
		max_scenarios:   32
		max_exceptions:  64
		max_json_bytes:  262144
		max_diagnostics: 256
	}
}

fn law_node_names() []string {
	return ['m00', 'm01', 'm02', 'm03', 'm04', 'm05', 'm06', 'm07', 'm08', 'm09', 'm10', 'm11']
}

fn oracle_adj_has(adj []bool, n int, u int, v int) bool {
	return adj[u * n + v]
}

// Independent Floyd-Warshall + iterative DP oracle for transitive closure & max DAG depth.
fn oracle_dag_metrics(n int, adj []bool) (int, int, []bool) {
	mut reach := []bool{len: n * n, init: false}
	for i in 0 .. (n * n) {
		reach[i] = adj[i]
	}
	for k in 0 .. n {
		for i in 0 .. n {
			if reach[i * n + k] {
				for j in 0 .. n {
					if reach[k * n + j] {
						reach[i * n + j] = true
					}
				}
			}
		}
	}
	mut pairs := 0
	for i in 0 .. (n * n) {
		if reach[i] {
			pairs++
		}
	}
	// Iterative relaxation for longest path length in a DAG.
	mut depth := []int{len: n, init: 0}
	defer {
		unsafe { depth.free() }
	}
	for _ in 0 .. n {
		mut changed := false
		for u in 0 .. n {
			for v in 0 .. n {
				if adj[u * n + v] && depth[v] + 1 > depth[u] {
					depth[u] = depth[v] + 1
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}
	mut max_d := 0
	for d in depth {
		if d > max_d {
			max_d = d
		}
	}
	return pairs, max_d, reach
}

// Independent BFS shortest distance from src to dst on an unweighted digraph (-1 if unreachable).
fn oracle_shortest_dist(n int, adj []bool, src int, dst int) int {
	if src == dst {
		return 0
	}
	mut dist := []int{len: n, init: -1}
	mut q := []int{len: n, init: 0}
	defer {
		unsafe {
			dist.free()
			q.free()
		}
	}
	dist[src] = 0
	mut head := 0
	mut tail := 0
	q[tail] = src
	tail++
	for head < tail {
		u := q[head]
		head++
		for v in 0 .. n {
			if adj[u * n + v] && dist[v] < 0 {
				dist[v] = dist[u] + 1
				if v == dst {
					return dist[v]
				}
				q[tail] = v
				tail++
			}
		}
	}
	return -1
}

fn run_dag_and_permutation_trial(names []string, base_seed check.Seed, trial u64) ! {
	sub := base_seed.derive(trial)!
	mut rng := sub.rng()!
	r0 := rng.next_u64()!
	n := 4 + int(r0 % 7) // 4..10 nodes

	mut adj := []bool{len: n * n, init: false}
	mut att := []bool{len: n, init: false}
	defer {
		unsafe {
			adj.free()
			att.free()
		}
	}
	for i in 0 .. n {
		ra := rng.next_u64()!
		att[i] = (ra & 3) != 0 // 75% attested
		for j in (i + 1) .. n {
			re := rng.next_u64()!
			if (re & 3) == 0 {
				adj[i * n + j] = true
			}
		}
	}

	// Build canonical spec and reversed/permuted spec to verify permutation invariance.
	mut specs_a := []LibrarySpec{cap: n}
	mut specs_b := []LibrarySpec{cap: n}
	defer {
		for mut s in specs_a {
			unsafe { (&array(&s.dependencies)).free() }
		}
		unsafe { specs_a.free() }
		for mut s in specs_b {
			unsafe { (&array(&s.dependencies)).free() }
		}
		unsafe { specs_b.free() }
	}
	for i in 0 .. n {
		mut d_a := []string{cap: n}
		for j in 0 .. n {
			if adj[i * n + j] {
				d_a << names[j]
			}
		}
		specs_a << LibrarySpec{
			module_name:   names[i]
			repo:          'example/repo'
			tag:           'v0.1.0'
			dependencies:  d_a
			slsa_attested: att[i]
			provenance:    if att[i] { 'attested' } else { 'historical' }
		}
	}
	for k := n - 1; k >= 0; k-- {
		mut d_b := []string{cap: n}
		for j := n - 1; j >= 0; j-- {
			if adj[k * n + j] {
				d_b << names[j]
			}
		}
		specs_b << LibrarySpec{
			module_name:   names[k]
			repo:          'example/repo'
			tag:           'v0.1.0'
			dependencies:  d_b
			slsa_attested: att[k]
			provenance:    if att[k] { 'attested' } else { 'historical' }
		}
	}

	lim := law_bom_limits()
	mut m_a := new_manifest(ManifestSpec{
		schema_version: bom_schema_version
		organization:   'org-law'
		libraries:      specs_a
	}, lim)!
	defer {
		m_a.destroy()
	}
	mut m_b := new_manifest(ManifestSpec{
		schema_version: bom_schema_version
		organization:   'org-law'
		libraries:      specs_b
	}, lim)!
	defer {
		m_b.destroy()
	}

	// Law 1: Permutation invariance on canonical digest.
	assert m_a.manifest_digest().equal(m_b.manifest_digest())

	mut pol := no_policy()
	defer {
		pol.destroy()
	}
	mut smoke := empty_smoke_matrix()
	defer {
		smoke.destroy()
	}
	opts := AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}
	mut rep_a := analyze(&m_a, &pol, &smoke, opts, lim)!
	defer {
		rep_a.destroy()
	}
	mut rep_b := analyze(&m_b, &pol, &smoke, opts, lim)!
	defer {
		rep_b.destroy()
	}

	// Law 1b: Byte-for-byte identical JSON serialization across input permutations.
	json_a := rep_a.to_json(lim.max_json_bytes)!
	defer {
		unsafe { json_a.free() }
	}
	json_b := rep_b.to_json(lim.max_json_bytes)!
	defer {
		unsafe { json_b.free() }
	}
	assert json_a == json_b

	// Law 2: Independent Floyd-Warshall + DP oracle parity.
	oracle_pairs, oracle_depth, reach := oracle_dag_metrics(n, adj)
	defer {
		unsafe { reach.free() }
	}
	gm := rep_a.graph_metrics()
	assert gm.acyclic && gm.complete && gm.has_dag_metrics
	assert gm.nodes_count == n
	assert gm.transitive_pairs_count == oracle_pairs
	assert gm.max_dag_depth == oracle_depth

	// Law 3: Shortest unattested path & all_flags parity against independent BFS oracle.
	assert rep_a.module_chain_count() == n
	for u in 0 .. n {
		ch := rep_a.module_chain_at(u)!
		assert ch.signature_check == .not_run
		mut expected_deps := 0
		mut expected_unatt := 0
		for v in 0 .. n {
			if reach[u * n + v] {
				expected_deps++
				if !att[v] {
					expected_unatt++
				}
			}
		}
		if !att[u] {
			expected_unatt++
		}
		assert ch.transitive_dep_count == expected_deps
		assert ch.unattested_paths.len == expected_unatt
		assert ch.all_flags == (expected_unatt == 0)

		for up in ch.unattested_paths {
			assert up.path.len == up.hops + 1
			assert up.path[0] == names[u]
			assert up.path[up.path.len - 1] == up.target_module
			// Verify every hop is a real BOM edge and length equals independent BFS shortest distance.
			mut target_idx := -1
			for k in 0 .. n {
				if names[k] == up.target_module {
					target_idx = k
					break
				}
			}
			assert target_idx >= 0 && !att[target_idx]
			assert up.hops == oracle_shortest_dist(n, adj, u, target_idx)
			for step in 0 .. (up.path.len - 1) {
				mut a_idx := -1
				mut b_idx := -1
				for k in 0 .. n {
					if names[k] == up.path[step] {
						a_idx = k
					}
					if names[k] == up.path[step + 1] {
						b_idx = k
					}
				}
				assert a_idx >= 0 && b_idx >= 0 && oracle_adj_has(adj, n, a_idx, b_idx)
			}
		}
	}

	// Law 4: to_json_into parity with to_json & strict RFC 8259 parseability.
	mut dst := []u8{len: json_a.len}
	defer {
		unsafe { dst.free() }
	}
	written := rep_a.to_json_into(mut dst, lim.max_json_bytes)!
	assert written == json_a.len
	for i in 0 .. written {
		assert dst[i] == json_a[i]
	}
	mut parsed := cjson.parse(dst, cjson.JsonLimits{
		max_bytes:        lim.max_json_bytes
		max_depth:        16
		max_tokens:       100000
		max_string_bytes: lim.max_json_bytes
		max_members:      10000
	}, .reject)!
	parsed.destroy()
}

// Independent brute-force DFS oracle returning the exact lexicographically
// smallest shortest simple directed cycle [v0, ..., vk-1, v0] (empty if acyclic).
fn oracle_lex_min_shortest_cycle(n int, adj []bool) []int {
	for u in 0 .. n {
		if adj[u * n + u] {
			mut s := []int{cap: 2}
			s << u
			s << u
			return s
		}
	}
	mut best := []int{cap: n + 1}
	mut best_edges := n + 1
	mut path := []int{len: n + 1, init: 0}
	mut used := []bool{len: n, init: false}
	// Iterative DFS stack frames: (depth, next_neighbor_to_try)
	mut st_node := []int{len: n + 1, init: 0}
	mut st_next := []int{len: n + 1, init: 0}
	defer {
		unsafe {
			path.free()
			used.free()
			st_node.free()
			st_next.free()
		}
	}

	for start in 0 .. n {
		for i in 0 .. n {
			used[i] = false
		}
		used[start] = true
		path[0] = start
		mut sp := 0
		st_node[0] = start
		st_next[0] = start
		for sp >= 0 {
			u := st_node[sp]
			v := st_next[sp]
			if v >= n {
				used[u] = false
				sp--
				continue
			}
			st_next[sp] = v + 1
			if !adj[u * n + v] {
				continue
			}
			if v == start {
				edges := sp + 1
				clen := edges + 1
				path[edges] = start
				mut better := best.len == 0 || edges < best_edges
				if !better && edges == best_edges {
					for k in 0 .. clen {
						if path[k] != best[k] {
							better = path[k] < best[k]
							break
						}
					}
				}
				if better {
					best.clear()
					for k in 0 .. clen {
						best << path[k]
					}
					best_edges = edges
				}
				continue
			}
			if v > start && !used[v] && sp + 2 <= best_edges {
				used[v] = true
				sp++
				path[sp] = v
				st_node[sp] = v
				st_next[sp] = start
			}
		}
	}
	return best
}

fn run_cycle_oracle_trial(names []string, base_seed check.Seed, trial u64, allow_self_loops bool) ! {
	sub := base_seed.derive(trial)!
	mut rng := sub.rng()!
	r0 := rng.next_u64()!
	n := 4 + int(r0 % 5) // 4..8 nodes

	mut adj := []bool{len: n * n, init: false}
	defer {
		unsafe { adj.free() }
	}
	for i in 0 .. n {
		for j in 0 .. n {
			if !allow_self_loops && i == j {
				continue
			}
			re := rng.next_u64()!
			if (re % 4) == 0 {
				adj[i * n + j] = true
			}
		}
	}

	mut specs := []LibrarySpec{cap: n}
	defer {
		for mut s in specs {
			unsafe { (&array(&s.dependencies)).free() }
		}
		unsafe { specs.free() }
	}
	for i in 0 .. n {
		mut deps := []string{cap: n}
		for j in 0 .. n {
			if adj[i * n + j] {
				deps << names[j]
			}
		}
		specs << LibrarySpec{
			module_name:   names[i]
			tag:           'v0.1.0'
			dependencies:  deps
			slsa_attested: true
			provenance:    'attested'
		}
	}

	lim := law_bom_limits()
	mut m := new_manifest(ManifestSpec{
		schema_version: bom_schema_version
		libraries:      specs
	}, lim)!
	defer {
		m.destroy()
	}
	mut pol := no_policy()
	defer {
		pol.destroy()
	}
	mut smoke := empty_smoke_matrix()
	defer {
		smoke.destroy()
	}
	opts := AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}
	mut rep := analyze(&m, &pol, &smoke, opts, lim)!
	defer {
		rep.destroy()
	}

	expected_cyc := oracle_lex_min_shortest_cycle(n, adj)
	defer {
		unsafe { expected_cyc.free() }
	}
	if expected_cyc.len == 0 {
		assert rep.is_acyclic()
		assert rep.shortest_cycle().len == 0
		assert rep.shortest_cycle_text() == ''
	} else {
		assert !rep.is_acyclic()
		assert !rep.passed()
		cyc := rep.shortest_cycle()
		assert cyc.len == expected_cyc.len
		for k in 0 .. cyc.len {
			assert cyc[k] == names[expected_cyc[k]]
		}
		if _ := rep.verify_gate() {
			assert false
		} else {
			assert errors.code_of(err) == err_cycle_detected
			errors.destroy_error(err)
		}
	}
}

fn test_bom_dag_and_permutation_laws() ! {
	names := law_node_names()
	defer {
		unsafe { (&array(&names)).free() }
	}
	seed := check.new_seed(401, 11, .xoshiro256ss_v1)!
	for trial in 0 .. 32 {
		run_dag_and_permutation_trial(names, seed, u64(trial))!
	}
}

fn test_bom_shortest_cycle_oracle_laws() ! {
	names := law_node_names()
	defer {
		unsafe { (&array(&names)).free() }
	}
	seed := check.new_seed(402, 13, .xoshiro256ss_v1)!
	// 40 loop-free trials exercise multi-node shortest-cycle & exact lex-min tie-breaking;
	// 16 trials with self-loops allowed exercise length-1 self-loop dominance.
	for trial in 0 .. 40 {
		run_cycle_oracle_trial(names, seed, u64(trial), false)!
	}
	for trial in 40 .. 56 {
		run_cycle_oracle_trial(names, seed, u64(trial), true)!
	}
}

fn test_bom_attestation_and_smoke_monotonicity_laws() ! {
	// Flipping a module from unattested -> attested never shrinks all_positive_chains.
	lim := law_bom_limits()
	base_deps := []string{}
	leaf_deps := ['alpha']
	top_deps := ['beta']
	defer {
		unsafe {
			(&array(&leaf_deps)).free()
			(&array(&top_deps)).free()
		}
	}
	libs_before := [
		LibrarySpec{
			module_name:   'alpha'
			tag:           'v0.1.0'
			dependencies:  base_deps
			slsa_attested: false
			provenance:    'legacy'
		},
		LibrarySpec{
			module_name:   'beta'
			tag:           'v0.1.0'
			dependencies:  leaf_deps
			slsa_attested: true
			provenance:    'signed'
		},
		LibrarySpec{
			module_name:   'gamma'
			tag:           'v0.1.0'
			dependencies:  top_deps
			slsa_attested: true
			provenance:    'signed'
		},
	]
	libs_after := [
		LibrarySpec{
			module_name:   'alpha'
			tag:           'v0.1.0'
			dependencies:  base_deps
			slsa_attested: true
			provenance:    'signed'
		},
		LibrarySpec{
			module_name:   'beta'
			tag:           'v0.1.0'
			dependencies:  leaf_deps
			slsa_attested: true
			provenance:    'signed'
		},
		LibrarySpec{
			module_name:   'gamma'
			tag:           'v0.1.0'
			dependencies:  top_deps
			slsa_attested: true
			provenance:    'signed'
		},
	]
	defer {
		unsafe {
			libs_before.free()
			libs_after.free()
		}
	}
	mut m1 := new_manifest(ManifestSpec{
		schema_version: bom_schema_version
		libraries:      libs_before
	}, lim)!
	defer {
		m1.destroy()
	}
	mut m2 := new_manifest(ManifestSpec{
		schema_version: bom_schema_version
		libraries:      libs_after
	}, lim)!
	defer {
		m2.destroy()
	}
	mut pol := no_policy()
	defer {
		pol.destroy()
	}
	roots_s1 := ['beta']
	ex_s1 := ['alpha']
	roots_s2 := ['gamma']
	ex_s2 := ['gamma']
	scs_one := [
		SmokeScenarioSpec{
			name:              's1'
			root_modules:      roots_s1
			exercised_modules: ex_s1
		},
	]
	scs_two := [
		SmokeScenarioSpec{
			name:              's1'
			root_modules:      roots_s1
			exercised_modules: ex_s1
		},
		SmokeScenarioSpec{
			name:              's2'
			root_modules:      roots_s2
			exercised_modules: ex_s2
		},
	]
	defer {
		unsafe {
			(&array(&roots_s1)).free()
			(&array(&ex_s1)).free()
			(&array(&roots_s2)).free()
			(&array(&ex_s2)).free()
			scs_one.free()
			scs_two.free()
		}
	}
	mut sm1 := new_smoke_matrix(SmokeMatrixSpec{
		schema_version: smoke_schema_version
		scenarios:      scs_one
	}, lim)!
	defer {
		sm1.destroy()
	}
	mut sm2 := new_smoke_matrix(SmokeMatrixSpec{
		schema_version: smoke_schema_version
		scenarios:      scs_two
	}, lim)!
	defer {
		sm2.destroy()
	}
	opts := AnalysisOptions{
		attestation_mode:        .informative
		installed_coverage_gate: .from_policy
		exercised_coverage_gate: .from_policy
	}
	mut r1 := analyze(&m1, &pol, &sm1, opts, lim)!
	defer {
		r1.destroy()
	}
	mut r2 := analyze(&m2, &pol, &sm1, opts, lim)!
	defer {
		r2.destroy()
	}
	mut r3 := analyze(&m2, &pol, &sm2, opts, lim)!
	defer {
		r3.destroy()
	}
	assert r1.all_positive_chains().len == 0
	assert r2.all_positive_chains().len == 3
	assert r2.installed_union().len == 2
	assert r3.installed_union().len == 3
	assert r2.exercised_union().len == 1
	assert r3.exercised_union().len == 2
}
