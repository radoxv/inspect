module architecture

import base.errors
import check

fn law_limits() GraphLimits {
	return GraphLimits{
		max_nodes:      32
		max_edges:      256
		max_cycles:     32
		max_violations: 128
	}
}

fn edge_exists(edges []DependencyEdge, u string, v string) bool {
	for e in edges {
		if e.from_module == u && e.to_module == v {
			return true
		}
	}
	return false
}

fn check_dag_transitive_pair(g &DependencyGraph, e DependencyEdge) ! {
	mut du := g.transitive_deps(e.from_module)!
	defer {
		du.destroy()
	}
	mut dv := g.transitive_deps(e.to_module)!
	defer {
		dv.destroy()
	}
	mut v_in_du := false
	for k in 0 .. du.len() {
		if du.at(k)! == e.to_module {
			v_in_du = true
			break
		}
	}
	assert v_in_du
	for kv in 0 .. dv.len() {
		tv := dv.at(kv)!
		mut found := false
		for ku in 0 .. du.len() {
			if du.at(ku)! == tv {
				found = true
				break
			}
		}
		assert found
	}
}

fn run_dag_trial(node_names []string, base_seed check.Seed, trial_idx u64) ! {
	sub := base_seed.derive(trial_idx)!
	mut rng := sub.rng()!
	r0 := rng.next_u64()!
	n := 4 + int(r0 % 5) // 4..8
	mut mods := []string{cap: n}
	defer {
		unsafe { (&array(&mods)).free() }
	}
	for i in 0 .. n {
		mods << node_names[i]
	}
	mut edges := []DependencyEdge{cap: n * n}
	defer {
		unsafe { edges.free() }
	}
	for i in 0 .. n {
		for j in (i + 1) .. n {
			r1 := rng.next_u64()!
			if (r1 & 3) == 0 {
				edges << DependencyEdge{
					from_module: node_names[i]
					to_module:   node_names[j]
				}
			}
		}
	}

	mut g := from_edges(mods, edges, law_limits())!
	defer {
		g.destroy()
	}
	assert g.is_acyclic()
	assert g.cycle_count() == 0

	mut topo := g.topological_order()!
	defer {
		topo.destroy()
	}
	assert topo.len() == n

	// Independent oracle: for every edge (u -> v), pos(u) < pos(v).
	for e in edges {
		mut pos_u := -1
		mut pos_v := -1
		for k in 0 .. topo.len() {
			mk := topo.at(k)!
			if mk == e.from_module {
				pos_u = k
			}
			if mk == e.to_module {
				pos_v = k
			}
		}
		assert pos_u >= 0 && pos_v >= 0 && pos_u < pos_v
	}

	// Transitive closure monotonicity: if u -> v then transitive_deps(v) subset of transitive_deps(u).
	for e in edges {
		check_dag_transitive_pair(&g, e)!
	}
}

fn test_law_random_dag_topological_precedence_and_transitive_monotonicity() ! {
	seed := check.new_seed(101, 7, .xoshiro256ss_v1)!
	node_names := ['m0', 'm1', 'm2', 'm3', 'm4', 'm5', 'm6', 'm7']
	defer {
		unsafe { (&array(&node_names)).free() }
	}
	for trial in 0 .. 20 {
		run_dag_trial(node_names, seed, u64(trial))!
	}
}

fn run_cycle_trial(node_names []string, base_seed check.Seed, trial_idx u64) ! {
	sub := base_seed.derive(trial_idx)!
	mut rng := sub.rng()!
	r0 := rng.next_u64()!
	n := 3 + int(r0 % 4) // 3..6
	mut mods := []string{cap: n}
	defer {
		unsafe { (&array(&mods)).free() }
	}
	for i in 0 .. n {
		mods << node_names[i]
	}
	mut edges := []DependencyEdge{cap: n + 1}
	defer {
		unsafe { edges.free() }
	}
	for i in 0 .. (n - 1) {
		edges << DependencyEdge{
			from_module: node_names[i]
			to_module:   node_names[i + 1]
		}
	}
	// Inject a guaranteed back-edge from n-1 to 0
	edges << DependencyEdge{
		from_module: node_names[n - 1]
		to_module:   node_names[0]
	}

	mut g := from_edges(mods, edges, law_limits())!
	defer {
		g.destroy()
	}
	assert !g.is_acyclic()
	assert g.cycle_count() >= 1

	// Independent cycle-edge oracle: every cycle is closed and every hop is a real edge.
	for ci in 0 .. g.cycle_count() {
		cp := g.cycle_at(ci)!
		assert cp.modules.len >= 2
		assert cp.modules[0] == cp.modules[cp.modules.len - 1]
		for hi in 0 .. (cp.modules.len - 1) {
			assert edge_exists(edges, cp.modules[hi], cp.modules[hi + 1])
		}
	}

	if mut tl := g.topological_order() {
		tl.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_cycle_detected
		errors.destroy_error(err)
	}
}

fn test_law_back_edge_injection_produces_valid_cycle_oracle() ! {
	seed := check.new_seed(202, 9, .xoshiro256ss_v1)!
	node_names := ['n0', 'n1', 'n2', 'n3', 'n4', 'n5']
	defer {
		unsafe { (&array(&node_names)).free() }
	}
	for trial in 0 .. 15 {
		run_cycle_trial(node_names, seed, u64(trial))!
	}
}
