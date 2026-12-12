module spec

import check
import state

fn law_pred_non_bad(st &ModelState, _ voidptr) bool {
	return st.values.len > 0 && st.values[0] != 1
}

// Independent BFS shortest-path oracle over finite graphs.
fn oracle_bfs_shortest_violation(n int, adj [][]int, bad []bool) int {
	mut dist := []int{len: n, cap: n, init: -1}
	mut q := []int{cap: n}
	defer {
		unsafe {
			dist.free()
			q.free()
		}
	}
	dist[0] = 0
	if bad[0] {
		return 0
	}
	q << 0
	mut head := 0
	for head < q.len {
		u := q[head]
		head++
		for v in adj[u] {
			if dist[v] < 0 {
				dist[v] = dist[u] + 1
				if bad[v] {
					return dist[v]
				}
				q << v
			}
		}
	}
	return -1
}

fn test_law_bfs_shortest_path_and_replay_soundness() {
	seed := check.new_seed(1337, 7, .xoshiro256ss_v1) or { panic(err) }
	mut rng := seed.rng() or { panic(err) }
	init_ids := [u64(1)]
	props := [
		PropertySpec{
			name:      'no_bad'
			kind:      .safety
			expr_text: 'v != 1'
			predicate: law_pred_non_bad
		},
	]
	limits := ModelLimits{
		max_states:      64
		max_transitions: 256
		max_properties:  8
	}
	defer {
		unsafe {
			init_ids.free()
			props.free()
		}
	}

	for _ in 0 .. 40 {
		n := 5 + int((rng.next_u64() or { panic(err) }) % 6)
		mut states := []ModelState{cap: n}
		mut bad := []bool{len: n, cap: n}
		mut adj := [][]int{len: n, cap: n}
		for i in 0 .. n {
			is_bad := i > 0 && ((rng.next_u64() or { panic(err) }) % 4) == 0
			bad[i] = is_bad
			mut v := []i64{len: 1, cap: 1}
			v[0] = if is_bad { i64(1) } else { i64(0) }
			states << ModelState{
				id:       u64(i + 1)
				revision: state.new_revision(u64(i + 1))
				label:    's'
				values:   v
			}
			adj[i] = []int{cap: n}
		}

		mut edges := []TransitionEdge{cap: n * n}
		for u in 0 .. n {
			for v in 0 .. n {
				if u != v && ((rng.next_u64() or { panic(err) }) % 3) == 0 {
					adj[u] << v
					edges << TransitionEdge{
						from_state: u64(u + 1)
						action:     'e'
						to_state:   u64(v + 1)
					}
				}
			}
		}

		mut m := &Model{}
		unsafe {
			*m = new_model('law_model', 1, init_ids, states, edges, props, limits) or {
				panic(err)
			}
		}
		mut rep := &ExploreReport{}
		unsafe {
			*rep = check_model(m, BoundPolicy{
				max_states:      64
				max_depth:       32
				max_transitions: 256
				search_order:    .bfs
				revision_policy: .unchecked
			}) or { panic(err) }
		}

		expected_dist := oracle_bfs_shortest_violation(n, adj, bad)
		if expected_dist < 0 {
			assert rep.verdict() == .passed_bounded
			assert !rep.has_counterexample()
		} else {
			assert rep.verdict() == .violated
			assert rep.has_counterexample()
			cex := rep.counterexample_view() or { panic('missing cex') }
			assert cex.depth == expected_dist
			assert rep.replay_counterexample(m) or { panic(err) }
		}

		// Digest invariance under reversed state and transition order.
		mut rev_states := []ModelState{cap: n}
		mut si := n - 1
		for si >= 0 {
			st := states[si]
			mut rv := []i64{len: 1, cap: 1}
			rv[0] = st.values[0]
			rev_states << ModelState{
				id:       st.id
				revision: st.revision
				label:    st.label
				values:   rv
			}
			si--
		}
		mut rev_edges := []TransitionEdge{cap: edges.len}
		mut ei := edges.len - 1
		for ei >= 0 {
			rev_edges << edges[ei]
			ei--
		}
		mut m_rev := &Model{}
		unsafe {
			*m_rev = new_model('law_model', 1, init_ids, rev_states, rev_edges, props,
				limits) or { panic(err) }
		}
		assert m.model_digest().equal(m_rev.model_digest())

		m_rev.destroy()
		rep.destroy()
		m.destroy()
		unsafe {
			free(rep)
			free(m_rev)
			free(m)
		}
		unsafe {
			if rev_states.cap > 0 {
				for i in 0 .. rev_states.len {
					if rev_states[i].values.cap > 0 {
						rev_states[i].values.free()
					}
				}
				rev_states.clear()
				rev_states.free()
			}
			if rev_edges.cap > 0 {
				rev_edges.free()
			}
			if states.cap > 0 {
				for i in 0 .. states.len {
					if states[i].values.cap > 0 {
						states[i].values.free()
					}
				}
				states.clear()
				states.free()
			}
			if edges.cap > 0 {
				edges.free()
			}
			if bad.cap > 0 {
				bad.free()
			}
			if adj.cap > 0 {
				for i in 0 .. adj.len {
					if adj[i].cap > 0 {
						adj[i].free()
					}
				}
				adj.clear()
				adj.free()
			}
		}
	}
}
