// Opt-in Tarjan SCC condensation and differential worklist propagation for
// inspect.effects. Preserves audit() round-robin semantics identically while
// providing O(V + E) iterative propagation in a single condensation pass
// (fixpoint_iterations() == 1; bit-exact parity with audit() whenever round-robin
// converges within policy.max_fixpoint_iters).
module effects

import inspect

// PropagationMode selects the call-graph effect propagation engine (fail-closed on .unset).
pub enum PropagationMode {
	unset
	round_robin_fixpoint
	scc_worklist
}

struct SccGraph {
	scc_count int
mut:
	comp      []int
	scc_start []int
	scc_order []int
}

fn (mut g SccGraph) free_all() {
	unsafe {
		g.comp.free()
		g.scc_start.free()
		g.scc_order.free()
	}
}

struct SccPropStats {
	scc_count      int
	worklist_steps int
}

// build_resolved_forward_csr constructs a flat CSR adjacency list of resolved
// callable call edges (caller u -> callee v, skipping trivial self-loops u == v).
fn build_resolved_forward_csr(n_fns int, decl_to_fn []int, graph &inspect.CallGraph) !([]int, []int) {
	edge_count := graph.edge_count()
	mut deg := []int{len: n_fns, init: 0}
	mut head := []int{len: n_fns + 1, init: 0}
	mut ok := false
	defer {
		unsafe { deg.free() }
		if !ok {
			unsafe { head.free() }
		}
	}

	mut total := 0
	for i in 0 .. edge_count {
		edge := graph.edge_at(i)!
		if edge.caller_decl_id < 0 || edge.caller_decl_id >= decl_to_fn.len {
			continue
		}
		if edge.callee_decl_id < 0 || edge.callee_decl_id >= decl_to_fn.len {
			continue
		}
		u := decl_to_fn[edge.caller_decl_id]
		v := decl_to_fn[edge.callee_decl_id]
		if u < 0 || v < 0 || u == v {
			continue
		}
		deg[u]++
		total++
	}
	for u in 0 .. n_fns {
		head[u + 1] = head[u] + deg[u]
	}

	mut to := []int{len: total, init: 0}
	mut pos := []int{len: n_fns, init: 0}
	defer {
		unsafe { pos.free() }
		if !ok {
			unsafe { to.free() }
		}
	}
	for u in 0 .. n_fns {
		pos[u] = head[u]
	}
	for i in 0 .. edge_count {
		edge := graph.edge_at(i)!
		if edge.caller_decl_id < 0 || edge.caller_decl_id >= decl_to_fn.len {
			continue
		}
		if edge.callee_decl_id < 0 || edge.callee_decl_id >= decl_to_fn.len {
			continue
		}
		u := decl_to_fn[edge.caller_decl_id]
		v := decl_to_fn[edge.callee_decl_id]
		if u < 0 || v < 0 || u == v {
			continue
		}
		to[pos[u]] = v
		pos[u]++
	}

	ok = true
	return head, to
}

// tarjan_scc_iterative partitions vertices 0..n_fns-1 into strongly connected
// components using explicit heap stacks (zero recursion; safe on 50k+ chains).
// Emits SCC IDs in reverse topological order of the forward call graph:
// for every cross-SCC call edge u -> v (caller -> callee), comp[v] < comp[u].
fn tarjan_scc_iterative(n_fns int, head []int, to []int) SccGraph {
	mut disc := []int{len: n_fns, init: -1}
	mut low := []int{len: n_fns, init: 0}
	mut on_stack := []bool{len: n_fns, init: false}
	mut comp := []int{len: n_fns, init: -1}
	mut t_stack := []int{cap: n_fns}
	unsafe { t_stack.flags.set(.noslices) }
	mut dfs_u := []int{cap: n_fns}
	unsafe { dfs_u.flags.set(.noslices) }
	mut dfs_e := []int{cap: n_fns}
	unsafe { dfs_e.flags.set(.noslices) }
	mut scc_start := []int{cap: n_fns + 1}
	unsafe { scc_start.flags.set(.noslices) }
	mut scc_order := []int{cap: n_fns}
	unsafe { scc_order.flags.set(.noslices) }
	defer {
		unsafe {
			disc.free()
			low.free()
			on_stack.free()
			t_stack.free()
			dfs_u.free()
			dfs_e.free()
		}
	}

	mut timer := 0
	mut scc_count := 0
	scc_start << 0

	for root in 0 .. n_fns {
		if disc[root] != -1 {
			continue
		}
		disc[root] = timer
		low[root] = timer
		timer++
		t_stack << root
		on_stack[root] = true
		dfs_u << root
		dfs_e << head[root]

		for dfs_u.len > 0 {
			top := dfs_u.len - 1
			u := dfs_u[top]
			ei := dfs_e[top]
			if ei < head[u + 1] {
				dfs_e[top] = ei + 1
				v := to[ei]
				if disc[v] == -1 {
					disc[v] = timer
					low[v] = timer
					timer++
					t_stack << v
					on_stack[v] = true
					dfs_u << v
					dfs_e << head[v]
				} else if on_stack[v] {
					if disc[v] < low[u] {
						low[u] = disc[v]
					}
				}
			} else {
				dfs_u.pop()
				dfs_e.pop()
				if low[u] == disc[u] {
					cid := scc_count
					scc_count++
					for {
						w := t_stack.pop()
						on_stack[w] = false
						comp[w] = cid
						scc_order << w
						if w == u {
							break
						}
					}
					scc_start << scc_order.len
				}
				if dfs_u.len > 0 {
					parent := dfs_u[dfs_u.len - 1]
					if low[u] < low[parent] {
						low[parent] = low[u]
					}
				}
			}
		}
	}

	return SccGraph{
		scc_count: scc_count
		comp:      comp
		scc_start: scc_start
		scc_order: scc_order
	}
}

// propagate_scc_worklist condenses the call graph into Tarjan SCCs in
// callee-before-caller topological order and propagates differential bitmask
// deltas in O(V + E) time with early exit once all known bits are saturated.
fn propagate_scc_worklist(n_fns int, decl_to_fn []int, direct_masks []u32, graph &inspect.CallGraph, mut trans_masks []u32) !SccPropStats {
	if n_fns == 0 {
		return SccPropStats{
			scc_count:      0
			worklist_steps: 0
		}
	}

	head, to := build_resolved_forward_csr(n_fns, decl_to_fn, graph)!
	defer {
		unsafe {
			head.free()
			to.free()
		}
	}

	mut scc := tarjan_scc_iterative(n_fns, head, to)
	defer {
		scc.free_all()
	}

	k := scc.scc_count
	mut scc_mask := []u32{len: k, init: u32(0)}
	defer {
		unsafe { scc_mask.free() }
	}

	mut wl_steps := 0
	for c in 0 .. k {
		start := scc.scc_start[c]
		end := scc.scc_start[c + 1]
		mut acc := u32(0)
		for oi in start .. end {
			acc |= direct_masks[scc.scc_order[oi]]
		}
		if acc != effect_all_known_mask {
			for oi in start .. end {
				u := scc.scc_order[oi]
				for ei in head[u] .. head[u + 1] {
					cv := scc.comp[to[ei]]
					if cv < c {
						callee_bits := scc_mask[cv]
						if (callee_bits & ~acc) != u32(0) {
							acc |= callee_bits
							if acc == effect_all_known_mask {
								break
							}
						}
					}
				}
				if acc == effect_all_known_mask {
					break
				}
			}
		}
		scc_mask[c] = acc
		if acc != u32(0) {
			wl_steps++
		}
		for oi in start .. end {
			trans_masks[scc.scc_order[oi]] = acc
		}
	}

	return SccPropStats{
		scc_count:      k
		worklist_steps: wl_steps
	}
}

// propagation_mode returns the propagation engine used to produce r, or .unset if uninitialized.
pub fn (r &EffectAuditReport) propagation_mode() PropagationMode {
	if !r.initialized {
		return .unset
	}
	return r.prop_mode
}

// scc_count returns the number of condensed Tarjan SCCs computed under
// PropagationMode.scc_worklist, or 0 for round_robin_fixpoint / uninitialized reports.
pub fn (r &EffectAuditReport) scc_count() int {
	if !r.initialized {
		return 0
	}
	return r.sccs
}

// worklist_steps returns the number of active non-empty SCCs propagated under
// PropagationMode.scc_worklist, or 0 for round_robin_fixpoint / uninitialized reports.
pub fn (r &EffectAuditReport) worklist_steps() int {
	if !r.initialized {
		return 0
	}
	return r.wl_steps
}
