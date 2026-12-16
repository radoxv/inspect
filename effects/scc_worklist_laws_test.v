module effects

import check
import inspect

fn scc_law_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn scc_law_limits(n int) inspect.SourceLimits {
	return inspect.SourceLimits{
		max_files:      16
		max_file_bytes: 4 * 1024 * 1024
		max_tokens:     n * 96 + 4096
		max_decls:      n * 2 + 256
		max_calls:      n * 16 + 1024
		max_imports:    200
		max_body_facts: n * 8 + 1024
		max_findings:   n * 2 + 256
	}
}

fn law_append_ascii(mut buf []u8, s string) {
	for i in 0 .. s.len {
		buf << s[i]
	}
}

fn law_append_int(mut buf []u8, v int) {
	if v == 0 {
		buf << `0`
		return
	}
	mut digits := []u8{cap: 16}
	unsafe { digits.flags.set(.noslices) }
	defer {
		unsafe { digits.free() }
	}
	mut x := v
	for x > 0 {
		digits << u8(`0` + (x % 10))
		x /= 10
	}
	for i := digits.len - 1; i >= 0; i-- {
		buf << digits[i]
	}
}

// Independent naive Bellman-Ford fixed-point oracle over resolved CallGraph edges.
// Shares zero code with effects.propagate_scc_worklist or effects.audit.
fn naive_bellman_ford_oracle(proj &inspect.Project, cg &inspect.CallGraph, rep &EffectAuditReport) ![]u32 {
	n := rep.function_count()
	decl_count := proj.decl_count()
	mut id_to_idx := []int{len: decl_count, init: -1}
	defer {
		unsafe { id_to_idx.free() }
	}
	mut masks := []u32{len: n, init: u32(0)}
	mut ok := false
	defer {
		if !ok {
			unsafe { masks.free() }
		}
	}
	for i in 0 .. n {
		f := rep.function_at(i)!
		masks[i] = f.direct.bits()
		if f.decl_id >= 0 && f.decl_id < id_to_idx.len {
			id_to_idx[f.decl_id] = i
		}
	}
	// Relax all edges up to n + 1 rounds (guaranteed Bellman-Ford convergence).
	edge_count := cg.edge_count()
	for _ in 0 .. n + 1 {
		mut changed := false
		for ei in 0 .. edge_count {
			e := cg.edge_at(ei)!
			if e.caller_decl_id < 0 || e.caller_decl_id >= id_to_idx.len {
				continue
			}
			if e.callee_decl_id < 0 || e.callee_decl_id >= id_to_idx.len {
				continue
			}
			u := id_to_idx[e.caller_decl_id]
			v := id_to_idx[e.callee_decl_id]
			if u < 0 || v < 0 {
				continue
			}
			next := masks[u] | masks[v]
			if next != masks[u] {
				masks[u] = next
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	ok = true
	return masks
}

fn gen_seeded_call_graph_source(n int, seed_hi u64, seed_lo u64, allow_cycles bool) string {
	seed := check.new_seed(seed_hi, seed_lo, .xoshiro256ss_v1) or { panic(err) }
	mut rng := seed.rng() or { panic(err) }
	mut buf := []u8{cap: n * 128 + 128}
	unsafe { buf.flags.set(.noslices) }
	law_append_ascii(mut buf, 'module randg\n\nimport os\n\n')
	for i in 0 .. n {
		r_kind := int((rng.next_u64() or { panic(err) }) % 10)
		law_append_ascii(mut buf, 'fn f_')
		law_append_int(mut buf, i)
		if r_kind == 1 {
			law_append_ascii(mut buf, '(mut xs []int) {\n\txs << 1\n')
		} else {
			law_append_ascii(mut buf, '() {\n')
		}
		if r_kind == 2 {
			law_append_ascii(mut buf, '\tunsafe {\n\t\t_ = 1\n\t}\n')
		} else if r_kind == 3 {
			law_append_ascii(mut buf, '\t_ = os.read_file("a") or { "" }\n')
		}
		deg := int((rng.next_u64() or { panic(err) }) % 4)
		for _ in 0 .. deg {
			mut tgt := 0
			if allow_cycles {
				tgt = int((rng.next_u64() or { panic(err) }) % u64(n))
			} else if i + 1 < n {
				span := n - (i + 1)
				tgt = i + 1 + int((rng.next_u64() or { panic(err) }) % u64(span))
			} else {
				continue
			}
			law_append_ascii(mut buf, '\tf_')
			law_append_int(mut buf, tgt)
			law_append_ascii(mut buf, '()\n')
		}
		law_append_ascii(mut buf, '}\n')
	}
	res := buf.bytestr()
	unsafe { buf.free() }
	return res
}

fn verify_graph_against_oracle(src string, n int) ! {
	files := [
		inspect.SourceInput{
			path:    'g.v'
			content: src
		},
	]
	defer {
		unsafe { files.free() }
	}
	mut proj := inspect.parse_project(scc_law_pin(), files, scc_law_limits(n))!
	defer {
		proj.destroy()
	}
	mut cg := inspect.build_call_graph(&proj)!
	defer {
		cg.destroy()
	}

	pol_rr := EffectPolicy{
		mode:               .enforce_forbid_mask
		unknown_policy:     .record_only
		max_fixpoint_iters: n + 32
		max_diagnostics:    n + 64
		forbid_effects:     effect_unsafe | effect_io
	}
	pol_scc := EffectPolicy{
		mode:               .enforce_forbid_mask
		unknown_policy:     .record_only
		max_fixpoint_iters: 1
		max_diagnostics:    n + 64
		forbid_effects:     effect_unsafe | effect_io
	}

	mut rep_rr := audit(&proj, &cg, pol_rr)!
	defer {
		rep_rr.destroy()
	}
	mut rep_scc := audit_with_propagation(&proj, &cg, pol_scc, .scc_worklist)!
	defer {
		rep_scc.destroy()
	}

	oracle := naive_bellman_ford_oracle(&proj, &cg, &rep_scc)!
	defer {
		unsafe { oracle.free() }
	}

	assert rep_scc.function_count() == rep_rr.function_count()
	assert rep_scc.diagnostic_count() == rep_rr.diagnostic_count()
	assert rep_scc.capability_count() == rep_rr.capability_count()
	assert rep_scc.unknown_edge_count() == rep_rr.unknown_edge_count()
	assert rep_scc.passed() == rep_rr.passed()
	assert !rep_scc.is_sound_effect_system()
	assert rep_scc.fixpoint_iterations() == 1
	assert rep_scc.scc_count() >= 1 && rep_scc.scc_count() <= rep_scc.function_count()

	for i in 0 .. rep_scc.function_count() {
		fs := rep_scc.function_at(i)!
		fr := rep_rr.function_at(i)!
		// Exact bit-for-bit parity against BOTH naive Bellman-Ford oracle and round_robin_fixpoint.
		assert fs.transitive.bits() == oracle[i]
		assert fs.transitive.bits() == fr.transitive.bits()
		assert fs.direct.bits() == fr.direct.bits()
		assert (fs.direct.bits() & fs.transitive.bits()) == fs.direct.bits()
	}
}

fn test_law_scc_worklist_differential_oracle_acyclic_and_cyclic_seeded() ! {
	// 12 seeded random graphs covering acyclic DAGs and dense cyclic SCC clusters.
	for trial in 0 .. 6 {
		src_dag := gen_seeded_call_graph_source(40, u64(100 + trial), u64(17), false)
		verify_graph_against_oracle(src_dag, 40)!
		unsafe { src_dag.free() }

		src_cyc := gen_seeded_call_graph_source(40, u64(200 + trial), u64(31), true)
		verify_graph_against_oracle(src_cyc, 40)!
		unsafe { src_cyc.free() }
	}
}

fn test_law_scc_worklist_nested_clusters_1000_nodes_oracle() ! {
	// 50 nested cyclic clusters of 20 functions each (1,000 functions total) + cross-cluster edges.
	num_clusters := 50
	cluster_size := 20
	n := num_clusters * cluster_size
	mut buf := []u8{cap: n * 110}
	unsafe { buf.flags.set(.noslices) }
	law_append_ascii(mut buf, 'module clusters\n\n')
	for c in 0 .. num_clusters {
		base := c * cluster_size
		for k in 0 .. cluster_size {
			u := base + k
			next_in := base + ((k + 1) % cluster_size)
			law_append_ascii(mut buf, 'fn f_')
			law_append_int(mut buf, u)
			law_append_ascii(mut buf, '() {\n\tf_')
			law_append_int(mut buf, next_in)
			law_append_ascii(mut buf, '()\n')
			if k == 0 && c + 1 < num_clusters {
				law_append_ascii(mut buf, '\tf_')
				law_append_int(mut buf, (c + 1) * cluster_size)
				law_append_ascii(mut buf, '()\n')
			}
			if k == 2 && c + 3 < num_clusters {
				law_append_ascii(mut buf, '\tf_')
				law_append_int(mut buf, (c + 3) * cluster_size)
				law_append_ascii(mut buf, '()\n')
			}
			if c == num_clusters - 1 && k == cluster_size - 1 {
				law_append_ascii(mut buf, '\tunsafe {\n\t\t_ = 1\n\t}\n')
			}
			law_append_ascii(mut buf, '}\n')
		}
	}
	src := buf.bytestr()
	unsafe { buf.free() }
	defer {
		unsafe { src.free() }
	}
	verify_graph_against_oracle(src, n)!
}

fn check_tarjan_partition_trial(trial u64) ! {
	seed := check.new_seed(71 + trial, 409, .xoshiro256ss_v1)!
	mut rng := seed.rng()!
	n := 12
	mut adj := []bool{len: n * n, init: false}
	mut deg := []int{len: n, init: 0}
	defer {
		unsafe {
			adj.free()
			deg.free()
		}
	}
	mut total := 0
	for u in 0 .. n {
		for v in 0 .. n {
			if u == v {
				continue
			}
			if ((rng.next_u64()!) % 5) == 0 {
				adj[u * n + v] = true
				deg[u]++
				total++
			}
		}
	}
	mut head := []int{len: n + 1, init: 0}
	for u in 0 .. n {
		head[u + 1] = head[u] + deg[u]
	}
	mut to := []int{len: total, init: 0}
	mut pos := []int{len: n, init: 0}
	mut reach := []bool{len: n * n, init: false}
	defer {
		unsafe {
			head.free()
			to.free()
			pos.free()
			reach.free()
		}
	}
	for u in 0 .. n {
		pos[u] = head[u]
		for v in 0 .. n {
			if adj[u * n + v] {
				to[pos[u]] = v
				pos[u]++
			}
		}
	}

	// Floyd-Warshall reachability closure (independent of Tarjan).
	for i in 0 .. n * n {
		reach[i] = adj[i]
	}
	for i in 0 .. n {
		reach[i * n + i] = true
	}
	for k in 0 .. n {
		for i in 0 .. n {
			if !reach[i * n + k] {
				continue
			}
			for j in 0 .. n {
				if reach[k * n + j] {
					reach[i * n + j] = true
				}
			}
		}
	}

	mut scc := tarjan_scc_iterative(n, head, to)
	defer {
		scc.free_all()
	}
	assert scc.scc_count >= 1 && scc.scc_count <= n
	// Partition exactness: same SCC iff mutually reachable.
	for u in 0 .. n {
		assert scc.comp[u] >= 0 && scc.comp[u] < scc.scc_count
		for v in 0 .. n {
			mutual := reach[u * n + v] && reach[v * n + u]
			assert (scc.comp[u] == scc.comp[v]) == mutual
			if adj[u * n + v] {
				// Callee SCC strictly <= caller SCC (reverse topological order).
				assert scc.comp[v] <= scc.comp[u]
			}
		}
	}
}

// Independent Floyd-Warshall mutual-reachability oracle verifying Tarjan SCC
// partition exactness and reverse-topological ordering (comp[v] <= comp[u]).
fn test_law_tarjan_scc_partition_and_topological_order_oracle() ! {
	for trial in 0 .. 25 {
		check_tarjan_partition_trial(u64(trial))!
	}
}
