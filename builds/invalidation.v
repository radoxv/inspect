// Incremental multi-target build invalidation over a validated dependency DAG
// using flat CSR reverse adjacency lists O(V + E) and canonical min-heap Kahn
// topological ordering.
module builds

import base.errors
import inspect

// Additive error codes for incremental build invalidation (within 90600..90699).
pub const err_unknown_target = 90611
pub const err_unknown_input = 90612

// Representability ceilings guarding derived CSR, index, and digest allocations.
pub const max_graph_targets = 1_000_000
pub const max_graph_edges = 10_000_000
pub const max_graph_items_per_target = 65536

// UnknownInputPolicy controls how incremental invalidation handles a changed input
// path that is not declared by any target in the BuildGraph (fail-closed on .unset).
pub enum UnknownInputPolicy {
	unset
	reject
	rebuild_all_conservative
}

// InvalidationReason records the primary reason a target is scheduled for rebuild.
pub enum InvalidationReason {
	unset
	direct_target_change
	input_changed
	generated_input_changed
	transitive_dependent
	spec_changed
	dependency_changed
	target_added
	toolchain_changed
	flags_changed
	unknown_input_conservative
}

// BuildGraphLimits defines explicit positive bounds for BuildGraph construction.
pub struct BuildGraphLimits {
pub:
	max_targets            int
	max_edges              int
	max_inputs_per_target  int
	max_outputs_per_target int
	max_flags_per_target   int
}

// validate rejects any non-positive or unrepresentably large limit field fail-closed.
pub fn (l BuildGraphLimits) validate() ! {
	if l.max_targets <= 0 || l.max_edges <= 0 || l.max_inputs_per_target <= 0
		|| l.max_outputs_per_target <= 0 || l.max_flags_per_target <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'build graph limits must be > 0')
	}
	if l.max_targets > max_graph_targets || l.max_edges > max_graph_edges
		|| l.max_inputs_per_target > max_graph_items_per_target
		|| l.max_outputs_per_target > max_graph_items_per_target
		|| l.max_flags_per_target > max_graph_items_per_target {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'build graph limits exceed representable ceiling')
	}
}

// BuildTargetSpec declares one pinned build target inside a multi-target BuildGraph.
pub struct BuildTargetSpec {
pub:
	name              string
	version           string
	toolchain         inspect.ToolchainPin
	mode              BuildMode
	isolation         IsolationPolicy
	flags             []string
	deps              []string
	inputs            []BuildInput
	generated_outputs []string
	generated_inputs  []string
}

struct TargetRecord {
mut:
	name              string
	version           string
	pin               inspect.ToolchainPin
	mode              BuildMode
	isolation         IsolationPolicy
	flags             []string
	explicit_deps     []string
	dep_ids           []int
	inputs            []BuildInput
	generated_outputs []string
	generated_inputs  []string
	gen_in_producers  []int
	self_digest       inspect.Digest
	eff_digest        inspect.Digest
}

struct InputIndexEntry {
	target_id int
	input_idx int
}

struct GenOutIndexEntry {
	target_id int
	out_idx   int
}

struct EdgePair {
	src_id int
	is_gen bool
}

// BuildGraph is a validated, acyclic multi-target dependency DAG with CSR reverse
// adjacency lists and precomputed canonical topological order.
pub struct BuildGraph {
mut:
	targets         []TargetRecord
	rev_offsets     []int
	rev_targets     []int
	rev_is_gen      []bool
	topo_order      []int
	input_entries   []InputIndexEntry
	gen_out_entries []GenOutIndexEntry
	initialized     bool
}

// InvalidatedTarget records one invalidated target name and its invalidation reason.
pub struct InvalidatedTarget {
pub:
	name   string
	reason InvalidationReason
}

// InvalidationRequest describes incremental changes against an existing BuildGraph.
pub struct InvalidationRequest {
pub:
	changed_targets      []string
	changed_inputs       []string
	toolchain_changed    bool
	flags_changed        bool
	unknown_input_policy UnknownInputPolicy
}

// InvalidationPlan holds the exact invalidated target set in canonical topological order.
pub struct InvalidationPlan {
mut:
	entries         []InvalidatedTarget
	name_sorted_idx []int
	total_targets   int
	full_rebuild    bool
	initialized     bool
}

fn free_target_record(mut tr TargetRecord) {
	unsafe {
		tr.name.free()
		tr.version.free()
		tr.pin.v_version.free()
		tr.pin.v_commit.free()
		tr.pin.c_compiler.free()
		tr.pin.target_os.free()
		tr.pin.target_arch.free()
		tr.flags.free()
		tr.explicit_deps.free()
		tr.dep_ids.free()
		tr.generated_outputs.free()
		tr.generated_inputs.free()
		tr.gen_in_producers.free()
	}
	for i in 0 .. tr.inputs.len {
		unsafe { tr.inputs[i].path.free() }
	}
	unsafe { tr.inputs.free() }
}

fn inv_push_u32_le(mut buf []u8, v u32) {
	buf << u8(v & u32(0xff))
	buf << u8((v >> 8) & u32(0xff))
	buf << u8((v >> 16) & u32(0xff))
	buf << u8((v >> 24) & u32(0xff))
}

fn inv_push_u64_le(mut buf []u8, v u64) {
	for i in 0 .. 8 {
		buf << u8((v >> u64(i * 8)) & u64(0xff))
	}
}

fn inv_push_len_str(mut buf []u8, s string) {
	inv_push_u32_le(mut buf, u32(s.len))
	for i in 0 .. s.len {
		buf << s[i]
	}
}

fn inv_push_digest(mut buf []u8, d inspect.Digest) {
	raw := d.bytes()
	for i in 0 .. 32 {
		buf << raw[i]
	}
}

fn sift_down_target_spec_idx(mut idx []int, specs []BuildTargetSpec, start int, end int) {
	if end < 1 {
		return
	}
	max_parent := (end - 1) / 2
	mut root := start
	for root <= max_parent {
		child := root * 2 + 1
		mut swap_i := root
		if specs[idx[swap_i]].name < specs[idx[child]].name {
			swap_i = child
		}
		if child < end && specs[idx[swap_i]].name < specs[idx[child + 1]].name {
			swap_i = child + 1
		}
		if swap_i == root {
			return
		}
		tmp := idx[root]
		idx[root] = idx[swap_i]
		idx[swap_i] = tmp
		root = swap_i
	}
}

fn heapsort_target_spec_idx(mut idx []int, specs []BuildTargetSpec) {
	if idx.len < 2 {
		return
	}
	mut start := (idx.len - 2) / 2
	for start >= 0 {
		sift_down_target_spec_idx(mut idx, specs, start, idx.len - 1)
		start--
	}
	mut end := idx.len - 1
	for end > 0 {
		tmp := idx[end]
		idx[end] = idx[0]
		idx[0] = tmp
		end--
		sift_down_target_spec_idx(mut idx, specs, 0, end)
	}
}

fn sift_down_str_idx(mut idx []int, items []string, start int, end int) {
	if end < 1 {
		return
	}
	max_parent := (end - 1) / 2
	mut root := start
	for root <= max_parent {
		child := root * 2 + 1
		mut swap_i := root
		if items[idx[swap_i]] < items[idx[child]] {
			swap_i = child
		}
		if child < end && items[idx[swap_i]] < items[idx[child + 1]] {
			swap_i = child + 1
		}
		if swap_i == root {
			return
		}
		tmp := idx[root]
		idx[root] = idx[swap_i]
		idx[swap_i] = tmp
		root = swap_i
	}
}

fn heapsort_str_idx(mut idx []int, items []string) {
	if idx.len < 2 {
		return
	}
	mut start := (idx.len - 2) / 2
	for start >= 0 {
		sift_down_str_idx(mut idx, items, start, idx.len - 1)
		start--
	}
	mut end := idx.len - 1
	for end > 0 {
		tmp := idx[end]
		idx[end] = idx[0]
		idx[0] = tmp
		end--
		sift_down_str_idx(mut idx, items, 0, end)
	}
}

fn sift_down_build_input_idx(mut idx []int, items []BuildInput, start int, end int) {
	if end < 1 {
		return
	}
	max_parent := (end - 1) / 2
	mut root := start
	for root <= max_parent {
		child := root * 2 + 1
		mut swap_i := root
		if items[idx[swap_i]].path < items[idx[child]].path {
			swap_i = child
		}
		if child < end && items[idx[swap_i]].path < items[idx[child + 1]].path {
			swap_i = child + 1
		}
		if swap_i == root {
			return
		}
		tmp := idx[root]
		idx[root] = idx[swap_i]
		idx[swap_i] = tmp
		root = swap_i
	}
}

fn heapsort_build_input_idx(mut idx []int, items []BuildInput) {
	if idx.len < 2 {
		return
	}
	mut start := (idx.len - 2) / 2
	for start >= 0 {
		sift_down_build_input_idx(mut idx, items, start, idx.len - 1)
		start--
	}
	mut end := idx.len - 1
	for end > 0 {
		tmp := idx[end]
		idx[end] = idx[0]
		idx[0] = tmp
		end--
		sift_down_build_input_idx(mut idx, items, 0, end)
	}
}

fn compare_input_entry(a InputIndexEntry, b InputIndexEntry, targets []TargetRecord) int {
	pa := targets[a.target_id].inputs[a.input_idx].path
	pb := targets[b.target_id].inputs[b.input_idx].path
	if pa < pb {
		return -1
	}
	if pa > pb {
		return 1
	}
	if a.target_id < b.target_id {
		return -1
	}
	if a.target_id > b.target_id {
		return 1
	}
	return 0
}

fn sift_down_input_entries(mut entries []InputIndexEntry, targets []TargetRecord, start int, end int) {
	if end < 1 {
		return
	}
	max_parent := (end - 1) / 2
	mut root := start
	for root <= max_parent {
		child := root * 2 + 1
		mut swap_i := root
		if compare_input_entry(entries[swap_i], entries[child], targets) < 0 {
			swap_i = child
		}
		if child < end && compare_input_entry(entries[swap_i], entries[child + 1], targets) < 0 {
			swap_i = child + 1
		}
		if swap_i == root {
			return
		}
		tmp := entries[root]
		entries[root] = entries[swap_i]
		entries[swap_i] = tmp
		root = swap_i
	}
}

fn heapsort_input_entries(mut entries []InputIndexEntry, targets []TargetRecord) {
	if entries.len < 2 {
		return
	}
	mut start := (entries.len - 2) / 2
	for start >= 0 {
		sift_down_input_entries(mut entries, targets, start, entries.len - 1)
		start--
	}
	mut end := entries.len - 1
	for end > 0 {
		tmp := entries[end]
		entries[end] = entries[0]
		entries[0] = tmp
		end--
		sift_down_input_entries(mut entries, targets, 0, end)
	}
}

fn compare_gen_out_entry(a GenOutIndexEntry, b GenOutIndexEntry, targets []TargetRecord) int {
	pa := targets[a.target_id].generated_outputs[a.out_idx]
	pb := targets[b.target_id].generated_outputs[b.out_idx]
	if pa < pb {
		return -1
	}
	if pa > pb {
		return 1
	}
	if a.target_id < b.target_id {
		return -1
	}
	if a.target_id > b.target_id {
		return 1
	}
	return 0
}

fn sift_down_gen_out_entries(mut entries []GenOutIndexEntry, targets []TargetRecord, start int, end int) {
	if end < 1 {
		return
	}
	max_parent := (end - 1) / 2
	mut root := start
	for root <= max_parent {
		child := root * 2 + 1
		mut swap_i := root
		if compare_gen_out_entry(entries[swap_i], entries[child], targets) < 0 {
			swap_i = child
		}
		if child < end && compare_gen_out_entry(entries[swap_i], entries[child + 1], targets) < 0 {
			swap_i = child + 1
		}
		if swap_i == root {
			return
		}
		tmp := entries[root]
		entries[root] = entries[swap_i]
		entries[swap_i] = tmp
		root = swap_i
	}
}

fn heapsort_gen_out_entries(mut entries []GenOutIndexEntry, targets []TargetRecord) {
	if entries.len < 2 {
		return
	}
	mut start := (entries.len - 2) / 2
	for start >= 0 {
		sift_down_gen_out_entries(mut entries, targets, start, entries.len - 1)
		start--
	}
	mut end := entries.len - 1
	for end > 0 {
		tmp := entries[end]
		entries[end] = entries[0]
		entries[0] = tmp
		end--
		sift_down_gen_out_entries(mut entries, targets, 0, end)
	}
}

fn sift_down_edge_pairs(mut pairs []EdgePair, start int, end int) {
	if end < 1 {
		return
	}
	max_parent := (end - 1) / 2
	mut root := start
	for root <= max_parent {
		child := root * 2 + 1
		mut swap_i := root
		if pairs[swap_i].src_id < pairs[child].src_id {
			swap_i = child
		}
		if child < end && pairs[swap_i].src_id < pairs[child + 1].src_id {
			swap_i = child + 1
		}
		if swap_i == root {
			return
		}
		tmp := pairs[root]
		pairs[root] = pairs[swap_i]
		pairs[swap_i] = tmp
		root = swap_i
	}
}

fn heapsort_edge_pairs(mut pairs []EdgePair) {
	if pairs.len < 2 {
		return
	}
	mut start := (pairs.len - 2) / 2
	for start >= 0 {
		sift_down_edge_pairs(mut pairs, start, pairs.len - 1)
		start--
	}
	mut end := pairs.len - 1
	for end > 0 {
		tmp := pairs[end]
		pairs[end] = pairs[0]
		pairs[0] = tmp
		end--
		sift_down_edge_pairs(mut pairs, 0, end)
	}
}

fn sift_down_inv_name_idx(mut idx []int, entries []InvalidatedTarget, start int, end int) {
	if end < 1 {
		return
	}
	max_parent := (end - 1) / 2
	mut root := start
	for root <= max_parent {
		child := root * 2 + 1
		mut swap_i := root
		if entries[idx[swap_i]].name < entries[idx[child]].name {
			swap_i = child
		}
		if child < end && entries[idx[swap_i]].name < entries[idx[child + 1]].name {
			swap_i = child + 1
		}
		if swap_i == root {
			return
		}
		tmp := idx[root]
		idx[root] = idx[swap_i]
		idx[swap_i] = tmp
		root = swap_i
	}
}

fn heapsort_inv_name_idx(mut idx []int, entries []InvalidatedTarget) {
	if idx.len < 2 {
		return
	}
	mut start := (idx.len - 2) / 2
	for start >= 0 {
		sift_down_inv_name_idx(mut idx, entries, start, idx.len - 1)
		start--
	}
	mut end := idx.len - 1
	for end > 0 {
		tmp := idx[end]
		idx[end] = idx[0]
		idx[0] = tmp
		end--
		sift_down_inv_name_idx(mut idx, entries, 0, end)
	}
}

fn bsearch_target_id(targets []TargetRecord, name string) int {
	mut lo := 0
	mut hi := targets.len - 1
	for lo <= hi {
		mid := lo + (hi - lo) / 2
		cand := targets[mid].name
		if cand == name {
			return mid
		}
		if cand < name {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return -1
}

fn bsearch_gen_out_producer(entries []GenOutIndexEntry, targets []TargetRecord, path string) int {
	mut lo := 0
	mut hi := entries.len - 1
	for lo <= hi {
		mid := lo + (hi - lo) / 2
		cand := targets[entries[mid].target_id].generated_outputs[entries[mid].out_idx]
		if cand == path {
			return entries[mid].target_id
		}
		if cand < path {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return -1
}

fn bsearch_input_lower_bound(entries []InputIndexEntry, targets []TargetRecord, path string) int {
	mut lo := 0
	mut hi := entries.len
	for lo < hi {
		mid := lo + (hi - lo) / 2
		cand := targets[entries[mid].target_id].inputs[entries[mid].input_idx].path
		if cand < path {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo
}

// Binary min-heap over integer target IDs (ordered by ascending canonical rank).
struct IntMinHeap {
mut:
	data []int
	len  int
}

fn (mut h IntMinHeap) push(val int) {
	mut idx := h.len
	h.data[idx] = val
	h.len++
	for idx > 0 {
		parent := (idx - 1) / 2
		if h.data[parent] <= h.data[idx] {
			break
		}
		tmp := h.data[parent]
		h.data[parent] = h.data[idx]
		h.data[idx] = tmp
		idx = parent
	}
}

fn (mut h IntMinHeap) pop() int {
	top := h.data[0]
	h.len--
	if h.len == 0 {
		return top
	}
	h.data[0] = h.data[h.len]
	if h.len < 2 {
		return top
	}
	max_parent := (h.len - 2) / 2
	mut idx := 0
	for idx <= max_parent {
		left := idx * 2 + 1
		mut smallest := left
		if left < h.len - 1 && h.data[left + 1] < h.data[left] {
			smallest = left + 1
		}
		if h.data[idx] <= h.data[smallest] {
			break
		}
		tmp := h.data[idx]
		h.data[idx] = h.data[smallest]
		h.data[smallest] = tmp
		idx = smallest
	}
	return top
}

fn compute_target_self_digest(tid int, targets []TargetRecord) inspect.Digest {
	tr := targets[tid]
	mut buf := []u8{cap: 256}
	unsafe { buf.flags.set(.noslices) }
	defer {
		unsafe { buf.free() }
	}
	tag := 'RBLD_TGT_V1'
	for i in 0 .. tag.len {
		buf << tag[i]
	}
	inv_push_len_str(mut buf, tr.name)
	inv_push_len_str(mut buf, tr.version)
	inv_push_len_str(mut buf, tr.pin.v_version)
	inv_push_len_str(mut buf, tr.pin.v_commit)
	inv_push_len_str(mut buf, tr.pin.c_compiler)
	inv_push_len_str(mut buf, tr.pin.target_os)
	inv_push_len_str(mut buf, tr.pin.target_arch)
	buf << u8(tr.mode)
	buf << u8(tr.isolation)

	inv_push_u32_le(mut buf, u32(tr.flags.len))
	for fl in tr.flags {
		inv_push_len_str(mut buf, fl)
	}
	inv_push_u32_le(mut buf, u32(tr.explicit_deps.len))
	for dep_name in tr.explicit_deps {
		inv_push_len_str(mut buf, dep_name)
	}
	inv_push_u32_le(mut buf, u32(tr.inputs.len))
	for inp in tr.inputs {
		inv_push_len_str(mut buf, inp.path)
		inv_push_digest(mut buf, inp.digest)
		inv_push_u64_le(mut buf, inp.byte_len)
	}
	inv_push_u32_le(mut buf, u32(tr.generated_outputs.len))
	for out_p in tr.generated_outputs {
		inv_push_len_str(mut buf, out_p)
	}
	inv_push_u32_le(mut buf, u32(tr.generated_inputs.len))
	for i in 0 .. tr.generated_inputs.len {
		inv_push_len_str(mut buf, tr.generated_inputs[i])
		inv_push_len_str(mut buf, targets[tr.gen_in_producers[i]].name)
	}
	return inspect.sha256_bytes(buf)
}

fn compute_target_effective_digest(tid int, targets []TargetRecord) inspect.Digest {
	tr := targets[tid]
	mut buf := []u8{cap: 128}
	unsafe { buf.flags.set(.noslices) }
	defer {
		unsafe { buf.free() }
	}
	tag := 'RBLD_EFF_V1'
	for i in 0 .. tag.len {
		buf << tag[i]
	}
	inv_push_digest(mut buf, tr.self_digest)
	inv_push_u32_le(mut buf, u32(tr.dep_ids.len))
	for dep_id in tr.dep_ids {
		inv_push_len_str(mut buf, targets[dep_id].name)
		inv_push_digest(mut buf, targets[dep_id].eff_digest)
	}
	return inspect.sha256_bytes(buf)
}

// new_build_graph validates target specs, constructs O(V + E) CSR reverse adjacency
// lists, verifies acyclicity, and precomputes the canonical lexicographic topological order.
pub fn new_build_graph(specs []BuildTargetSpec, limits BuildGraphLimits) !BuildGraph {
	limits.validate()!
	if specs.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'build graph requires at least one target')
	}
	if specs.len > limits.max_targets {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'target count exceeds max_targets')
	}

	v_count := specs.len
	mut total_inputs := 0
	mut total_gen_outs := 0
	for i in 0 .. v_count {
		sp := specs[i]
		if sp.name == '' || sp.version == '' || sp.mode == .unset || sp.isolation == .unset {
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid build target spec')
		}
		sp.toolchain.validate() or {
			errors.destroy_error(err)
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid toolchain pin in build target spec')
		}
		if sp.inputs.len > limits.max_inputs_per_target
			|| sp.generated_inputs.len > limits.max_inputs_per_target - sp.inputs.len {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'target inputs + generated_inputs exceed max_inputs_per_target')
		}
		if sp.generated_outputs.len > limits.max_outputs_per_target {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'target generated_outputs exceed max_outputs_per_target')
		}
		if sp.flags.len > limits.max_flags_per_target {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'target flags exceed max_flags_per_target')
		}
		for dep in sp.deps {
			if dep == '' {
				return errors.new_literal(err_invalid_config, .invalid_input, 'empty dependency target name')
			}
		}
		for inp in sp.inputs {
			if inp.path == '' || !inp.digest.is_valid() {
				return errors.new_literal(err_invalid_config, .invalid_input, 'build target input missing path or valid digest')
			}
		}
		for out_p in sp.generated_outputs {
			if out_p == '' {
				return errors.new_literal(err_invalid_config, .invalid_input, 'empty generated output path')
			}
		}
		for gi in sp.generated_inputs {
			if gi == '' {
				return errors.new_literal(err_invalid_config, .invalid_input, 'empty generated input path')
			}
		}
		if sp.inputs.len > max_graph_edges - total_inputs
			|| sp.generated_outputs.len > max_graph_edges - total_gen_outs {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'aggregate input or output count exceeds representable ceiling')
		}
		total_inputs += sp.inputs.len
		total_gen_outs += sp.generated_outputs.len
	}

	mut sorted_spec_idx := []int{len: v_count, init: index}
	defer {
		unsafe { sorted_spec_idx.free() }
	}
	heapsort_target_spec_idx(mut sorted_spec_idx, specs)
	for i in 1 .. v_count {
		if specs[sorted_spec_idx[i - 1]].name == specs[sorted_spec_idx[i]].name {
			return errors.new_literal(err_invalid_config, .invalid_input, 'duplicate target name in build graph')
		}
	}

	mut targets := []TargetRecord{cap: v_count}
	mut rev_offsets := []int{}
	mut rev_targets := []int{}
	mut rev_is_gen := []bool{}
	mut topo_order := []int{}
	mut input_entries := []InputIndexEntry{cap: total_inputs}
	mut gen_out_entries := []GenOutIndexEntry{cap: total_gen_outs}
	mut ok := false
	defer {
		if !ok {
			for i in 0 .. targets.len {
				free_target_record(mut targets[i])
			}
			unsafe {
				targets.free()
				rev_offsets.free()
				rev_targets.free()
				rev_is_gen.free()
				topo_order.free()
				input_entries.free()
				gen_out_entries.free()
			}
		}
	}

	// Build canonically sorted TargetRecords (index 0..V-1 == lexicographic rank).
	for tid in 0 .. v_count {
		sp := specs[sorted_spec_idx[tid]]

		mut cloned_flags := []string{cap: sp.flags.len}
		for fl in sp.flags {
			cloned_flags << clone_str(fl)
		}

		mut dep_sort := []int{len: sp.deps.len, init: index}
		heapsort_str_idx(mut dep_sort, sp.deps)
		mut dup_dep := false
		for i in 1 .. dep_sort.len {
			if sp.deps[dep_sort[i - 1]] == sp.deps[dep_sort[i]] {
				dup_dep = true
				break
			}
		}
		if dup_dep {
			unsafe {
				dep_sort.free()
				cloned_flags.free()
			}
			return errors.new_literal(err_invalid_config, .invalid_input, 'duplicate dependency name in target spec')
		}
		mut cloned_exp_deps := []string{cap: sp.deps.len}
		for idx in dep_sort {
			cloned_exp_deps << clone_str(sp.deps[idx])
		}
		unsafe { dep_sort.free() }

		mut inp_sort := []int{len: sp.inputs.len, init: index}
		heapsort_build_input_idx(mut inp_sort, sp.inputs)
		mut dup_inp := false
		for i in 1 .. inp_sort.len {
			if sp.inputs[inp_sort[i - 1]].path == sp.inputs[inp_sort[i]].path {
				dup_inp = true
				break
			}
		}
		if dup_inp {
			unsafe {
				inp_sort.free()
				cloned_flags.free()
				cloned_exp_deps.free()
			}
			return errors.new_literal(err_invalid_config, .invalid_input, 'duplicate input path in target spec')
		}
		mut cloned_inputs := []BuildInput{cap: sp.inputs.len}
		for i, idx in inp_sort {
			inp := sp.inputs[idx]
			cloned_inputs << BuildInput{
				path:     clone_str(inp.path)
				digest:   inp.digest
				byte_len: inp.byte_len
			}
			input_entries << InputIndexEntry{
				target_id: tid
				input_idx: i
			}
		}
		unsafe { inp_sort.free() }

		mut out_sort := []int{len: sp.generated_outputs.len, init: index}
		heapsort_str_idx(mut out_sort, sp.generated_outputs)
		mut dup_out := false
		for i in 1 .. out_sort.len {
			if sp.generated_outputs[out_sort[i - 1]] == sp.generated_outputs[out_sort[i]] {
				dup_out = true
				break
			}
		}
		if dup_out {
			unsafe {
				out_sort.free()
				cloned_flags.free()
				cloned_exp_deps.free()
			}
			for ci in 0 .. cloned_inputs.len {
				unsafe { cloned_inputs[ci].path.free() }
			}
			unsafe { cloned_inputs.free() }
			return errors.new_literal(err_invalid_config, .invalid_input, 'duplicate generated output path in target spec')
		}
		mut cloned_gen_outs := []string{cap: sp.generated_outputs.len}
		for i, idx in out_sort {
			cloned_gen_outs << clone_str(sp.generated_outputs[idx])
			gen_out_entries << GenOutIndexEntry{
				target_id: tid
				out_idx:   i
			}
		}
		unsafe { out_sort.free() }

		mut gi_sort := []int{len: sp.generated_inputs.len, init: index}
		heapsort_str_idx(mut gi_sort, sp.generated_inputs)
		mut dup_gi := false
		for i in 1 .. gi_sort.len {
			if sp.generated_inputs[gi_sort[i - 1]] == sp.generated_inputs[gi_sort[i]] {
				dup_gi = true
				break
			}
		}
		if dup_gi {
			unsafe {
				gi_sort.free()
				cloned_flags.free()
				cloned_exp_deps.free()
				cloned_gen_outs.free()
			}
			for ci in 0 .. cloned_inputs.len {
				unsafe { cloned_inputs[ci].path.free() }
			}
			unsafe { cloned_inputs.free() }
			return errors.new_literal(err_invalid_config, .invalid_input, 'duplicate generated input path in target spec')
		}
		mut cloned_gen_ins := []string{cap: sp.generated_inputs.len}
		for idx in gi_sort {
			cloned_gen_ins << clone_str(sp.generated_inputs[idx])
		}
		unsafe { gi_sort.free() }

		targets << TargetRecord{
			name:              clone_str(sp.name)
			version:           clone_str(sp.version)
			pin:               inspect.ToolchainPin{
				v_version:   clone_str(sp.toolchain.v_version)
				v_commit:    clone_str(sp.toolchain.v_commit)
				c_compiler:  clone_str(sp.toolchain.c_compiler)
				target_os:   clone_str(sp.toolchain.target_os)
				target_arch: clone_str(sp.toolchain.target_arch)
			}
			mode:              sp.mode
			isolation:         sp.isolation
			flags:             cloned_flags
			explicit_deps:     cloned_exp_deps
			dep_ids:           []int{}
			inputs:            cloned_inputs
			generated_outputs: cloned_gen_outs
			generated_inputs:  cloned_gen_ins
			gen_in_producers:  []int{}
			self_digest:       inspect.Digest{}
			eff_digest:        inspect.Digest{}
		}
	}

	// Sort global generated-output and source-input flat indices.
	heapsort_gen_out_entries(mut gen_out_entries, targets)
	for i in 1 .. gen_out_entries.len {
		prev_e := gen_out_entries[i - 1]
		curr_e := gen_out_entries[i]
		if targets[prev_e.target_id].generated_outputs[prev_e.out_idx] == targets[curr_e.target_id].generated_outputs[curr_e.out_idx] {
			return errors.new_literal(err_invalid_config, .invalid_input, 'duplicate generated output path across targets')
		}
	}
	heapsort_input_entries(mut input_entries, targets)
	// Reject ambiguity where a static BuildInput path collides with a generated output path.
	for e in input_entries {
		inp_path := targets[e.target_id].inputs[e.input_idx].path
		if bsearch_gen_out_producer(gen_out_entries, targets, inp_path) >= 0 {
			return errors.new_literal(err_invalid_config, .invalid_input, 'source input path collides with generated output; declare via generated_inputs')
		}
	}

	// Resolve explicit + generated dependency edges, deduplicate per target, and count CSR degrees.
	mut rev_deg := []int{len: v_count}
	defer {
		unsafe { rev_deg.free() }
	}
	mut total_edges := 0
	mut target_edge_pairs := []EdgePair{cap: 16}
	unsafe { target_edge_pairs.flags.set(.noslices) }
	defer {
		unsafe { target_edge_pairs.free() }
	}

	// Keep per-target deduplicated EdgePairs temporarily to populate CSR cleanly in O(V + E).
	mut flat_src := []int{cap: 16}
	mut flat_dst := []int{cap: 16}
	mut flat_gen := []bool{cap: 16}
	unsafe {
		flat_src.flags.set(.noslices)
		flat_dst.flags.set(.noslices)
		flat_gen.flags.set(.noslices)
	}
	defer {
		unsafe {
			flat_src.free()
			flat_dst.free()
			flat_gen.free()
		}
	}

	for tid in 0 .. v_count {
		target_edge_pairs.clear()
		for dep_name in targets[tid].explicit_deps {
			src := bsearch_target_id(targets, dep_name)
			if src < 0 {
				return errors.new_literal(err_unknown_target, .not_found, 'unknown dependency target in BuildTargetSpec')
			}
			if src == tid {
				return errors.new_literal(err_cycle_detected, .conflict, 'self-dependency cycle detected')
			}
			target_edge_pairs << EdgePair{
				src_id: src
				is_gen: false
			}
		}

		mut gen_prods := []int{cap: targets[tid].generated_inputs.len}
		for gi in targets[tid].generated_inputs {
			prod := bsearch_gen_out_producer(gen_out_entries, targets, gi)
			if prod < 0 {
				unsafe { gen_prods.free() }
				return errors.new_literal(err_unknown_input, .not_found, 'generated input has no producer target')
			}
			if prod == tid {
				unsafe { gen_prods.free() }
				return errors.new_literal(err_cycle_detected, .conflict, 'self-dependency cycle via generated output')
			}
			gen_prods << prod
			target_edge_pairs << EdgePair{
				src_id: prod
				is_gen: true
			}
		}
		targets[tid].gen_in_producers = gen_prods

		heapsort_edge_pairs(mut target_edge_pairs)
		mut dedup_dep_ids := []int{cap: target_edge_pairs.len}
		mut i := 0
		for i < target_edge_pairs.len {
			src := target_edge_pairs[i].src_id
			mut is_gen := target_edge_pairs[i].is_gen
			i++
			for i < target_edge_pairs.len && target_edge_pairs[i].src_id == src {
				if target_edge_pairs[i].is_gen {
					is_gen = true
				}
				i++
			}
			if total_edges >= limits.max_edges {
				unsafe { dedup_dep_ids.free() }
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'dependency edge count exceeds max_edges')
			}
			total_edges++
			rev_deg[src]++
			dedup_dep_ids << src
			flat_src << src
			flat_dst << tid
			flat_gen << is_gen
		}
		targets[tid].dep_ids = dedup_dep_ids
	}

	// Build CSR reverse adjacency arrays in O(V + E).
	// Because flat_dst is appended in strictly ascending tid order (0..V-1),
	// each rev_targets[rev_offsets[u]..rev_offsets[u+1]] is strictly sorted ascending!
	rev_offsets = []int{len: v_count + 1}
	for u in 0 .. v_count {
		rev_offsets[u + 1] = rev_offsets[u] + rev_deg[u]
	}
	rev_targets = []int{len: total_edges}
	rev_is_gen = []bool{len: total_edges}
	mut cursor := []int{len: v_count}
	defer {
		unsafe { cursor.free() }
	}
	for u in 0 .. v_count {
		cursor[u] = rev_offsets[u]
	}
	for e in 0 .. total_edges {
		src := flat_src[e]
		pos := cursor[src]
		rev_targets[pos] = flat_dst[e]
		rev_is_gen[pos] = flat_gen[e]
		cursor[src] = pos + 1
	}

	// Kahn's topological sort with binary min-heap -> unique lexicographically smallest order.
	mut in_deg := []int{len: v_count}
	defer {
		unsafe { in_deg.free() }
	}
	mut heap := IntMinHeap{
		data: []int{len: v_count}
		len:  0
	}
	defer {
		unsafe { heap.data.free() }
	}
	for tid in 0 .. v_count {
		in_deg[tid] = targets[tid].dep_ids.len
		if in_deg[tid] == 0 {
			heap.push(tid)
		}
	}

	topo_order = []int{cap: v_count}
	for heap.len > 0 {
		u := heap.pop()
		topo_order << u
		for e in rev_offsets[u] .. rev_offsets[u + 1] {
			dst := rev_targets[e]
			in_deg[dst]--
			if in_deg[dst] == 0 {
				heap.push(dst)
			}
		}
	}
	if topo_order.len != v_count {
		return errors.new_literal(err_cycle_detected, .conflict, 'dependency cycle detected in build graph')
	}

	// Compute self and effective digests in canonical topological order.
	for tid in 0 .. v_count {
		targets[tid].self_digest = compute_target_self_digest(tid, targets)
	}
	for tid in topo_order {
		targets[tid].eff_digest = compute_target_effective_digest(tid, targets)
	}

	ok = true
	return BuildGraph{
		targets:         targets
		rev_offsets:     rev_offsets
		rev_targets:     rev_targets
		rev_is_gen:      rev_is_gen
		topo_order:      topo_order
		input_entries:   input_entries
		gen_out_entries: gen_out_entries
		initialized:     true
	}
}

// is_valid reports whether g is initialized.
pub fn (g &BuildGraph) is_valid() bool {
	return g.initialized
}

// target_count returns the number of targets in g.
pub fn (g &BuildGraph) target_count() int {
	return g.targets.len
}

// edge_count returns the number of unique directed dependency edges in g.
pub fn (g &BuildGraph) edge_count() int {
	return g.rev_targets.len
}

// target_name_at returns the target name at canonical alphabetical position index.
pub fn (g &BuildGraph) target_name_at(index int) !string {
	if !g.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized build graph')
	}
	if index < 0 || index >= g.targets.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'target index out of bounds')
	}
	return g.targets[index].name
}

// topo_order_at returns the target name at canonical topological position index.
pub fn (g &BuildGraph) topo_order_at(index int) !string {
	if !g.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized build graph')
	}
	if index < 0 || index >= g.topo_order.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'topological index out of bounds')
	}
	return g.targets[g.topo_order[index]].name
}

// reverse_dep_count returns the count of direct reverse dependents of target_name.
pub fn (g &BuildGraph) reverse_dep_count(target_name string) !int {
	if !g.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized build graph')
	}
	tid := bsearch_target_id(g.targets, target_name)
	if tid < 0 {
		return errors.new_literal(err_unknown_target, .not_found, 'unknown target name')
	}
	return g.rev_offsets[tid + 1] - g.rev_offsets[tid]
}

// reverse_dep_at returns the direct reverse dependent name at canonical position index.
pub fn (g &BuildGraph) reverse_dep_at(target_name string, index int) !string {
	if !g.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized build graph')
	}
	tid := bsearch_target_id(g.targets, target_name)
	if tid < 0 {
		return errors.new_literal(err_unknown_target, .not_found, 'unknown target name')
	}
	start := g.rev_offsets[tid]
	count := g.rev_offsets[tid + 1] - start
	if index < 0 || index >= count {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'reverse dependent index out of bounds')
	}
	return g.targets[g.rev_targets[start + index]].name
}

// effective_digest returns the canonical transitive digest of target_name.
pub fn (g &BuildGraph) effective_digest(target_name string) !inspect.Digest {
	if !g.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized build graph')
	}
	tid := bsearch_target_id(g.targets, target_name)
	if tid < 0 {
		return errors.new_literal(err_unknown_target, .not_found, 'unknown target name')
	}
	return g.targets[tid].eff_digest
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut g BuildGraph) destroy() {
	if !g.initialized {
		return
	}
	g.initialized = false
	for i in 0 .. g.targets.len {
		free_target_record(mut g.targets[i])
	}
	unsafe {
		g.targets.free()
		g.rev_offsets.free()
		g.rev_targets.free()
		g.rev_is_gen.free()
		g.topo_order.free()
		g.input_entries.free()
		g.gen_out_entries.free()
	}
	g.targets = []TargetRecord{}
	g.rev_offsets = []int{}
	g.rev_targets = []int{}
	g.rev_is_gen = []bool{}
	g.topo_order = []int{}
	g.input_entries = []InputIndexEntry{}
	g.gen_out_entries = []GenOutIndexEntry{}
}

fn reason_priority(r InvalidationReason) int {
	return match r {
		.direct_target_change { 10 }
		.toolchain_changed { 9 }
		.flags_changed { 8 }
		.dependency_changed { 7 }
		.input_changed { 6 }
		.generated_input_changed { 5 }
		.spec_changed { 4 }
		.target_added { 3 }
		.unknown_input_conservative { 2 }
		.transitive_dependent { 1 }
		.unset { 0 }
	}
}

fn merge_reason(cur InvalidationReason, next InvalidationReason) InvalidationReason {
	return if reason_priority(next) > reason_priority(cur) { next } else { cur }
}

fn path_known_in_graph(graph &BuildGraph, inp_path string) bool {
	pos := bsearch_input_lower_bound(graph.input_entries, graph.targets, inp_path)
	if pos < graph.input_entries.len {
		e := graph.input_entries[pos]
		if graph.targets[e.target_id].inputs[e.input_idx].path == inp_path {
			return true
		}
	}
	return bsearch_gen_out_producer(graph.gen_out_entries, graph.targets, inp_path) >= 0
}

fn build_invalidation_plan_from_seeds(graph &BuildGraph, direct_marked []bool, direct_reason []InvalidationReason, full_rebuild bool, full_reason InvalidationReason) InvalidationPlan {
	v_count := graph.targets.len
	if full_rebuild {
		mut entries := []InvalidatedTarget{cap: v_count}
		for tid in graph.topo_order {
			r := if direct_marked[tid] && direct_reason[tid] != .unset {
				direct_reason[tid]
			} else {
				full_reason
			}
			entries << InvalidatedTarget{
				name:   clone_str(graph.targets[tid].name)
				reason: r
			}
		}
		mut name_sorted_idx := []int{len: entries.len, init: index}
		heapsort_inv_name_idx(mut name_sorted_idx, entries)
		return InvalidationPlan{
			entries:         entries
			name_sorted_idx: name_sorted_idx
			total_targets:   v_count
			full_rebuild:    true
			initialized:     true
		}
	}

	mut marked := []bool{len: v_count}
	defer {
		unsafe { marked.free() }
	}
	mut reasons := []InvalidationReason{len: v_count}
	defer {
		unsafe { reasons.free() }
	}
	mut queue := []int{len: v_count}
	defer {
		unsafe { queue.free() }
	}
	mut sub_in_deg := []int{len: v_count}
	defer {
		unsafe { sub_in_deg.free() }
	}

	mut q_head := 0
	mut q_tail := 0
	for tid in 0 .. v_count {
		if direct_marked[tid] {
			marked[tid] = true
			reasons[tid] = direct_reason[tid]
			queue[q_tail] = tid
			q_tail++
		}
	}

	// Deterministic BFS over CSR reverse adjacency lists: O(|S| + |E_S|) <= O(V + E).
	// Because the reverse closure S is upward-closed, every outgoing edge from u in S
	// lands on v in S, so incrementing sub_in_deg[v] yields the exact induced-DAG in-degrees.
	for q_head < q_tail {
		u := queue[q_head]
		q_head++
		for e in graph.rev_offsets[u] .. graph.rev_offsets[u + 1] {
			v := graph.rev_targets[e]
			sub_in_deg[v]++
			edge_reason := if graph.rev_is_gen[e] {
				InvalidationReason.generated_input_changed
			} else {
				InvalidationReason.transitive_dependent
			}
			reasons[v] = merge_reason(reasons[v], edge_reason)
			if !marked[v] {
				marked[v] = true
				queue[q_tail] = v
				q_tail++
			}
		}
	}

	inv_count := q_tail
	if inv_count == 0 {
		return InvalidationPlan{
			entries:         []InvalidatedTarget{}
			name_sorted_idx: []int{}
			total_targets:   v_count
			full_rebuild:    false
			initialized:     true
		}
	}

	// Canonical topological ordering of induced invalidated subgraph G[S] via min-heap Kahn.
	mut heap := IntMinHeap{
		data: []int{len: inv_count}
		len:  0
	}
	defer {
		unsafe { heap.data.free() }
	}
	for i in 0 .. inv_count {
		u := queue[i]
		if sub_in_deg[u] == 0 {
			heap.push(u)
		}
	}

	mut entries := []InvalidatedTarget{cap: inv_count}
	for heap.len > 0 {
		u := heap.pop()
		entries << InvalidatedTarget{
			name:   clone_str(graph.targets[u].name)
			reason: reasons[u]
		}
		for e in graph.rev_offsets[u] .. graph.rev_offsets[u + 1] {
			v := graph.rev_targets[e]
			sub_in_deg[v]--
			if sub_in_deg[v] == 0 {
				heap.push(v)
			}
		}
	}

	mut name_sorted_idx := []int{len: entries.len, init: index}
	heapsort_inv_name_idx(mut name_sorted_idx, entries)
	return InvalidationPlan{
		entries:         entries
		name_sorted_idx: name_sorted_idx
		total_targets:   v_count
		full_rebuild:    inv_count == v_count
		initialized:     true
	}
}

fn mark_changed_inputs(graph &BuildGraph, fallback_known &BuildGraph, has_fallback bool, changed_inputs []string, unknown_input_policy UnknownInputPolicy, mut direct_marked []bool, mut direct_reason []InvalidationReason) !int {
	mut unknown_count := 0
	for inp_path in changed_inputs {
		if inp_path == '' {
			return errors.new_literal(err_invalid_config, .invalid_input, 'empty path in changed_inputs')
		}
		mut matched := false
		mut pos := bsearch_input_lower_bound(graph.input_entries, graph.targets, inp_path)
		for pos < graph.input_entries.len {
			e := graph.input_entries[pos]
			if graph.targets[e.target_id].inputs[e.input_idx].path != inp_path {
				break
			}
			matched = true
			direct_marked[e.target_id] = true
			direct_reason[e.target_id] = merge_reason(direct_reason[e.target_id], .input_changed)
			pos++
		}
		prod := bsearch_gen_out_producer(graph.gen_out_entries, graph.targets, inp_path)
		if prod >= 0 {
			matched = true
			direct_marked[prod] = true
			direct_reason[prod] = merge_reason(direct_reason[prod], .generated_input_changed)
		}
		if !matched && has_fallback && path_known_in_graph(fallback_known, inp_path) {
			matched = true
		}
		if !matched {
			if unknown_input_policy == .reject {
				return errors.new_literal(err_unknown_input, .not_found, 'unknown changed input path')
			}
			unknown_count++
		}
	}
	return unknown_count
}

// plan_invalidation computes the exact reverse-dependency invalidation closure
// in canonical lexicographic topological order.
pub fn plan_invalidation(graph &BuildGraph, req InvalidationRequest) !InvalidationPlan {
	if !graph.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized build graph')
	}
	if req.unknown_input_policy == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'unknown_input_policy must not be unset')
	}

	v_count := graph.targets.len
	mut direct_marked := []bool{len: v_count}
	defer {
		unsafe { direct_marked.free() }
	}
	mut direct_reason := []InvalidationReason{len: v_count}
	defer {
		unsafe { direct_reason.free() }
	}

	// Validate all target names fail-closed before taking any fast-path.
	for tname in req.changed_targets {
		if tname == '' {
			return errors.new_literal(err_invalid_config, .invalid_input, 'empty target name in changed_targets')
		}
		tid := bsearch_target_id(graph.targets, tname)
		if tid < 0 {
			return errors.new_literal(err_unknown_target, .not_found, 'unknown target in changed_targets')
		}
		direct_marked[tid] = true
		direct_reason[tid] = merge_reason(direct_reason[tid], .direct_target_change)
	}

	unknown_count := mark_changed_inputs(graph, graph, false, req.changed_inputs, req.unknown_input_policy, mut
		direct_marked, mut direct_reason)!

	mut full_rebuild := false
	mut full_reason := InvalidationReason.unset
	if req.toolchain_changed {
		full_rebuild = true
		full_reason = .toolchain_changed
	} else if req.flags_changed {
		full_rebuild = true
		full_reason = .flags_changed
	} else if unknown_count > 0 {
		full_rebuild = true
		full_reason = .unknown_input_conservative
	}

	return build_invalidation_plan_from_seeds(graph, direct_marked, direct_reason, full_rebuild,
		full_reason)
}

fn toolchain_equal(a inspect.ToolchainPin, b inspect.ToolchainPin) bool {
	return a.v_version == b.v_version && a.v_commit == b.v_commit && a.c_compiler == b.c_compiler
		&& a.target_os == b.target_os && a.target_arch == b.target_arch
}

fn string_slice_equal(a []string, b []string) bool {
	if a.len != b.len {
		return false
	}
	for i in 0 .. a.len {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

fn inputs_equal(a []BuildInput, b []BuildInput) bool {
	if a.len != b.len {
		return false
	}
	for i in 0 .. a.len {
		if a[i].path != b[i].path || a[i].byte_len != b[i].byte_len || !a[i].digest.equal(b[i].digest) {
			return false
		}
	}
	return true
}

fn gen_inputs_equal(old_t &TargetRecord, old_targets []TargetRecord, new_t &TargetRecord, new_targets []TargetRecord) bool {
	if old_t.generated_inputs.len != new_t.generated_inputs.len {
		return false
	}
	for i in 0 .. old_t.generated_inputs.len {
		if old_t.generated_inputs[i] != new_t.generated_inputs[i] {
			return false
		}
		if old_targets[old_t.gen_in_producers[i]].name != new_targets[new_t.gen_in_producers[i]].name {
			return false
		}
	}
	return true
}

fn classify_target_diff(old_t &TargetRecord, old_targets []TargetRecord, new_t &TargetRecord, new_targets []TargetRecord) InvalidationReason {
	if !toolchain_equal(old_t.pin, new_t.pin) {
		return .toolchain_changed
	}
	if !string_slice_equal(old_t.flags, new_t.flags) {
		return .flags_changed
	}
	if !string_slice_equal(old_t.explicit_deps, new_t.explicit_deps)
		|| !gen_inputs_equal(old_t, old_targets, new_t, new_targets) {
		return .dependency_changed
	}
	if !inputs_equal(old_t.inputs, new_t.inputs) {
		return .input_changed
	}
	if old_t.version != new_t.version || old_t.mode != new_t.mode
		|| old_t.isolation != new_t.isolation
		|| !string_slice_equal(old_t.generated_outputs, new_t.generated_outputs) {
		return .spec_changed
	}
	if !old_t.self_digest.equal(new_t.self_digest) {
		return .spec_changed
	}
	return .unset
}

// plan_invalidation_diff compares two BuildGraph snapshots (detecting source input edits,
// toolchain/flag/mode changes, added/removed dependencies, added targets, and generated
// output/input wiring changes) plus optional extra_changed_inputs, returning the exact
// invalidated targets of new_graph in canonical topological order.
pub fn plan_invalidation_diff(old_graph &BuildGraph, new_graph &BuildGraph, extra_changed_inputs []string, unknown_input_policy UnknownInputPolicy) !InvalidationPlan {
	if !old_graph.is_valid() || !new_graph.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized build graph')
	}
	if unknown_input_policy == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'unknown_input_policy must not be unset')
	}

	v_new := new_graph.targets.len
	mut direct_marked := []bool{len: v_new}
	defer {
		unsafe { direct_marked.free() }
	}
	mut direct_reason := []InvalidationReason{len: v_new}
	defer {
		unsafe { direct_reason.free() }
	}

	unknown_count := mark_changed_inputs(new_graph, old_graph, true, extra_changed_inputs,
		unknown_input_policy, mut direct_marked, mut direct_reason)!

	for tid in 0 .. v_new {
		new_t := &new_graph.targets[tid]
		old_id := bsearch_target_id(old_graph.targets, new_t.name)
		if old_id < 0 {
			direct_marked[tid] = true
			direct_reason[tid] = merge_reason(direct_reason[tid], .target_added)
			continue
		}
		reason := classify_target_diff(&old_graph.targets[old_id], old_graph.targets, new_t,
			new_graph.targets)
		if reason != .unset {
			direct_marked[tid] = true
			direct_reason[tid] = merge_reason(direct_reason[tid], reason)
		}
	}

	full_rebuild := unknown_count > 0
	full_reason := if unknown_count > 0 {
		InvalidationReason.unknown_input_conservative
	} else {
		InvalidationReason.unset
	}
	return build_invalidation_plan_from_seeds(new_graph, direct_marked, direct_reason, full_rebuild,
		full_reason)
}

// is_valid reports whether p is initialized.
pub fn (p &InvalidationPlan) is_valid() bool {
	return p.initialized
}

// invalidated_count returns the number of targets that must be rebuilt.
pub fn (p &InvalidationPlan) invalidated_count() int {
	return p.entries.len
}

// total_target_count returns the total number of targets in the evaluated BuildGraph.
pub fn (p &InvalidationPlan) total_target_count() int {
	return p.total_targets
}

// unchanged_count returns the number of targets saved from rebuilding.
pub fn (p &InvalidationPlan) unchanged_count() int {
	if !p.initialized || p.total_targets < p.entries.len {
		return 0
	}
	return p.total_targets - p.entries.len
}

// is_full_rebuild reports whether every target in the graph is invalidated.
pub fn (p &InvalidationPlan) is_full_rebuild() bool {
	return p.initialized && p.full_rebuild
}

// target_at returns a borrowed view of the invalidated target name at topological position index.
pub fn (p &InvalidationPlan) target_at(index int) !string {
	if !p.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized invalidation plan')
	}
	if index < 0 || index >= p.entries.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'invalidation target index out of bounds')
	}
	return p.entries[index].name
}

// entry_at returns a borrowed view of InvalidatedTarget at topological position index.
pub fn (p &InvalidationPlan) entry_at(index int) !InvalidatedTarget {
	if !p.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized invalidation plan')
	}
	if index < 0 || index >= p.entries.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'invalidation entry index out of bounds')
	}
	return p.entries[index]
}

// contains reports in O(log |S|) whether target_name is scheduled for rebuild.
pub fn (p &InvalidationPlan) contains(target_name string) bool {
	if !p.initialized || p.name_sorted_idx.len == 0 {
		return false
	}
	mut lo := 0
	mut hi := p.name_sorted_idx.len - 1
	for lo <= hi {
		mid := lo + (hi - lo) / 2
		cand := p.entries[p.name_sorted_idx[mid]].name
		if cand == target_name {
			return true
		}
		if cand < target_name {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return false
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut p InvalidationPlan) destroy() {
	if !p.initialized {
		return
	}
	p.initialized = false
	for i in 0 .. p.entries.len {
		unsafe { p.entries[i].name.free() }
	}
	unsafe {
		p.entries.free()
		p.name_sorted_idx.free()
	}
	p.entries = []InvalidatedTarget{}
	p.name_sorted_idx = []int{}
	p.total_targets = 0
	p.full_rebuild = false
}
