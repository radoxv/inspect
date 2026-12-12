// Module spec provides explicit bounded state-space model checking (BFS/DFS),
// distinct safety vs liveness properties, replayable counterexamples, and
// deterministic TLA+/Alloy export anchored to state.Revision.
module spec

import base.errors
import inspect
import state

// Stable error codes for module inspect.spec (90900..90999).
pub const err_invalid_config = 90901
pub const err_uninitialized = 90902
pub const err_invalid_model = 90903
pub const err_limit_exceeded = 90904
pub const err_replay_mismatch = 90905
pub const err_out_of_bounds = 90906

// EvidenceKind distinguishes evidence tiers per V6 Decision v3.
pub enum EvidenceKind {
	unset
	test_ev
	bounded_ev
	proof_ev
	audit_ev
}

// PropertyKind explicitly distinguishes safety invariants from liveness properties.
pub enum PropertyKind {
	unset
	safety
	liveness
}

// CheckVerdict classifies bounded model-checking outcomes fail-closed.
pub enum CheckVerdict {
	unset
	passed_bounded
	violated
	unknown_bound_reached
}

// SearchOrder selects deterministic state-space traversal order.
pub enum SearchOrder {
	unset
	bfs
	dfs
}

// RevisionPolicy controls whether state.Revision monotonicity is enforced across transitions.
pub enum RevisionPolicy {
	unset
	unchecked
	require_non_decreasing
}

// PropertyPredicate is evaluated ONCE per state during new_model() to freeze a deterministic truth table.
// Model never retains function pointers or raw voidptr after construction.
pub type PropertyPredicate = fn (&ModelState, voidptr) bool

// ModelState represents one discrete state anchored to state.Revision.
pub struct ModelState {
pub:
	id       u64
	revision state.Revision
	label    string
	values   []i64
}

// TransitionEdge represents one labeled directed transition between state IDs.
pub struct TransitionEdge {
pub:
	from_state u64
	action     string
	to_state   u64
}

// PropertySpec defines one named safety or liveness property.
// expr_text provides the declarative formula digested into model_digest and exported to TLA+/Alloy.
pub struct PropertySpec {
pub:
	name        string
	kind        PropertyKind
	expr_text   string
	description string
	predicate   PropertyPredicate = unsafe { nil }
	user_data   voidptr
}

// ModelLimits defines positive caps for finite model construction.
pub struct ModelLimits {
pub:
	max_states      int
	max_transitions int
	max_properties  int
}

// validate rejects non-positive model limits fail-closed.
pub fn (l ModelLimits) validate() ! {
	if l.max_states <= 0 || l.max_transitions <= 0 || l.max_properties <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'model limits must be > 0')
	}
}

// BoundPolicy defines explicit exploration bounds, search order, and revision policy fail-closed.
pub struct BoundPolicy {
pub:
	max_states      int
	max_depth       int
	max_transitions int
	search_order    SearchOrder
	revision_policy RevisionPolicy
}

// validate rejects unset enums or non-positive bounds fail-closed.
pub fn (p BoundPolicy) validate() ! {
	if p.max_states <= 0 || p.max_depth <= 0 || p.max_transitions <= 0 || p.search_order == .unset
		|| p.revision_policy == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid bound policy')
	}
}

// ExportLimits defines the positive byte ceiling for TLA+/Alloy/prover exports.
pub struct ExportLimits {
pub:
	max_output_bytes u64
}

// validate rejects zero max_output_bytes fail-closed.
pub fn (l ExportLimits) validate() ! {
	if l.max_output_bytes == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_output_bytes must be > 0')
	}
}

struct FrozenProperty {
mut:
	name        string
	kind        PropertyKind
	expr_text   string
	description string
	holds       []bool
}

// Model is a validated, single-owner finite state-space specification with frozen property truth tables.
// Contains no retained function pointers or raw voidptr.
pub struct Model {
mut:
	model_name        string
	model_ver         u32
	initial_state_ids []u64
	states            []ModelState
	transitions       []TransitionEdge
	properties        []FrozenProperty
	digest            inspect.Digest
	initialized       bool
}

fn has_control_newline(s string) bool {
	for i in 0 .. s.len {
		if s[i] == `\n` || s[i] == `\r` {
			return true
		}
	}
	return false
}

// new_model validates initial_state_ids, states, transitions, and properties, freezes each property's
// truth table across states once, and computes a canonical model_digest covering all states, edges, and tables.
pub fn new_model(name string, version u32, initial_state_ids []u64, states []ModelState, transitions []TransitionEdge, properties []PropertySpec, limits ModelLimits) !Model {
	limits.validate()!
	if name == '' || version == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid model name or version')
	}
	if has_control_newline(name) {
		return errors.new_literal(err_invalid_model, .invalid_input, 'model name cannot contain newlines')
	}
	if initial_state_ids.len == 0 || states.len == 0 || properties.len == 0 {
		return errors.new_literal(err_invalid_model, .invalid_input, 'initial_state_ids, states, and properties cannot be empty')
	}
	if states.len > limits.max_states || transitions.len > limits.max_transitions
		|| properties.len > limits.max_properties {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'model exceeds configured limits')
	}

	// Build sorted (state_id -> original index) table to validate uniqueness and resolve IDs in O(log N).
	mut sorted_states := build_sorted_state_index(states)
	defer {
		unsafe { sorted_states.free() }
	}
	for i in 0 .. states.len {
		if states[i].label == '' || has_control_newline(states[i].label) {
			return errors.new_literal(err_invalid_model, .invalid_input, 'state label cannot be empty or contain newlines')
		}
		if i > 0 && sorted_states[i].id == sorted_states[i - 1].id {
			return errors.new_literal(err_invalid_model, .invalid_input, 'duplicate state id')
		}
	}

	mut init_seen := []bool{len: states.len, cap: states.len}
	defer {
		unsafe { init_seen.free() }
	}
	for i in 0 .. initial_state_ids.len {
		idx := find_state_idx(sorted_states, initial_state_ids[i])
		if idx < 0 {
			return errors.new_literal(err_invalid_model, .invalid_input, 'unknown initial state id')
		}
		if init_seen[idx] {
			return errors.new_literal(err_invalid_model, .invalid_input, 'duplicate initial state id')
		}
		init_seen[idx] = true
	}

	for i in 0 .. transitions.len {
		tr := transitions[i]
		if tr.action == '' || has_control_newline(tr.action) {
			return errors.new_literal(err_invalid_model, .invalid_input, 'transition action cannot be empty or contain newlines')
		}
		if find_state_idx(sorted_states, tr.from_state) < 0
			|| find_state_idx(sorted_states, tr.to_state) < 0 {
			return errors.new_literal(err_invalid_model, .invalid_input, 'transition references unknown state')
		}
	}

	for i in 0 .. properties.len {
		p := properties[i]
		if p.name == '' || p.expr_text == '' || p.kind == .unset || unsafe { p.predicate == nil } {
			return errors.new_literal(err_invalid_model, .invalid_input, 'invalid property specification')
		}
		if p.name == 'revision_monotonicity' {
			return errors.new_literal(err_invalid_model, .invalid_input, 'property name revision_monotonicity is reserved')
		}
		if has_control_newline(p.name) || has_control_newline(p.expr_text) {
			return errors.new_literal(err_invalid_model, .invalid_input, 'property name or expr_text cannot contain newlines')
		}
		for j in 0 .. i {
			if properties[j].name == p.name {
				return errors.new_literal(err_invalid_model, .invalid_input, 'duplicate property name')
			}
		}
	}

	mut ok := false
	mut cloned_name := name.clone()
	mut cloned_init_ids := clone_u64_slice(initial_state_ids)
	mut cloned_states := []ModelState{cap: states.len}
	mut cloned_transitions := []TransitionEdge{cap: transitions.len}
	mut frozen_props := []FrozenProperty{cap: properties.len}
	defer {
		if !ok {
			free_model_fields(cloned_name, mut cloned_init_ids, mut cloned_states, mut
				cloned_transitions, mut frozen_props)
		}
	}

	for i in 0 .. states.len {
		st := states[i]
		cloned_states << ModelState{
			id:       st.id
			revision: st.revision
			label:    clone_str(st.label)
			values:   clone_i64_slice(st.values)
		}
	}

	for i in 0 .. transitions.len {
		tr := transitions[i]
		cloned_transitions << TransitionEdge{
			from_state: tr.from_state
			action:     clone_str(tr.action)
			to_state:   tr.to_state
		}
	}

	for i in 0 .. properties.len {
		p := properties[i]
		mut holds := []bool{len: states.len, cap: states.len}
		for si in 0 .. states.len {
			holds[si] = p.predicate(&states[si], p.user_data)
		}
		frozen_props << FrozenProperty{
			name:        clone_str(p.name)
			kind:        p.kind
			expr_text:   clone_str(p.expr_text)
			description: clone_str(p.description)
			holds:       holds
		}
	}

	digest := compute_model_digest(cloned_name, version, cloned_init_ids, cloned_states,
		cloned_transitions, frozen_props, sorted_states)

	ok = true
	return Model{
		model_name:        cloned_name
		model_ver:         version
		initial_state_ids: cloned_init_ids
		states:            cloned_states
		transitions:       cloned_transitions
		properties:        frozen_props
		digest:            digest
		initialized:       true
	}
}

// is_valid reports whether m is initialized.
pub fn (m &Model) is_valid() bool {
	return m.initialized
}

// name returns the model name.
pub fn (m &Model) name() string {
	return m.model_name
}

// version returns the model version.
pub fn (m &Model) version() u32 {
	return m.model_ver
}

// initial_state_count returns the count of declared initial states.
pub fn (m &Model) initial_state_count() int {
	return m.initial_state_ids.len
}

// state_count returns the count of declared states.
pub fn (m &Model) state_count() int {
	return m.states.len
}

// transition_count returns the count of declared transitions.
pub fn (m &Model) transition_count() int {
	return m.transitions.len
}

// property_count returns the count of declared properties.
pub fn (m &Model) property_count() int {
	return m.properties.len
}

// model_digest returns the canonical SHA-256 digest of m (covering initial states, states, edges, and frozen truth tables).
pub fn (m &Model) model_digest() inspect.Digest {
	return m.digest
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut m Model) destroy() {
	if !m.initialized {
		return
	}
	free_model_fields(m.model_name, mut m.initial_state_ids, mut m.states, mut m.transitions, mut
		m.properties)
	m.model_name = ''
	m.model_ver = 0
	m.initial_state_ids = []u64{}
	m.states = []ModelState{}
	m.transitions = []TransitionEdge{}
	m.properties = []FrozenProperty{}
	m.digest = inspect.Digest{}
	m.initialized = false
}

// CounterexampleView is a non-owning view of a counterexample trace inside ExploreReport.
pub struct CounterexampleView {
pub:
	property_name string
	property_kind PropertyKind
	depth         int
	state_ids     []u64
	actions       []string
	is_lasso      bool
	lasso_start   int
}

// ExploreReport holds bounded exploration metrics and any discovered counterexample.
pub struct ExploreReport {
mut:
	verdict_val       CheckVerdict
	states_count      int
	transitions_count int
	max_depth_val     int
	hit_bound         bool
	digest            inspect.Digest
	has_cex           bool
	cex_property_name string
	cex_property_kind PropertyKind
	cex_depth         int
	cex_state_ids     []u64
	cex_actions       []string
	cex_is_lasso      bool
	cex_lasso_start   int
	initialized       bool
}

// check_model executes explicit bounded state-space exploration over model.
pub fn check_model(model &Model, policy BoundPolicy) !ExploreReport {
	if !model.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized model')
	}
	policy.validate()!

	n := model.states.len
	m := model.transitions.len

	mut sorted_states := build_sorted_state_index(model.states)
	defer {
		unsafe { sorted_states.free() }
	}

	// Build CSR adjacency list sorted deterministically by (action, to_state) per source state.
	mut adj_offsets := []int{len: n + 1, cap: n + 1}
	mut adj_edges := []int{len: m, cap: m}
	defer {
		unsafe {
			adj_offsets.free()
			adj_edges.free()
		}
	}
	build_sorted_adj(model.states, model.transitions, sorted_states, mut adj_offsets, mut
		adj_edges)

	// Sort initial state indices by state.id for deterministic initial exploration order.
	mut init_indices := []int{len: model.initial_state_ids.len, cap: model.initial_state_ids.len}
	defer {
		unsafe { init_indices.free() }
	}
	for i in 0 .. model.initial_state_ids.len {
		init_indices[i] = find_state_idx(sorted_states, model.initial_state_ids[i])
	}
	sort_init_indices_by_id(model.states, mut init_indices)

	mut visited := []bool{len: n, cap: n}
	mut depth_of := []int{len: n, cap: n}
	mut parent_state := []int{len: n, cap: n, init: -1}
	mut parent_edge := []int{len: n, cap: n, init: -1}
	mut explored_edge := []bool{len: m, cap: m}
	defer {
		unsafe {
			visited.free()
			depth_of.free()
			parent_state.free()
			parent_edge.free()
			explored_edge.free()
		}
	}

	mut states_explored := 0
	mut transitions_explored := 0
	mut max_depth_reached := 0
	mut hit_bound := false

	mut frontier := []int{cap: n}
	defer {
		unsafe { frontier.free() }
	}

	for i in 0 .. init_indices.len {
		u := init_indices[i]
		if visited[u] {
			continue
		}
		if states_explored >= policy.max_states {
			hit_bound = true
			break
		}
		visited[u] = true
		depth_of[u] = 0
		states_explored++
		if viol_prop := find_safety_violation(model.properties, u) {
			return build_safety_cex_report(model, viol_prop, parent_state, parent_edge,
				u, -1, states_explored, transitions_explored, max_depth_reached, hit_bound)
		}
		frontier << u
	}

	if policy.search_order == .bfs {
		mut head := 0
		mut stop_search := false
		for head < frontier.len && !stop_search {
			u := frontier[head]
			head++
			d := depth_of[u]
			e_start := adj_offsets[u]
			e_end := adj_offsets[u + 1]
			if e_start < e_end && d >= policy.max_depth {
				hit_bound = true
				continue
			}
			for pos in e_start .. e_end {
				if transitions_explored >= policy.max_transitions {
					hit_bound = true
					stop_search = true
					break
				}
				e_idx := adj_edges[pos]
				edge := model.transitions[e_idx]
				v := find_state_idx(sorted_states, edge.to_state)
				transitions_explored++
				explored_edge[e_idx] = true

				if policy.revision_policy == .require_non_decreasing
					&& model.states[v].revision.value() < model.states[u].revision.value() {
					return build_revision_cex_report(model, parent_state, parent_edge,
						u, e_idx, v, states_explored, transitions_explored, max_depth_reached,
						hit_bound)
				}

				if !visited[v] {
					if states_explored >= policy.max_states {
						hit_bound = true
						stop_search = true
						break
					}
					visited[v] = true
					depth_of[v] = d + 1
					parent_state[v] = u
					parent_edge[v] = e_idx
					states_explored++
					if d + 1 > max_depth_reached {
						max_depth_reached = d + 1
					}
					if viol_prop := find_safety_violation(model.properties, v) {
						return build_safety_cex_report(model, viol_prop, parent_state,
							parent_edge, v, -1, states_explored, transitions_explored,
							max_depth_reached, hit_bound)
					}
					frontier << v
				}
			}
		}
	} else {
		// DFS: reverse initial frontier so lowest initial state ID is popped first.
		reverse_int_slice(mut frontier)
		mut newly_discovered := []int{cap: n}
		defer {
			unsafe { newly_discovered.free() }
		}
		mut stop_search := false
		for frontier.len > 0 && !stop_search {
			u := frontier[frontier.len - 1]
			frontier.delete_last()
			d := depth_of[u]
			e_start := adj_offsets[u]
			e_end := adj_offsets[u + 1]
			if e_start < e_end && d >= policy.max_depth {
				hit_bound = true
				continue
			}
			newly_discovered.clear()
			for pos in e_start .. e_end {
				if transitions_explored >= policy.max_transitions {
					hit_bound = true
					stop_search = true
					break
				}
				e_idx := adj_edges[pos]
				edge := model.transitions[e_idx]
				v := find_state_idx(sorted_states, edge.to_state)
				transitions_explored++
				explored_edge[e_idx] = true

				if policy.revision_policy == .require_non_decreasing
					&& model.states[v].revision.value() < model.states[u].revision.value() {
					return build_revision_cex_report(model, parent_state, parent_edge,
						u, e_idx, v, states_explored, transitions_explored, max_depth_reached,
						hit_bound)
				}

				if !visited[v] {
					if states_explored >= policy.max_states {
						hit_bound = true
						stop_search = true
						break
					}
					visited[v] = true
					depth_of[v] = d + 1
					parent_state[v] = u
					parent_edge[v] = e_idx
					states_explored++
					if d + 1 > max_depth_reached {
						max_depth_reached = d + 1
					}
					if viol_prop := find_safety_violation(model.properties, v) {
						return build_safety_cex_report(model, viol_prop, parent_state,
							parent_edge, v, -1, states_explored, transitions_explored,
							max_depth_reached, hit_bound)
					}
					newly_discovered << v
				}
			}
			// Push in reverse order so the lexicographically smallest edge is explored first.
			mut k := newly_discovered.len - 1
			for k >= 0 {
				frontier << newly_discovered[k]
				k--
			}
		}
	}

	// No safety/revision violation; check liveness properties for reachable non-accepting lasso cycles.
	for pi in 0 .. model.properties.len {
		if model.properties[pi].kind != .liveness {
			continue
		}
		if report := find_liveness_lasso(model, pi, sorted_states, adj_offsets, adj_edges,
			visited, explored_edge, parent_state, parent_edge, states_explored, transitions_explored,
			max_depth_reached, hit_bound)
		{
			return report
		}
	}

	verdict := if hit_bound {
		CheckVerdict.unknown_bound_reached
	} else {
		CheckVerdict.passed_bounded
	}
	return ExploreReport{
		verdict_val:       verdict
		states_count:      states_explored
		transitions_count: transitions_explored
		max_depth_val:     max_depth_reached
		hit_bound:         hit_bound
		digest:            model.digest
		has_cex:           false
		initialized:       true
	}
}

// is_valid reports whether r is initialized.
pub fn (r &ExploreReport) is_valid() bool {
	return r.initialized
}

// verdict returns the bounded CheckVerdict.
pub fn (r &ExploreReport) verdict() CheckVerdict {
	return r.verdict_val
}

// evidence_kind returns EvidenceKind.bounded_ev when initialized, or .unset on a zero value.
pub fn (r &ExploreReport) evidence_kind() EvidenceKind {
	if !r.initialized {
		return .unset
	}
	return .bounded_ev
}

// is_universal_proof always returns false.
pub fn (r &ExploreReport) is_universal_proof() bool {
	return false
}

// states_explored returns the count of distinct states visited.
pub fn (r &ExploreReport) states_explored() int {
	return r.states_count
}

// transitions_explored returns the count of transition evaluations executed.
pub fn (r &ExploreReport) transitions_explored() int {
	return r.transitions_count
}

// max_depth_reached returns the maximum search depth reached.
pub fn (r &ExploreReport) max_depth_reached() int {
	return r.max_depth_val
}

// bound_hit reports whether exploration stopped due to an explicit BoundPolicy cap.
pub fn (r &ExploreReport) bound_hit() bool {
	return r.hit_bound
}

// model_digest returns the canonical digest of the checked model.
pub fn (r &ExploreReport) model_digest() inspect.Digest {
	return r.digest
}

// has_counterexample reports whether a counterexample trace was extracted.
pub fn (r &ExploreReport) has_counterexample() bool {
	return r.initialized && r.has_cex
}

// counterexample_view returns a non-owning view of the extracted counterexample, if any.
pub fn (r &ExploreReport) counterexample_view() ?CounterexampleView {
	if !r.initialized || !r.has_cex {
		return none
	}
	return CounterexampleView{
		property_name: r.cex_property_name
		property_kind: r.cex_property_kind
		depth:         r.cex_depth
		state_ids:     r.cex_state_ids
		actions:       r.cex_actions
		is_lasso:      r.cex_is_lasso
		lasso_start:   r.cex_lasso_start
	}
}

// replay_counterexample verifies model_digest parity, initial state membership, every transition edge,
// and final property violation (or non-accepting lasso) against model.
pub fn (r &ExploreReport) replay_counterexample(model &Model) !bool {
	if !r.initialized || !model.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized report or model')
	}
	if !r.digest.equal(model.digest) {
		return errors.new_literal(err_replay_mismatch, .conflict, 'report model_digest mismatch')
	}
	if !r.has_cex {
		return false
	}
	if r.cex_state_ids.len < 1 || r.cex_actions.len + 1 != r.cex_state_ids.len {
		return errors.new_literal(err_replay_mismatch, .conflict, 'invalid counterexample trace length')
	}
	mut is_init := false
	for init_id in model.initial_state_ids {
		if init_id == r.cex_state_ids[0] {
			is_init = true
			break
		}
	}
	if !is_init {
		return errors.new_literal(err_replay_mismatch, .conflict, 'counterexample does not start in an initial state')
	}

	mut sorted_states := build_sorted_state_index(model.states)
	defer {
		unsafe { sorted_states.free() }
	}
	for k in 0 .. r.cex_actions.len {
		from_id := r.cex_state_ids[k]
		to_id := r.cex_state_ids[k + 1]
		act := r.cex_actions[k]
		mut found_edge := false
		for tr in model.transitions {
			if tr.from_state == from_id && tr.action == act && tr.to_state == to_id {
				found_edge = true
				break
			}
		}
		if !found_edge {
			return errors.new_literal(err_replay_mismatch, .conflict, 'counterexample step missing in model transitions')
		}
	}

	if r.cex_property_name == 'revision_monotonicity' {
		if r.cex_actions.len < 1 {
			return errors.new_literal(err_replay_mismatch, .conflict, 'revision_monotonicity requires at least one transition')
		}
		from_idx := find_state_idx(sorted_states, r.cex_state_ids[r.cex_state_ids.len - 2])
		to_idx := find_state_idx(sorted_states, r.cex_state_ids[r.cex_state_ids.len - 1])
		if from_idx < 0 || to_idx < 0
			|| model.states[to_idx].revision.value() >= model.states[from_idx].revision.value() {
			return errors.new_literal(err_replay_mismatch, .conflict, 'revision monotonicity not violated on final step')
		}
		return true
	}

	mut prop_idx := -1
	for pi in 0 .. model.properties.len {
		if model.properties[pi].name == r.cex_property_name
			&& model.properties[pi].kind == r.cex_property_kind {
			prop_idx = pi
			break
		}
	}
	if prop_idx < 0 {
		return errors.new_literal(err_replay_mismatch, .conflict, 'counterexample property not found in model')
	}

	if r.cex_property_kind == .safety {
		final_idx := find_state_idx(sorted_states, r.cex_state_ids[r.cex_state_ids.len - 1])
		if final_idx < 0 || model.properties[prop_idx].holds[final_idx] {
			return errors.new_literal(err_replay_mismatch, .conflict, 'safety property holds on final counterexample state')
		}
		return true
	}

	if !r.cex_is_lasso || r.cex_lasso_start < 0 || r.cex_lasso_start >= r.cex_state_ids.len - 1 {
		return errors.new_literal(err_replay_mismatch, .conflict, 'invalid liveness lasso bounds')
	}
	if r.cex_state_ids[r.cex_lasso_start] != r.cex_state_ids[r.cex_state_ids.len - 1] {
		return errors.new_literal(err_replay_mismatch, .conflict, 'liveness lasso does not close')
	}
	for k in r.cex_lasso_start .. r.cex_state_ids.len {
		si := find_state_idx(sorted_states, r.cex_state_ids[k])
		if si < 0 || model.properties[prop_idx].holds[si] {
			return errors.new_literal(err_replay_mismatch, .conflict, 'liveness lasso contains accepting state')
		}
	}
	return true
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut r ExploreReport) destroy() {
	if !r.initialized {
		return
	}
	unsafe {
		if r.cex_property_name.len > 0 {
			r.cex_property_name.free()
		}
		if r.cex_state_ids.cap > 0 {
			r.cex_state_ids.free()
		}
		if r.cex_actions.cap > 0 {
			r.cex_actions.free()
		}
	}
	r = ExploreReport{}
}

// export_tla_plus renders a deterministic TLA+ specification for model (caller frees string under -gc none).
pub fn export_tla_plus(model &Model, limits ExportLimits) !string {
	if !model.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized model')
	}
	limits.validate()!
	digest_hex := model.digest.hex()!
	defer {
		unsafe { digest_hex.free() }
	}

	mut sorted_init := clone_u64_slice(model.initial_state_ids)
	sorted_init.sort()
	mut sorted_states := build_sorted_state_index(model.states)
	mut sorted_edges := clone_edges_indices(model.transitions.len)
	sort_edges_canonically(model.transitions, mut sorted_edges)
	mut sorted_props := clone_edges_indices(model.properties.len)
	sort_props_by_name(model.properties, mut sorted_props)
	defer {
		unsafe {
			if sorted_init.cap > 0 {
				sorted_init.free()
			}
			if sorted_states.cap > 0 {
				sorted_states.free()
			}
			if sorted_edges.cap > 0 {
				sorted_edges.free()
			}
			if sorted_props.cap > 0 {
				sorted_props.free()
			}
		}
	}

	mut w := ByteWriter{
		counting:  true
		has_limit: true
		max_bytes: limits.max_output_bytes
	}
	write_tla_plus(mut w, model, digest_hex, sorted_init, sorted_states, sorted_edges,
		sorted_props)
	if w.exceeded || u64(w.pos) > limits.max_output_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'TLA+ export exceeds max_output_bytes')
	}
	mut buf := []u8{len: w.pos, cap: w.pos}
	defer {
		unsafe { buf.free() }
	}
	mut w2 := ByteWriter{
		counting: false
		buf:      buf
	}
	write_tla_plus(mut w2, model, digest_hex, sorted_init, sorted_states, sorted_edges,
		sorted_props)
	return buf.bytestr()
}

// export_alloy renders a deterministic Alloy specification with an explicit bounded scope (caller frees string under -gc none).
pub fn export_alloy(model &Model, scope_bound int, limits ExportLimits) !string {
	if !model.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized model')
	}
	if scope_bound <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'scope_bound must be > 0')
	}
	limits.validate()!
	digest_hex := model.digest.hex()!
	defer {
		unsafe { digest_hex.free() }
	}

	mut sorted_init := clone_u64_slice(model.initial_state_ids)
	sorted_init.sort()
	mut sorted_states := build_sorted_state_index(model.states)
	mut sorted_edges := clone_edges_indices(model.transitions.len)
	sort_edges_canonically(model.transitions, mut sorted_edges)
	mut sorted_props := clone_edges_indices(model.properties.len)
	sort_props_by_name(model.properties, mut sorted_props)
	defer {
		unsafe {
			if sorted_init.cap > 0 {
				sorted_init.free()
			}
			if sorted_states.cap > 0 {
				sorted_states.free()
			}
			if sorted_edges.cap > 0 {
				sorted_edges.free()
			}
			if sorted_props.cap > 0 {
				sorted_props.free()
			}
		}
	}

	mut w := ByteWriter{
		counting:  true
		has_limit: true
		max_bytes: limits.max_output_bytes
	}
	write_alloy(mut w, model, digest_hex, scope_bound, sorted_init, sorted_states, sorted_edges,
		sorted_props)
	if w.exceeded || u64(w.pos) > limits.max_output_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'Alloy export exceeds max_output_bytes')
	}
	mut buf := []u8{len: w.pos, cap: w.pos}
	defer {
		unsafe { buf.free() }
	}
	mut w2 := ByteWriter{
		counting: false
		buf:      buf
	}
	write_alloy(mut w2, model, digest_hex, scope_bound, sorted_init, sorted_states, sorted_edges,
		sorted_props)
	return buf.bytestr()
}

struct StateIdIdx {
	id       u64
	orig_idx int
}

fn build_sorted_state_index(states []ModelState) []StateIdIdx {
	mut out := []StateIdIdx{len: states.len, cap: states.len}
	for i in 0 .. states.len {
		out[i] = StateIdIdx{
			id:       states[i].id
			orig_idx: i
		}
	}
	out.sort(a.id < b.id)
	return out
}

fn find_state_idx(sorted []StateIdIdx, id u64) int {
	mut lo := 0
	mut hi := sorted.len - 1
	for lo <= hi {
		mid := lo + (hi - lo) / 2
		mid_id := sorted[mid].id
		if mid_id == id {
			return sorted[mid].orig_idx
		}
		if mid_id < id {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return -1
}

fn clone_str(s string) string {
	if s == '' {
		return ''
	}
	return s.clone()
}

fn clone_u64_slice(src []u64) []u64 {
	if src.len == 0 {
		return []u64{}
	}
	mut out := []u64{len: src.len, cap: src.len}
	for i in 0 .. src.len {
		out[i] = src[i]
	}
	return out
}

fn clone_i64_slice(src []i64) []i64 {
	if src.len == 0 {
		return []i64{}
	}
	mut out := []i64{len: src.len, cap: src.len}
	for i in 0 .. src.len {
		out[i] = src[i]
	}
	return out
}

fn clone_edges_indices(n int) []int {
	if n == 0 {
		return []int{}
	}
	mut out := []int{len: n, cap: n}
	for i in 0 .. n {
		out[i] = i
	}
	return out
}

fn free_model_fields(model_name string, mut initial_state_ids []u64, mut states []ModelState, mut transitions []TransitionEdge, mut properties []FrozenProperty) {
	unsafe {
		if model_name != '' {
			model_name.free()
		}
		if initial_state_ids.cap > 0 {
			initial_state_ids.free()
		}
		for i in 0 .. states.len {
			if states[i].label.len > 0 {
				states[i].label.free()
			}
			if states[i].values.cap > 0 {
				states[i].values.free()
			}
		}
		if states.cap > 0 {
			states.free()
		}
		for i in 0 .. transitions.len {
			if transitions[i].action.len > 0 {
				transitions[i].action.free()
			}
		}
		if transitions.cap > 0 {
			transitions.free()
		}
		for i in 0 .. properties.len {
			if properties[i].name.len > 0 {
				properties[i].name.free()
			}
			if properties[i].expr_text.len > 0 {
				properties[i].expr_text.free()
			}
			if properties[i].description.len > 0 {
				properties[i].description.free()
			}
			if properties[i].holds.cap > 0 {
				properties[i].holds.free()
			}
		}
		if properties.cap > 0 {
			properties.free()
		}
	}
}

struct ByteWriter {
	counting  bool
	has_limit bool
	max_bytes u64
mut:
	buf      []u8
	pos      int
	exceeded bool
}

fn (mut w ByteWriter) write_u8(b u8) {
	if w.exceeded {
		return
	}
	if w.has_limit && u64(w.pos) + 1 > w.max_bytes {
		w.exceeded = true
		return
	}
	if !w.counting {
		w.buf[w.pos] = b
	}
	w.pos++
}

fn (mut w ByteWriter) write_str(s string) {
	if w.exceeded {
		return
	}
	if w.has_limit && (u64(s.len) > w.max_bytes || u64(w.pos) > w.max_bytes - u64(s.len)) {
		w.exceeded = true
		return
	}
	if !w.counting {
		for i in 0 .. s.len {
			w.buf[w.pos + i] = s[i]
		}
	}
	w.pos += s.len
}

fn (mut w ByteWriter) write_safe_ident(s string) {
	for i in 0 .. s.len {
		c := s[i]
		is_alnum := (c >= `a` && c <= `z`) || (c >= `A` && c <= `Z`) || (c >= `0` && c <= `9`)
			|| c == `_`
		w.write_u8(if is_alnum { c } else { `_` })
	}
}

fn (mut w ByteWriter) write_u32_be(v u32) {
	if !w.counting {
		w.buf[w.pos] = u8(v >> 24)
		w.buf[w.pos + 1] = u8(v >> 16)
		w.buf[w.pos + 2] = u8(v >> 8)
		w.buf[w.pos + 3] = u8(v)
	}
	w.pos += 4
}

fn (mut w ByteWriter) write_u64_be(v u64) {
	if !w.counting {
		for i in 0 .. 8 {
			w.buf[w.pos + i] = u8((v >> u64(56 - i * 8)) & u64(0xff))
		}
	}
	w.pos += 8
}

fn (mut w ByteWriter) write_i64_be(v i64) {
	w.write_u64_be(u64(v))
}

fn (mut w ByteWriter) write_len_str(s string) {
	w.write_u32_be(u32(s.len))
	w.write_str(s)
}

fn (mut w ByteWriter) write_u64_dec(v u64) {
	if v == 0 {
		w.write_u8(`0`)
		return
	}
	mut digits := [24]u8{}
	mut len := 0
	mut cur := v
	for cur > 0 {
		digits[len] = u8(`0` + (cur % 10))
		cur /= 10
		len++
	}
	mut i := len - 1
	for i >= 0 {
		w.write_u8(digits[i])
		i--
	}
}

fn sort_edges_canonically(transitions []TransitionEdge, mut indices []int) {
	for i in 1 .. indices.len {
		key := indices[i]
		ke := transitions[key]
		mut j := i - 1
		for j >= 0 {
			je := transitions[indices[j]]
			if je.from_state < ke.from_state {
				break
			}
			if je.from_state == ke.from_state {
				if je.action < ke.action {
					break
				}
				if je.action == ke.action && je.to_state <= ke.to_state {
					break
				}
			}
			indices[j + 1] = indices[j]
			j--
		}
		indices[j + 1] = key
	}
}

fn sort_props_by_name(props []FrozenProperty, mut indices []int) {
	for i in 1 .. indices.len {
		key := indices[i]
		kp := props[key].name
		mut j := i - 1
		for j >= 0 && props[indices[j]].name > kp {
			indices[j + 1] = indices[j]
			j--
		}
		indices[j + 1] = key
	}
}

fn write_model_digest_bytes(mut w ByteWriter, name string, version u32, sorted_init []u64, states []ModelState, sorted_states []StateIdIdx, transitions []TransitionEdge, sorted_edges []int, props []FrozenProperty, sorted_props []int) {
	w.write_len_str('inspect.spec.model.v1')
	w.write_len_str(name)
	w.write_u32_be(version)

	w.write_u32_be(u32(sorted_init.len))
	for id in sorted_init {
		w.write_u64_be(id)
	}

	w.write_u32_be(u32(sorted_states.len))
	for item in sorted_states {
		st := states[item.orig_idx]
		w.write_u64_be(st.id)
		w.write_u64_be(st.revision.value())
		w.write_len_str(st.label)
		w.write_u32_be(u32(st.values.len))
		for val in st.values {
			w.write_i64_be(val)
		}
	}

	w.write_u32_be(u32(sorted_edges.len))
	for idx in sorted_edges {
		tr := transitions[idx]
		w.write_u64_be(tr.from_state)
		w.write_len_str(tr.action)
		w.write_u64_be(tr.to_state)
	}

	w.write_u32_be(u32(sorted_props.len))
	for pidx in sorted_props {
		p := props[pidx]
		w.write_len_str(p.name)
		w.write_u8(u8(p.kind))
		w.write_len_str(p.expr_text)
		w.write_u32_be(u32(sorted_states.len))
		for item in sorted_states {
			w.write_u8(u8(if p.holds[item.orig_idx] { 1 } else { 0 }))
		}
	}
}

fn compute_model_digest(name string, version u32, init_ids []u64, states []ModelState, transitions []TransitionEdge, props []FrozenProperty, sorted_states []StateIdIdx) inspect.Digest {
	mut sorted_init := clone_u64_slice(init_ids)
	sorted_init.sort()
	mut sorted_edges := clone_edges_indices(transitions.len)
	sort_edges_canonically(transitions, mut sorted_edges)
	mut sorted_props := clone_edges_indices(props.len)
	sort_props_by_name(props, mut sorted_props)
	defer {
		unsafe {
			if sorted_init.cap > 0 {
				sorted_init.free()
			}
			if sorted_edges.cap > 0 {
				sorted_edges.free()
			}
			if sorted_props.cap > 0 {
				sorted_props.free()
			}
		}
	}

	mut w := ByteWriter{
		counting: true
	}
	write_model_digest_bytes(mut w, name, version, sorted_init, states, sorted_states,
		transitions, sorted_edges, props, sorted_props)
	mut buf := []u8{len: w.pos, cap: w.pos}
	defer {
		unsafe { buf.free() }
	}
	mut w2 := ByteWriter{
		counting: false
		buf:      buf
	}
	write_model_digest_bytes(mut w2, name, version, sorted_init, states, sorted_states,
		transitions, sorted_edges, props, sorted_props)
	return inspect.sha256_bytes(buf)
}

fn build_sorted_adj(states []ModelState, transitions []TransitionEdge, sorted_states []StateIdIdx, mut adj_offsets []int, mut adj_edges []int) {
	n := states.len
	mut counts := []int{len: n, cap: n}
	defer {
		unsafe { counts.free() }
	}
	for i in 0 .. transitions.len {
		u := find_state_idx(sorted_states, transitions[i].from_state)
		counts[u]++
	}
	adj_offsets[0] = 0
	for i in 0 .. n {
		adj_offsets[i + 1] = adj_offsets[i] + counts[i]
		counts[i] = adj_offsets[i]
	}
	for i in 0 .. transitions.len {
		u := find_state_idx(sorted_states, transitions[i].from_state)
		adj_edges[counts[u]] = i
		counts[u]++
	}
	for u in 0 .. n {
		start := adj_offsets[u]
		end := adj_offsets[u + 1]
		for i in start + 1 .. end {
			key := adj_edges[i]
			ke := transitions[key]
			mut j := i - 1
			for j >= start {
				je := transitions[adj_edges[j]]
				if je.action < ke.action {
					break
				}
				if je.action == ke.action && je.to_state <= ke.to_state {
					break
				}
				adj_edges[j + 1] = adj_edges[j]
				j--
			}
			adj_edges[j + 1] = key
		}
	}
}

fn sort_init_indices_by_id(states []ModelState, mut indices []int) {
	for i in 1 .. indices.len {
		key := indices[i]
		kid := states[key].id
		mut j := i - 1
		for j >= 0 && states[indices[j]].id > kid {
			indices[j + 1] = indices[j]
			j--
		}
		indices[j + 1] = key
	}
}

fn reverse_int_slice(mut arr []int) {
	mut lo := 0
	mut hi := arr.len - 1
	for lo < hi {
		tmp := arr[lo]
		arr[lo] = arr[hi]
		arr[hi] = tmp
		lo++
		hi--
	}
}

fn find_safety_violation(props []FrozenProperty, state_idx int) ?int {
	for i in 0 .. props.len {
		if props[i].kind == .safety && !props[i].holds[state_idx] {
			return i
		}
	}
	return none
}

fn extract_prefix_trace(model &Model, parent_state []int, parent_edge []int, target int, extra_edge int, extra_state int) ([]u64, []string) {
	mut rev_edges := []int{cap: model.states.len}
	mut rev_states := []int{cap: model.states.len}
	defer {
		unsafe {
			rev_edges.free()
			rev_states.free()
		}
	}
	mut cur := target
	for parent_state[cur] >= 0 {
		rev_states << cur
		rev_edges << parent_edge[cur]
		cur = parent_state[cur]
	}
	rev_states << cur

	extra := if extra_edge >= 0 { 1 } else { 0 }
	state_count := rev_states.len + extra
	edge_count := rev_edges.len + extra
	mut state_ids := []u64{len: state_count, cap: state_count}
	mut actions := []string{len: edge_count, cap: edge_count}

	for i in 0 .. rev_states.len {
		state_ids[i] = model.states[rev_states[rev_states.len - 1 - i]].id
	}
	for i in 0 .. rev_edges.len {
		actions[i] = clone_str(model.transitions[rev_edges[rev_edges.len - 1 - i]].action)
	}
	if extra_edge >= 0 {
		state_ids[state_count - 1] = model.states[extra_state].id
		actions[edge_count - 1] = clone_str(model.transitions[extra_edge].action)
	}
	return state_ids, actions
}

fn build_safety_cex_report(model &Model, prop_idx int, parent_state []int, parent_edge []int, target int, extra_edge int, states_explored int, transitions_explored int, max_depth_reached int, hit_bound bool) ExploreReport {
	state_ids, actions := extract_prefix_trace(model, parent_state, parent_edge, target,
		extra_edge, -1)
	return ExploreReport{
		verdict_val:       .violated
		states_count:      states_explored
		transitions_count: transitions_explored
		max_depth_val:     max_depth_reached
		hit_bound:         hit_bound
		digest:            model.digest
		has_cex:           true
		cex_property_name: model.properties[prop_idx].name.clone()
		cex_property_kind: .safety
		cex_depth:         actions.len
		cex_state_ids:     state_ids
		cex_actions:       actions
		cex_is_lasso:      false
		cex_lasso_start:   0
		initialized:       true
	}
}

fn build_revision_cex_report(model &Model, parent_state []int, parent_edge []int, from_idx int, edge_idx int, to_idx int, states_explored int, transitions_explored int, max_depth_reached int, hit_bound bool) ExploreReport {
	state_ids, actions := extract_prefix_trace(model, parent_state, parent_edge, from_idx,
		edge_idx, to_idx)
	return ExploreReport{
		verdict_val:       .violated
		states_count:      states_explored
		transitions_count: transitions_explored
		max_depth_val:     max_depth_reached
		hit_bound:         hit_bound
		digest:            model.digest
		has_cex:           true
		cex_property_name: 'revision_monotonicity'.clone()
		cex_property_kind: .safety
		cex_depth:         actions.len
		cex_state_ids:     state_ids
		cex_actions:       actions
		cex_is_lasso:      false
		cex_lasso_start:   0
		initialized:       true
	}
}

fn find_liveness_lasso(model &Model, prop_idx int, sorted_states []StateIdIdx, adj_offsets []int, adj_edges []int, visited []bool, explored_edge []bool, parent_state []int, parent_edge []int, states_explored int, transitions_explored int, max_depth_reached int, hit_bound bool) ?ExploreReport {
	n := model.states.len
	prop := model.properties[prop_idx]
	mut color := []u8{len: n, cap: n}
	mut c_parent_state := []int{len: n, cap: n, init: -1}
	mut c_parent_edge := []int{len: n, cap: n, init: -1}
	mut stack_node := []int{cap: n}
	mut stack_pos := []int{cap: n}
	defer {
		unsafe {
			color.free()
			c_parent_state.free()
			c_parent_edge.free()
			stack_node.free()
			stack_pos.free()
		}
	}

	for start in 0 .. n {
		if !visited[start] || prop.holds[start] || color[start] != 0 {
			continue
		}
		color[start] = 1
		stack_node << start
		stack_pos << adj_offsets[start]
		for stack_node.len > 0 {
			top := stack_node.len - 1
			u := stack_node[top]
			pos := stack_pos[top]
			if pos >= adj_offsets[u + 1] {
				color[u] = 2
				stack_node.delete_last()
				stack_pos.delete_last()
				continue
			}
			stack_pos[top] = pos + 1
			e_idx := adj_edges[pos]
			if !explored_edge[e_idx] {
				continue
			}
			v := find_state_idx(sorted_states, model.transitions[e_idx].to_state)
			if !visited[v] || prop.holds[v] {
				continue
			}
			if color[v] == 1 {
				// Reconstruct prefix init -> ... -> v and cycle v -> ... -> u -> v.
				p_states, p_actions := extract_prefix_trace(model, parent_state, parent_edge,
					v, -1, -1)
				mut rev_cyc_edges := []int{cap: n}
				mut rev_cyc_states := []int{cap: n}
				rev_cyc_edges << e_idx
				rev_cyc_states << v
				mut cur := u
				for cur != v {
					rev_cyc_states << cur
					rev_cyc_edges << c_parent_edge[cur]
					cur = c_parent_state[cur]
				}
				total_states := p_states.len + rev_cyc_states.len
				total_actions := p_actions.len + rev_cyc_edges.len
				mut cex_states := []u64{len: total_states, cap: total_states}
				mut cex_actions := []string{len: total_actions, cap: total_actions}
				for i in 0 .. p_states.len {
					cex_states[i] = p_states[i]
				}
				for i in 0 .. p_actions.len {
					cex_actions[i] = clone_str(p_actions[i])
				}
				for i in 0 .. rev_cyc_states.len {
					cex_states[p_states.len + i] = model.states[rev_cyc_states[rev_cyc_states.len - 1 - i]].id
				}
				for i in 0 .. rev_cyc_edges.len {
					cex_actions[p_actions.len + i] = clone_str(model.transitions[rev_cyc_edges[rev_cyc_edges.len - 1 - i]].action)
				}
				lasso_start := p_states.len - 1
				unsafe {
					if rev_cyc_edges.cap > 0 {
						rev_cyc_edges.free()
					}
					if rev_cyc_states.cap > 0 {
						rev_cyc_states.free()
					}
					if p_states.cap > 0 {
						p_states.free()
					}
					if p_actions.cap > 0 {
						p_actions.free()
					}
				}
				return ExploreReport{
					verdict_val:       .violated
					states_count:      states_explored
					transitions_count: transitions_explored
					max_depth_val:     max_depth_reached
					hit_bound:         hit_bound
					digest:            model.digest
					has_cex:           true
					cex_property_name: prop.name.clone()
					cex_property_kind: .liveness
					cex_depth:         cex_actions.len
					cex_state_ids:     cex_states
					cex_actions:       cex_actions
					cex_is_lasso:      true
					cex_lasso_start:   lasso_start
					initialized:       true
				}
			} else if color[v] == 0 {
				color[v] = 1
				c_parent_state[v] = u
				c_parent_edge[v] = e_idx
				stack_node << v
				stack_pos << adj_offsets[v]
			}
		}
	}
	return none
}

fn write_tla_plus(mut w ByteWriter, model &Model, digest_hex string, sorted_init []u64, sorted_states []StateIdIdx, sorted_edges []int, sorted_props []int) {
	w.write_str('---- MODULE ')
	w.write_str(model.model_name)
	w.write_str(' ----\n\\* model_digest: ')
	w.write_str(digest_hex)
	w.write_str('\nEXTENDS Integers\n\nVARIABLE state_id\n\nInit == state_id \\in {')
	for i in 0 .. sorted_init.len {
		if w.exceeded {
			return
		}
		if i > 0 {
			w.write_str(', ')
		}
		w.write_u64_dec(sorted_init[i])
	}
	w.write_str('}\n\nNext ==\n')
	if sorted_edges.len == 0 {
		w.write_str('  FALSE\n')
	} else {
		for idx in sorted_edges {
			if w.exceeded {
				return
			}
			tr := model.transitions[idx]
			w.write_str('  \\/ (state_id = ')
			w.write_u64_dec(tr.from_state)
			w.write_str(" /\\ state_id' = ")
			w.write_u64_dec(tr.to_state)
			w.write_str(') \\* ')
			w.write_str(tr.action)
			w.write_str('\n')
		}
	}
	w.write_str('\nSpec == Init /\\ [][Next]_state_id /\\ WF_state_id(Next)\n\n')
	for pidx in sorted_props {
		if w.exceeded {
			return
		}
		p := model.properties[pidx]
		w.write_str('\\* expr: ')
		w.write_str(p.expr_text)
		w.write_str('\nProp_')
		w.write_safe_ident(p.name)
		if p.kind == .safety {
			w.write_str(' == [](state_id \\in {')
		} else {
			w.write_str(' == []<>(state_id \\in {')
		}
		mut first := true
		for item in sorted_states {
			if w.exceeded {
				return
			}
			if p.holds[item.orig_idx] {
				if !first {
					w.write_str(', ')
				}
				w.write_u64_dec(item.id)
				first = false
			}
		}
		w.write_str('})\n')
	}
	w.write_str('\n====\n')
}

fn write_alloy(mut w ByteWriter, model &Model, digest_hex string, scope_bound int, sorted_init []u64, sorted_states []StateIdIdx, sorted_edges []int, sorted_props []int) {
	w.write_str('module ')
	w.write_str(model.model_name)
	w.write_str('\n\n// model_digest: ')
	w.write_str(digest_hex)
	w.write_str('\n\nsig State {\n  next: set State\n}\n\n')
	for item in sorted_states {
		if w.exceeded {
			return
		}
		w.write_str('one sig S_')
		w.write_u64_dec(item.id)
		w.write_str(' extends State {}\n')
	}
	w.write_str('\nfact Transitions {\n  ')
	if sorted_edges.len == 0 {
		w.write_str('no next\n')
	} else {
		w.write_str('next = ')
		for i, idx in sorted_edges {
			if w.exceeded {
				return
			}
			tr := model.transitions[idx]
			if i > 0 {
				w.write_str(' + ')
			}
			w.write_str('S_')
			w.write_u64_dec(tr.from_state)
			w.write_str('->S_')
			w.write_u64_dec(tr.to_state)
		}
		w.write_str('\n')
	}
	w.write_str('}\n\nfun Initial: set State {\n  ')
	for i in 0 .. sorted_init.len {
		if w.exceeded {
			return
		}
		if i > 0 {
			w.write_str(' + ')
		}
		w.write_str('S_')
		w.write_u64_dec(sorted_init[i])
	}
	w.write_str('\n}\n\nfun Reachable: set State {\n  Initial.*next\n}\n\n')
	for pidx in sorted_props {
		if w.exceeded {
			return
		}
		p := model.properties[pidx]
		w.write_str('// expr: ')
		w.write_str(p.expr_text)
		w.write_str('\nfun Holds_')
		w.write_safe_ident(p.name)
		w.write_str(': set State {\n  ')
		mut first := true
		for item in sorted_states {
			if w.exceeded {
				return
			}
			if p.holds[item.orig_idx] {
				if !first {
					w.write_str(' + ')
				}
				w.write_str('S_')
				w.write_u64_dec(item.id)
				first = false
			}
		}
		if first {
			w.write_str('none')
		}
		w.write_str('\n}\n\nassert Prop_')
		w.write_safe_ident(p.name)
		w.write_str(' {\n  ')
		if p.kind == .safety {
			w.write_str('Reachable in Holds_')
			w.write_safe_ident(p.name)
		} else {
			w.write_str('no s: Reachable - Holds_')
			w.write_safe_ident(p.name)
			w.write_str(' | s in s.^(next & ((State - Holds_')
			w.write_safe_ident(p.name)
			w.write_str(') -> (State - Holds_')
			w.write_safe_ident(p.name)
			w.write_str(')))')
		}
		w.write_str('\n}\ncheck Prop_')
		w.write_safe_ident(p.name)
		w.write_str(' for ')
		w.write_u64_dec(u64(scope_bound))
		w.write_str('\n\n')
	}
}
