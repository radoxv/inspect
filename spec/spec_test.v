module spec

import base.errors
import state

fn pred_non_negative(st &ModelState, _ voidptr) bool {
	return st.values.len > 0 && st.values[0] >= 0
}

fn pred_always_true(_ &ModelState, _ voidptr) bool {
	return true
}

fn pred_value_gt_zero(st &ModelState, _ voidptr) bool {
	return st.values.len > 0 && st.values[0] > 0
}

fn pred_not_two(st &ModelState, _ voidptr) bool {
	return st.values.len > 0 && st.values[0] != 2
}

fn default_model_limits() ModelLimits {
	return ModelLimits{
		max_states:      64
		max_transitions: 128
		max_properties:  16
	}
}

fn default_bfs_policy() BoundPolicy {
	return BoundPolicy{
		max_states:      64
		max_depth:       16
		max_transitions: 128
		search_order:    .bfs
		revision_policy: .require_non_decreasing
	}
}

fn test_limits_and_policy_validation() {
	if _ := (ModelLimits{
		max_states:      0
		max_transitions: 1
		max_properties:  1
	}).validate()
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := (ModelLimits{
		max_states:      1
		max_transitions: 0
		max_properties:  1
	}).validate()
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := (ModelLimits{
		max_states:      1
		max_transitions: 1
		max_properties:  0
	}).validate()
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := (BoundPolicy{
		max_states:      1
		max_depth:       1
		max_transitions: 1
		search_order:    .unset
		revision_policy: .unchecked
	}).validate()
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := (BoundPolicy{
		max_states:      1
		max_depth:       1
		max_transitions: 1
		search_order:    .bfs
		revision_policy: .unset
	}).validate()
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := (ExportLimits{
		max_output_bytes: 0
	}).validate()
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
}

fn test_uninitialized_zero_values() {
	mut m := Model{}
	assert !m.is_valid()
	m.destroy()

	mut r := ExploreReport{}
	assert !r.is_valid()
	assert r.evidence_kind() == .unset
	assert !r.is_universal_proof()
	assert !r.has_counterexample()
	assert r.counterexample_view() == none
	r.destroy()

	if _ := check_model(&m, default_bfs_policy()) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if _ := r.replay_counterexample(&m) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if s := export_tla_plus(&m, ExportLimits{ max_output_bytes: 1024 }) {
		unsafe { s.free() }
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	if s := export_alloy(&m, 4, ExportLimits{ max_output_bytes: 1024 }) {
		unsafe { s.free() }
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}

fn test_new_model_validation_errors() {
	init1 := [u64(1)]
	init_bad := [u64(99)]
	init_dup := [u64(1), 1]
	init_empty := []u64{}
	v0 := [i64(0)]
	v1 := [i64(1)]
	states := [
		ModelState{
			id:       1
			revision: state.new_revision(1)
			label:    's1'
			values:   v0
		},
		ModelState{
			id:       2
			revision: state.new_revision(2)
			label:    's2'
			values:   v1
		},
	]
	empty_edges := []TransitionEdge{}
	bad_target_edges := [
		TransitionEdge{
			from_state: 1
			action:     'go'
			to_state:   99
		},
	]
	empty_act_edges := [
		TransitionEdge{
			from_state: 1
			action:     ''
			to_state:   2
		},
	]
	props := [
		PropertySpec{
			name:      'safe'
			kind:      .safety
			expr_text: 'v >= 0'
			predicate: pred_non_negative
		},
	]
	nil_props := [
		PropertySpec{
			name:      'nil_pred'
			kind:      .safety
			expr_text: 'x'
			predicate: unsafe { nil }
		},
	]
	defer {
		unsafe {
			v0.free()
			v1.free()
			init1.free()
			init_bad.free()
			init_dup.free()
			states.free()
			bad_target_edges.free()
			empty_act_edges.free()
			props.free()
			nil_props.free()
		}
	}

	if mut m := new_model('', 1, init1, states, empty_edges, props, default_model_limits()) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if mut m := new_model('m', 0, init1, states, empty_edges, props, default_model_limits()) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if mut m := new_model('m', 1, init_empty, states, empty_edges, props, default_model_limits()) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_model
		errors.destroy_error(err)
	}
	if mut m := new_model('m', 1, init_bad, states, empty_edges, props, default_model_limits()) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_model
		errors.destroy_error(err)
	}
	if mut m := new_model('m', 1, init_dup, states, empty_edges, props, default_model_limits()) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_model
		errors.destroy_error(err)
	}
	if mut m := new_model('m', 1, init1, states, bad_target_edges, props, default_model_limits()) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_model
		errors.destroy_error(err)
	}
	if mut m := new_model('m', 1, init1, states, empty_act_edges, props, default_model_limits()) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_model
		errors.destroy_error(err)
	}
	if mut m := new_model('m', 1, init1, states, empty_edges, props, ModelLimits{
		max_states:      1
		max_transitions: 10
		max_properties:  10
	})
	{
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	if mut m := new_model('m', 1, init1, states, empty_edges, nil_props, default_model_limits()) {
		m.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_model
		errors.destroy_error(err)
	}
}

fn test_safe_bounded_and_unreachable_violation_ignored() {
	init1 := [u64(1)]
	v0 := [i64(0)]
	v1 := [i64(1)]
	v2 := [i64(2)]
	vm1 := [i64(-1)]
	states := [
		ModelState{
			id:       1
			revision: state.new_revision(1)
			label:    'init'
			values:   v0
		},
		ModelState{
			id:       2
			revision: state.new_revision(2)
			label:    'mid'
			values:   v1
		},
		ModelState{
			id:       3
			revision: state.new_revision(3)
			label:    'ok'
			values:   v2
		},
		ModelState{
			id:       4
			revision: state.new_revision(4)
			label:    'unreachable_bad'
			values:   vm1
		},
	]
	edges := [
		TransitionEdge{
			from_state: 1
			action:     'a1'
			to_state:   2
		},
		TransitionEdge{
			from_state: 2
			action:     'a2'
			to_state:   3
		},
	]
	props := [
		PropertySpec{
			name:      'non_neg'
			kind:      .safety
			expr_text: 'v >= 0'
			predicate: pred_non_negative
		},
	]
	defer {
		unsafe {
			v0.free()
			v1.free()
			v2.free()
			vm1.free()
			init1.free()
			states.free()
			edges.free()
			props.free()
		}
	}
	mut m := &Model{}
	unsafe {
		*m = new_model('safe_m', 1, init1, states, edges, props, default_model_limits()) or {
			panic(err)
		}
	}
	defer {
		m.destroy()
		unsafe { free(m) }
	}
	assert m.is_valid()
	assert m.name() == 'safe_m'
	assert m.version() == 1
	assert m.initial_state_count() == 1
	assert m.state_count() == 4
	assert m.transition_count() == 2
	assert m.property_count() == 1

	mut rep := &ExploreReport{}
	unsafe {
		*rep = check_model(m, default_bfs_policy()) or { panic(err) }
	}
	defer {
		rep.destroy()
		unsafe { free(rep) }
	}
	assert rep.is_valid()
	assert rep.verdict() == .passed_bounded
	assert rep.evidence_kind() == .bounded_ev
	assert !rep.is_universal_proof()
	assert rep.states_explored() == 3
	assert rep.transitions_explored() == 2
	assert rep.max_depth_reached() == 2
	assert !rep.bound_hit()
	assert !rep.has_counterexample()
	assert rep.model_digest().equal(m.model_digest())
	replayed := rep.replay_counterexample(m) or { panic(err) }
	assert !replayed
	rep.destroy()
	rep.destroy()
	m.destroy()
	m.destroy()
}

fn test_bfs_vs_dfs_and_edge_order_invariance() {
	init1 := [u64(1)]
	v0 := [i64(0)]
	v1 := [i64(1)]
	vm5 := [i64(-5)]
	states := [
		ModelState{
			id:       1
			revision: state.new_revision(1)
			label:    's1'
			values:   v0
		},
		ModelState{
			id:       2
			revision: state.new_revision(2)
			label:    's2'
			values:   v1
		},
		ModelState{
			id:       3
			revision: state.new_revision(3)
			label:    'bad'
			values:   vm5
		},
	]
	edges_fwd := [
		TransitionEdge{
			from_state: 1
			action:     'step1'
			to_state:   2
		},
		TransitionEdge{
			from_state: 2
			action:     'step2'
			to_state:   3
		},
	]
	edges_rev := [
		TransitionEdge{
			from_state: 2
			action:     'step2'
			to_state:   3
		},
		TransitionEdge{
			from_state: 1
			action:     'step1'
			to_state:   2
		},
	]
	props := [
		PropertySpec{
			name:      'non_neg'
			kind:      .safety
			expr_text: 'v >= 0'
			predicate: pred_non_negative
		},
	]
	defer {
		unsafe {
			v0.free()
			v1.free()
			vm5.free()
			init1.free()
			states.free()
			edges_fwd.free()
			edges_rev.free()
			props.free()
		}
	}
	mut m1 := &Model{}
	unsafe {
		*m1 = new_model('inv', 1, init1, states, edges_fwd, props, default_model_limits()) or {
			panic(err)
		}
	}
	defer {
		m1.destroy()
		unsafe { free(m1) }
	}
	mut m2 := &Model{}
	unsafe {
		*m2 = new_model('inv', 1, init1, states, edges_rev, props, default_model_limits()) or {
			panic(err)
		}
	}
	defer {
		m2.destroy()
		unsafe { free(m2) }
	}
	assert m1.model_digest().equal(m2.model_digest())

	mut r_bfs := &ExploreReport{}
	unsafe {
		*r_bfs = check_model(m1, default_bfs_policy()) or { panic(err) }
	}
	defer {
		r_bfs.destroy()
		unsafe { free(r_bfs) }
	}
	assert r_bfs.verdict() == .violated
	assert r_bfs.has_counterexample()
	cex := r_bfs.counterexample_view() or { panic('expected cex') }
	assert cex.depth == 2
	assert cex.actions.len == 2
	assert cex.actions[0] == 'step1'
	assert cex.actions[1] == 'step2'
	assert cex.state_ids.len == 3
	assert cex.state_ids[0] == 1 && cex.state_ids[1] == 2 && cex.state_ids[2] == 3
	assert !cex.is_lasso
	assert r_bfs.replay_counterexample(m1) or { panic(err) }

	mut r_dfs := &ExploreReport{}
	unsafe {
		*r_dfs = check_model(m2, BoundPolicy{
			max_states:      64
			max_depth:       16
			max_transitions: 128
			search_order:    .dfs
			revision_policy: .require_non_decreasing
		}) or { panic(err) }
	}
	defer {
		r_dfs.destroy()
		unsafe { free(r_dfs) }
	}
	assert r_dfs.verdict() == .violated
	assert r_dfs.replay_counterexample(m2) or { panic(err) }
}

fn test_revision_regression_and_wrong_model_replay() {
	init1 := [u64(1)]
	v1 := [i64(1)]
	states := [
		ModelState{
			id:       1
			revision: state.new_revision(5)
			label:    's1'
			values:   v1
		},
		ModelState{
			id:       2
			revision: state.new_revision(3)
			label:    's2'
			values:   v1
		},
	]
	edges := [
		TransitionEdge{
			from_state: 1
			action:     'regress'
			to_state:   2
		},
	]
	props := [
		PropertySpec{
			name:      'always_ok'
			kind:      .safety
			expr_text: 'TRUE'
			predicate: pred_always_true
		},
	]
	defer {
		unsafe {
			v1.free()
			init1.free()
			states.free()
			edges.free()
			props.free()
		}
	}
	mut m := &Model{}
	unsafe {
		*m = new_model('rev', 1, init1, states, edges, props, default_model_limits()) or {
			panic(err)
		}
	}
	defer {
		m.destroy()
		unsafe { free(m) }
	}

	mut r_strict := &ExploreReport{}
	unsafe {
		*r_strict = check_model(m, default_bfs_policy()) or { panic(err) }
	}
	defer {
		r_strict.destroy()
		unsafe { free(r_strict) }
	}
	assert r_strict.verdict() == .violated
	cex := r_strict.counterexample_view() or { panic('expected cex') }
	assert cex.property_name == 'revision_monotonicity'
	assert r_strict.replay_counterexample(m) or { panic(err) }

	mut r_unchecked := &ExploreReport{}
	unsafe {
		*r_unchecked = check_model(m, BoundPolicy{
			max_states:      64
			max_depth:       16
			max_transitions: 128
			search_order:    .bfs
			revision_policy: .unchecked
		}) or { panic(err) }
	}
	defer {
		r_unchecked.destroy()
		unsafe { free(r_unchecked) }
	}
	assert r_unchecked.verdict() == .passed_bounded

	mut m_other := &Model{}
	unsafe {
		*m_other = new_model('rev_other', 1, init1, states, edges, props, default_model_limits()) or {
			panic(err)
		}
	}
	defer {
		m_other.destroy()
		unsafe { free(m_other) }
	}
	if _ := r_strict.replay_counterexample(m_other) {
		assert false
	} else {
		assert errors.code_of(err) == err_replay_mismatch
		errors.destroy_error(err)
	}
}

fn test_liveness_lasso_and_bound_hits() {
	init1 := [u64(1)]
	v0 := [i64(0)]
	v1 := [i64(1)]
	states := [
		ModelState{
			id:       1
			revision: state.new_revision(1)
			label:    'init'
			values:   v0
		},
		ModelState{
			id:       2
			revision: state.new_revision(2)
			label:    'spin_a'
			values:   v0
		},
		ModelState{
			id:       3
			revision: state.new_revision(2)
			label:    'spin_b'
			values:   v0
		},
	]
	edges := [
		TransitionEdge{
			from_state: 1
			action:     'enter'
			to_state:   2
		},
		TransitionEdge{
			from_state: 2
			action:     'loop1'
			to_state:   3
		},
		TransitionEdge{
			from_state: 3
			action:     'loop2'
			to_state:   2
		},
	]
	props := [
		PropertySpec{
			name:      'eventually_pos'
			kind:      .liveness
			expr_text: 'v > 0'
			predicate: pred_value_gt_zero
		},
	]
	states_ok := [
		ModelState{
			id:       1
			revision: state.new_revision(1)
			label:    'init'
			values:   v0
		},
		ModelState{
			id:       2
			revision: state.new_revision(1)
			label:    'accept'
			values:   v1
		},
	]
	edges_ok := [
		TransitionEdge{
			from_state: 1
			action:     'enter'
			to_state:   2
		},
		TransitionEdge{
			from_state: 2
			action:     'back'
			to_state:   1
		},
	]
	defer {
		unsafe {
			v0.free()
			v1.free()
			init1.free()
			states.free()
			edges.free()
			props.free()
			states_ok.free()
			edges_ok.free()
		}
	}
	mut m := &Model{}
	unsafe {
		*m = new_model('live', 1, init1, states, edges, props, default_model_limits()) or {
			panic(err)
		}
	}
	defer {
		m.destroy()
		unsafe { free(m) }
	}
	mut r := &ExploreReport{}
	unsafe {
		*r = check_model(m, default_bfs_policy()) or { panic(err) }
	}
	defer {
		r.destroy()
		unsafe { free(r) }
	}
	assert r.verdict() == .violated
	cex := r.counterexample_view() or { panic('expected cex') }
	assert cex.is_lasso
	assert cex.property_kind == .liveness
	assert cex.lasso_start >= 0 && cex.lasso_start < cex.state_ids.len - 1
	assert cex.state_ids[cex.lasso_start] == cex.state_ids[cex.state_ids.len - 1]
	assert r.replay_counterexample(m) or { panic(err) }

	mut r_bound := &ExploreReport{}
	unsafe {
		*r_bound = check_model(m, BoundPolicy{
			max_states:      64
			max_depth:       1
			max_transitions: 128
			search_order:    .bfs
			revision_policy: .require_non_decreasing
		}) or { panic(err) }
	}
	defer {
		r_bound.destroy()
		unsafe { free(r_bound) }
	}
	assert r_bound.verdict() == .unknown_bound_reached
	assert r_bound.bound_hit()
	assert !r_bound.is_universal_proof()

	mut m_ok := &Model{}
	unsafe {
		*m_ok = new_model('live_ok', 1, init1, states_ok, edges_ok, props, default_model_limits()) or {
			panic(err)
		}
	}
	mut r_ok := &ExploreReport{}
	unsafe {
		*r_ok = check_model(m_ok, default_bfs_policy()) or { panic(err) }
	}
	assert r_ok.verdict() == .passed_bounded
	r_ok.destroy()
	m_ok.destroy()
	unsafe {
		free(r_ok)
		free(m_ok)
	}
}

fn test_export_tla_and_alloy_determinism_and_limits() {
	init1 := [u64(1)]
	v1 := [i64(1)]
	v2 := [i64(2)]
	states := [
		ModelState{
			id:       1
			revision: state.new_revision(1)
			label:    's1'
			values:   v1
		},
		ModelState{
			id:       2
			revision: state.new_revision(2)
			label:    's2'
			values:   v2
		},
	]
	edges := [
		TransitionEdge{
			from_state: 1
			action:     'step'
			to_state:   2
		},
	]
	props := [
		PropertySpec{
			name:      'not_two'
			kind:      .safety
			expr_text: 'v != 2'
			predicate: pred_not_two
		},
	]
	defer {
		unsafe {
			v1.free()
			v2.free()
			init1.free()
			states.free()
			edges.free()
			props.free()
		}
	}
	mut m := new_model('ExportDemo', 1, init1, states, edges, props, default_model_limits()) or {
		panic(err)
	}
	defer {
		m.destroy()
	}
	lim := ExportLimits{
		max_output_bytes: 8192
	}
	t1 := export_tla_plus(&m, lim) or { panic(err) }
	t2 := export_tla_plus(&m, lim) or { panic(err) }
	defer {
		unsafe {
			t1.free()
			t2.free()
		}
	}
	assert t1 == t2
	assert t1.contains('---- MODULE ExportDemo ----')
	assert t1.contains('v != 2')
	assert t1.contains('====')

	a1 := export_alloy(&m, 4, lim) or { panic(err) }
	a2 := export_alloy(&m, 4, lim) or { panic(err) }
	defer {
		unsafe {
			a1.free()
			a2.free()
		}
	}
	assert a1 == a2
	assert a1.contains('module ExportDemo')
	assert a1.contains('for 4')
	assert a1.contains('v != 2')

	if s := export_tla_plus(&m, ExportLimits{ max_output_bytes: 8 }) {
		unsafe { s.free() }
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	if s := export_alloy(&m, 4, ExportLimits{ max_output_bytes: 8 }) {
		unsafe { s.free() }
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}

fn test_reserved_property_newline_injection_and_real_exports() {
	init1 := [u64(1)]
	v1 := [i64(1)]
	v2 := [i64(2)]
	states := [
		ModelState{
			id:       1
			revision: state.new_revision(1)
			label:    's1'
			values:   v1
		},
		ModelState{
			id:       2
			revision: state.new_revision(2)
			label:    's2'
			values:   v2
		},
	]
	edges := [
		TransitionEdge{
			from_state: 1
			action:     'step'
			to_state:   2
		},
	]
	defer {
		unsafe {
			v1.free()
			v2.free()
			init1.free()
			states.free()
			edges.free()
		}
	}

	// Reject reserved property name 'revision_monotonicity' -> 90903
	res_props := [
		PropertySpec{
			name:      'revision_monotonicity'
			kind:      .safety
			expr_text: 'TRUE'
			predicate: pred_always_true
		},
	]
	if mut m_res := new_model('ResTest', 1, init1, states, edges, res_props, default_model_limits()) {
		m_res.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_model
		errors.destroy_error(err)
	}
	unsafe { res_props.free() }

	// Reject control newline injection -> 90903
	inj_props := [
		PropertySpec{
			name:      'ok_prop'
			kind:      .safety
			expr_text: 'TRUE\nMalicious == FALSE'
			predicate: pred_always_true
		},
	]
	if mut m_inj := new_model('InjTest', 1, init1, states, edges, inj_props, default_model_limits()) {
		m_inj.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_model
		errors.destroy_error(err)
	}
	bad_props := [
		PropertySpec{
			name:      'p'
			kind:      .safety
			expr_text: 'TRUE'
			predicate: pred_always_true
		},
	]
	if mut m_inj_name := new_model('Bad\nName', 1, init1, states, edges, bad_props, default_model_limits()) {
		m_inj_name.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_model
		errors.destroy_error(err)
	}
	unsafe {
		bad_props.free()
		inj_props.free()
	}

	// Real TLA+ and Alloy exports (safety + liveness + 0-transition model)
	both_props := [
		PropertySpec{
			name:      'safe_p'
			kind:      .safety
			expr_text: 'v != 2'
			predicate: pred_not_two
		},
		PropertySpec{
			name:      'live_p'
			kind:      .liveness
			expr_text: 'v > 0'
			predicate: pred_value_gt_zero
		},
	]
	mut m := new_model('RealExport', 1, init1, states, edges, both_props, default_model_limits()) or {
		panic(err)
	}
	defer {
		m.destroy()
	}
	lim := ExportLimits{
		max_output_bytes: 16384
	}
	tla := export_tla_plus(&m, lim) or { panic(err) }
	defer {
		unsafe { tla.free() }
	}
	assert tla.contains('WF_state_id(Next)')
	assert tla.contains('Prop_safe_p == [](state_id \\in {1})')
	assert tla.contains('Prop_live_p == []<>(state_id \\in {1, 2})')

	alloy := export_alloy(&m, 4, lim) or { panic(err) }
	defer {
		unsafe { alloy.free() }
	}
	assert alloy.contains('next = S_1->S_2')
	assert alloy.contains('Reachable in Holds_safe_p')
	assert alloy.contains('no s: Reachable - Holds_live_p')
	assert !alloy.contains('no s: State | some s')

	// 0-transition model emits 'no next' in Alloy and 'FALSE' in TLA+
	empty_edges := []TransitionEdge{}
	mut m0 := new_model('ZeroEdges', 1, init1, states, empty_edges, both_props, default_model_limits()) or {
		panic(err)
	}
	defer {
		m0.destroy()
		unsafe { both_props.free() }
	}
	tla0 := export_tla_plus(&m0, lim) or { panic(err) }
	alloy0 := export_alloy(&m0, 4, lim) or { panic(err) }
	defer {
		unsafe {
			tla0.free()
			alloy0.free()
		}
	}
	assert tla0.contains('Next ==\n  FALSE\n')
	assert alloy0.contains('no next\n')
}
