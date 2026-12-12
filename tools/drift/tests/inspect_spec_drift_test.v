module main

import base.errors
import drift_v
import inspect.spec
import state
import x.json2

fn drift_pred_non_neg(st &spec.ModelState, _ voidptr) bool {
	return st.values.len > 0 && st.values[0] >= 0
}

fn drift_pred_true(_ &spec.ModelState, _ voidptr) bool {
	return true
}

fn drift_pred_gt_zero(st &spec.ModelState, _ voidptr) bool {
	return st.values.len > 0 && st.values[0] > 0
}

fn drift_model_limits() spec.ModelLimits {
	return spec.ModelLimits{
		max_states:      64
		max_transitions: 128
		max_properties:  16
	}
}

fn drift_bfs_policy() spec.BoundPolicy {
	return spec.BoundPolicy{
		max_states:      64
		max_depth:       16
		max_transitions: 128
		search_order:    .bfs
		revision_policy: .require_non_decreasing
	}
}

fn verdict_name(v spec.CheckVerdict) string {
	return match v {
		.unset { 'unset' }
		.passed_bounded { 'passed_bounded' }
		.violated { 'violated' }
		.unknown_bound_reached { 'unknown_bound_reached' }
	}
}

fn run_spec_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut bool_out := false
	mut bool_sec := false
	mut text_out := ''
	mut hex_out := ''
	mut observed_writes := []string{}

	match op {
		'spec_check_safe_bounded' {
			states := [
				spec.ModelState{
					id:       1
					revision: state.new_revision(1)
					label:    's1'
					values:   [i64(0)]
				},
				spec.ModelState{
					id:       2
					revision: state.new_revision(2)
					label:    's2'
					values:   [i64(1)]
				},
				spec.ModelState{
					id:       3
					revision: state.new_revision(3)
					label:    's3'
					values:   [i64(2)]
				},
			]
			edges := [
				spec.TransitionEdge{
					from_state: 1
					action:     'step1'
					to_state:   2
				},
				spec.TransitionEdge{
					from_state: 2
					action:     'step2'
					to_state:   3
				},
			]
			props := [
				spec.PropertySpec{
					name:      'non_neg'
					kind:      .safety
					expr_text: 'v >= 0'
					predicate: drift_pred_non_neg
				},
			]
			mut m := spec.new_model('safe_m', 1, [u64(1)], states, edges, props, drift_model_limits())!
			defer {
				m.destroy()
			}
			mut rep := spec.check_model(&m, drift_bfs_policy())!
			defer {
				rep.destroy()
			}
			status = verdict_name(rep.verdict())
			bool_out = rep.is_universal_proof()
			int_out = i64(rep.states_explored())
			observed_writes = ['spec_state']
		}
		'spec_check_safety_violation' {
			states := [
				spec.ModelState{
					id:       1
					revision: state.new_revision(1)
					label:    's1'
					values:   [i64(0)]
				},
				spec.ModelState{
					id:       2
					revision: state.new_revision(2)
					label:    's2'
					values:   [i64(1)]
				},
				spec.ModelState{
					id:       3
					revision: state.new_revision(3)
					label:    'bad'
					values:   [i64(-1)]
				},
			]
			edges := [
				spec.TransitionEdge{
					from_state: 1
					action:     'step1'
					to_state:   2
				},
				spec.TransitionEdge{
					from_state: 2
					action:     'step2'
					to_state:   3
				},
			]
			props := [
				spec.PropertySpec{
					name:      'non_neg'
					kind:      .safety
					expr_text: 'v >= 0'
					predicate: drift_pred_non_neg
				},
			]
			mut m := spec.new_model('viol_m', 1, [u64(1)], states, edges, props, drift_model_limits())!
			defer {
				m.destroy()
			}
			mut rep := spec.check_model(&m, drift_bfs_policy())!
			defer {
				rep.destroy()
			}
			status = verdict_name(rep.verdict())
			bool_out = rep.replay_counterexample(&m)!
			if cex := rep.counterexample_view() {
				int_out = i64(cex.depth)
				text_out = cex.actions.join('->')
			}
			observed_writes = ['spec_state']
		}
		'spec_check_dfs_violation' {
			states := [
				spec.ModelState{
					id:       1
					revision: state.new_revision(1)
					label:    's1'
					values:   [i64(0)]
				},
				spec.ModelState{
					id:       2
					revision: state.new_revision(2)
					label:    'bad'
					values:   [i64(-1)]
				},
			]
			edges := [
				spec.TransitionEdge{
					from_state: 1
					action:     'fail'
					to_state:   2
				},
			]
			props := [
				spec.PropertySpec{
					name:      'non_neg'
					kind:      .safety
					expr_text: 'v >= 0'
					predicate: drift_pred_non_neg
				},
			]
			mut m := spec.new_model('dfs_m', 1, [u64(1)], states, edges, props, drift_model_limits())!
			defer {
				m.destroy()
			}
			mut rep := spec.check_model(&m, spec.BoundPolicy{
				max_states:      64
				max_depth:       16
				max_transitions: 128
				search_order:    .dfs
				revision_policy: .require_non_decreasing
			})!
			defer {
				rep.destroy()
			}
			status = verdict_name(rep.verdict())
			bool_out = rep.replay_counterexample(&m)!
			observed_writes = ['spec_state']
		}
		'spec_check_revision_regression' {
			states := [
				spec.ModelState{
					id:       1
					revision: state.new_revision(5)
					label:    's1'
					values:   [i64(1)]
				},
				spec.ModelState{
					id:       2
					revision: state.new_revision(3)
					label:    's2'
					values:   [i64(1)]
				},
			]
			edges := [
				spec.TransitionEdge{
					from_state: 1
					action:     'regress'
					to_state:   2
				},
			]
			props := [
				spec.PropertySpec{
					name:      'ok'
					kind:      .safety
					expr_text: 'TRUE'
					predicate: drift_pred_true
				},
			]
			mut m := spec.new_model('rev_m', 1, [u64(1)], states, edges, props, drift_model_limits())!
			defer {
				m.destroy()
			}
			mut rep := spec.check_model(&m, drift_bfs_policy())!
			defer {
				rep.destroy()
			}
			status = verdict_name(rep.verdict())
			if cex := rep.counterexample_view() {
				text_out = cex.property_name.clone()
			}
			observed_writes = ['spec_state']
		}
		'spec_check_liveness_lasso' {
			states := [
				spec.ModelState{
					id:       1
					revision: state.new_revision(1)
					label:    'init'
					values:   [i64(0)]
				},
				spec.ModelState{
					id:       2
					revision: state.new_revision(2)
					label:    'loop'
					values:   [i64(0)]
				},
			]
			edges := [
				spec.TransitionEdge{
					from_state: 1
					action:     'enter'
					to_state:   2
				},
				spec.TransitionEdge{
					from_state: 2
					action:     'spin'
					to_state:   2
				},
			]
			props := [
				spec.PropertySpec{
					name:      'ev_pos'
					kind:      .liveness
					expr_text: 'v > 0'
					predicate: drift_pred_gt_zero
				},
			]
			mut m := spec.new_model('live_m', 1, [u64(1)], states, edges, props, drift_model_limits())!
			defer {
				m.destroy()
			}
			mut rep := spec.check_model(&m, drift_bfs_policy())!
			defer {
				rep.destroy()
			}
			status = verdict_name(rep.verdict())
			if cex := rep.counterexample_view() {
				bool_out = cex.is_lasso
			}
			bool_sec = rep.replay_counterexample(&m)!
			observed_writes = ['spec_state']
		}
		'spec_check_depth_bound_hit' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			states := [
				spec.ModelState{
					id:       1
					revision: state.new_revision(1)
					label:    's1'
					values:   [i64(0)]
				},
				spec.ModelState{
					id:       2
					revision: state.new_revision(2)
					label:    's2'
					values:   [i64(0)]
				},
				spec.ModelState{
					id:       3
					revision: state.new_revision(3)
					label:    's3'
					values:   [i64(0)]
				},
			]
			edges := [
				spec.TransitionEdge{
					from_state: 1
					action:     'a'
					to_state:   2
				},
				spec.TransitionEdge{
					from_state: 2
					action:     'b'
					to_state:   3
				},
			]
			props := [
				spec.PropertySpec{
					name:      'non_neg'
					kind:      .safety
					expr_text: 'v >= 0'
					predicate: drift_pred_non_neg
				},
			]
			mut m := spec.new_model('bound_m', 1, [u64(1)], states, edges, props, drift_model_limits())!
			defer {
				m.destroy()
			}
			mut rep := spec.check_model(&m, spec.BoundPolicy{
				max_states:      64
				max_depth:       lim
				max_transitions: 128
				search_order:    .bfs
				revision_policy: .require_non_decreasing
			})!
			defer {
				rep.destroy()
			}
			status = verdict_name(rep.verdict())
			bool_out = rep.bound_hit()
			bool_sec = rep.is_universal_proof()
			observed_writes = ['spec_state']
		}
		'spec_replay_wrong_model' {
			states := [
				spec.ModelState{
					id:       1
					revision: state.new_revision(1)
					label:    's1'
					values:   [i64(0)]
				},
				spec.ModelState{
					id:       2
					revision: state.new_revision(2)
					label:    'bad'
					values:   [i64(-1)]
				},
			]
			edges := [
				spec.TransitionEdge{
					from_state: 1
					action:     'fail'
					to_state:   2
				},
			]
			props := [
				spec.PropertySpec{
					name:      'non_neg'
					kind:      .safety
					expr_text: 'v >= 0'
					predicate: drift_pred_non_neg
				},
			]
			mut m1 := spec.new_model('m1', 1, [u64(1)], states, edges, props, drift_model_limits())!
			defer {
				m1.destroy()
			}
			mut m2 := spec.new_model('m2', 1, [u64(1)], states, edges, props, drift_model_limits())!
			defer {
				m2.destroy()
			}
			mut rep := spec.check_model(&m1, drift_bfs_policy())!
			defer {
				rep.destroy()
			}
			if _ := rep.replay_counterexample(&m2) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'spec_export_tla' {
			states := [
				spec.ModelState{
					id:       1
					revision: state.new_revision(1)
					label:    's1'
					values:   [i64(0)]
				},
			]
			props := [
				spec.PropertySpec{
					name:      'non_neg'
					kind:      .safety
					expr_text: 'v >= 0'
					predicate: drift_pred_non_neg
				},
			]
			mut m := spec.new_model('TlaDemo', 1, [u64(1)], states, []spec.TransitionEdge{},
				props, drift_model_limits())!
			defer {
				m.destroy()
			}
			lim := spec.ExportLimits{
				max_output_bytes: 4096
			}
			s1 := spec.export_tla_plus(&m, lim)!
			s2 := spec.export_tla_plus(&m, lim)!
			defer {
				unsafe {
					s1.free()
					s2.free()
				}
			}
			bool_out = s1 == s2 && s1.contains('v >= 0')
			if s1.contains('MODULE ') {
				text_out = 'MODULE '.clone()
			}
			observed_writes = ['spec_state']
		}
		'spec_export_alloy' {
			lim_scope := int(ctx.when_int(case_id, 'int_limit')!)
			states := [
				spec.ModelState{
					id:       1
					revision: state.new_revision(1)
					label:    's1'
					values:   [i64(0)]
				},
			]
			props := [
				spec.PropertySpec{
					name:      'non_neg'
					kind:      .safety
					expr_text: 'v >= 0'
					predicate: drift_pred_non_neg
				},
			]
			mut m := spec.new_model('AlloyDemo', 1, [u64(1)], states, []spec.TransitionEdge{},
				props, drift_model_limits())!
			defer {
				m.destroy()
			}
			lim := spec.ExportLimits{
				max_output_bytes: 4096
			}
			s1 := spec.export_alloy(&m, lim_scope, lim)!
			s2 := spec.export_alloy(&m, lim_scope, lim)!
			defer {
				unsafe {
					s1.free()
					s2.free()
				}
			}
			bool_out = s1 == s2 && s1.contains('v >= 0')
			needle := 'for ${lim_scope}'
			if s1.contains(needle) {
				text_out = needle.clone()
			}
			unsafe { needle.free() }
			observed_writes = ['spec_state']
		}
		'spec_model_bad_edge' {
			states := [
				spec.ModelState{
					id:       1
					revision: state.new_revision(1)
					label:    's1'
					values:   [i64(0)]
				},
			]
			edges := [
				spec.TransitionEdge{
					from_state: 1
					action:     'bad'
					to_state:   999
				},
			]
			props := [
				spec.PropertySpec{
					name:      'non_neg'
					kind:      .safety
					expr_text: 'v >= 0'
					predicate: drift_pred_non_neg
				},
			]
			if mut m := spec.new_model('bad_m', 1, [u64(1)], states, edges, props, drift_model_limits()) {
				m.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'spec_check_unset_order' {
			states := [
				spec.ModelState{
					id:       1
					revision: state.new_revision(1)
					label:    's1'
					values:   [i64(0)]
				},
			]
			props := [
				spec.PropertySpec{
					name:      'non_neg'
					kind:      .safety
					expr_text: 'v >= 0'
					predicate: drift_pred_non_neg
				},
			]
			mut m := spec.new_model('unset_m', 1, [u64(1)], states, []spec.TransitionEdge{},
				props, drift_model_limits())!
			defer {
				m.destroy()
			}
			if mut rep := spec.check_model(&m, spec.BoundPolicy{
				max_states:      64
				max_depth:       16
				max_transitions: 128
				search_order:    .unset
				revision_policy: .require_non_decreasing
			})
			{
				rep.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut frame_map := map[string]json2.Any{}
	if 'spec_state' !in observed_writes {
		frame_map['spec_state'] = json2.Any(0)
	}
	if frame_map.len > 0 {
		frame_json := json2.Any(frame_map).json_str()
		defer {
			unsafe { frame_json.free() }
		}
		ctx.check_frame(case_id, frame_json)!
	}

	mut obs_map := map[string]json2.Any{}
	obs_map['ok'] = json2.Any(ok)
	obs_map['error_code'] = json2.Any(err_code)
	obs_map['category'] = json2.Any(category)
	obs_map['status'] = json2.Any(status)
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['int_secondary'] = json2.Any(int_sec)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs_map['bool_secondary'] = json2.Any(bool_sec)
	obs_map['text_output'] = json2.Any(text_out)
	obs_map['hex_output'] = json2.Any(hex_out)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
			if text_out != '' {
				text_out.free()
			}
			if hex_out != '' {
				hex_out.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_inspect_spec_contract() ! {
	cases := [
		'safe-bounded-model-passes-bounded-and-disclaims-universal-proof',
		'safety-violation-yields-replayable-bfs-counterexample',
		'dfs-explores-and-finds-violation',
		'monotone-revision-regression-flagged-as-violation',
		'liveness-violation-detects-non-accepting-lasso',
		'depth-bound-hit-yields-unknown-bound-reached',
		'replay-against-different-model-digest-fails-closed',
		'export-tla-plus-deterministic-with-formula',
		'export-alloy-deterministic-with-scope',
		'invalid-transition-target-fails-closed',
		'unset-search-order-fails-closed',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'inspect-spec'
		test:     'tools.drift.tests.inspect_spec_drift_test#test_inspect_spec_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_spec_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
