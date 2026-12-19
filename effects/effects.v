// Module effects performs conservative call-graph effect propagation,
// capability import tracking, and dynamic/FFI UnknownEdge auditing.
// It explicitly does not claim a sound compiler-enforced static effect system.
module effects

import base.errors
import inspect

// Stable error codes for module inspect.effects (90300..90399).
pub const err_invalid_config = 90301
pub const err_uninitialized = 90302
pub const err_limit_exceeded = 90303
pub const err_out_of_bounds = 90304
pub const err_project_mismatch = 90305
pub const err_invalid_site_owner = 90306

pub const effect_none = u32(0)
pub const effect_alloc = u32(1) << 0
pub const effect_mut_state = u32(1) << 1
pub const effect_io = u32(1) << 2
pub const effect_ffi = u32(1) << 3
pub const effect_unsafe = u32(1) << 4
pub const effect_concurrency = u32(1) << 5
pub const effect_unknown = u32(1) << 6
pub const effect_all_known_mask = u32((u32(1) << 7) - 1)

// EffectFlag enumerates conservative effect categories.
pub enum EffectFlag {
	unset
	alloc_fx
	mut_state_fx
	io_fx
	ffi_fx
	unsafe_fx
	concurrency_fx
	unknown_fx
}

// EffectSet is a validated bitmask of conservative effects.
pub struct EffectSet {
	mask        u32
	initialized bool
}

// new_effect_set validates mask bits against effect_all_known_mask.
pub fn new_effect_set(mask u32) !EffectSet {
	if (mask & ~effect_all_known_mask) != 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'unknown effect bit in mask')
	}
	return EffectSet{
		mask:        mask
		initialized: true
	}
}

// is_valid reports whether s is initialized.
pub fn (s EffectSet) is_valid() bool {
	return s.initialized
}

// bits returns the validated bitmask.
pub fn (s EffectSet) bits() u32 {
	return s.mask
}

// has reports whether flag is set in s.
pub fn (s EffectSet) has(flag EffectFlag) bool {
	if !s.initialized {
		return false
	}
	match flag {
		.unset { return false }
		.alloc_fx { return (s.mask & effect_alloc) != 0 }
		.mut_state_fx { return (s.mask & effect_mut_state) != 0 }
		.io_fx { return (s.mask & effect_io) != 0 }
		.ffi_fx { return (s.mask & effect_ffi) != 0 }
		.unsafe_fx { return (s.mask & effect_unsafe) != 0 }
		.concurrency_fx { return (s.mask & effect_concurrency) != 0 }
		.unknown_fx { return (s.mask & effect_unknown) != 0 }
	}
}

// union_with combines two initialized EffectSets fail-closed.
pub fn (s EffectSet) union_with(other EffectSet) !EffectSet {
	if !s.initialized || !other.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized effect set')
	}
	return EffectSet{
		mask:        s.mask | other.mask
		initialized: true
	}
}

// is_pure_observed reports whether no effect bit (including unknown) is set.
pub fn (s EffectSet) is_pure_observed() bool {
	return s.initialized && s.mask == effect_none
}

// has_unknown reports whether effect_unknown is set.
pub fn (s EffectSet) has_unknown() bool {
	return s.initialized && (s.mask & effect_unknown) != 0
}

// CapabilityUse records an observed import-derived capability surface.
pub struct CapabilityUse {
pub:
	decl_id       int
	decl_name     string
	capability    string
	module_import string
	span          inspect.Span
}

// UnknownEdge records a dynamic, indirect, or unmodeled FFI call edge.
pub struct UnknownEdge {
pub:
	caller_decl_id int
	caller_name    string
	callee_name    string
	call_kind      inspect.CallKind
	reason         string
	span           inspect.Span
}

// FunctionEffects summarizes direct and transitive conservative effects for one function.
pub struct FunctionEffects {
pub:
	decl_id          int
	module_name      string
	canonical_module string
	receiver_type    string
	decl_name        string
	direct           EffectSet
	transitive       EffectSet
	has_unknown_edge bool
}

// EffectDiagnostic records one policy violation during effect auditing.
pub struct EffectDiagnostic {
pub:
	decl_id   int
	decl_name string
	offending EffectSet
	message   string
	span      inspect.Span
}

// EffectMode distinguishes inventory-only auditing from policy enforcement fail-closed.
pub enum EffectMode {
	unset
	inventory_only
	enforce_forbid_mask
}

// UnknownEffectPolicy controls whether conservative unknown edges fail policy checks.
pub enum UnknownEffectPolicy {
	unset
	treat_as_violation
	record_only
}

// EffectPolicy defines explicit bounds and forbidden-effect checks for audit.
pub struct EffectPolicy {
pub:
	mode               EffectMode
	unknown_policy     UnknownEffectPolicy
	max_fixpoint_iters int
	max_diagnostics    int
	forbid_effects     u32
}

// validate checks that mode, unknown_policy, limits, and forbid_effects mask are valid.
pub fn (p EffectPolicy) validate() ! {
	if p.mode == .unset || p.unknown_policy == .unset || p.max_fixpoint_iters <= 0
		|| p.max_diagnostics <= 0 || (p.forbid_effects & ~effect_all_known_mask) != 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid effect policy')
	}
	if p.mode == .enforce_forbid_mask && p.forbid_effects == effect_none {
		return errors.new_literal(err_invalid_config, .invalid_input, 'enforce_forbid_mask requires non-zero forbid_effects')
	}
}

// EffectAuditReport holds conservative call-graph effect audit outputs.
pub struct EffectAuditReport {
mut:
	functions         []FunctionEffects
	capabilities      []CapabilityUse
	unknowns          []UnknownEdge
	diagnostics       []EffectDiagnostic
	iters             int
	prop_mode         PropagationMode
	sccs              int
	wl_steps          int
	noncallable_sites int
	initialized       bool
}

fn unsafe_site_function_index(decl_id int, decl_to_fn []int) !int {
	if decl_id < 0 || decl_id >= decl_to_fn.len {
		return errors.new_literal(err_invalid_site_owner, .invalid_input, 'unsafe site has no valid enclosing declaration')
	}
	return decl_to_fn[decl_id]
}

// audit runs conservative monotone effect propagation over paired proj and graph
// using the classic round-robin fixpoint engine bounded by policy.max_fixpoint_iters.
// Rejects graph built from a different Project with err_project_mismatch.
pub fn audit(proj &inspect.Project, graph &inspect.CallGraph, policy EffectPolicy) !EffectAuditReport {
	return audit_with_propagation(proj, graph, policy, .round_robin_fixpoint)
}

// audit_with_propagation runs conservative monotone effect propagation over paired
// proj and graph using the caller-selected PropagationMode (fail-closed on .unset).
// Rejects graph built from a different Project with err_project_mismatch.
pub fn audit_with_propagation(proj &inspect.Project, graph &inspect.CallGraph, policy EffectPolicy, prop_mode PropagationMode) !EffectAuditReport {
	if !proj.is_valid() || !graph.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized project or call graph')
	}
	if !proj.project_digest().equal(graph.project_digest()) {
		return errors.new_literal(err_project_mismatch, .conflict, 'call graph does not match project digest')
	}
	policy.validate()!
	if proj.has_ambiguous_modules() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'ambiguous canonical module name across distinct directories')
	}
	if prop_mode == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'unset propagation mode')
	}

	decl_count := proj.decl_count()
	mut decl_to_fn := []int{len: decl_count, init: -1}
	mut callable_decl_indices := []int{cap: decl_count}
	unsafe { callable_decl_indices.flags.set(.noslices) }
	mut direct_masks := []u32{}
	mut trans_masks := []u32{}
	mut has_unknown_arr := []bool{}

	mut functions := []FunctionEffects{cap: 16}
	unsafe { functions.flags.set(.noslices) }
	mut capabilities := []CapabilityUse{cap: 16}
	unsafe { capabilities.flags.set(.noslices) }
	mut unknowns := []UnknownEdge{cap: 16}
	unsafe { unknowns.flags.set(.noslices) }
	mut diagnostics := []EffectDiagnostic{cap: 16}
	unsafe { diagnostics.flags.set(.noslices) }

	mut ok := false
	defer {
		unsafe {
			decl_to_fn.free()
			callable_decl_indices.free()
			direct_masks.free()
			trans_masks.free()
			has_unknown_arr.free()
		}
		if !ok {
			for f in functions {
				unsafe {
					f.module_name.free()
					f.canonical_module.free()
					f.receiver_type.free()
					f.decl_name.free()
				}
			}
			unsafe { functions.free() }
			for c in capabilities {
				unsafe {
					c.decl_name.free()
					c.capability.free()
					c.module_import.free()
				}
			}
			unsafe { capabilities.free() }
			for u in unknowns {
				unsafe {
					u.caller_name.free()
					u.callee_name.free()
					u.reason.free()
				}
			}
			unsafe { unknowns.free() }
			for diag in diagnostics {
				unsafe {
					diag.decl_name.free()
					diag.message.free()
				}
			}
			unsafe { diagnostics.free() }
		}
	}

	for i in 0 .. decl_count {
		d := proj.decl_at(i)!
		if d.kind == .fn_decl || d.kind == .method_decl || d.kind == .c_fn_decl {
			fn_idx := callable_decl_indices.len
			callable_decl_indices << i
			if d.id >= 0 && d.id < decl_to_fn.len {
				decl_to_fn[d.id] = fn_idx
			}
		}
	}

	n_fns := callable_decl_indices.len
	direct_masks = []u32{len: n_fns, init: u32(0)}
	trans_masks = []u32{len: n_fns, init: u32(0)}
	has_unknown_arr = []bool{len: n_fns, init: false}

	// Direct effects from callable declaration metadata.
	for fn_idx in 0 .. n_fns {
		d := proj.decl_at(callable_decl_indices[fn_idx])!
		if d.is_c_extern || d.kind == .c_fn_decl {
			direct_masks[fn_idx] |= effect_ffi | effect_unknown
		}
		if d.receiver_mut {
			direct_masks[fn_idx] |= effect_mut_state
		}
		for param in d.params {
			if param.is_mut {
				direct_masks[fn_idx] |= effect_mut_state
				break
			}
		}
	}

	// Direct effects from lexical unsafe/FFI sites.
	mut noncallable_sites := 0
	site_count := proj.unsafe_site_count()
	for i in 0 .. site_count {
		site := proj.unsafe_site_at(i)!
		fn_idx := unsafe_site_function_index(site.enclosing_decl_id, decl_to_fn)!
		if fn_idx < 0 {
			noncallable_sites++
			continue
		}

		match site.kind {
			.unsafe_block, .pointer_cast, .raw_free, .pointer_arith {
				direct_masks[fn_idx] |= effect_unsafe
			}
			.c_call {
				direct_masks[fn_idx] |= effect_ffi | effect_unsafe | effect_unknown
			}
			.unset {}
		}
	}

	// Direct effects from located body facts.
	fact_count := proj.body_fact_count()
	for i in 0 .. fact_count {
		bf := proj.body_fact_at(i)!
		if bf.decl_id < 0 || bf.decl_id >= decl_to_fn.len {
			continue
		}
		fn_idx := decl_to_fn[bf.decl_id]
		if fn_idx < 0 {
			continue
		}
		match bf.kind {
			.local_alloc {
				direct_masks[fn_idx] |= effect_alloc
			}
			.spawn_or_lock {
				direct_masks[fn_idx] |= effect_concurrency
				if dot_prefix_eq(bf.symbol, 'stdatomic') {
					d := proj.decl_at(callable_decl_indices[fn_idx])!
					append_capability_if_new(mut capabilities, proj, d, bf.symbol, bf.span)!
				}
			}
			.io_or_os_call {
				direct_masks[fn_idx] |= effect_io
				d := proj.decl_at(callable_decl_indices[fn_idx])!
				append_capability_if_new(mut capabilities, proj, d, bf.symbol, bf.span)!
			}
			.callback_or_fn_ref {
				direct_masks[fn_idx] |= effect_unknown
			}
			else {}
		}
	}

	// Direct effects & UnknownEdges from CallGraph edges.
	edge_count := graph.edge_count()
	for i in 0 .. edge_count {
		edge := graph.edge_at(i)!
		if edge.caller_decl_id < 0 || edge.caller_decl_id >= decl_to_fn.len {
			continue
		}
		fn_idx := decl_to_fn[edge.caller_decl_id]
		if fn_idx < 0 {
			continue
		}
		d := proj.decl_at(callable_decl_indices[fn_idx])!
		if edge.kind == .c_ffi {
			direct_masks[fn_idx] |= effect_ffi | effect_unknown
			has_unknown_arr[fn_idx] = true
			unknowns << UnknownEdge{
				caller_decl_id: d.id
				caller_name:    clone_str(d.name)
				callee_name:    clone_str(edge.callee_name)
				call_kind:      edge.kind
				reason:         clone_str('C FFI call')
				span:           edge.span
			}
		} else if edge.kind == .dynamic_dispatch {
			direct_masks[fn_idx] |= effect_unknown
			has_unknown_arr[fn_idx] = true
			unknowns << UnknownEdge{
				caller_decl_id: d.id
				caller_name:    clone_str(d.name)
				callee_name:    clone_str(edge.callee_name)
				call_kind:      edge.kind
				reason:         clone_str('dynamic interface dispatch')
				span:           edge.span
			}
		} else if edge.kind == .indirect_fn_ptr {
			direct_masks[fn_idx] |= effect_unknown
			has_unknown_arr[fn_idx] = true
			unknowns << UnknownEdge{
				caller_decl_id: d.id
				caller_name:    clone_str(d.name)
				callee_name:    clone_str(edge.callee_name)
				call_kind:      edge.kind
				reason:         clone_str('indirect function pointer call')
				span:           edge.span
			}
		} else if edge.callee_decl_id == -1 {
			direct_masks[fn_idx] |= effect_unknown
			has_unknown_arr[fn_idx] = true
			unknowns << UnknownEdge{
				caller_decl_id: d.id
				caller_name:    clone_str(d.name)
				callee_name:    clone_str(edge.callee_name)
				call_kind:      edge.kind
				reason:         clone_str('unresolved external call')
				span:           edge.span
			}
			if dot_prefix_eq(edge.callee_name, 'os') || dot_prefix_eq(edge.callee_name, 'io')
				|| dot_prefix_eq(edge.callee_name, 'net')
				|| dot_prefix_eq(edge.callee_name, 'http') {
				direct_masks[fn_idx] |= effect_io
				append_capability_if_new(mut capabilities, proj, d, edge.callee_name, edge.span)!
			} else if dot_prefix_eq(edge.callee_name, 'sync')
				|| dot_prefix_eq(edge.callee_name, 'stdatomic') {
				direct_masks[fn_idx] |= effect_concurrency
				append_capability_if_new(mut capabilities, proj, d, edge.callee_name, edge.span)!
			} else if dot_prefix_eq(edge.callee_name, 'time') {
				append_capability_if_new(mut capabilities, proj, d, edge.callee_name, edge.span)!
			}
		}
	}

	// Monotone fixed-point propagation over resolved call edges.
	mut iters := 0
	mut sccs := 0
	mut wl_steps := 0
	match prop_mode {
		.round_robin_fixpoint {
			for fn_idx in 0 .. n_fns {
				trans_masks[fn_idx] = direct_masks[fn_idx]
			}
			for {
				iters++
				mut changed := false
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
					if u < 0 || v < 0 {
						continue
					}
					combined := trans_masks[u] | trans_masks[v]
					if combined != trans_masks[u] {
						trans_masks[u] = combined
						changed = true
					}
				}
				if !changed {
					break
				}
				if iters >= policy.max_fixpoint_iters {
					return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'fixpoint iteration limit exceeded')
				}
			}
		}
		.scc_worklist {
			stats := propagate_scc_worklist(n_fns, decl_to_fn, direct_masks, graph, mut trans_masks)!
			iters = 1
			sccs = stats.scc_count
			wl_steps = stats.worklist_steps
		}
		.unset {
			return errors.new_literal(err_invalid_config, .invalid_input, 'unset propagation mode')
		}
	}

	// Materialize FunctionEffects summaries and evaluate policy diagnostics.
	for fn_idx in 0 .. n_fns {
		d := proj.decl_at(callable_decl_indices[fn_idx])!
		direct_set := new_effect_set(direct_masks[fn_idx])!
		trans_set := new_effect_set(trans_masks[fn_idx])!
		name := proj.canonical_module_at(d.file_index)!
		functions << FunctionEffects{
			decl_id:          d.id
			module_name:      clone_str(d.module_name)
			canonical_module: clone_str(name)
			receiver_type:    clone_str(d.receiver_type)
			decl_name:        clone_str(d.name)
			direct:           direct_set
			transitive:       trans_set
			has_unknown_edge: has_unknown_arr[fn_idx]
		}

		mut offending_mask := u32(0)
		if policy.mode == .enforce_forbid_mask {
			offending_mask |= trans_masks[fn_idx] & policy.forbid_effects
		}
		if policy.unknown_policy == .treat_as_violation && (trans_masks[fn_idx] & effect_unknown) != 0 {
			offending_mask |= effect_unknown
		}
		if offending_mask != u32(0) {
			if diagnostics.len + 1 > policy.max_diagnostics {
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'effect diagnostic limit exceeded')
			}
			offending_set := new_effect_set(offending_mask)!
			diagnostics << EffectDiagnostic{
				decl_id:   d.id
				decl_name: clone_str(d.name)
				offending: offending_set
				message:   clone_str('forbidden or unknown effect detected')
				span:      d.span
			}
		}
	}

	ok = true
	return EffectAuditReport{
		functions:         functions
		capabilities:      capabilities
		unknowns:          unknowns
		diagnostics:       diagnostics
		iters:             iters
		prop_mode:         prop_mode
		sccs:              sccs
		wl_steps:          wl_steps
		noncallable_sites: noncallable_sites
		initialized:       true
	}
}

fn clone_str(s string) string {
	if s == '' {
		return ''
	}
	return s.clone()
}

fn dot_prefix_eq(s string, prefix string) bool {
	if s.len <= prefix.len || s[prefix.len] != `.` {
		return false
	}
	for i in 0 .. prefix.len {
		if s[i] != prefix[i] {
			return false
		}
	}
	return true
}

fn last_dot_segment_eq(path string, target string) bool {
	mut start := 0
	for i in 0 .. path.len {
		if path[i] == `.` {
			start = i + 1
		}
	}
	if path.len - start != target.len {
		return false
	}
	for i in 0 .. target.len {
		if path[start + i] != target[i] {
			return false
		}
	}
	return true
}

fn capability_kind_for_prefix(prefix string) string {
	if prefix == 'net' || prefix == 'http' {
		return 'network'
	}
	if prefix == 'sync' || prefix == 'stdatomic' {
		return 'concurrency'
	}
	if prefix == 'time' {
		return 'time'
	}
	return 'io'
}

fn append_capability_if_new(mut caps []CapabilityUse, proj &inspect.Project, d inspect.Decl, symbol string, span inspect.Span) ! {
	for existing in caps {
		if existing.decl_id == d.id && existing.span.start_byte == span.start_byte
			&& existing.span.file_index == span.file_index {
			return
		}
	}
	mut prefix := ''
	if dot_prefix_eq(symbol, 'os') {
		prefix = 'os'
	} else if dot_prefix_eq(symbol, 'io') {
		prefix = 'io'
	} else if dot_prefix_eq(symbol, 'net') {
		prefix = 'net'
	} else if dot_prefix_eq(symbol, 'http') {
		prefix = 'http'
	} else if dot_prefix_eq(symbol, 'sync') {
		prefix = 'sync'
	} else if dot_prefix_eq(symbol, 'stdatomic') {
		prefix = 'stdatomic'
	} else if dot_prefix_eq(symbol, 'time') {
		prefix = 'time'
	} else {
		return
	}

	mut mod_import := prefix
	if d.file_index >= 0 && d.file_index < proj.file_count() {
		f := proj.file_at(d.file_index)!
		for imp in f.imports {
			if imp.alias != '' {
				if imp.alias == prefix {
					mod_import = imp.module_path
					break
				}
			} else if last_dot_segment_eq(imp.module_path, prefix) {
				mod_import = imp.module_path
				break
			}
		}
	}

	caps << CapabilityUse{
		decl_id:       d.id
		decl_name:     clone_str(d.name)
		capability:    clone_str(capability_kind_for_prefix(prefix))
		module_import: clone_str(mod_import)
		span:          span
	}
}

fn free_functions(mut fns []FunctionEffects) {
	for f in fns {
		unsafe {
			f.module_name.free()
			f.canonical_module.free()
			f.receiver_type.free()
			f.decl_name.free()
		}
	}
	unsafe { fns.free() }
	fns = []FunctionEffects{}
}

fn free_capabilities(mut caps []CapabilityUse) {
	for c in caps {
		unsafe {
			c.decl_name.free()
			c.capability.free()
			c.module_import.free()
		}
	}
	unsafe { caps.free() }
	caps = []CapabilityUse{}
}

fn free_unknowns(mut unks []UnknownEdge) {
	for u in unks {
		unsafe {
			u.caller_name.free()
			u.callee_name.free()
			u.reason.free()
		}
	}
	unsafe { unks.free() }
	unks = []UnknownEdge{}
}

fn free_diagnostics(mut diags []EffectDiagnostic) {
	for diag in diags {
		unsafe {
			diag.decl_name.free()
			diag.message.free()
		}
	}
	unsafe { diags.free() }
	diags = []EffectDiagnostic{}
}

// is_valid reports whether r is initialized.
pub fn (r &EffectAuditReport) is_valid() bool {
	return r.initialized
}

// function_count returns the count of analyzed functions.
pub fn (r &EffectAuditReport) function_count() int {
	return r.functions.len
}

// function_at returns a non-owning borrowed view of function effect summary at index.
pub fn (r &EffectAuditReport) function_at(index int) !FunctionEffects {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized effect report')
	}
	if index < 0 || index >= r.functions.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'function index out of bounds')
	}
	return r.functions[index]
}

// find_function locates a unique summary by exact canonical module, receiver type, and name.
// Ambiguous identities, including multiple platform declarations, return none.
pub fn (r &EffectAuditReport) find_function(module_name string, receiver_type string, name string) ?FunctionEffects {
	if !r.initialized {
		return none
	}
	mut found := -1
	for i, f in r.functions {
		if f.canonical_module == module_name && f.receiver_type == receiver_type && f.decl_name == name {
			if found != -1 {
				return none
			}
			found = i
		}
	}
	return if found >= 0 { r.functions[found] } else { none }
}

// capability_count returns the count of tracked capability uses.
pub fn (r &EffectAuditReport) capability_count() int {
	return r.capabilities.len
}

// capability_at returns a borrowed view of capability use at index.
pub fn (r &EffectAuditReport) capability_at(index int) !CapabilityUse {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized effect report')
	}
	if index < 0 || index >= r.capabilities.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'capability index out of bounds')
	}
	return r.capabilities[index]
}

// unknown_edge_count returns the number of conservatively tracked unknown edges.
pub fn (r &EffectAuditReport) unknown_edge_count() int {
	return r.unknowns.len
}

// unknown_edge_at returns a borrowed view of unknown edge at index.
pub fn (r &EffectAuditReport) unknown_edge_at(index int) !UnknownEdge {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized effect report')
	}
	if index < 0 || index >= r.unknowns.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'unknown edge index out of bounds')
	}
	return r.unknowns[index]
}

// diagnostic_count returns the number of emitted policy diagnostics.
pub fn (r &EffectAuditReport) diagnostic_count() int {
	return r.diagnostics.len
}

// noncallable_site_count counts unsafe/FFI sites not represented by function effects.
pub fn (r &EffectAuditReport) noncallable_site_count() int {
	return r.noncallable_sites
}

// diagnostic_at returns a borrowed view of diagnostic at index.
pub fn (r &EffectAuditReport) diagnostic_at(index int) !EffectDiagnostic {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized effect report')
	}
	if index < 0 || index >= r.diagnostics.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'diagnostic index out of bounds')
	}
	return r.diagnostics[index]
}

// fixpoint_iterations returns the number of monotone fixpoint iterations executed.
pub fn (r &EffectAuditReport) fixpoint_iterations() int {
	return r.iters
}

// passed reports whether zero effect policy diagnostics occurred.
pub fn (r &EffectAuditReport) passed() bool {
	return r.initialized && r.diagnostics.len == 0
}

// is_sound_effect_system always returns false.
pub fn (r &EffectAuditReport) is_sound_effect_system() bool {
	return false
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut r EffectAuditReport) destroy() {
	if !r.initialized {
		return
	}
	free_functions(mut r.functions)
	free_capabilities(mut r.capabilities)
	free_unknowns(mut r.unknowns)
	free_diagnostics(mut r.diagnostics)
	r.iters = 0
	r.prop_mode = .unset
	r.sccs = 0
	r.wl_steps = 0
	r.noncallable_sites = 0
	r.initialized = false
}
