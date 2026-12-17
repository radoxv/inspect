// Module lifetimes provides static tooling to audit -gc none ownership
// conventions, view escapes, shallow copies, release paths, and aliasing/callback
// uncertainty. It is explicitly NOT a sound borrow checker.
module lifetimes

import base.errors
import inspect

// Stable error codes for module inspect.lifetimes (90400..90499).
pub const err_invalid_config = 90401
pub const err_uninitialized = 90402
pub const err_limit_exceeded = 90403
pub const err_out_of_bounds = 90404

// OwnershipModel declares the memory management target being audited.
pub enum OwnershipModel {
	unset
	gc_default
	gc_none_manual
	hybrid_checked
}

// DestroyCheckPolicy controls whether owning structs must define destroy() fail-closed.
pub enum DestroyCheckPolicy {
	unset
	require_destroy
	skip_destroy_check
}

// CallbackAuditPolicy controls whether callbacks/FFI are recorded as UnknownSites fail-closed.
pub enum CallbackAuditPolicy {
	unset
	flag_unknown
	ignore_unknown
}

// LifetimeFindingKind classifies static ownership/lifetime findings.
pub enum LifetimeFindingKind {
	unset
	missing_destroy_method
	view_escape_risk
	shallow_copy_owned
	missing_release_on_error
	loop_allocation_risk
	pointer_return_in_result
	aliasing_unknown
}

// OwnershipRule configures explicit owning/view type lists and fail-closed audit policies.
pub struct OwnershipRule {
pub:
	id                string
	model             OwnershipModel
	destroy_policy    DestroyCheckPolicy
	callback_policy   CallbackAuditPolicy
	owning_type_names []string
	view_type_names   []string
}

// validate rejects empty id or unset ownership/destroy/callback policies fail-closed.
pub fn (r OwnershipRule) validate() ! {
	if r.id == '' || r.model == .unset || r.destroy_policy == .unset || r.callback_policy == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid ownership rule')
	}
}

// LifetimeLimits configures positive output bounds for lifetime auditing.
pub struct LifetimeLimits {
pub:
	max_findings int
	max_sites    int
}

// validate rejects non-positive limits fail-closed.
pub fn (l LifetimeLimits) validate() ! {
	if l.max_findings <= 0 || l.max_sites <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'lifetime limits must be > 0')
	}
}

// EscapeSite records a potential view or pointer escape site.
pub struct EscapeSite {
pub:
	decl_id   int
	decl_name string
	symbol    string
	span      inspect.Span
	reason    string
}

// CopySite records a potential shallow copy of an owning type.
pub struct CopySite {
pub:
	decl_id       int
	decl_name     string
	type_name     string
	copyable_safe bool
	span          inspect.Span
}

// ReleasePath records observed release-path coverage for a resource variable.
pub struct ReleasePath {
pub:
	decl_id            int
	decl_name          string
	resource_var       string
	released_on_normal bool
	released_on_error  bool
	span               inspect.Span
}

// UnknownSite discloses aliasing, callback, or FFI uncertainty explicitly.
pub struct UnknownSite {
pub:
	decl_id   int
	decl_name string
	reason    string
	span      inspect.Span
}

// LifetimeFinding records one static lifetime audit diagnostic.
pub struct LifetimeFinding {
pub:
	kind    LifetimeFindingKind
	decl_id int
	symbol  string
	message string
	span    inspect.Span
}

// LifetimeAuditReport holds static lifetime audit findings and explicit unknown sites.
pub struct LifetimeAuditReport {
mut:
	escapes       []EscapeSite
	copies        []CopySite
	release_paths []ReleasePath
	unknowns      []UnknownSite
	findings      []LifetimeFinding
	initialized   bool
}

fn is_known_scalar_primitive(t string) bool {
	match t {
		'bool', 'i8', 'i16', 'i32', 'i64', 'int', 'u8', 'u16', 'u32', 'u64', 'f32', 'f64',
		'rune', 'byte' {
			return true
		}
		else {
			return false
		}
	}
}

struct ModTypeName {
	dir         string
	module_name string
	canon_mod   string
	type_name   string
}

// audit evaluates static lifetime and ownership rules over proj.
pub fn audit(proj &inspect.Project, rule OwnershipRule, limits LifetimeLimits) !LifetimeAuditReport {
	if !proj.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized project')
	}
	rule.validate()!
	limits.validate()!

	file_count := proj.file_count()
	mut file_dir := []string{cap: file_count}
	mut file_canon := []string{cap: file_count}
	defer {
		for s in file_dir {
			unsafe { s.free() }
		}
		unsafe { (&array(&file_dir)).free() }
		for s in file_canon {
			unsafe { s.free() }
		}
		unsafe { (&array(&file_canon)).free() }
	}
	for fi in 0 .. file_count {
		f := proj.file_at(fi)!
		file_dir << path_dir_norm_lt(f.path)
		file_canon << qual_module_name_lt(f.path, f.module_name)
	}

	decl_count := proj.decl_count()
	mut decl_by_id := []int{len: decl_count, init: -1}
	mut auto_owning := []ModTypeName{cap: 16}
	mut view_structs := []ModTypeName{cap: 16}
	mut destroy_receivers := []ModTypeName{cap: 16}
	mut flagged_escape := []bool{len: decl_count, init: false}
	unsafe {
		auto_owning.flags.set(.noslices)
		view_structs.flags.set(.noslices)
		destroy_receivers.flags.set(.noslices)
	}

	mut escapes := []EscapeSite{cap: 16}
	mut copies := []CopySite{cap: 16}
	mut release_paths := []ReleasePath{cap: 16}
	mut unknowns := []UnknownSite{cap: 16}
	mut findings := []LifetimeFinding{cap: 16}
	unsafe {
		escapes.flags.set(.noslices)
		copies.flags.set(.noslices)
		release_paths.flags.set(.noslices)
		unknowns.flags.set(.noslices)
		findings.flags.set(.noslices)
	}

	mut ok := false
	defer {
		unsafe {
			decl_by_id.free()
			auto_owning.free()
			view_structs.free()
			destroy_receivers.free()
			flagged_escape.free()
		}
		if !ok {
			for item in escapes {
				unsafe {
					item.decl_name.free()
					item.symbol.free()
					item.reason.free()
				}
			}
			unsafe { escapes.free() }
			for item in copies {
				unsafe {
					item.decl_name.free()
					item.type_name.free()
				}
			}
			unsafe { copies.free() }
			for item in release_paths {
				unsafe {
					item.decl_name.free()
					item.resource_var.free()
				}
			}
			unsafe { release_paths.free() }
			for item in unknowns {
				unsafe {
					item.decl_name.free()
					item.reason.free()
				}
			}
			unsafe { unknowns.free() }
			for item in findings {
				unsafe {
					item.symbol.free()
					item.message.free()
				}
			}
			unsafe { findings.free() }
		}
	}

	check_auto_owning := rule.model == .gc_none_manual || rule.model == .hybrid_checked
	for i in 0 .. decl_count {
		d := proj.decl_at(i)!
		if d.id >= 0 && d.id < decl_by_id.len {
			decl_by_id[d.id] = i
		}
		d_dir := if d.file_index >= 0 && d.file_index < file_dir.len {
			file_dir[d.file_index]
		} else {
			''
		}
		d_canon := if d.file_index >= 0 && d.file_index < file_canon.len {
			file_canon[d.file_index]
		} else {
			d.module_name
		}
		if d.kind == .struct_decl {
			if check_auto_owning && struct_has_owning_field(d) {
				auto_owning << ModTypeName{
					dir:         d_dir
					module_name: d.module_name
					canon_mod:   d_canon
					type_name:   d.name
				}
			}
			if str_ends_with(d.name, 'View') {
				view_structs << ModTypeName{
					dir:         d_dir
					module_name: d.module_name
					canon_mod:   d_canon
					type_name:   d.name
				}
			}
		} else if d.kind == .method_decl && d.name == 'destroy' && d.receiver_type != '' {
			destroy_receivers << ModTypeName{
				dir:         d_dir
				module_name: d.module_name
				canon_mod:   d_canon
				type_name:   d.receiver_type
			}
		}
	}

	// Check 1: missing destroy() on owning structs.
	if rule.destroy_policy == .require_destroy {
		for i in 0 .. decl_count {
			d := proj.decl_at(i)!
			if d.kind != .struct_decl {
				continue
			}
			d_dir := if d.file_index >= 0 && d.file_index < file_dir.len {
				file_dir[d.file_index]
			} else {
				''
			}
			d_canon := if d.file_index >= 0 && d.file_index < file_canon.len {
				file_canon[d.file_index]
			} else {
				d.module_name
			}
			if !is_owning_struct_decl(file_dir, file_canon, d_dir, d.module_name, d_canon,
				d.name, rule.owning_type_names, auto_owning) {
				continue
			}
			if !has_mod_type(destroy_receivers, d_dir, d.module_name, d.name) {
				append_finding(mut findings, limits, LifetimeFinding{
					kind:    .missing_destroy_method
					decl_id: d.id
					symbol:  clone_str(d.name)
					message: clone_str('owning struct is missing destroy() method')
					span:    d.span
				})!
			}
		}
	}

	// Check 2 & Check 3: return-type view/pointer escapes and pointer-in-Result methods.
	for i in 0 .. decl_count {
		d := proj.decl_at(i)!
		if d.kind != .fn_decl && d.kind != .method_decl {
			continue
		}
		if d.kind == .method_decl && d.returns_result && is_pointer_or_slice_type(d.return_type) {
			append_finding(mut findings, limits, LifetimeFinding{
				kind:    .pointer_return_in_result
				decl_id: d.id
				symbol:  clone_str(d.name)
				message: clone_str('method returns pointer or slice inside Result')
				span:    d.span
			})!
		}
		is_view_ret := is_view_type_expr(proj, file_dir, file_canon, d.file_index, d.module_name,
			d.return_type, rule.view_type_names, view_structs)
		is_raw_ptr_fn := d.kind == .fn_decl && is_raw_pointer_type(d.return_type)
		if is_view_ret || is_raw_ptr_fn {
			sym := clone_clean_type(d.return_type)
			reason := if is_view_ret {
				'function or method returns borrowed view type'
			} else {
				'non-method function returns raw pointer'
			}
			append_escape(mut escapes, copies.len + release_paths.len + unknowns.len,
				limits, EscapeSite{
					decl_id:   d.id
					decl_name: clone_str(d.name)
					symbol:    sym
					span:      d.span
					reason:    clone_str(reason)
				})!
			append_finding(mut findings, limits, LifetimeFinding{
				kind:    .view_escape_risk
				decl_id: d.id
				symbol:  clone_str(sym)
				message: clone_str(reason)
				span:    d.span
			})!
			if d.id >= 0 && d.id < flagged_escape.len {
				flagged_escape[d.id] = true
			}
		}
	}

	// Check 2b, 4, 6, 7b: inspect BodyFacts.
	fact_count := proj.body_fact_count()
	for i in 0 .. fact_count {
		bf := proj.body_fact_at(i)!
		if bf.decl_id < 0 || bf.decl_id >= decl_by_id.len {
			continue
		}
		d_idx := decl_by_id[bf.decl_id]
		if d_idx < 0 {
			continue
		}
		d := proj.decl_at(d_idx)!

		match bf.kind {
			.return_expr {
				if !flagged_escape[bf.decl_id] {
					is_view_ret := is_view_type_expr(proj, file_dir, file_canon, d.file_index,
						d.module_name, bf.target_type, rule.view_type_names, view_structs)
					is_raw_ptr_ret := is_raw_pointer_type(bf.target_type)
					if is_view_ret || is_raw_ptr_ret {
						sym := clone_clean_type(bf.target_type)
						reason := if is_view_ret {
							'return expression yields borrowed view type'
						} else {
							'return expression yields raw pointer'
						}
						append_escape(mut escapes, copies.len + release_paths.len + unknowns.len,
							limits, EscapeSite{
								decl_id:   d.id
								decl_name: clone_str(d.name)
								symbol:    sym
								span:      bf.span
								reason:    clone_str(reason)
							})!
						append_finding(mut findings, limits, LifetimeFinding{
							kind:    .view_escape_risk
							decl_id: d.id
							symbol:  clone_str(sym)
							message: clone_str(reason)
							span:    bf.span
						})!
						flagged_escape[bf.decl_id] = true
					}
				}
			}
			.var_copy {
				resolved_type := resolve_copy_type_clone(d, bf.target_type)
				is_owned := is_owning_type_expr(proj, file_dir, file_canon, d.file_index,
					d.module_name, resolved_type, rule.owning_type_names, auto_owning)
				is_safe := !is_owned && is_known_scalar_primitive(resolved_type)
				append_copy(mut copies, escapes.len + release_paths.len + unknowns.len,
					limits, CopySite{
						decl_id:       d.id
						decl_name:     clone_str(d.name)
						type_name:     resolved_type
						copyable_safe: is_safe
						span:          bf.span
					})!
				if is_owned {
					append_finding(mut findings, limits, LifetimeFinding{
						kind:    .shallow_copy_owned
						decl_id: d.id
						symbol:  clone_str(bf.symbol)
						message: clone_str('shallow copy of owning type')
						span:    bf.span
					})!
				}
			}
			.local_alloc {
				if bf.in_loop && check_auto_owning {
					append_finding(mut findings, limits, LifetimeFinding{
						kind:    .loop_allocation_risk
						decl_id: d.id
						symbol:  clone_str(bf.symbol)
						message: clone_str('allocation inside loop under manual or hybrid memory model')
						span:    bf.span
					})!
				}
			}
			.callback_or_fn_ref {
				if rule.callback_policy == .flag_unknown {
					if !has_unknown_at(unknowns, d.id, bf.span) {
						append_unknown(mut unknowns, escapes.len + copies.len + release_paths.len,
							limits, UnknownSite{
								decl_id:   d.id
								decl_name: clone_str(d.name)
								reason:    clone_str('callback or function reference aliasing unknown')
								span:      bf.span
							})!
						append_finding(mut findings, limits, LifetimeFinding{
							kind:    .aliasing_unknown
							decl_id: d.id
							symbol:  clone_str(bf.symbol)
							message: clone_str('callback or function reference introduces aliasing uncertainty')
							span:    bf.span
						})!
					}
				}
			}
			else {}
		}
	}

	// Check 5: normal vs error release-path coverage per callable declaration.
	for i in 0 .. decl_count {
		d := proj.decl_at(i)!
		if d.kind != .fn_decl && d.kind != .method_decl {
			continue
		}
		mut has_error_exit := d.returns_result
		mut res_vars := []string{cap: 4}
		mut res_norm := []bool{cap: 4}
		mut res_err := []bool{cap: 4}
		mut res_spans := []inspect.Span{cap: 4}
		unsafe {
			res_vars.flags.set(.noslices)
			res_norm.flags.set(.noslices)
			res_err.flags.set(.noslices)
			res_spans.flags.set(.noslices)
		}
		defer {
			unsafe {
				res_vars.free()
				res_norm.free()
				res_err.free()
				res_spans.free()
			}
		}
		for fi in 0 .. fact_count {
			bf := proj.body_fact_at(fi)!
			if bf.decl_id != d.id {
				continue
			}
			if bf.kind == .error_return {
				has_error_exit = true
			} else if bf.kind == .defer_release || bf.kind == .direct_release {
				mut r_idx := find_str_index(res_vars, bf.symbol)
				if r_idx < 0 {
					r_idx = res_vars.len
					res_vars << clone_str(bf.symbol)
					res_norm << false
					res_err << false
					res_spans << bf.span
				}
				if bf.kind == .defer_release {
					res_norm[r_idx] = true
					res_err[r_idx] = true
				} else if bf.in_error_branch {
					res_err[r_idx] = true
				} else {
					res_norm[r_idx] = true
				}
			}
		}
		for r_idx in 0 .. res_vars.len {
			rv := res_vars[r_idx]
			rn := res_norm[r_idx]
			re := res_err[r_idx]
			rs := res_spans[r_idx]
			if total_sites(escapes.len, copies.len, release_paths.len, unknowns.len) + 1 > limits.max_sites {
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'site count exceeds max_sites')
			}
			release_paths << ReleasePath{
				decl_id:            d.id
				decl_name:          clone_str(d.name)
				resource_var:       clone_str(rv)
				released_on_normal: rn
				released_on_error:  re
				span:               rs
			}
			if has_error_exit && rn && !re {
				if findings.len + 1 > limits.max_findings {
					return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'finding count exceeds max_findings')
				}
				findings << LifetimeFinding{
					kind:    .missing_release_on_error
					decl_id: d.id
					symbol:  clone_str(rv)
					message: clone_str('resource released on normal path but missing on error path')
					span:    rs
				}
			}
		}
	}

	// Check 7: UnknownSites from CallEdges and UnsafeSites.
	if rule.callback_policy == .flag_unknown {
		edge_count := proj.call_edge_count()
		for i in 0 .. edge_count {
			edge := proj.call_edge_at(i)!
			if edge.kind !in [.dynamic_dispatch, .indirect_fn_ptr, .c_ffi] {
				continue
			}
			if edge.caller_decl_id < 0 || edge.caller_decl_id >= decl_by_id.len {
				continue
			}
			d_idx := decl_by_id[edge.caller_decl_id]
			if d_idx < 0 {
				continue
			}
			d := proj.decl_at(d_idx)!
			if has_unknown_at(unknowns, d.id, edge.span) {
				continue
			}
			reason := match edge.kind {
				.dynamic_dispatch { 'dynamic interface dispatch aliasing unknown' }
				.indirect_fn_ptr { 'indirect function pointer call aliasing unknown' }
				else { 'C FFI call aliasing unknown' }
			}
			append_unknown(mut unknowns, escapes.len + copies.len + release_paths.len,
				limits, UnknownSite{
					decl_id:   d.id
					decl_name: clone_str(d.name)
					reason:    clone_str(reason)
					span:      edge.span
				})!
			append_finding(mut findings, limits, LifetimeFinding{
				kind:    .aliasing_unknown
				decl_id: d.id
				symbol:  clone_str(edge.callee_name)
				message: clone_str(reason)
				span:    edge.span
			})!
		}

		site_count := proj.unsafe_site_count()
		for i in 0 .. site_count {
			site := proj.unsafe_site_at(i)!
			if site.kind !in [.c_call, .pointer_cast] {
				continue
			}
			if site.enclosing_decl_id < 0 || site.enclosing_decl_id >= decl_by_id.len {
				continue
			}
			d_idx := decl_by_id[site.enclosing_decl_id]
			if d_idx < 0 {
				continue
			}
			d := proj.decl_at(d_idx)!
			if has_unknown_at(unknowns, d.id, site.span) {
				continue
			}
			reason := if site.kind == .c_call {
				'C FFI call aliasing unknown'
			} else {
				'pointer cast aliasing unknown'
			}
			append_unknown(mut unknowns, escapes.len + copies.len + release_paths.len,
				limits, UnknownSite{
					decl_id:   d.id
					decl_name: clone_str(d.name)
					reason:    clone_str(reason)
					span:      site.span
				})!
			append_finding(mut findings, limits, LifetimeFinding{
				kind:    .aliasing_unknown
				decl_id: d.id
				symbol:  clone_str(site.symbol)
				message: clone_str(reason)
				span:    site.span
			})!
		}
	}

	ok = true
	return LifetimeAuditReport{
		escapes:       escapes
		copies:        copies
		release_paths: release_paths
		unknowns:      unknowns
		findings:      findings
		initialized:   true
	}
}

// is_valid reports whether r is initialized.
pub fn (r &LifetimeAuditReport) is_valid() bool {
	return r.initialized
}

// escape_count returns the count of recorded view/pointer escape sites.
pub fn (r &LifetimeAuditReport) escape_count() int {
	return r.escapes.len
}

// escape_at returns a borrowed view of escape site at index.
pub fn (r &LifetimeAuditReport) escape_at(index int) !EscapeSite {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized lifetime report')
	}
	if index < 0 || index >= r.escapes.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'escape index out of bounds')
	}
	return r.escapes[index]
}

// copy_count returns the count of recorded copy sites.
pub fn (r &LifetimeAuditReport) copy_count() int {
	return r.copies.len
}

// copy_at returns a borrowed view of copy site at index.
pub fn (r &LifetimeAuditReport) copy_at(index int) !CopySite {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized lifetime report')
	}
	if index < 0 || index >= r.copies.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'copy index out of bounds')
	}
	return r.copies[index]
}

// release_path_count returns the count of recorded release paths.
pub fn (r &LifetimeAuditReport) release_path_count() int {
	return r.release_paths.len
}

// release_path_at returns a borrowed view of release path at index.
pub fn (r &LifetimeAuditReport) release_path_at(index int) !ReleasePath {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized lifetime report')
	}
	if index < 0 || index >= r.release_paths.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'release path index out of bounds')
	}
	return r.release_paths[index]
}

// unknown_count returns the count of disclosed aliasing/callback unknown sites.
pub fn (r &LifetimeAuditReport) unknown_count() int {
	return r.unknowns.len
}

// unknown_at returns a borrowed view of unknown site at index.
pub fn (r &LifetimeAuditReport) unknown_at(index int) !UnknownSite {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized lifetime report')
	}
	if index < 0 || index >= r.unknowns.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'unknown site index out of bounds')
	}
	return r.unknowns[index]
}

// finding_count returns the count of emitted lifetime findings.
pub fn (r &LifetimeAuditReport) finding_count() int {
	return r.findings.len
}

// finding_at returns a borrowed view of lifetime finding at index.
pub fn (r &LifetimeAuditReport) finding_at(index int) !LifetimeFinding {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized lifetime report')
	}
	if index < 0 || index >= r.findings.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'finding index out of bounds')
	}
	return r.findings[index]
}

// passed reports whether zero lifetime findings occurred.
pub fn (r &LifetimeAuditReport) passed() bool {
	return r.initialized && r.findings.len == 0
}

// is_borrow_checker always returns false.
pub fn (r &LifetimeAuditReport) is_borrow_checker() bool {
	return false
}

// has_false_negatives always returns true.
pub fn (r &LifetimeAuditReport) has_false_negatives() bool {
	return true
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut r LifetimeAuditReport) destroy() {
	if !r.initialized && r.escapes.len == 0 && r.copies.len == 0 && r.release_paths.len == 0
		&& r.unknowns.len == 0 && r.findings.len == 0 {
		return
	}
	free_escapes(mut r.escapes)
	free_copies(mut r.copies)
	free_release_paths(mut r.release_paths)
	free_unknowns(mut r.unknowns)
	free_findings(mut r.findings)
	r.initialized = false
}

fn clone_str(s string) string {
	if s == '' {
		return ''
	}
	return s.clone()
}

fn total_sites(escapes_len int, copies_len int, releases_len int, unknowns_len int) int {
	return escapes_len + copies_len + releases_len + unknowns_len
}

fn append_finding(mut findings []LifetimeFinding, limits LifetimeLimits, f LifetimeFinding) ! {
	if findings.len + 1 > limits.max_findings {
		unsafe {
			f.symbol.free()
			f.message.free()
		}
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'finding count exceeds max_findings')
	}
	findings << f
}

fn append_escape(mut escapes []EscapeSite, other_sites int, limits LifetimeLimits, e EscapeSite) ! {
	if escapes.len + other_sites + 1 > limits.max_sites {
		unsafe {
			e.decl_name.free()
			e.symbol.free()
			e.reason.free()
		}
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'site count exceeds max_sites')
	}
	escapes << e
}

fn append_copy(mut copies []CopySite, other_sites int, limits LifetimeLimits, c CopySite) ! {
	if copies.len + other_sites + 1 > limits.max_sites {
		unsafe {
			c.decl_name.free()
			c.type_name.free()
		}
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'site count exceeds max_sites')
	}
	copies << c
}

fn append_unknown(mut unknowns []UnknownSite, other_sites int, limits LifetimeLimits, u UnknownSite) ! {
	if unknowns.len + other_sites + 1 > limits.max_sites {
		unsafe {
			u.decl_name.free()
			u.reason.free()
		}
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'site count exceeds max_sites')
	}
	unknowns << u
}

fn has_unknown_at(unknowns []UnknownSite, decl_id int, span inspect.Span) bool {
	for u in unknowns {
		if u.decl_id == decl_id && u.span.file_index == span.file_index
			&& u.span.start_byte == span.start_byte {
			return true
		}
	}
	return false
}

fn str_ends_with(s string, suffix string) bool {
	if s.len < suffix.len {
		return false
	}
	off := s.len - suffix.len
	for i in 0 .. suffix.len {
		if s[off + i] != suffix[i] {
			return false
		}
	}
	return true
}

fn str_contains(s string, needle string) bool {
	if needle == '' {
		return true
	}
	if s.len < needle.len {
		return false
	}
	for i in 0 .. s.len - needle.len + 1 {
		mut matched := true
		for j in 0 .. needle.len {
			if s[i + j] != needle[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

fn str_contains_char(s string, ch u8) bool {
	for i in 0 .. s.len {
		if s[i] == ch {
			return true
		}
	}
	return false
}

fn find_str_index(list []string, s string) int {
	for i, item in list {
		if item == s {
			return i
		}
	}
	return -1
}

fn clean_type_start(t string) int {
	mut i := 0
	for i < t.len {
		b := t[i]
		if b == ` ` || b == `\t` || b == `&` {
			i++
			continue
		}
		if t.len - i >= 4 && t[i] == `m` && t[i + 1] == `u` && t[i + 2] == `t` && t[i + 3] == ` ` {
			i += 4
			continue
		}
		break
	}
	return i
}

fn clean_type_end(t string, start int) int {
	mut end := t.len
	for end > start && (t[end - 1] == ` ` || t[end - 1] == `\t`) {
		end--
	}
	return end
}

fn clean_type_eq(t string, target string) bool {
	start := clean_type_start(t)
	end := clean_type_end(t, start)
	if end - start != target.len {
		return false
	}
	for i in 0 .. target.len {
		if t[start + i] != target[i] {
			return false
		}
	}
	return true
}

fn clean_type_ends_with(t string, suffix string) bool {
	start := clean_type_start(t)
	end := clean_type_end(t, start)
	if end - start < suffix.len {
		return false
	}
	off := end - suffix.len
	for i in 0 .. suffix.len {
		if t[off + i] != suffix[i] {
			return false
		}
	}
	return true
}

fn clone_clean_type(t string) string {
	start := clean_type_start(t)
	end := clean_type_end(t, start)
	if start == 0 && end == t.len {
		return clone_str(t)
	}
	if start >= end {
		return ''
	}
	return t[start..end]
}

fn struct_has_owning_field(d inspect.Decl) bool {
	for f in d.fields {
		if clean_type_eq(f.type_expr, 'string') || str_contains(f.type_expr, '[]') {
			return true
		}
	}
	return false
}

fn is_path_sep_lt(b u8) bool {
	return b == `/` || b == `\\`
}

fn is_ascii_alpha_lt(b u8) bool {
	return (b >= `a` && b <= `z`) || (b >= `A` && b <= `Z`)
}

fn ascii_upper_lt(b u8) u8 {
	if b >= `a` && b <= `z` {
		return b - 32
	}
	return b
}

enum PathRootKindLt {
	relative
	posix_abs
	win_drive_abs
	win_drive_rel
	unc_abs
}

struct PathSegLt {
	start int
	end   int
}

struct NormPathInfoLt {
	root_kind       PathRootKindLt
	drive_letter    u8
	unc_end         int
	leading_parents int
mut:
	segs []PathSegLt
}

fn is_dotdot_lt(s string, start int, end int) bool {
	return end - start == 2 && s[start] == `.` && s[start + 1] == `.`
}

fn find_unc_root_end_lt(path string, dir_end int) int {
	if dir_end < 5 || !is_path_sep_lt(path[0]) || !is_path_sep_lt(path[1])
		|| is_path_sep_lt(path[2]) {
		return -1
	}
	mut p := 2
	for p < dir_end && !is_path_sep_lt(path[p]) {
		p++
	}
	if p == 2 || p >= dir_end {
		return -1
	}
	for p < dir_end && is_path_sep_lt(path[p]) {
		p++
	}
	share_start := p
	for p < dir_end && !is_path_sep_lt(path[p]) {
		p++
	}
	if p == share_start {
		return -1
	}
	return p
}

fn parse_norm_dir_lt(path string, dir_end int) NormPathInfoLt {
	mut root_kind := PathRootKindLt.relative
	mut drive_letter := u8(0)
	mut unc_end := 0
	mut idx := 0

	if dir_end >= 2 && is_ascii_alpha_lt(path[0]) && path[1] == `:` {
		drive_letter = ascii_upper_lt(path[0])
		if path.len >= 3 && is_path_sep_lt(path[2]) {
			root_kind = .win_drive_abs
			idx = if dir_end >= 3 { 3 } else { dir_end }
			for idx < dir_end && is_path_sep_lt(path[idx]) {
				idx++
			}
		} else {
			root_kind = .win_drive_rel
			idx = 2
		}
	} else {
		unc_end = find_unc_root_end_lt(path, dir_end)
		if unc_end > 0 {
			root_kind = .unc_abs
			idx = unc_end
			for idx < dir_end && is_path_sep_lt(path[idx]) {
				idx++
			}
		} else if dir_end >= 1 && is_path_sep_lt(path[0]) {
			root_kind = .posix_abs
			idx = 1
			for idx < dir_end && is_path_sep_lt(path[idx]) {
				idx++
			}
		}
	}

	is_abs := root_kind in [.posix_abs, .win_drive_abs, .unc_abs]
	mut segs := []PathSegLt{cap: 8}
	unsafe { segs.flags.set(.noslices) }
	mut leading_parents := 0

	for idx < dir_end {
		for idx < dir_end && is_path_sep_lt(path[idx]) {
			idx++
		}
		if idx >= dir_end {
			break
		}
		seg_start := idx
		for idx < dir_end && !is_path_sep_lt(path[idx]) {
			idx++
		}
		seg_end := idx
		if seg_end - seg_start == 1 && path[seg_start] == `.` {
			continue
		}
		if is_dotdot_lt(path, seg_start, seg_end) {
			if segs.len > 0 {
				segs.pop()
			} else if !is_abs {
				leading_parents++
			}
			continue
		}
		segs << PathSegLt{
			start: seg_start
			end:   seg_end
		}
	}
	return NormPathInfoLt{
		root_kind:       root_kind
		drive_letter:    drive_letter
		unc_end:         unc_end
		leading_parents: leading_parents
		segs:            segs
	}
}

fn path_dir_norm_lt(path string) string {
	mut dir_end := -1
	for i := path.len - 1; i >= 0; i-- {
		if is_path_sep_lt(path[i]) {
			dir_end = i
			break
		}
	}
	if dir_end < 0 {
		if path.len >= 2 && is_ascii_alpha_lt(path[0]) && path[1] == `:` {
			mut dbuf := []u8{len: 2, cap: 2}
			dbuf[0] = ascii_upper_lt(path[0])
			dbuf[1] = `:`
			res := dbuf.bytestr()
			unsafe { dbuf.free() }
			return res
		}
		return ''
	}
	if dir_end == 0 {
		return clone_str('/')
	}
	mut info := parse_norm_dir_lt(path, dir_end)
	defer {
		unsafe { info.segs.free() }
	}
	if info.root_kind == .relative && info.leading_parents == 0 && info.segs.len == 0 {
		return ''
	}
	mut cap_est := 4 + info.unc_end + info.leading_parents * 3
	for seg in info.segs {
		cap_est += (seg.end - seg.start) + 1
	}
	mut buf := []u8{cap: cap_est}
	unsafe { buf.flags.set(.noslices) }
	mut need_sep := false
	match info.root_kind {
		.posix_abs {
			buf << `/`
		}
		.win_drive_abs {
			buf << info.drive_letter
			buf << `:`
			buf << `/`
		}
		.win_drive_rel {
			buf << info.drive_letter
			buf << `:`
		}
		.unc_abs {
			buf << `/`
			buf << `/`
			mut p := 2
			for p < info.unc_end && is_path_sep_lt(path[p]) {
				p++
			}
			mut prev_sep := false
			for p < info.unc_end {
				if is_path_sep_lt(path[p]) {
					if !prev_sep {
						buf << `/`
						prev_sep = true
					}
				} else {
					buf << path[p]
					prev_sep = false
				}
				p++
			}
			need_sep = buf.len > 2
		}
		.relative {}
	}
	for _ in 0 .. info.leading_parents {
		if need_sep {
			buf << `/`
		}
		buf << `.`
		buf << `.`
		need_sep = true
	}
	for seg in info.segs {
		if need_sep {
			buf << `/`
		}
		for k in seg.start .. seg.end {
			buf << path[k]
		}
		need_sep = true
	}
	res := buf.bytestr()
	unsafe { buf.free() }
	return res
}

fn qual_module_name_lt(path string, mod_name string) string {
	mut dir_end := -1
	for i := path.len - 1; i >= 0; i-- {
		if is_path_sep_lt(path[i]) {
			dir_end = i
			break
		}
	}
	if dir_end <= 0 {
		return clone_str(mod_name)
	}
	mut info := parse_norm_dir_lt(path, dir_end)
	defer {
		unsafe { info.segs.free() }
	}
	if info.segs.len < 2 {
		return clone_str(mod_name)
	}
	last := info.segs[info.segs.len - 1]
	if !slice_eq_range(path, last.start, last.end, mod_name) {
		return clone_str(mod_name)
	}
	mut total_len := info.segs.len - 1
	for seg in info.segs {
		total_len += seg.end - seg.start
	}
	mut buf := []u8{cap: total_len}
	for i, seg in info.segs {
		if i > 0 {
			buf << `.`
		}
		for k in seg.start .. seg.end {
			buf << path[k]
		}
	}
	res := buf.bytestr()
	unsafe { buf.free() }
	return res
}

fn slice_eq_range(s string, start int, end int, target string) bool {
	if end - start != target.len {
		return false
	}
	for i in 0 .. target.len {
		if s[start + i] != target[i] {
			return false
		}
	}
	return true
}

fn slice_eq_slice_lt(a string, a_start int, a_end int, b string, b_start int, b_end int) bool {
	if a_end - a_start != b_end - b_start {
		return false
	}
	for i in 0 .. a_end - a_start {
		if a[a_start + i] != b[b_start + i] {
			return false
		}
	}
	return true
}

fn imp_short_start_lt(module_path string) int {
	mut start := 0
	for i in 0 .. module_path.len {
		if module_path[i] == `.` {
			start = i + 1
		}
	}
	return start
}

fn is_dot_suffix_lt(full string, suffix string) bool {
	if suffix.len >= full.len || suffix == '' {
		return false
	}
	offset := full.len - suffix.len
	if full[offset - 1] != `.` {
		return false
	}
	for i in 0 .. suffix.len {
		if full[offset + i] != suffix[i] {
			return false
		}
	}
	return true
}

fn starts_with_parent_dir_lt(dir string) bool {
	mut off := 0
	if dir.len >= 2 && is_ascii_alpha_lt(dir[0]) && dir[1] == `:` {
		off = 2
	}
	rem := dir.len - off
	if rem == 2 && dir[off] == `.` && dir[off + 1] == `.` {
		return true
	}
	return rem >= 3 && dir[off] == `.` && dir[off + 1] == `.` && dir[off + 2] == `/`
}

enum ImportLookupStatusLt {
	no_import
	resolved
	unresolved_or_ambiguous
}

fn is_dot_suffix_range_lt(full string, suf_str string, s_start int, s_end int) bool {
	slen := s_end - s_start
	if slen <= 0 || slen >= full.len {
		return false
	}
	offset := full.len - slen
	if full[offset - 1] != `.` {
		return false
	}
	for i in 0 .. slen {
		if full[offset + i] != suf_str[s_start + i] {
			return false
		}
	}
	return true
}

fn is_unique_dot_suffix_dir_lt(file_dir []string, file_canon []string, target_dir string, target_canon string, suf_str string, s_start int, s_end int) bool {
	if !is_dot_suffix_range_lt(target_canon, suf_str, s_start, s_end) {
		return false
	}
	for fi in 0 .. file_canon.len {
		if file_dir[fi] != target_dir
			&& (slice_eq_range(suf_str, s_start, s_end, file_canon[fi])
				|| is_dot_suffix_range_lt(file_canon[fi], suf_str, s_start, s_end)) {
			return false
		}
	}
	return true
}

fn resolve_import_target_lt(proj &inspect.Project, file_dir []string, file_canon []string, caller_file_idx int, qual_str string, q_start int, q_end int) (ImportLookupStatusLt, string, string, string, string) {
	if caller_file_idx < 0 || caller_file_idx >= proj.file_count() {
		return .no_import, '', '', '', ''
	}
	caller_file := proj.file_at(caller_file_idx) or {
		errors.destroy_error(err)
		return .no_import, '', '', '', ''
	}
	mut matched_imp_path := ''
	mut matched_imp_count := 0
	for imp in caller_file.imports {
		matched := if imp.alias != '' {
			slice_eq_range(qual_str, q_start, q_end, imp.alias)
		} else {
			ss := imp_short_start_lt(imp.module_path)
			slice_eq_slice_lt(qual_str, q_start, q_end, imp.module_path, ss, imp.module_path.len)
		}
		if matched {
			if matched_imp_count == 0 {
				matched_imp_path = imp.module_path
				matched_imp_count = 1
			} else if imp.module_path != matched_imp_path {
				matched_imp_count++
			}
		}
		if matched_imp_count > 1 {
			return .unresolved_or_ambiguous, '', '', '', ''
		}
	}
	if matched_imp_count == 0 {
		return .no_import, '', '', '', ''
	}

	short_start := imp_short_start_lt(matched_imp_path)
	f_cnt := proj.file_count()
	mut target_dir := ''
	mut target_mod := ''
	mut target_canon := ''
	mut dir_count := 0

	for fi in 0 .. f_cnt {
		if file_canon[fi] == matched_imp_path {
			f := proj.file_at(fi) or {
				errors.destroy_error(err)
				continue
			}
			if dir_count == 0 {
				target_dir = file_dir[fi]
				target_mod = f.module_name
				target_canon = file_canon[fi]
				dir_count = 1
			} else if file_dir[fi] != target_dir {
				return .unresolved_or_ambiguous, '', '', '', matched_imp_path
			}
		}
	}
	if dir_count == 0 {
		for fi in 0 .. f_cnt {
			if is_dot_suffix_lt(file_canon[fi], matched_imp_path) {
				f := proj.file_at(fi) or {
					errors.destroy_error(err)
					continue
				}
				if dir_count == 0 {
					target_dir = file_dir[fi]
					target_mod = f.module_name
					target_canon = file_canon[fi]
					dir_count = 1
				} else if file_dir[fi] != target_dir {
					return .unresolved_or_ambiguous, '', '', '', matched_imp_path
				}
			}
		}
	}
	if dir_count == 0 && str_contains_char(matched_imp_path, `.`) {
		for fi in 0 .. f_cnt {
			f := proj.file_at(fi) or {
				errors.destroy_error(err)
				continue
			}
			if slice_eq_slice_lt(f.module_name, 0, f.module_name.len, matched_imp_path,
				short_start, matched_imp_path.len) {
				if file_canon[fi] != f.module_name || starts_with_parent_dir_lt(file_dir[fi]) {
					return .unresolved_or_ambiguous, '', '', '', matched_imp_path
				}
				if dir_count == 0 {
					target_dir = file_dir[fi]
					target_mod = f.module_name
					target_canon = file_canon[fi]
					dir_count = 1
				} else if file_dir[fi] != target_dir {
					return .unresolved_or_ambiguous, '', '', '', matched_imp_path
				}
			}
		}
	}
	if dir_count != 1 {
		return .unresolved_or_ambiguous, '', '', '', matched_imp_path
	}
	return .resolved, target_dir, target_mod, target_canon, matched_imp_path
}

fn has_mod_type(list []ModTypeName, dir string, mod_name string, type_name string) bool {
	for item in list {
		if item.dir == dir && item.module_name == mod_name && item.type_name == type_name {
			return true
		}
	}
	return false
}

fn has_mod_type_range(list []ModTypeName, dir string, mod_name string, s string, start int, end int) bool {
	for item in list {
		if item.dir == dir && item.module_name == mod_name
			&& slice_eq_range(s, start, end, item.type_name) {
			return true
		}
	}
	return false
}

fn explicit_rule_matches_ident(list []string, file_dir []string, file_canon []string, target_dir string, mod_name string, canon_mod string, imp_path string, src_qual string, sq_start int, sq_end int, s string, t_start int, t_end int) bool {
	for item in list {
		mut last_dot := -1
		for i in 0 .. item.len {
			if item[i] == `.` {
				last_dot = i
			}
		}
		if last_dot < 0 {
			if slice_eq_range(s, t_start, t_end, item) {
				return true
			}
		} else if last_dot > 0 && last_dot + 1 < item.len {
			if !slice_eq_slice_lt(s, t_start, t_end, item, last_dot + 1, item.len) {
				continue
			}
			if (mod_name != '' && slice_eq_range(item, 0, last_dot, mod_name))
				|| (canon_mod != '' && slice_eq_range(item, 0, last_dot, canon_mod))
				|| (imp_path != '' && slice_eq_range(item, 0, last_dot, imp_path))
				|| (sq_end > sq_start
					&& slice_eq_slice_lt(item, 0, last_dot, src_qual, sq_start, sq_end))
				|| (canon_mod != ''
					&& is_unique_dot_suffix_dir_lt(file_dir, file_canon, target_dir, canon_mod,
						item, 0, last_dot)) {
				return true
			}
		}
	}
	return false
}

fn is_owning_struct_decl(file_dir []string, file_canon []string, dir string, mod_name string, canon_mod string, name string, explicit []string, auto_owning []ModTypeName) bool {
	if name == '' {
		return false
	}
	if explicit_rule_matches_ident(explicit, file_dir, file_canon, dir, mod_name, canon_mod, '',
		'', 0, 0, name, 0, name.len) {
		return true
	}
	return has_mod_type(auto_owning, dir, mod_name, name)
}

fn matches_type_set(proj &inspect.Project, file_dir []string, file_canon []string, caller_file_idx int, caller_mod string, raw string, start int, end int, explicit []string, auto_list []ModTypeName) bool {
	if start >= end {
		return false
	}
	caller_dir := if caller_file_idx >= 0 && caller_file_idx < file_dir.len {
		file_dir[caller_file_idx]
	} else {
		''
	}
	caller_canon := if caller_file_idx >= 0 && caller_file_idx < file_canon.len {
		file_canon[caller_file_idx]
	} else {
		caller_mod
	}

	mut dot := -1
	for i in start .. end {
		if raw[i] == `.` {
			dot = i
			break
		}
	}
	if dot > start && dot + 1 < end {
		t_start := dot + 1
		imp_status, target_dir, target_mod, target_canon, imp_path := resolve_import_target_lt(proj,
			file_dir, file_canon, caller_file_idx, raw, start, dot)
		match imp_status {
			.resolved {
				if explicit_rule_matches_ident(explicit, file_dir, file_canon, target_dir,
					target_mod, target_canon, imp_path, raw, start, dot, raw, t_start, end) {
					return true
				}
				return has_mod_type_range(auto_list, target_dir, target_mod, raw, t_start, end)
			}
			.unresolved_or_ambiguous {
				// Never bind an absent or ambiguous import to an unrelated project auto_list type;
				// allow explicit rules matching the exact unresolved import path or unqualified name.
				return explicit_rule_matches_ident(explicit, file_dir, file_canon, '', '', '',
					imp_path, raw, start, dot, raw, t_start, end)
			}
			.no_import {
				if slice_eq_range(raw, start, dot, caller_mod) {
					if explicit_rule_matches_ident(explicit, file_dir, file_canon, caller_dir,
						caller_mod, caller_canon, '', raw, start, dot, raw, t_start, end) {
						return true
					}
					return has_mod_type_range(auto_list, caller_dir, caller_mod, raw, t_start,
						end)
				}
				if explicit_rule_matches_ident(explicit, file_dir, file_canon, '', '', '', '',
					raw, start, dot, raw, t_start, end) {
					return true
				}
				mut found_dir := ''
				mut match_dirs := 0
				for item in auto_list {
					if slice_eq_range(raw, start, dot, item.module_name)
						&& slice_eq_range(raw, t_start, end, item.type_name) {
						if match_dirs == 0 {
							found_dir = item.dir
							match_dirs = 1
						} else if item.dir != found_dir {
							return false
						}
					}
				}
				return match_dirs == 1
			}
		}
	}

	if explicit_rule_matches_ident(explicit, file_dir, file_canon, caller_dir, caller_mod,
		caller_canon, '', '', 0, 0, raw, start, end) {
		return true
	}
	return has_mod_type_range(auto_list, caller_dir, caller_mod, raw, start, end)
}

fn is_owning_type_expr(proj &inspect.Project, file_dir []string, file_canon []string, caller_file_idx int, caller_mod string, t string, explicit []string, auto_owning []ModTypeName) bool {
	start := clean_type_start(t)
	end := clean_type_end(t, start)
	return matches_type_set(proj, file_dir, file_canon, caller_file_idx, caller_mod, t, start,
		end, explicit, auto_owning)
}

fn is_view_type_expr(proj &inspect.Project, file_dir []string, file_canon []string, caller_file_idx int, caller_mod string, t string, explicit_views []string, view_structs []ModTypeName) bool {
	start := clean_type_start(t)
	end := clean_type_end(t, start)
	if start >= end {
		return false
	}
	if matches_type_set(proj, file_dir, file_canon, caller_file_idx, caller_mod, t, start, end,
		explicit_views, view_structs) {
		return true
	}
	return clean_type_ends_with(t, 'View')
}

fn is_raw_pointer_type(t string) bool {
	return str_contains_char(t, `&`) || str_contains(t, 'voidptr') || str_contains(t, 'charptr')
		|| str_contains(t, 'byteptr')
}

fn is_pointer_or_slice_type(t string) bool {
	return is_raw_pointer_type(t) || str_contains(t, '[]')
}

fn resolve_copy_type_clone(d inspect.Decl, target string) string {
	for p in d.params {
		if p.name == target {
			return clone_clean_type(p.type_expr)
		}
	}
	return clone_clean_type(target)
}

fn free_escapes(mut arr []EscapeSite) {
	for item in arr {
		unsafe {
			item.decl_name.free()
			item.symbol.free()
			item.reason.free()
		}
	}
	unsafe { arr.free() }
	arr = []EscapeSite{}
}

fn free_copies(mut arr []CopySite) {
	for item in arr {
		unsafe {
			item.decl_name.free()
			item.type_name.free()
		}
	}
	unsafe { arr.free() }
	arr = []CopySite{}
}

fn free_release_paths(mut arr []ReleasePath) {
	for item in arr {
		unsafe {
			item.decl_name.free()
			item.resource_var.free()
		}
	}
	unsafe { arr.free() }
	arr = []ReleasePath{}
}

fn free_unknowns(mut arr []UnknownSite) {
	for item in arr {
		unsafe {
			item.decl_name.free()
			item.reason.free()
		}
	}
	unsafe { arr.free() }
	arr = []UnknownSite{}
}

fn free_findings(mut arr []LifetimeFinding) {
	for item in arr {
		unsafe {
			item.symbol.free()
			item.message.free()
		}
	}
	unsafe { arr.free() }
	arr = []LifetimeFinding{}
}
