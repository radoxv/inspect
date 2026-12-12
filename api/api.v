// Module api extracts public API surfaces from the shared inspect.Project IR,
// enforces versioned API quality rules, and computes source vs ABI ApiDiffs.
module api

import base.errors
import inspect
import memory.layout

// Stable error codes for module inspect.api (90200..90299).
pub const err_invalid_config = 90201
pub const err_uninitialized = 90202
pub const err_limit_exceeded = 90203
pub const err_out_of_bounds = 90204

// CompatLevel ranks API diff compatibility explicitly.
pub enum CompatLevel {
	unset
	identical
	compatible_addition
	behavioral_risk
	source_breaking
	abi_breaking
}

// ChangeKind classifies one detected API surface delta.
pub enum ChangeKind {
	unset
	symbol_added
	symbol_removed
	visibility_narrowed
	param_count_changed
	param_type_changed
	param_mutability_changed
	return_type_changed
	field_added
	field_removed
	field_type_changed
	field_reordered_abi
	enum_variant_removed
	enum_variant_reordered_abi
	cost_contract_weakened
}

// AllocContract declares expected allocation behavior for a symbol.
pub enum AllocContract {
	unset
	zero_alloc
	bounded_alloc
	unbounded_alloc
	undocumented
}

// ConcurrencyContract declares expected concurrency safety for a symbol.
pub enum ConcurrencyContract {
	unset
	pure_reentrant
	single_owner
	externally_synchronized
	thread_safe
	undocumented
}

// ApiRuleKind identifies versioned public API quality checks.
pub enum ApiRuleKind {
	unset
	require_unset_enum_variant
	require_pub_docs
	forbid_duplicate_type_name
	require_explicit_cost_contract
	forbid_vlib_shadow_name
	require_destroy_on_owning_struct
}

// DiffStrictness controls whether ABI layout changes are tracked alongside source compatibility.
pub enum DiffStrictness {
	unset
	source_only
	source_and_abi
}

// CostContract summarizes documented complexity, allocation, concurrency, and atomicity.
pub struct CostContract {
pub:
	time_complexity string
	alloc           AllocContract
	concurrency     ConcurrencyContract
	error_atomic    bool
}

// Signature describes one public API symbol extracted from inspect.Project.
pub struct Signature {
pub:
	id             int
	module_name    string
	kind           inspect.DeclKind
	name           string
	receiver_type  string
	receiver_mut   bool
	params         []inspect.ParamSpec
	return_type    string
	returns_result bool
	returns_option bool
	fields         []inspect.FieldDecl
	enum_variants  []string
	cost           CostContract
	has_doc        bool
	span           inspect.Span
}

// ApiLimits defines explicit positive bounds for surface extraction and diffing.
pub struct ApiLimits {
pub:
	max_symbols int
	max_changes int
}

// validate rejects non-positive limits fail-closed.
pub fn (l ApiLimits) validate() ! {
	if l.max_symbols <= 0 || l.max_changes <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'api limits must be > 0')
	}
}

// DiffPolicy configures source/ABI diff strictness and output caps.
pub struct DiffPolicy {
pub:
	strictness  DiffStrictness
	max_changes int
}

// validate rejects unset strictness or non-positive max_changes.
pub fn (p DiffPolicy) validate() ! {
	if p.strictness == .unset || p.max_changes <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid diff policy')
	}
}

// ApiRule configures one versioned API quality gate rule.
pub struct ApiRule {
pub:
	id       string
	version  string
	kind     ApiRuleKind
	severity inspect.Severity
	enabled  bool
}

// ApiSurface is a single-owner canonical inventory of public symbols bound to a target ToolchainPin.
pub struct ApiSurface {
mut:
	pin         inspect.ToolchainPin
	symbols     []Signature
	digest      inspect.Digest
	initialized bool
}

fn clone_str(s string) string {
	if s == '' {
		return ''
	}
	return s.clone()
}

fn clone_pin(pin inspect.ToolchainPin) inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   clone_str(pin.v_version)
		v_commit:    clone_str(pin.v_commit)
		c_compiler:  clone_str(pin.c_compiler)
		target_os:   clone_str(pin.target_os)
		target_arch: clone_str(pin.target_arch)
	}
}

fn free_pin(pin inspect.ToolchainPin) {
	unsafe {
		pin.v_version.free()
		pin.v_commit.free()
		pin.c_compiler.free()
		pin.target_os.free()
		pin.target_arch.free()
	}
}

fn free_signature(sym Signature) {
	unsafe {
		sym.module_name.free()
		sym.name.free()
		sym.receiver_type.free()
		sym.return_type.free()
		sym.cost.time_complexity.free()
	}
	for param in sym.params {
		unsafe {
			param.name.free()
			param.type_expr.free()
		}
	}
	unsafe { sym.params.free() }
	for fld in sym.fields {
		unsafe {
			fld.name.free()
			fld.type_expr.free()
		}
	}
	unsafe { sym.fields.free() }
	unsafe { sym.enum_variants.free() }
}

fn free_signatures(mut syms []Signature) {
	for sym in syms {
		free_signature(sym)
	}
	unsafe { syms.free() }
	syms = []Signature{}
}

fn slice_eq(s string, start int, end int, lit string) bool {
	if end - start != lit.len {
		return false
	}
	for i in 0 .. lit.len {
		if s[start + i] != lit[i] {
			return false
		}
	}
	return true
}

fn slice_starts_with(s string, start int, end int, prefix string) bool {
	if end - start < prefix.len {
		return false
	}
	for i in 0 .. prefix.len {
		if s[start + i] != prefix[i] {
			return false
		}
	}
	return true
}

fn substr_owned(s string, start int, end int) string {
	if end <= start || start < 0 || end > s.len {
		return ''
	}
	return s[start..end]
}

fn parse_alloc_contract(s string, start int, end int) AllocContract {
	if slice_eq(s, start, end, 'zero') || slice_eq(s, start, end, 'zero_alloc') {
		return .zero_alloc
	}
	if slice_eq(s, start, end, 'bounded') || slice_eq(s, start, end, 'bounded_alloc') {
		return .bounded_alloc
	}
	if slice_eq(s, start, end, 'unbounded') || slice_eq(s, start, end, 'unbounded_alloc') {
		return .unbounded_alloc
	}
	return .undocumented
}

fn parse_concurrency_contract(s string, start int, end int) ConcurrencyContract {
	if slice_eq(s, start, end, 'pure_reentrant') || slice_eq(s, start, end, 'reentrant') {
		return .pure_reentrant
	}
	if slice_eq(s, start, end, 'single_owner') {
		return .single_owner
	}
	if slice_eq(s, start, end, 'externally_synchronized') {
		return .externally_synchronized
	}
	if slice_eq(s, start, end, 'thread_safe') {
		return .thread_safe
	}
	return .undocumented
}

fn parse_cost_contract(doc_text string) CostContract {
	mut alloc := AllocContract.undocumented
	mut concurrency := ConcurrencyContract.undocumented
	mut time_complexity := ''
	mut error_atomic := false

	if doc_text == '' {
		return CostContract{
			time_complexity: time_complexity
			alloc:           alloc
			concurrency:     concurrency
			error_atomic:    error_atomic
		}
	}

	mut line_start := 0
	for line_start < doc_text.len {
		mut line_end := line_start
		for line_end < doc_text.len && doc_text[line_end] != `\n` {
			line_end++
		}
		mut s := line_start
		for s < line_end && (doc_text[s] == ` ` || doc_text[s] == `\t` || doc_text[s] == `\r`) {
			s++
		}
		mut e := line_end
		for e > s && (doc_text[e - 1] == ` ` || doc_text[e - 1] == `\t` || doc_text[e - 1] == `\r`) {
			e--
		}
		if slice_starts_with(doc_text, s, e, 'Cost:') || slice_starts_with(doc_text, s, e, 'cost:') {
			mut pos := s + 5
			for pos < e {
				mut tok_end := pos
				for tok_end < e && doc_text[tok_end] != `,` {
					tok_end++
				}
				mut ts := pos
				for ts < tok_end && (doc_text[ts] == ` ` || doc_text[ts] == `\t`) {
					ts++
				}
				mut te := tok_end
				for te > ts && (doc_text[te - 1] == ` ` || doc_text[te - 1] == `\t`) {
					te--
				}
				if ts < te {
					if slice_starts_with(doc_text, ts, te, 'alloc=') {
						alloc = parse_alloc_contract(doc_text, ts + 6, te)
					} else if slice_starts_with(doc_text, ts, te, 'concurrency=') {
						concurrency = parse_concurrency_contract(doc_text, ts + 12, te)
					} else if slice_starts_with(doc_text, ts, te, 'error_atomic=') {
						if slice_eq(doc_text, ts + 13, te, 'true') {
							error_atomic = true
						} else if slice_eq(doc_text, ts + 13, te, 'false') {
							error_atomic = false
						}
					} else if time_complexity == '' {
						mut has_eq := false
						for k in ts .. te {
							if doc_text[k] == `=` {
								has_eq = true
								break
							}
						}
						if !has_eq {
							time_complexity = substr_owned(doc_text, ts, te)
						}
					}
				}
				pos = tok_end + 1
			}
			break
		}
		line_start = line_end + 1
	}

	return CostContract{
		time_complexity: time_complexity
		alloc:           alloc
		concurrency:     concurrency
		error_atomic:    error_atomic
	}
}

fn clone_signature(d inspect.Decl, id int) Signature {
	mut params := []inspect.ParamSpec{cap: d.params.len}
	for p in d.params {
		params << inspect.ParamSpec{
			name:      clone_str(p.name)
			type_expr: clone_str(p.type_expr)
			is_mut:    p.is_mut
			is_ref:    p.is_ref
		}
	}
	mut fields := []inspect.FieldDecl{cap: d.fields.len}
	for f in d.fields {
		fields << inspect.FieldDecl{
			name:      clone_str(f.name)
			type_expr: clone_str(f.type_expr)
			is_pub:    f.is_pub
			is_mut:    f.is_mut
			span:      f.span
		}
	}
	mut variants := []string{cap: d.enum_variants.len}
	for v in d.enum_variants {
		variants << clone_str(v)
	}
	return Signature{
		id:             id
		module_name:    clone_str(d.module_name)
		kind:           d.kind
		name:           clone_str(d.name)
		receiver_type:  clone_str(d.receiver_type)
		receiver_mut:   d.receiver_mut
		params:         params
		return_type:    clone_str(d.return_type)
		returns_result: d.returns_result
		returns_option: d.returns_option
		fields:         fields
		enum_variants:  variants
		cost:           parse_cost_contract(d.doc_text)
		has_doc:        d.has_doc
		span:           d.span
	}
}

fn compare_sym_key(a Signature, b Signature) int {
	if a.module_name < b.module_name {
		return -1
	}
	if a.module_name > b.module_name {
		return 1
	}
	if a.receiver_type < b.receiver_type {
		return -1
	}
	if a.receiver_type > b.receiver_type {
		return 1
	}
	if a.name < b.name {
		return -1
	}
	if a.name > b.name {
		return 1
	}
	if int(a.kind) < int(b.kind) {
		return -1
	}
	if int(a.kind) > int(b.kind) {
		return 1
	}
	return 0
}

fn sort_signatures(mut syms []Signature) {
	for i in 1 .. syms.len {
		cur := syms[i]
		mut j := i - 1
		for j >= 0 && compare_sym_key(syms[j], cur) > 0 {
			syms[j + 1] = syms[j]
			j--
		}
		syms[j + 1] = cur
	}
}

fn push_u32_le(mut buf []u8, v u32) {
	buf << u8(v & u32(0xff))
	buf << u8((v >> 8) & u32(0xff))
	buf << u8((v >> 16) & u32(0xff))
	buf << u8((v >> 24) & u32(0xff))
}

fn push_len_str(mut buf []u8, s string) {
	push_u32_le(mut buf, u32(s.len))
	for i in 0 .. s.len {
		buf << s[i]
	}
}

fn compute_surface_digest(syms []Signature) inspect.Digest {
	mut buf := []u8{cap: 256}
	unsafe { buf.flags.set(.noslices) }
	defer {
		unsafe { buf.free() }
	}
	push_u32_le(mut buf, u32(syms.len))
	for sym in syms {
		push_len_str(mut buf, sym.module_name)
		push_u32_le(mut buf, u32(int(sym.kind)))
		push_len_str(mut buf, sym.name)
		push_len_str(mut buf, sym.receiver_type)
		buf << if sym.receiver_mut { u8(1) } else { u8(0) }
		push_u32_le(mut buf, u32(sym.params.len))
		for p in sym.params {
			push_len_str(mut buf, p.name)
			push_len_str(mut buf, p.type_expr)
			buf << if p.is_mut { u8(1) } else { u8(0) }
			buf << if p.is_ref { u8(1) } else { u8(0) }
		}
		push_len_str(mut buf, sym.return_type)
		buf << if sym.returns_result { u8(1) } else { u8(0) }
		buf << if sym.returns_option { u8(1) } else { u8(0) }
		push_u32_le(mut buf, u32(sym.fields.len))
		for f in sym.fields {
			push_len_str(mut buf, f.name)
			push_len_str(mut buf, f.type_expr)
			buf << if f.is_pub { u8(1) } else { u8(0) }
			buf << if f.is_mut { u8(1) } else { u8(0) }
		}
		push_u32_le(mut buf, u32(sym.enum_variants.len))
		for v in sym.enum_variants {
			push_len_str(mut buf, v)
		}
		push_len_str(mut buf, sym.cost.time_complexity)
		push_u32_le(mut buf, u32(int(sym.cost.alloc)))
		push_u32_le(mut buf, u32(int(sym.cost.concurrency)))
		buf << if sym.cost.error_atomic { u8(1) } else { u8(0) }
		buf << if sym.has_doc { u8(1) } else { u8(0) }
	}
	return inspect.sha256_bytes(buf)
}

// extract_surface derives an ApiSurface from an initialized inspect.Project.
pub fn extract_surface(proj &inspect.Project, limits ApiLimits) !ApiSurface {
	if !proj.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized project')
	}
	limits.validate()!

	mut syms := []Signature{cap: 16}
	unsafe { syms.flags.set(.noslices) }
	mut pin := clone_pin(proj.toolchain())
	mut ok := false
	defer {
		if !ok {
			free_pin(pin)
			for sym in syms {
				free_signature(sym)
			}
			unsafe { syms.free() }
		}
	}

	total_decls := proj.decl_count()
	for i in 0 .. total_decls {
		d := proj.decl_at(i)!
		if d.visibility == .pub_vis || d.visibility == .pub_mut_vis {
			if syms.len + 1 > limits.max_symbols {
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'symbol count exceeds max_symbols')
			}
			syms << clone_signature(d, syms.len)
		}
	}

	sort_signatures(mut syms)
	digest := compute_surface_digest(syms)
	ok = true
	return ApiSurface{
		pin:         pin
		symbols:     syms
		digest:      digest
		initialized: true
	}
}

// is_valid reports whether s is initialized.
pub fn (s &ApiSurface) is_valid() bool {
	return s.initialized
}

// toolchain returns a borrowed view of the target ToolchainPin captured from Project.
pub fn (s &ApiSurface) toolchain() inspect.ToolchainPin {
	return s.pin
}

// symbol_count returns the number of public symbols in s.
pub fn (s &ApiSurface) symbol_count() int {
	return s.symbols.len
}

// symbol_at returns a non-owning borrowed view of symbol at index.
pub fn (s &ApiSurface) symbol_at(index int) !Signature {
	if !s.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized api surface')
	}
	if index < 0 || index >= s.symbols.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'symbol index out of bounds')
	}
	return s.symbols[index]
}

// find_symbol searches for a public symbol by module_name, receiver_type ('' for non-methods), and exact name.
pub fn (s &ApiSurface) find_symbol(module_name string, receiver_type string, name string) ?Signature {
	if !s.initialized {
		return none
	}
	for sym in s.symbols {
		if sym.module_name == module_name && sym.receiver_type == receiver_type
			&& sym.name == name {
			return sym
		}
	}
	return none
}

// surface_digest returns the canonical SHA-256 digest of s.
pub fn (s &ApiSurface) surface_digest() inspect.Digest {
	return s.digest
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut s ApiSurface) destroy() {
	if !s.initialized {
		return
	}
	free_pin(s.pin)
	s.pin = inspect.ToolchainPin{}
	s.digest = inspect.Digest{}
	free_signatures(mut s.symbols)
	s.initialized = false
}

// ApiChange describes one difference between two ApiSurfaces.
pub struct ApiChange {
pub:
	kind        ChangeKind
	compat      CompatLevel
	symbol_name string
	detail      string
}

// ApiDiff summarizes compatibility deltas between old and new ApiSurfaces along orthogonal source and ABI axes.
pub struct ApiDiff {
mut:
	overall     CompatLevel
	source_ok   bool
	checked_abi bool
	abi_ok      bool
	changes     []ApiChange
	initialized bool
}

fn free_changes(mut changes []ApiChange) {
	for c in changes {
		unsafe {
			c.symbol_name.free()
			c.detail.free()
		}
	}
	unsafe { changes.free() }
	changes = []ApiChange{}
}

fn append_change(mut changes []ApiChange, max_changes int, kind ChangeKind, compat CompatLevel, symbol_name string, detail string) ! {
	if changes.len + 1 > max_changes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'change count exceeds max_changes')
	}
	changes << ApiChange{
		kind:        kind
		compat:      compat
		symbol_name: clone_str(symbol_name)
		detail:      clone_str(detail)
	}
}

fn format_sym_name(sym &Signature) string {
	if sym.receiver_type != '' {
		return '${sym.module_name}.${sym.receiver_type}.${sym.name}'
	}
	return '${sym.module_name}.${sym.name}'
}

fn alloc_rank(a AllocContract) int {
	return match a {
		.zero_alloc { 3 }
		.bounded_alloc { 2 }
		.unbounded_alloc { 1 }
		else { 0 }
	}
}

fn concurrency_rank(c ConcurrencyContract) int {
	return match c {
		.pure_reentrant { 4 }
		.thread_safe { 3 }
		.externally_synchronized { 2 }
		.single_owner { 1 }
		else { 0 }
	}
}

fn is_cost_weakened(old_c CostContract, new_c CostContract) bool {
	old_a := alloc_rank(old_c.alloc)
	new_a := alloc_rank(new_c.alloc)
	if old_a > 0 && new_a < old_a {
		return true
	}
	old_conc := concurrency_rank(old_c.concurrency)
	new_conc := concurrency_rank(new_c.concurrency)
	if old_conc > 0 && new_conc < old_conc {
		return true
	}
	if old_c.error_atomic && !new_c.error_atomic {
		return true
	}
	return false
}

fn field_layout_spec(type_expr string) ?layout.FieldSpec {
	return match type_expr {
		'u8', 'i8', 'bool', 'byte' {
			layout.FieldSpec{
				size:  1
				align: 1
			}
		}
		'u16', 'i16' {
			layout.FieldSpec{
				size:  2
				align: 2
			}
		}
		'u32', 'i32', 'f32', 'rune' {
			layout.FieldSpec{
				size:  4
				align: 4
			}
		}
		'u64', 'i64', 'f64', 'int', 'uint', 'usize', 'isize', 'voidptr' {
			layout.FieldSpec{
				size:  8
				align: 8
			}
		}
		else { none }
	}
}

fn build_struct_layout(fields []inspect.FieldDecl) ?layout.Layout {
	if fields.len == 0 {
		return none
	}
	mut specs := []layout.FieldSpec{cap: fields.len}
	defer {
		unsafe { specs.free() }
	}
	for f in fields {
		sp := field_layout_spec(f.type_expr) or { return none }
		specs << sp
	}
	lay := layout.compute_layout(specs) or {
		errors.destroy_error(err)
		return none
	}
	return lay
}

fn struct_layout_changed(old_fields []inspect.FieldDecl, new_fields []inspect.FieldDecl) bool {
	if old_fields.len != new_fields.len {
		return true
	}
	mut old_lay := build_struct_layout(old_fields) or { return true }
	defer {
		old_lay.destroy()
	}
	mut new_lay := build_struct_layout(new_fields) or { return true }
	defer {
		new_lay.destroy()
	}
	if old_lay.size_bytes() != new_lay.size_bytes()
		|| old_lay.alignment() != new_lay.alignment() {
		return true
	}
	for i in 0 .. old_lay.field_count() {
		off_a := old_lay.field_offset(i) or {
			errors.destroy_error(err)
			return true
		}
		off_b := new_lay.field_offset(i) or {
			errors.destroy_error(err)
			return true
		}
		if off_a != off_b {
			return true
		}
	}
	return false
}

fn compare_matched_fn(mut changes []ApiChange, max_changes int, sym_label string, old_sym &Signature, new_sym &Signature) ! {
	if old_sym.receiver_mut != new_sym.receiver_mut {
		append_change(mut changes, max_changes, .param_mutability_changed, .source_breaking,
			sym_label, 'receiver mutability changed')!
	}
	if old_sym.params.len != new_sym.params.len {
		append_change(mut changes, max_changes, .param_count_changed, .source_breaking,
			sym_label, 'parameter count changed')!
	} else {
		for i in 0 .. old_sym.params.len {
			op := old_sym.params[i]
			np := new_sym.params[i]
			if op.type_expr != np.type_expr {
				append_change(mut changes, max_changes, .param_type_changed, .source_breaking,
					sym_label, 'parameter type changed')!
			} else if op.is_mut != np.is_mut || op.is_ref != np.is_ref {
				append_change(mut changes, max_changes, .param_mutability_changed, .source_breaking,
					sym_label, 'parameter mutability changed')!
			}
		}
	}
	if old_sym.return_type != new_sym.return_type
		|| old_sym.returns_result != new_sym.returns_result
		|| old_sym.returns_option != new_sym.returns_option {
		append_change(mut changes, max_changes, .return_type_changed, .source_breaking,
			sym_label, 'return type changed')!
	}
}

fn compare_matched_struct(mut changes []ApiChange, max_changes int, sym_label string, old_sym &Signature, new_sym &Signature, checked_abi bool) ! {
	mut matched_count := 0
	mut has_removed_or_type_changed := false
	for of in old_sym.fields {
		mut found := false
		for nf in new_sym.fields {
			if nf.name == of.name {
				found = true
				matched_count++
				if (of.is_pub && !nf.is_pub)
					|| (of.is_pub && nf.is_pub && of.is_mut && !nf.is_mut) {
					append_change(mut changes, max_changes, .visibility_narrowed, .source_breaking,
						sym_label, 'struct field visibility or mutability narrowed')!
				}
				if nf.type_expr != of.type_expr {
					has_removed_or_type_changed = true
					if of.is_pub {
						append_change(mut changes, max_changes, .field_type_changed,
							.source_breaking, sym_label, 'struct field type changed')!
					} else if checked_abi {
						append_change(mut changes, max_changes, .field_type_changed,
							.abi_breaking, sym_label, 'private struct field type changed breaking ABI layout')!
					}
				}
				break
			}
		}
		if !found {
			has_removed_or_type_changed = true
			if of.is_pub {
				append_change(mut changes, max_changes, .field_removed, .source_breaking,
					sym_label, 'struct field removed')!
			} else if checked_abi {
				append_change(mut changes, max_changes, .field_removed, .abi_breaking,
					sym_label, 'private struct field removed breaking ABI layout')!
			}
		}
	}
	mut has_added := false
	for nf in new_sym.fields {
		mut found := false
		for of in old_sym.fields {
			if of.name == nf.name {
				found = true
				break
			}
		}
		if !found {
			has_added = true
			if checked_abi && struct_layout_changed(old_sym.fields, new_sym.fields) {
				append_change(mut changes, max_changes, .field_added, .abi_breaking,
					sym_label, 'struct field added changing ABI layout')!
			} else if nf.is_pub {
				append_change(mut changes, max_changes, .field_added, .compatible_addition,
					sym_label, 'struct field added')!
			}
		}
	}
	if !has_removed_or_type_changed && !has_added && matched_count == old_sym.fields.len
		&& old_sym.fields.len == new_sym.fields.len {
		mut reordered := false
		for i in 0 .. old_sym.fields.len {
			if old_sym.fields[i].name != new_sym.fields[i].name {
				reordered = true
				break
			}
		}
		if reordered && checked_abi {
			_ = struct_layout_changed(old_sym.fields, new_sym.fields)
			append_change(mut changes, max_changes, .field_reordered_abi, .abi_breaking,
				sym_label, 'struct fields reordered breaking ABI layout')!
		}
	}
}

fn compare_matched_enum(mut changes []ApiChange, max_changes int, sym_label string, old_sym &Signature, new_sym &Signature, checked_abi bool) ! {
	mut shifted := false
	for oi, ov in old_sym.enum_variants {
		mut found_idx := -1
		for ni, nv in new_sym.enum_variants {
			if nv == ov {
				found_idx = ni
				break
			}
		}
		if found_idx < 0 {
			append_change(mut changes, max_changes, .enum_variant_removed, .source_breaking,
				sym_label, 'enum variant removed')!
		} else if found_idx != oi {
			shifted = true
		}
	}
	if shifted {
		if checked_abi {
			append_change(mut changes, max_changes, .enum_variant_reordered_abi, .abi_breaking,
				sym_label, 'enum variants reordered breaking ABI values')!
		} else {
			append_change(mut changes, max_changes, .enum_variant_reordered_abi, .behavioral_risk,
				sym_label, 'enum variant discriminant shifted')!
		}
	}
	mut has_added := false
	for nv in new_sym.enum_variants {
		mut found := false
		for ov in old_sym.enum_variants {
			if ov == nv {
				found = true
				break
			}
		}
		if !found {
			has_added = true
			break
		}
	}
	if has_added && !shifted {
		append_change(mut changes, max_changes, .symbol_added, .compatible_addition,
			sym_label, 'enum variant added')!
	}
}

fn compute_overall_compat(changes []ApiChange) CompatLevel {
	if changes.len == 0 {
		return .identical
	}
	mut has_abi := false
	mut has_risk := false
	for c in changes {
		if c.compat == .source_breaking {
			return .source_breaking
		}
		if c.compat == .abi_breaking {
			has_abi = true
		} else if c.compat == .behavioral_risk {
			has_risk = true
		}
	}
	if has_abi {
		return .abi_breaking
	}
	if has_risk {
		return .behavioral_risk
	}
	return .compatible_addition
}

// diff_surfaces computes a deterministic ApiDiff between old_s and new_s.
pub fn diff_surfaces(old_s &ApiSurface, new_s &ApiSurface, policy DiffPolicy) !ApiDiff {
	if !old_s.is_valid() || !new_s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized api surface')
	}
	policy.validate()!

	checked_abi := policy.strictness == .source_and_abi
	mut changes := []ApiChange{cap: 16}
	unsafe { changes.flags.set(.noslices) }
	mut ok := false
	defer {
		if !ok {
			free_changes(mut changes)
		}
	}

	mut i := 0
	mut j := 0
	for i < old_s.symbols.len && j < new_s.symbols.len {
		cmp := compare_sym_key(old_s.symbols[i], new_s.symbols[j])
		if cmp < 0 {
			sym_label := format_sym_name(&old_s.symbols[i])
			append_change(mut changes, policy.max_changes, .symbol_removed, .source_breaking,
				sym_label, 'public symbol removed') or {
				unsafe { sym_label.free() }
				return err
			}
			unsafe { sym_label.free() }
			i++
		} else if cmp > 0 {
			sym_label := format_sym_name(&new_s.symbols[j])
			append_change(mut changes, policy.max_changes, .symbol_added, .compatible_addition,
				sym_label, 'public symbol added') or {
				unsafe { sym_label.free() }
				return err
			}
			unsafe { sym_label.free() }
			j++
		} else {
			old_sym := &old_s.symbols[i]
			new_sym := &new_s.symbols[j]
			sym_label := format_sym_name(old_sym)
			match old_sym.kind {
				.fn_decl, .method_decl, .c_fn_decl {
					compare_matched_fn(mut changes, policy.max_changes, sym_label, old_sym,
						new_sym) or {
						unsafe { sym_label.free() }
						return err
					}
				}
				.struct_decl {
					compare_matched_struct(mut changes, policy.max_changes, sym_label,
						old_sym, new_sym, checked_abi) or {
						unsafe { sym_label.free() }
						return err
					}
				}
				.enum_decl {
					compare_matched_enum(mut changes, policy.max_changes, sym_label, old_sym,
						new_sym, checked_abi) or {
						unsafe { sym_label.free() }
						return err
					}
				}
				else {}
			}
			if is_cost_weakened(old_sym.cost, new_sym.cost) {
				append_change(mut changes, policy.max_changes, .cost_contract_weakened,
					.behavioral_risk, sym_label, 'cost contract weakened') or {
					unsafe { sym_label.free() }
					return err
				}
			}
			unsafe { sym_label.free() }
			i++
			j++
		}
	}
	for i < old_s.symbols.len {
		sym_label := format_sym_name(&old_s.symbols[i])
		append_change(mut changes, policy.max_changes, .symbol_removed, .source_breaking,
			sym_label, 'public symbol removed') or {
			unsafe { sym_label.free() }
			return err
		}
		unsafe { sym_label.free() }
		i++
	}
	for j < new_s.symbols.len {
		sym_label := format_sym_name(&new_s.symbols[j])
		append_change(mut changes, policy.max_changes, .symbol_added, .compatible_addition,
			sym_label, 'public symbol added') or {
			unsafe { sym_label.free() }
			return err
		}
		unsafe { sym_label.free() }
		j++
	}

	if changes.len == 0 && !old_s.surface_digest().equal(new_s.surface_digest()) {
		append_change(mut changes, policy.max_changes, .cost_contract_weakened, .behavioral_risk,
			'', 'canonical public surface digest changed') or {
			return err
		}
	}

	overall := compute_overall_compat(changes)
	mut source_ok := true
	mut abi_ok := checked_abi
	for c in changes {
		if c.compat == .source_breaking {
			source_ok = false
			abi_ok = false
		} else if c.compat == .abi_breaking {
			abi_ok = false
		}
	}
	ok = true
	return ApiDiff{
		overall:     overall
		source_ok:   source_ok
		checked_abi: checked_abi
		abi_ok:      abi_ok
		changes:     changes
		initialized: true
	}
}

// is_valid reports whether d is initialized.
pub fn (d &ApiDiff) is_valid() bool {
	return d.initialized
}

// overall_compat returns the summary compatibility classification.
pub fn (d &ApiDiff) overall_compat() CompatLevel {
	return d.overall
}

// is_source_compatible reports whether no source-breaking change was observed.
pub fn (d &ApiDiff) is_source_compatible() bool {
	return d.initialized && d.source_ok
}

// abi_checked reports whether ABI compatibility was evaluated (false under DiffStrictness.source_only).
pub fn (d &ApiDiff) abi_checked() bool {
	return d.initialized && d.checked_abi
}

// is_abi_compatible returns some(bool) when ABI was checked, or none under source_only / uninitialized.
pub fn (d &ApiDiff) is_abi_compatible() ?bool {
	if !d.initialized || !d.checked_abi {
		return none
	}
	return d.abi_ok
}

// change_count returns the number of recorded API changes.
pub fn (d &ApiDiff) change_count() int {
	return d.changes.len
}

// change_at returns a non-owning borrowed view of change at index.
pub fn (d &ApiDiff) change_at(index int) !ApiChange {
	if !d.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized api diff')
	}
	if index < 0 || index >= d.changes.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'change index out of bounds')
	}
	return d.changes[index]
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut d ApiDiff) destroy() {
	if !d.initialized {
		return
	}
	free_changes(mut d.changes)
	d.overall = .unset
	d.source_ok = false
	d.checked_abi = false
	d.abi_ok = false
	d.initialized = false
}

// ApiCheckReport holds versioned API rule findings.
pub struct ApiCheckReport {
mut:
	findings    []inspect.Finding
	ok_passed   bool
	initialized bool
}

fn free_findings(mut findings []inspect.Finding) {
	for f in findings {
		unsafe {
			f.rule_id.free()
			f.file_path.free()
			f.message.free()
			f.evidence.free()
			f.false_positive_note.free()
		}
	}
	unsafe { findings.free() }
	findings = []inspect.Finding{}
}

fn append_finding(mut findings []inspect.Finding, max_findings int, rule_id string, severity inspect.Severity, confidence inspect.Confidence, span inspect.Span, file_path string, message string, evidence string, fp_note string) ! {
	if findings.len + 1 > max_findings {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'finding count exceeds max_findings')
	}
	findings << inspect.Finding{
		rule_id:             clone_str(rule_id)
		severity:            severity
		confidence:          confidence
		span:                span
		file_path:           clone_str(file_path)
		message:             clone_str(message)
		evidence:            clone_str(evidence)
		false_positive_note: clone_str(fp_note)
	}
}

fn is_vlib_shadow_name(name string) bool {
	return name in ['build', 'log', 'io', 'os', 'math', 'time', 'sync', 'json2', 'crypto', 'hash',
		'net', 'strings', 'strconv', 'arrays', 'maps', 'bits', 'compress', 'encoding', 'flag',
		'cli', 'config', 'context', 'cache', 'pool', 'arena', 'regex', 'semver', 'toml', 'yaml',
		'uuid', 'term', 'trace', 'metrics']
}

fn is_type_decl_kind(k inspect.DeclKind) bool {
	return k in [.struct_decl, .enum_decl, .interface_decl, .type_alias]
}

fn type_expr_is_owning(type_expr string) bool {
	if type_expr == 'string' {
		return true
	}
	if type_expr.len >= 2 && type_expr[0] == `[` && type_expr[1] == `]` {
		return true
	}
	for i in 0 .. type_expr.len - 1 {
		if type_expr[i] == `[` && type_expr[i + 1] == `]` {
			return true
		}
	}
	return false
}

// check_api evaluates versioned ApiRules over surface.
pub fn check_api(surface &ApiSurface, rules []ApiRule, max_findings int) !ApiCheckReport {
	if !surface.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized api surface')
	}
	if max_findings <= 0 || rules.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid check_api config')
	}
	mut active := 0
	for r in rules {
		if r.id == '' || r.version == '' || r.kind == .unset || r.severity == .unset {
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid api rule')
		}
		if r.enabled {
			active++
		}
	}
	if active == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'check_api requires at least one enabled rule')
	}

	mut findings := []inspect.Finding{cap: 16}
	unsafe { findings.flags.set(.noslices) }
	mut ok := false
	defer {
		if !ok {
			for f in findings {
				unsafe {
					f.rule_id.free()
					f.file_path.free()
					f.message.free()
					f.evidence.free()
					f.false_positive_note.free()
				}
			}
			unsafe { findings.free() }
		}
	}

	for r in rules {
		if !r.enabled {
			continue
		}
		match r.kind {
			.require_unset_enum_variant {
				for sym in surface.symbols {
					if sym.kind == .enum_decl {
						if sym.enum_variants.len == 0 || sym.enum_variants[0] != 'unset' {
							append_finding(mut findings, max_findings, r.id, r.severity,
								.exact, sym.span, '', 'public enum must declare unset as first variant',
								sym.name, 'enum may intentionally omit sentinel zero value')!
						}
					}
				}
			}
			.require_pub_docs {
				for sym in surface.symbols {
					if !sym.has_doc {
						append_finding(mut findings, max_findings, r.id, r.severity,
							.exact, sym.span, '', 'public symbol missing doc comment',
							sym.name, 'doc comment may be separated by blank line')!
					}
				}
			}
			.forbid_duplicate_type_name {
				for i in 0 .. surface.symbols.len {
					sym := surface.symbols[i]
					if !is_type_decl_kind(sym.kind) {
						continue
					}
					mut dup := false
					for j in 0 .. surface.symbols.len {
						if i == j {
							continue
						}
						other := surface.symbols[j]
						if is_type_decl_kind(other.kind) && other.name == sym.name {
							dup = true
							break
						}
					}
					if dup {
						append_finding(mut findings, max_findings, r.id, r.severity,
							.exact, sym.span, '', 'duplicate public type name across modules',
							sym.name, 'type names may be intentionally distinct per module')!
					}
				}
			}
			.require_explicit_cost_contract {
				for sym in surface.symbols {
					if sym.kind == .fn_decl || sym.kind == .method_decl {
						if sym.cost.alloc == .undocumented || sym.cost.alloc == .unset
							|| sym.cost.concurrency == .undocumented
							|| sym.cost.concurrency == .unset {
							append_finding(mut findings, max_findings, r.id, r.severity,
								.exact, sym.span, '', 'public function missing explicit cost contract',
								sym.name, 'cost contract may be documented externally')!
						}
					}
				}
			}
			.forbid_vlib_shadow_name {
				for i in 0 .. surface.symbols.len {
					sym := surface.symbols[i]
					if i > 0 && surface.symbols[i - 1].module_name == sym.module_name {
						continue
					}
					if is_vlib_shadow_name(sym.module_name) {
						append_finding(mut findings, max_findings, r.id, r.severity,
							.exact, sym.span, '', 'module name shadows standard vlib module',
							sym.module_name, 'module shadowing may be intentional in isolated builds')!
					}
				}
			}
			.require_destroy_on_owning_struct {
				for sym in surface.symbols {
					if sym.kind == .struct_decl {
						mut has_owning := false
						for fld in sym.fields {
							if type_expr_is_owning(fld.type_expr) {
								has_owning = true
								break
							}
						}
						if has_owning {
							if _ := surface.find_symbol(sym.module_name, sym.name, 'destroy') {
							} else {
								append_finding(mut findings, max_findings, r.id, r.severity,
									.exact, sym.span, '', 'owning public struct missing destroy() method',
									sym.name, 'ownership may be managed by caller or arena')!
							}
						}
					}
				}
			}
			.unset {}
		}
	}

	mut ok_passed := true
	for f in findings {
		if f.severity == .error_sev {
			ok_passed = false
			break
		}
	}
	ok = true
	return ApiCheckReport{
		findings:    findings
		ok_passed:   ok_passed
		initialized: true
	}
}

// is_valid reports whether r is initialized.
pub fn (r &ApiCheckReport) is_valid() bool {
	return r.initialized
}

// passed reports whether zero error-severity API rule violations occurred.
pub fn (r &ApiCheckReport) passed() bool {
	return r.initialized && r.ok_passed
}

// finding_count returns the number of emitted findings.
pub fn (r &ApiCheckReport) finding_count() int {
	return r.findings.len
}

// finding_at returns a borrowed view of finding at index.
pub fn (r &ApiCheckReport) finding_at(index int) !inspect.Finding {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized api check report')
	}
	if index < 0 || index >= r.findings.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'finding index out of bounds')
	}
	return r.findings[index]
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut r ApiCheckReport) destroy() {
	if !r.initialized {
		return
	}
	free_findings(mut r.findings)
	r.ok_passed = false
	r.initialized = false
}
