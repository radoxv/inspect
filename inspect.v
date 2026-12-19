// Module inspect provides the shared V source lexer/structural AST IR,
// source spans, conservative call graph, built-in static scan engine,
// pinned toolchain descriptor, and zero-FFI FIPS 180-4 SHA-256 digests.
module inspect

import base.errors

pub const version = '0.5.0'

// Stable error codes for root module inspect (90000..90099).
pub const err_invalid_config = 90001
pub const err_uninitialized = 90002
pub const err_invalid_source = 90003
pub const err_limit_exceeded = 90004
pub const err_parse_failed = 90005
pub const err_out_of_bounds = 90006
pub const err_invalid_digest = 90007
pub const err_buffer_too_small = 90008

// Digest is a stack-allocated FIPS 180-4 SHA-256 digest value.
// Stored as four big-endian u64 words (zero fixed arrays) to avoid V 0.5.3
// escape-analysis heap promotion of containing structs under -gc none.
pub struct Digest {
	w0          u64
	w1          u64
	w2          u64
	w3          u64
	initialized bool
}

// is_valid reports whether d holds an initialized SHA-256 digest.
pub fn (d Digest) is_valid() bool {
	return d.initialized
}

@[inline]
fn digest_byte(d Digest, idx int) u8 {
	word := match idx >> 3 {
		0 { d.w0 }
		1 { d.w1 }
		2 { d.w2 }
		else { d.w3 }
	}
	shift := u64(56 - (idx & 7) * 8)
	return u8((word >> shift) & u64(0xff))
}

// bytes returns the raw 32-byte digest array.
pub fn (d Digest) bytes() [32]u8 {
	mut out := [32]u8{}
	for i in 0 .. 32 {
		out[i] = digest_byte(d, i)
	}
	return out
}

// equal reports constant-length equality of two initialized digests.
pub fn (d Digest) equal(other Digest) bool {
	if !d.initialized || !other.initialized {
		return false
	}
	return d.w0 == other.w0 && d.w1 == other.w1 && d.w2 == other.w2 && d.w3 == other.w3
}

// is_ascii_hex reports whether s has exact length n and consists solely of ASCII hex digits.
pub fn is_ascii_hex(s string, expected_len int) bool {
	if s.len != expected_len {
		return false
	}
	for i in 0 .. s.len {
		b := s[i]
		is_digit := b >= `0` && b <= `9`
		is_lower := b >= `a` && b <= `f`
		is_upper := b >= `A` && b <= `F`
		if !is_digit && !is_lower && !is_upper {
			return false
		}
	}
	return true
}

// ToolchainPin identifies the pinned V compiler, C backend, and target platform.
// Note: contains strings; owning structs deep-clone it on construction and toolchain() returns a borrowed view.
pub struct ToolchainPin {
pub:
	v_version   string
	v_commit    string
	c_compiler  string
	target_os   string
	target_arch string
}

// validate checks that all toolchain pin fields are non-empty and v_commit is 40 ASCII hex chars.
pub fn (t ToolchainPin) validate() ! {
	if t.v_version == '' || !is_ascii_hex(t.v_commit, 40) || t.c_compiler == ''
		|| t.target_os == '' || t.target_arch == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid toolchain pin')
	}
}

// Span locates a byte slice and 1-based line/column within a parsed SourceFile.
pub struct Span {
pub:
	file_index int
	start_byte int
	end_byte   int
	line       int
	col        int
}

// SourceLimits defines explicit positive bounds for parsing and scanning.
pub struct SourceLimits {
pub:
	max_files      int
	max_file_bytes u64
	max_tokens     int
	max_decls      int
	max_calls      int
	max_imports    int
	max_body_facts int
	max_findings   int
}

// validate rejects any non-positive limit field fail-closed.
pub fn (l SourceLimits) validate() ! {
	if l.max_files <= 0 || l.max_file_bytes == 0 || l.max_tokens <= 0 || l.max_decls <= 0
		|| l.max_calls <= 0 || l.max_imports <= 0 || l.max_body_facts <= 0 || l.max_findings <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'source limits must be > 0')
	}
}

// Visibility distinguishes declaration visibility in V source.
pub enum Visibility {
	unset
	private_vis
	pub_vis
	pub_mut_vis
}

// DeclKind classifies top-level V declarations extracted by the parser.
pub enum DeclKind {
	unset
	fn_decl
	method_decl
	struct_decl
	enum_decl
	interface_decl
	type_alias
	const_decl
	c_fn_decl
}

// CallKind classifies call sites conservatively.
pub enum CallKind {
	unset
	direct
	method_static
	dynamic_dispatch
	indirect_fn_ptr
	c_ffi
}

// UnsafeKind classifies lexical unsafe or FFI operations.
pub enum UnsafeKind {
	unset
	unsafe_block
	c_call
	pointer_cast
	raw_free
	pointer_arith
}

// UnsafeIdiom classifies the lexical shape of an unsafe block, not its safety.
pub enum UnsafeIdiom {
	unset
	teardown_release
	nil_literal
	slice_flag
	pointer_cast
	c_call
	other
}

// Severity classifies diagnostic severity.
pub enum Severity {
	unset
	info
	warning
	error_sev
}

// Confidence classifies finding certainty explicitly.
pub enum Confidence {
	unset
	exact
	heuristic
	conservative_unknown
}

// BuiltinRuleKind identifies built-in static scan rules.
pub enum BuiltinRuleKind {
	unset
	unsafe_audit
	missing_pub_doc
	bare_c_ffi
	dynamic_dispatch_call
	empty_error_handler
}

// SourceInput supplies one in-memory V source file to parse_project.
pub struct SourceInput {
pub:
	path    string
	content string
}

// ImportDecl records one import statement within a SourceFile.
pub struct ImportDecl {
pub:
	module_path string
	alias       string
	span        Span
}

// ParamSpec records one function or method parameter.
pub struct ParamSpec {
pub:
	name      string
	type_expr string
	is_mut    bool
	is_ref    bool
}

// FieldDecl records one struct field declaration.
pub struct FieldDecl {
pub:
	name      string
	type_expr string
	is_pub    bool
	is_mut    bool
	span      Span
}

// BodyFactKind classifies located body-level IR facts extracted once by the shared parser.
pub enum BodyFactKind {
	unset
	local_alloc
	defer_release
	direct_release
	error_return
	var_copy
	return_expr
	spawn_or_lock
	io_or_os_call
	callback_or_fn_ref
}

// BodyFact records one located body-level event within a declaration.
pub struct BodyFact {
pub:
	decl_id         int
	file_index      int
	kind            BodyFactKind
	symbol          string
	target_type     string
	in_loop         bool
	in_error_branch bool
	span            Span
}

// DeclAttributes records the presence of recognized declaration attributes.
pub struct DeclAttributes {
pub:
	is_unsafe           bool
	direct_array_access bool
	is_manualfree       bool
	is_packed           bool
	is_typedef          bool
}

// Decl records a parsed top-level declaration (non-owning view when returned from Project).
pub struct Decl {
pub:
	id                 int
	file_index         int
	module_name        string
	kind               DeclKind
	visibility         Visibility
	name               string
	receiver_type      string
	receiver_mut       bool
	return_type        string
	returns_result     bool
	returns_option     bool
	is_generic         bool
	is_c_extern        bool
	is_union           bool
	attributes         DeclAttributes
	params             []ParamSpec
	fields             []FieldDecl
	enum_variants      []string
	has_doc            bool
	doc_text           string
	has_unsafe_body    bool
	has_empty_or_block bool
	span               Span
}

// UnsafeSite records one lexical unsafe/FFI site. enclosing_decl_id is -1 when
// the parser cannot attribute the site to an extracted declaration.
pub struct UnsafeSite {
pub:
	id                int
	file_index        int
	enclosing_decl_id int
	kind              UnsafeKind
	idiom             UnsafeIdiom
	is_benign         bool
	symbol            string
	span              Span
}

// CallEdge records one observed call site (callee_decl_id == -1 when unresolved/dynamic).
pub struct CallEdge {
pub:
	caller_decl_id int
	callee_name    string
	callee_decl_id int
	kind           CallKind
	span           Span
}

// SourceFile summarizes one parsed V source file.
pub struct SourceFile {
pub:
	path           string
	module_name    string
	content_digest Digest
	byte_len       int
	line_count     int
	imports        []ImportDecl
	decl_start     int
	decl_count     int
}

// Project is the single-owner parsed IR container shared across inspect submodules.
pub struct Project {
mut:
	pin               ToolchainPin
	digest            Digest
	files             []SourceFile
	decls             []Decl
	unsafe_sites      []UnsafeSite
	call_edges        []CallEdge
	body_facts        []BodyFact
	file_modules      []string
	ambiguous_modules bool
	fact_gaps         int
	initialized       bool
}

// parse_project lexes and parses borrowed in-memory V source files under explicit ToolchainPin and SourceLimits.
// All retained strings and slices are deep-cloned; callers may immediately free inputs.
pub fn parse_project(pin ToolchainPin, files []SourceInput, limits SourceLimits) !Project {
	pin.validate()!
	limits.validate()!
	if files.len == 0 {
		return errors.new_literal(err_invalid_source, .invalid_input, 'files cannot be empty')
	}
	if files.len > limits.max_files {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'file count exceeds max_files')
	}
	return parse_project_impl(pin, files, limits)
}

// is_valid reports whether p is initialized.
pub fn (p &Project) is_valid() bool {
	return p.initialized
}

// fact_gaps_count counts located unsafe blocks with no extracted declaration.
// A zero count is not a guarantee that every V construct was understood.
pub fn (p &Project) fact_gaps_count() int {
	return p.fact_gaps
}

// claims_complete_safety always returns false; this project is structural IR.
pub fn (p &Project) claims_complete_safety() bool {
	return false
}

// project_digest returns the canonical SHA-256 digest of p's files and toolchain pin.
pub fn (p &Project) project_digest() Digest {
	return p.digest
}

// toolchain returns a borrowed view of the pinned toolchain metadata recorded on p.
pub fn (p &Project) toolchain() ToolchainPin {
	return p.pin
}

// file_count returns the number of parsed source files.
pub fn (p &Project) file_count() int {
	return p.files.len
}

// file_at returns a non-owning borrowed view of file at index (invalid after p.destroy()).
pub fn (p &Project) file_at(index int) !SourceFile {
	if !p.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized project')
	}
	if index < 0 || index >= p.files.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'file index out of bounds')
	}
	return p.files[index]
}

// canonical_module_at returns the borrowed, import-resolved module name of a file.
pub fn (p &Project) canonical_module_at(index int) !string {
	if !p.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized project')
	}
	if index < 0 || index >= p.file_modules.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'file index out of bounds')
	}
	return p.file_modules[index]
}

// has_ambiguous_modules reports a qualified name shared by distinct source directories.
pub fn (p &Project) has_ambiguous_modules() bool {
	return p.ambiguous_modules
}

// decl_count returns the number of parsed top-level declarations.
pub fn (p &Project) decl_count() int {
	return p.decls.len
}

// decl_at returns a non-owning borrowed view of declaration at index (invalid after p.destroy()).
pub fn (p &Project) decl_at(index int) !Decl {
	if !p.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized project')
	}
	if index < 0 || index >= p.decls.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'decl index out of bounds')
	}
	return p.decls[index]
}

// find_decl searches parsed declarations by module_name, receiver_type ('' for non-methods), and exact name.
pub fn (p &Project) find_decl(module_name string, receiver_type string, name string) ?Decl {
	if !p.initialized {
		return none
	}
	for d in p.decls {
		if d.module_name == module_name && d.receiver_type == receiver_type && d.name == name {
			return d
		}
	}
	return none
}

// unsafe_site_count returns the number of extracted unsafe/FFI sites.
pub fn (p &Project) unsafe_site_count() int {
	return p.unsafe_sites.len
}

// unsafe_site_at returns a non-owning borrowed view of the unsafe site at index.
pub fn (p &Project) unsafe_site_at(index int) !UnsafeSite {
	if !p.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized project')
	}
	if index < 0 || index >= p.unsafe_sites.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'unsafe site index out of bounds')
	}
	return p.unsafe_sites[index]
}

// call_edge_count returns the number of extracted call edges.
pub fn (p &Project) call_edge_count() int {
	return p.call_edges.len
}

// call_edge_at returns a non-owning borrowed view of the call edge at index.
pub fn (p &Project) call_edge_at(index int) !CallEdge {
	if !p.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized project')
	}
	if index < 0 || index >= p.call_edges.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'call edge index out of bounds')
	}
	return p.call_edges[index]
}

// body_fact_count returns the number of extracted located body-level IR facts.
pub fn (p &Project) body_fact_count() int {
	return p.body_facts.len
}

// body_fact_at returns a non-owning borrowed view of the body fact at index.
pub fn (p &Project) body_fact_at(index int) !BodyFact {
	if !p.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized project')
	}
	if index < 0 || index >= p.body_facts.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'body fact index out of bounds')
	}
	return p.body_facts[index]
}

fn destroy_pin(pin ToolchainPin) {
	unsafe {
		pin.v_version.free()
		pin.v_commit.free()
		pin.c_compiler.free()
		pin.target_os.free()
		pin.target_arch.free()
	}
}

fn clone_pin(pin ToolchainPin) ToolchainPin {
	return ToolchainPin{
		v_version:   clone_str(pin.v_version)
		v_commit:    clone_str(pin.v_commit)
		c_compiler:  clone_str(pin.c_compiler)
		target_os:   clone_str(pin.target_os)
		target_arch: clone_str(pin.target_arch)
	}
}

fn clone_call_edge(e CallEdge) CallEdge {
	return CallEdge{
		caller_decl_id: e.caller_decl_id
		callee_name:    clone_str(e.callee_name)
		callee_decl_id: e.callee_decl_id
		kind:           e.kind
		span:           e.span
	}
}

fn free_call_edges(mut edges []CallEdge) {
	for e in edges {
		unsafe { e.callee_name.free() }
	}
	unsafe { edges.free() }
	edges = []CallEdge{}
}

fn free_one_file(f SourceFile) {
	unsafe {
		f.path.free()
		f.module_name.free()
	}
	for imp in f.imports {
		unsafe {
			imp.module_path.free()
			imp.alias.free()
		}
	}
	unsafe { f.imports.free() }
}

fn free_one_decl(d Decl) {
	unsafe {
		d.module_name.free()
		d.name.free()
		d.receiver_type.free()
		d.return_type.free()
		d.doc_text.free()
	}
	for param in d.params {
		unsafe {
			param.name.free()
			param.type_expr.free()
		}
	}
	unsafe { d.params.free() }
	for fld in d.fields {
		unsafe {
			fld.name.free()
			fld.type_expr.free()
		}
	}
	unsafe { d.fields.free() }
	unsafe { d.enum_variants.free() }
}

fn free_project_slices(mut files []SourceFile, mut decls []Decl, mut unsafe_sites []UnsafeSite, mut call_edges []CallEdge, mut body_facts []BodyFact) {
	for f in files {
		free_one_file(f)
	}
	unsafe { files.free() }
	files = []SourceFile{}

	for d in decls {
		free_one_decl(d)
	}
	unsafe { decls.free() }
	decls = []Decl{}

	for s in unsafe_sites {
		unsafe { s.symbol.free() }
	}
	unsafe { unsafe_sites.free() }
	unsafe_sites = []UnsafeSite{}

	free_call_edges(mut call_edges)

	for bf in body_facts {
		unsafe {
			bf.symbol.free()
			bf.target_type.free()
		}
	}
	unsafe { body_facts.free() }
	body_facts = []BodyFact{}
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut p Project) destroy() {
	if !p.initialized {
		return
	}
	destroy_pin(p.pin)
	p.pin = ToolchainPin{}
	p.digest = Digest{}
	unsafe { p.file_modules.free() }
	p.file_modules = []string{}
	p.ambiguous_modules = false
	p.fact_gaps = 0
	free_project_slices(mut p.files, mut p.decls, mut p.unsafe_sites, mut p.call_edges, mut
		p.body_facts)
	p.initialized = false
}

// EdgeList is a single-owner collection of cloned CallEdges returned by CallGraph queries.
pub struct EdgeList {
mut:
	edges       []CallEdge
	initialized bool
}

// is_valid reports whether l is initialized.
pub fn (l &EdgeList) is_valid() bool {
	return l.initialized
}

// len returns the number of edges in l.
pub fn (l &EdgeList) len() int {
	return l.edges.len
}

// at returns a non-owning borrowed view of edge at index.
pub fn (l &EdgeList) at(index int) !CallEdge {
	if !l.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized edge list')
	}
	if index < 0 || index >= l.edges.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'edge list index out of bounds')
	}
	return l.edges[index]
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut l EdgeList) destroy() {
	if !l.initialized {
		return
	}
	free_call_edges(mut l.edges)
	l.initialized = false
}

// CallGraph is a conservative call graph bound to the originating Project's project_digest.
pub struct CallGraph {
mut:
	proj_digest   Digest
	edges         []CallEdge
	unknown_edges int
	initialized   bool
}

// build_call_graph constructs a conservative CallGraph bound to proj.
pub fn build_call_graph(proj &Project) !CallGraph {
	if !proj.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized project')
	}
	mut edges := []CallEdge{cap: proj.call_edges.len}
	unsafe { edges.flags.set(.noslices) }
	mut unknown := 0
	for e in proj.call_edges {
		if e.callee_decl_id == -1 || e.kind == .dynamic_dispatch || e.kind == .indirect_fn_ptr
			|| e.kind == .c_ffi {
			unknown++
		}
		edges << clone_call_edge(e)
	}
	return CallGraph{
		proj_digest:   proj.project_digest()
		edges:         edges
		unknown_edges: unknown
		initialized:   true
	}
}

// is_valid reports whether g is initialized.
pub fn (g &CallGraph) is_valid() bool {
	return g.initialized
}

// project_digest returns the originating Project's canonical digest.
pub fn (g &CallGraph) project_digest() Digest {
	return g.proj_digest
}

// edge_count returns the total number of edges in g.
pub fn (g &CallGraph) edge_count() int {
	return g.edges.len
}

// edge_at returns a non-owning borrowed view of edge at index.
pub fn (g &CallGraph) edge_at(index int) !CallEdge {
	if !g.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized call graph')
	}
	if index < 0 || index >= g.edges.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'edge index out of bounds')
	}
	return g.edges[index]
}

// unknown_edge_count returns the count of dynamic, indirect, or unresolved edges.
pub fn (g &CallGraph) unknown_edge_count() int {
	return g.unknown_edges
}

// is_conservative_for_dynamic_dispatch returns true when initialized (false on zero value).
pub fn (g &CallGraph) is_conservative_for_dynamic_dispatch() bool {
	return g.initialized
}

// callees_of returns a single-owner EdgeList of outgoing edges from caller decl_id.
pub fn (g &CallGraph) callees_of(decl_id int) !EdgeList {
	if !g.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized call graph')
	}
	mut out := []CallEdge{cap: 4}
	unsafe { out.flags.set(.noslices) }
	for e in g.edges {
		if e.caller_decl_id == decl_id {
			out << clone_call_edge(e)
		}
	}
	return EdgeList{
		edges:       out
		initialized: true
	}
}

// callers_of returns a single-owner EdgeList of incoming edges targeting callee decl_id.
pub fn (g &CallGraph) callers_of(decl_id int) !EdgeList {
	if !g.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized call graph')
	}
	mut out := []CallEdge{cap: 4}
	unsafe { out.flags.set(.noslices) }
	for e in g.edges {
		if e.callee_decl_id == decl_id && decl_id >= 0 {
			out << clone_call_edge(e)
		}
	}
	return EdgeList{
		edges:       out
		initialized: true
	}
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut g CallGraph) destroy() {
	if !g.initialized {
		return
	}
	g.proj_digest = Digest{}
	free_call_edges(mut g.edges)
	g.unknown_edges = 0
	g.initialized = false
}

// RuleSpec configures one built-in static scan rule.
pub struct RuleSpec {
pub:
	id       string
	kind     BuiltinRuleKind
	severity Severity
	enabled  bool
}

// ScanConfig configures policy-driven static scanning.
pub struct ScanConfig {
pub:
	rules            []RuleSpec
	max_findings     int
	fail_on_severity Severity
}

// validate rejects empty/malformed rule sets, non-positive max_findings, or unset fail_on_severity.
pub fn (c ScanConfig) validate() ! {
	if c.rules.len == 0 || c.max_findings <= 0 || c.fail_on_severity == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid scan config')
	}
	mut active := 0
	for r in c.rules {
		if r.id == '' || r.kind == .unset || r.severity == .unset {
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid rule spec in scan config')
		}
		if r.enabled {
			active++
		}
	}
	if active == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'scan config requires at least one enabled rule')
	}
}

// Finding records one located diagnostic with explicit evidence and false-positive notes.
pub struct Finding {
pub:
	rule_id             string
	severity            Severity
	confidence          Confidence
	span                Span
	file_path           string
	message             string
	evidence            string
	false_positive_note string
}

// ScanReport holds findings produced by inspect.scan.
pub struct ScanReport {
mut:
	pin         ToolchainPin
	findings    []Finding
	ok_passed   bool
	initialized bool
}

fn free_findings(mut findings []Finding) {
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
	findings = []Finding{}
}

fn append_finding(mut findings []Finding, max_findings int, rule_id string, severity Severity, confidence Confidence, span Span, file_path string, message string, evidence string, fp_note string) ! {
	if findings.len + 1 > max_findings {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'finding count exceeds max_findings')
	}
	findings << Finding{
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

// scan evaluates configured rules over proj fail-closed.
pub fn scan(proj &Project, cfg ScanConfig) !ScanReport {
	if !proj.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized project')
	}
	cfg.validate()!

	mut findings := []Finding{cap: 16}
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

	for r in cfg.rules {
		if !r.enabled {
			continue
		}
		match r.kind {
			.unsafe_audit {
				for site in proj.unsafe_sites {
					fp := if site.file_index >= 0 && site.file_index < proj.files.len {
						proj.files[site.file_index].path
					} else {
						''
					}
					append_finding(mut findings, cfg.max_findings, r.id, r.severity, .exact,
						site.span, fp, 'unsafe or raw memory operation detected', site.symbol,
						'manual review required to verify memory/ABI safety')!
				}
			}
			.missing_pub_doc {
				for d in proj.decls {
					if (d.visibility == .pub_vis || d.visibility == .pub_mut_vis) && !d.has_doc {
						fp := if d.span.file_index >= 0 && d.span.file_index < proj.files.len {
							proj.files[d.span.file_index].path
						} else {
							''
						}
						append_finding(mut findings, cfg.max_findings, r.id, r.severity,
							.exact, d.span, fp, 'public declaration missing doc comment',
							d.name, 'doc comment may exist in non-adjacent block')!
					}
				}
			}
			.bare_c_ffi {
				for d in proj.decls {
					if d.kind == .c_fn_decl {
						fp := if d.span.file_index >= 0 && d.span.file_index < proj.files.len {
							proj.files[d.span.file_index].path
						} else {
							''
						}
						append_finding(mut findings, cfg.max_findings, r.id, r.severity,
							.exact, d.span, fp, 'bare C FFI declaration detected', d.name,
							'C FFI may be wrapped by safe internal invariants')!
					}
				}
				for site in proj.unsafe_sites {
					if site.kind == .c_call {
						fp := if site.file_index >= 0 && site.file_index < proj.files.len {
							proj.files[site.file_index].path
						} else {
							''
						}
						append_finding(mut findings, cfg.max_findings, r.id, r.severity,
							.exact, site.span, fp, 'bare C FFI call detected', site.symbol,
							'C call may uphold ABI and lifetime invariants')!
					}
				}
			}
			.dynamic_dispatch_call {
				for e in proj.call_edges {
					if e.kind == .dynamic_dispatch || e.kind == .indirect_fn_ptr {
						fp := if e.span.file_index >= 0 && e.span.file_index < proj.files.len {
							proj.files[e.span.file_index].path
						} else {
							''
						}
						append_finding(mut findings, cfg.max_findings, r.id, r.severity,
							.conservative_unknown, e.span, fp, 'dynamic or indirect call target is statically unknown',
							e.callee_name, 'concrete callee may be safe and side-effect free')!
					}
				}
			}
			.empty_error_handler {
				for d in proj.decls {
					if d.has_empty_or_block {
						fp := if d.span.file_index >= 0 && d.span.file_index < proj.files.len {
							proj.files[d.span.file_index].path
						} else {
							''
						}
						append_finding(mut findings, cfg.max_findings, r.id, r.severity,
							.heuristic, d.span, fp, 'empty or {} error handler suppresses failure',
							d.name, 'empty fallback may be intentional for optional lookup')!
					}
				}
			}
			.unset {}
		}
	}

	mut ok_passed := true
	for f in findings {
		if int(f.severity) >= int(cfg.fail_on_severity) {
			ok_passed = false
			break
		}
	}

	ok = true
	return ScanReport{
		pin:         clone_pin(proj.pin)
		findings:    findings
		ok_passed:   ok_passed
		initialized: true
	}
}

// is_valid reports whether r is initialized.
pub fn (r &ScanReport) is_valid() bool {
	return r.initialized
}

// toolchain returns the pinned toolchain used for the scan.
pub fn (r &ScanReport) toolchain() ToolchainPin {
	return r.pin
}

// finding_count returns the number of emitted findings.
pub fn (r &ScanReport) finding_count() int {
	return r.findings.len
}

// finding_at returns a borrowed view of the finding at index.
pub fn (r &ScanReport) finding_at(index int) !Finding {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized scan report')
	}
	if index < 0 || index >= r.findings.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'finding index out of bounds')
	}
	return r.findings[index]
}

// passed reports whether no finding reached fail_on_severity.
pub fn (r &ScanReport) passed() bool {
	return r.initialized && r.ok_passed
}

// is_complete_safety_proof always returns false.
pub fn (r &ScanReport) is_complete_safety_proof() bool {
	return false
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut r ScanReport) destroy() {
	if !r.initialized {
		return
	}
	destroy_pin(r.pin)
	r.pin = ToolchainPin{}
	free_findings(mut r.findings)
	r.ok_passed = false
	r.initialized = false
}
