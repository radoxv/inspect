// Module bom implements strict fail-closed Bill-of-Materials (BOM) dependency
// graph validation, transitive attestation chain auditing, clean-room smoke
// coverage analysis, and deterministic RFC 8259 JSON reporting with strict
// mechanism/policy separation and zero hardcoded organization or release values.
module bom

import base.errors
import inspect
import kernels.bytes

// Stable error codes for module inspect.bom (91100..91199).
pub const err_invalid_config = 91101
pub const err_uninitialized = 91102
pub const err_limit_exceeded = 91103
pub const err_out_of_bounds = 91104
pub const err_json_invalid = 91105
pub const err_buffer_too_small = 91106
pub const err_duplicate_entry = 91107
pub const err_invalid_schema = 91108
pub const err_missing_dependency = 91109
pub const err_cycle_detected = 91110
pub const err_gate_failed = 91111

// Supported schema versions for BOM, policy, smoke matrix, and emitted reports.
pub const bom_schema_version = 1
pub const policy_schema_version = 1
pub const smoke_schema_version = 1
pub const report_schema_version = 1

// AttestationMode selects informative vs fail-closed strict attestation enforcement.
pub enum AttestationMode {
	unset
	informative
	strict
}

// CoverageGateMode selects whether a coverage requirement is inherited from policy or forced on.
pub enum CoverageGateMode {
	unset
	from_policy
	enforce_required
}

// SignatureCheckStatus makes explicit that declarative BOM flags are never cryptographic verification.
pub enum SignatureCheckStatus {
	unset
	not_run
}

// StaleExceptionStatus classifies stale entries in historical_attestation_exceptions.
pub enum StaleExceptionStatus {
	unset
	removed_from_bom
	now_attested
}

// DiagnosticKind classifies fail-closed gate diagnostics produced during BOM analysis.
pub enum DiagnosticKind {
	unset
	missing_dependency
	dependency_cycle
	unexpected_unattested
	stale_policy_exception
	strict_attestation_failed
	unknown_smoke_root
	unknown_smoke_exercised
	exercised_outside_installed
	incomplete_installed_coverage
	incomplete_exercised_coverage
}

// BomLimits defines explicit positive bounds for BOM parsing, graph analysis, and serialization.
pub struct BomLimits {
pub:
	max_nodes       int
	max_edges       int
	max_scenarios   int
	max_exceptions  int
	max_json_bytes  u64
	max_diagnostics int
}

// validate rejects any non-positive limit field fail-closed.
pub fn (l BomLimits) validate() ! {
	if l.max_nodes <= 0 || l.max_edges <= 0 || l.max_scenarios <= 0 || l.max_exceptions <= 0
		|| l.max_json_bytes == 0 || l.max_diagnostics <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'bom limits must be > 0')
	}
}

// ReportInputs supplies optional caller-provided input source labels emitted under
// the JSON report's `inputs` object (zero hardcoded paths or defaults).
pub struct ReportInputs {
pub:
	bom_source      string
	workflow_source string
	policy_source   string
}

// AnalysisOptions configures fail-closed attestation and smoke coverage gate modes.
pub struct AnalysisOptions {
pub:
	attestation_mode        AttestationMode
	installed_coverage_gate CoverageGateMode
	exercised_coverage_gate CoverageGateMode
	inputs                  ReportInputs
}

// validate rejects any .unset option field fail-closed.
pub fn (o AnalysisOptions) validate() ! {
	if o.attestation_mode == .unset || o.installed_coverage_gate == .unset
		|| o.exercised_coverage_gate == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'analysis options cannot contain .unset values')
	}
	validate_utf8_str(o.inputs.bom_source)!
	validate_utf8_str(o.inputs.workflow_source)!
	validate_utf8_str(o.inputs.policy_source)!
}

// ProvenanceCategory describes one allowed declarative provenance category in a BOM.
pub struct ProvenanceCategory {
pub:
	name        string
	description string
}

// LibrarySpec supplies one module entry to new_manifest (borrowed during construction).
pub struct LibrarySpec {
pub:
	module_name   string
	repo          string
	tag           string
	dependencies  []string
	slsa_attested bool
	provenance    string
}

// ManifestSpec supplies a structured BOM to new_manifest (borrowed during construction).
pub struct ManifestSpec {
pub:
	schema_version        int
	organization          string
	has_provenance_notes  bool
	attested_category     string
	provenance_categories []ProvenanceCategory
	libraries             []LibrarySpec
}

// LibraryView is a non-owning borrowed view of one normalized library entry in BomManifest.
pub struct LibraryView {
pub:
	module_name   string
	repo          string
	tag           string
	dependencies  []string
	slsa_attested bool
	provenance    string
}

// HistoricalExceptionSpec supplies one pinned historical attestation exception to new_policy.
pub struct HistoricalExceptionSpec {
pub:
	module_name string
	tag         string
	provenance  string
	reason      string
}

// PolicySpec supplies a structured coverage policy to new_policy.
pub struct PolicySpec {
pub:
	schema_version                    int
	require_full_installed_coverage   bool
	require_full_exercised_coverage   bool
	historical_attestation_exceptions []HistoricalExceptionSpec
}

// HistoricalExceptionView is a non-owning borrowed view of one exception in CoveragePolicy.
pub struct HistoricalExceptionView {
pub:
	module_name string
	tag         string
	provenance  string
	reason      string
}

// SmokeScenarioSpec supplies one clean-room smoke scenario to new_smoke_matrix.
pub struct SmokeScenarioSpec {
pub:
	name              string
	root_modules      []string
	exercised_modules []string
}

// SmokeMatrixSpec supplies a structured clean-room smoke matrix to new_smoke_matrix.
pub struct SmokeMatrixSpec {
pub:
	schema_version int
	job_name       string
	scenarios      []SmokeScenarioSpec
}

// SmokeScenarioView is a non-owning borrowed view of one scenario in SmokeMatrix.
pub struct SmokeScenarioView {
pub:
	name              string
	root_modules      []string
	exercised_modules []string
}

struct LibraryEntry {
mut:
	module_name   string
	repo          string
	tag           string
	dependencies  []string
	slsa_attested bool
	provenance    string
}

struct ProvenanceCategoryOwned {
mut:
	name        string
	description string
}

// BomManifest is a single-owner, canonically sorted ecosystem BOM catalog.
// Call destroy() idempotently under -gc none.
pub struct BomManifest {
mut:
	organization      string
	attested_category string
	categories        []ProvenanceCategoryOwned
	libraries         []LibraryEntry
	direct_edges      int
	digest            inspect.Digest
	initialized       bool
}

struct HistoricalExceptionOwned {
mut:
	module_name string
	tag         string
	provenance  string
	reason      string
}

// CoveragePolicy is a single-owner coverage and historical attestation exception policy.
// Zero values fail closed; use no_policy() for explicit absent-policy runs and destroy() under -gc none.
pub struct CoveragePolicy {
mut:
	policy_loaded          bool
	require_full_installed bool
	require_full_exercised bool
	exceptions             []HistoricalExceptionOwned
	initialized            bool
}

struct SmokeScenarioOwned {
mut:
	name              string
	root_modules      []string
	exercised_modules []string
}

// SmokeMatrix is a single-owner collection of clean-room smoke scenarios.
// Zero values fail closed; use empty_smoke_matrix() for explicit empty matrices and destroy() under -gc none.
pub struct SmokeMatrix {
mut:
	job_name    string
	scenarios   []SmokeScenarioOwned
	initialized bool
}

// is_valid_module_name checks strict ASCII identifier syntax ^[a-z][a-z0-9_]*$.
pub fn is_valid_module_name(s string) bool {
	if s == '' {
		return false
	}
	b0 := s[0]
	if b0 < `a` || b0 > `z` {
		return false
	}
	for i := 1; i < s.len; i++ {
		b := s[i]
		is_lower := b >= `a` && b <= `z`
		is_digit := b >= `0` && b <= `9`
		if !is_lower && !is_digit && b != `_` {
			return false
		}
	}
	return true
}

// is_valid_semver_tag checks strict ASCII release tag syntax ^v([0-9]+)\.([0-9]+)\.([0-9]+)$.
pub fn is_valid_semver_tag(s string) bool {
	if s.len < 6 || s[0] != `v` {
		return false
	}
	mut i := 1
	mut parts := 0
	for parts < 3 {
		start := i
		for i < s.len && s[i] >= `0` && s[i] <= `9` {
			i++
		}
		if i == start {
			return false
		}
		parts++
		if parts < 3 {
			if i >= s.len || s[i] != `.` {
				return false
			}
			i++
		}
	}
	return i == s.len
}

@[inline]
fn is_unicode_space(cp u32) bool {
	if cp <= 0x20 {
		return (cp >= 0x09 && cp <= 0x0d) || (cp >= 0x1c && cp <= 0x20)
	}
	return cp == 0x85 || cp == 0xa0 || cp == 0x1680 || (cp >= 0x2000 && cp <= 0x200a)
		|| cp == 0x2028 || cp == 0x2029 || cp == 0x202f || cp == 0x205f || cp == 0x3000
}

// is_non_blank checks whether s contains at least one non-whitespace Unicode scalar
// matching the full Python 3 str.strip() whitespace table without allocating.
fn is_non_blank(s string) bool {
	mut i := 0
	for i < s.len {
		b0 := s[i]
		if b0 < 0x80 {
			if !is_unicode_space(u32(b0)) {
				return true
			}
			i++
		} else if (b0 & 0xe0) == 0xc0 && s.len - i >= 2 {
			cp := (u32(b0 & 0x1f) << 6) | u32(s[i + 1] & 0x3f)
			if !is_unicode_space(cp) {
				return true
			}
			i += 2
		} else if (b0 & 0xf0) == 0xe0 && s.len - i >= 3 {
			cp := (u32(b0 & 0x0f) << 12) | (u32(s[i + 1] & 0x3f) << 6) | u32(s[i + 2] & 0x3f)
			if !is_unicode_space(cp) {
				return true
			}
			i += 3
		} else if (b0 & 0xf8) == 0xf0 && s.len - i >= 4 {
			// No supplementary-plane Unicode code point is whitespace.
			return true
		} else {
			return true
		}
	}
	return false
}

fn validate_utf8_str(s string) ! {
	if s == '' {
		return
	}
	raw := unsafe { s.str.vbytes(s.len) }
	bytes.validate_utf8(raw) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_schema, .invalid_input, 'invalid utf-8 in string input')
	}
}

fn clone_str(s string) string {
	if s == '' {
		return ''
	}
	return s.clone()
}

fn free_str(s string) {
	if s != '' {
		unsafe { s.free() }
	}
}

fn free_string_slice(mut ss []string) {
	for s in ss {
		free_str(s)
	}
	unsafe { (&array(&ss)).free() }
	ss = []string{}
}

fn clone_string_slice(src []string) []string {
	if src.len == 0 {
		return []string{}
	}
	mut out := []string{cap: src.len}
	for s in src {
		out << clone_str(s)
	}
	return out
}

fn checked_add_len(acc int, extra int) !int {
	// Reserve 32 bytes below max_int for bytestr() NUL terminator + V array allocation header overhead.
	if extra < 0 || extra > (max_int - 32) - acc {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'string length exceeds addressable limit')
	}
	return acc + extra
}

fn int_dec_len(v int) int {
	if v == 0 {
		return 1
	}
	mut cur := if v < 0 { u64(-(i64(v))) } else { u64(v) }
	mut n := if v < 0 { 1 } else { 0 }
	for cur > 0 {
		cur /= 10
		n++
	}
	return n
}

fn joined_str_len(parts []string, sep_len int) !int {
	if parts.len == 0 {
		return 0
	}
	mut total := 0
	for i, p in parts {
		if i > 0 {
			total = checked_add_len(total, sep_len)!
		}
		total = checked_add_len(total, p.len)!
	}
	return total
}

fn py_repr_len(s string) !int {
	mut has_sq := false
	mut has_dq := false
	for i in 0 .. s.len {
		if s[i] == `'` {
			has_sq = true
		} else if s[i] == `"` {
			has_dq = true
		}
	}
	quote := if has_sq && !has_dq { u8(`"`) } else { u8(`'`) }
	mut total := 2
	for i in 0 .. s.len {
		b := s[i]
		if b == `\\` || b == quote || b == `\n` || b == `\r` || b == `\t` {
			total = checked_add_len(total, 2)!
		} else if b < 0x20 || b == 0x7f {
			total = checked_add_len(total, 4)!
		} else {
			total = checked_add_len(total, 1)!
		}
	}
	return total
}

fn py_str_list_len(items []string) !int {
	mut total := 2
	for i, item in items {
		if i > 0 {
			total = checked_add_len(total, 2)!
		}
		total = checked_add_len(total, 2)!
		total = checked_add_len(total, item.len)!
	}
	return total
}

fn join_strings_with_sep(parts []string, sep string) !string {
	if parts.len == 0 {
		return ''
	}
	if parts.len == 1 {
		return clone_str(parts[0])
	}
	mut total := 0
	for i, p in parts {
		if i > 0 {
			total = checked_add_len(total, sep.len)!
		}
		total = checked_add_len(total, p.len)!
	}
	mut buf := []u8{len: total}
	defer {
		unsafe { buf.free() }
	}
	mut pos := 0
	for i, p in parts {
		if i > 0 {
			for j in 0 .. sep.len {
				buf[pos] = sep[j]
				pos++
			}
		}
		for j in 0 .. p.len {
			buf[pos] = p[j]
			pos++
		}
	}
	return buf.bytestr()
}

fn join_pair_arrow(a string, b string) !string {
	mut total := checked_add_len(0, a.len)!
	total = checked_add_len(total, 4)!
	total = checked_add_len(total, b.len)!
	mut buf := []u8{len: total}
	defer {
		unsafe { buf.free() }
	}
	mut pos := 0
	for i in 0 .. a.len {
		buf[pos] = a[i]
		pos++
	}
	buf[pos] = ` `
	buf[pos + 1] = `-`
	buf[pos + 2] = `>`
	buf[pos + 3] = ` `
	pos += 4
	for i in 0 .. b.len {
		buf[pos] = b[i]
		pos++
	}
	return buf.bytestr()
}

fn concat_str_parts(parts []string) !string {
	mut total := 0
	for p in parts {
		total = checked_add_len(total, p.len)!
	}
	if total == 0 {
		return ''
	}
	mut buf := []u8{len: total}
	defer {
		unsafe { buf.free() }
	}
	mut pos := 0
	for p in parts {
		for i in 0 .. p.len {
			buf[pos] = p[i]
			pos++
		}
	}
	return buf.bytestr()
}

// format_py_repr formats s matching Python's repr(str) quoting for printable
// ASCII/UTF-8 strings and ASCII control bytes (0x00..0x1f, 0x7f).
fn format_py_repr(s string) !string {
	mut has_sq := false
	mut has_dq := false
	for i in 0 .. s.len {
		if s[i] == `'` {
			has_sq = true
		} else if s[i] == `"` {
			has_dq = true
		}
	}
	quote := if has_sq && !has_dq { u8(`"`) } else { u8(`'`) }
	mut total := 2
	for i in 0 .. s.len {
		b := s[i]
		if b == `\\` || b == quote || b == `\n` || b == `\r` || b == `\t` {
			total = checked_add_len(total, 2)!
		} else if b < 0x20 || b == 0x7f {
			total = checked_add_len(total, 4)!
		} else {
			total = checked_add_len(total, 1)!
		}
	}
	mut buf := []u8{len: total}
	defer {
		unsafe { buf.free() }
	}
	buf[0] = quote
	mut pos := 1
	for i in 0 .. s.len {
		b := s[i]
		if b == `\\` || b == quote {
			buf[pos] = `\\`
			buf[pos + 1] = b
			pos += 2
		} else if b == `\n` {
			buf[pos] = `\\`
			buf[pos + 1] = `n`
			pos += 2
		} else if b == `\r` {
			buf[pos] = `\\`
			buf[pos + 1] = `r`
			pos += 2
		} else if b == `\t` {
			buf[pos] = `\\`
			buf[pos + 1] = `t`
			pos += 2
		} else if b < 0x20 || b == 0x7f {
			buf[pos] = `\\`
			buf[pos + 1] = `x`
			buf[pos + 2] = bom_hex_lower[b >> 4]
			buf[pos + 3] = bom_hex_lower[b & 0x0f]
			pos += 4
		} else {
			buf[pos] = b
			pos++
		}
	}
	buf[pos] = quote
	return buf.bytestr()
}

fn format_py_str_list(items []string) !string {
	mut total := 2
	for i, item in items {
		if i > 0 {
			total = checked_add_len(total, 2)!
		}
		total = checked_add_len(total, 2)!
		total = checked_add_len(total, item.len)!
	}
	mut buf := []u8{len: total}
	defer {
		unsafe { buf.free() }
	}
	buf[0] = `[`
	mut pos := 1
	for i, item in items {
		if i > 0 {
			buf[pos] = `,`
			buf[pos + 1] = ` `
			pos += 2
		}
		buf[pos] = `'`
		pos++
		for j in 0 .. item.len {
			buf[pos] = item[j]
			pos++
		}
		buf[pos] = `'`
		pos++
	}
	buf[pos] = `]`
	return buf.bytestr()
}

fn format_int_to_owned(v int) string {
	if v == 0 {
		return '0'.clone()
	}
	mut neg := false
	mut cur := u64(0)
	if v < 0 {
		neg = true
		cur = u64(-(i64(v)))
	} else {
		cur = u64(v)
	}
	mut tmp := [24]u8{}
	mut n := 0
	for cur > 0 {
		tmp[n] = u8(`0` + (cur % 10))
		cur /= 10
		n++
	}
	total := n + (if neg { 1 } else { 0 })
	mut buf := []u8{len: total}
	defer {
		unsafe { buf.free() }
	}
	mut pos := 0
	if neg {
		buf[0] = `-`
		pos = 1
	}
	for i := n - 1; i >= 0; i-- {
		buf[pos] = tmp[i]
		pos++
	}
	return buf.bytestr()
}

fn sift_down_strings(mut arr []string, start int, end int) {
	if end < 1 {
		return
	}
	max_parent := (end - 1) / 2
	mut root := start
	for root <= max_parent {
		child := root * 2 + 1
		mut swap_i := root
		if arr[swap_i] < arr[child] {
			swap_i = child
		}
		if child < end && arr[swap_i] < arr[child + 1] {
			swap_i = child + 1
		}
		if swap_i == root {
			return
		}
		tmp := arr[root]
		arr[root] = arr[swap_i]
		arr[swap_i] = tmp
		root = swap_i
	}
}

fn sort_strings_lex(mut arr []string) {
	if arr.len < 2 {
		return
	}
	mut start := (arr.len - 2) / 2
	for start >= 0 {
		sift_down_strings(mut arr, start, arr.len - 1)
		start--
	}
	mut end := arr.len - 1
	for end > 0 {
		tmp := arr[end]
		arr[end] = arr[0]
		arr[0] = tmp
		end--
		sift_down_strings(mut arr, 0, end)
	}
}

fn sift_down_libs(mut arr []LibraryEntry, start int, end int) {
	if end < 1 {
		return
	}
	max_parent := (end - 1) / 2
	mut root := start
	for root <= max_parent {
		child := root * 2 + 1
		mut swap_i := root
		if arr[swap_i].module_name < arr[child].module_name {
			swap_i = child
		}
		if child < end && arr[swap_i].module_name < arr[child + 1].module_name {
			swap_i = child + 1
		}
		if swap_i == root {
			return
		}
		tmp := arr[root]
		arr[root] = arr[swap_i]
		arr[swap_i] = tmp
		root = swap_i
	}
}

fn sort_libs_by_module(mut arr []LibraryEntry) {
	if arr.len < 2 {
		return
	}
	mut start := (arr.len - 2) / 2
	for start >= 0 {
		sift_down_libs(mut arr, start, arr.len - 1)
		start--
	}
	mut end := arr.len - 1
	for end > 0 {
		tmp := arr[end]
		arr[end] = arr[0]
		arr[0] = tmp
		end--
		sift_down_libs(mut arr, 0, end)
	}
}

fn sift_down_cats(mut arr []ProvenanceCategoryOwned, start int, end int) {
	if end < 1 {
		return
	}
	max_parent := (end - 1) / 2
	mut root := start
	for root <= max_parent {
		child := root * 2 + 1
		mut swap_i := root
		if arr[swap_i].name < arr[child].name {
			swap_i = child
		}
		if child < end && arr[swap_i].name < arr[child + 1].name {
			swap_i = child + 1
		}
		if swap_i == root {
			return
		}
		tmp := arr[root]
		arr[root] = arr[swap_i]
		arr[swap_i] = tmp
		root = swap_i
	}
}

fn sort_cats_by_name(mut arr []ProvenanceCategoryOwned) {
	if arr.len < 2 {
		return
	}
	mut start := (arr.len - 2) / 2
	for start >= 0 {
		sift_down_cats(mut arr, start, arr.len - 1)
		start--
	}
	mut end := arr.len - 1
	for end > 0 {
		tmp := arr[end]
		arr[end] = arr[0]
		arr[0] = tmp
		end--
		sift_down_cats(mut arr, 0, end)
	}
}

fn sift_down_excs(mut arr []HistoricalExceptionOwned, start int, end int) {
	if end < 1 {
		return
	}
	max_parent := (end - 1) / 2
	mut root := start
	for root <= max_parent {
		child := root * 2 + 1
		mut swap_i := root
		if arr[swap_i].module_name < arr[child].module_name {
			swap_i = child
		}
		if child < end && arr[swap_i].module_name < arr[child + 1].module_name {
			swap_i = child + 1
		}
		if swap_i == root {
			return
		}
		tmp := arr[root]
		arr[root] = arr[swap_i]
		arr[swap_i] = tmp
		root = swap_i
	}
}

fn sort_excs_by_module(mut arr []HistoricalExceptionOwned) {
	if arr.len < 2 {
		return
	}
	mut start := (arr.len - 2) / 2
	for start >= 0 {
		sift_down_excs(mut arr, start, arr.len - 1)
		start--
	}
	mut end := arr.len - 1
	for end > 0 {
		tmp := arr[end]
		arr[end] = arr[0]
		arr[0] = tmp
		end--
		sift_down_excs(mut arr, 0, end)
	}
}

fn find_lib_index(libs []LibraryEntry, name string) int {
	mut lo := 0
	mut hi := libs.len - 1
	for lo <= hi {
		mid := lo + (hi - lo) / 2
		if libs[mid].module_name == name {
			return mid
		}
		if libs[mid].module_name < name {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return -1
}

fn find_cat_index(cats []ProvenanceCategoryOwned, name string) int {
	mut lo := 0
	mut hi := cats.len - 1
	for lo <= hi {
		mid := lo + (hi - lo) / 2
		if cats[mid].name == name {
			return mid
		}
		if cats[mid].name < name {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return -1
}

fn find_exc_index(excs []HistoricalExceptionOwned, name string) int {
	mut lo := 0
	mut hi := excs.len - 1
	for lo <= hi {
		mid := lo + (hi - lo) / 2
		if excs[mid].module_name == name {
			return mid
		}
		if excs[mid].module_name < name {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return -1
}

fn free_library_entries(mut libs []LibraryEntry) {
	for mut e in libs {
		free_str(e.module_name)
		free_str(e.repo)
		free_str(e.tag)
		free_str(e.provenance)
		free_string_slice(mut e.dependencies)
	}
	unsafe { libs.free() }
	libs = []LibraryEntry{}
}

fn free_categories(mut cats []ProvenanceCategoryOwned) {
	for c in cats {
		free_str(c.name)
		free_str(c.description)
	}
	unsafe { cats.free() }
	cats = []ProvenanceCategoryOwned{}
}

fn free_exceptions(mut excs []HistoricalExceptionOwned) {
	for e in excs {
		free_str(e.module_name)
		free_str(e.tag)
		free_str(e.provenance)
		free_str(e.reason)
	}
	unsafe { excs.free() }
	excs = []HistoricalExceptionOwned{}
}

fn free_scenarios(mut scs []SmokeScenarioOwned) {
	for mut s in scs {
		free_str(s.name)
		free_string_slice(mut s.root_modules)
		free_string_slice(mut s.exercised_modules)
	}
	unsafe { scs.free() }
	scs = []SmokeScenarioOwned{}
}

fn append_u64_be(mut buf []u8, v u64) {
	buf << u8((v >> 56) & u64(0xff))
	buf << u8((v >> 48) & u64(0xff))
	buf << u8((v >> 40) & u64(0xff))
	buf << u8((v >> 32) & u64(0xff))
	buf << u8((v >> 24) & u64(0xff))
	buf << u8((v >> 16) & u64(0xff))
	buf << u8((v >> 8) & u64(0xff))
	buf << u8(v & u64(0xff))
}

fn append_str_raw(mut buf []u8, s string) {
	for i in 0 .. s.len {
		buf << s[i]
	}
}

fn append_len_str(mut buf []u8, s string) {
	append_u64_be(mut buf, u64(s.len))
	append_str_raw(mut buf, s)
}

fn compute_manifest_digest(org string, attested_cat string, cats []ProvenanceCategoryOwned, libs []LibraryEntry) !inspect.Digest {
	mut cap_est := 64
	cap_est = checked_add_len(cap_est, org.len)!
	cap_est = checked_add_len(cap_est, attested_cat.len)!
	for c in cats {
		cap_est = checked_add_len(cap_est, 16)!
		cap_est = checked_add_len(cap_est, c.name.len)!
		cap_est = checked_add_len(cap_est, c.description.len)!
	}
	for l in libs {
		cap_est = checked_add_len(cap_est, 48)!
		cap_est = checked_add_len(cap_est, l.module_name.len)!
		cap_est = checked_add_len(cap_est, l.repo.len)!
		cap_est = checked_add_len(cap_est, l.tag.len)!
		cap_est = checked_add_len(cap_est, l.provenance.len)!
		for d in l.dependencies {
			cap_est = checked_add_len(cap_est, 8)!
			cap_est = checked_add_len(cap_est, d.len)!
		}
	}
	mut buf := []u8{cap: cap_est}
	defer {
		unsafe { buf.free() }
	}
	append_str_raw(mut buf, 'inspect.bom.manifest.v1')
	append_u64_be(mut buf, u64(bom_schema_version))
	append_len_str(mut buf, org)
	append_len_str(mut buf, attested_cat)
	append_u64_be(mut buf, u64(cats.len))
	for c in cats {
		append_len_str(mut buf, c.name)
		append_len_str(mut buf, c.description)
	}
	append_u64_be(mut buf, u64(libs.len))
	for l in libs {
		append_len_str(mut buf, l.module_name)
		append_len_str(mut buf, l.repo)
		append_len_str(mut buf, l.tag)
		buf << if l.slsa_attested { u8(1) } else { u8(0) }
		append_len_str(mut buf, l.provenance)
		append_u64_be(mut buf, u64(l.dependencies.len))
		for d in l.dependencies {
			append_len_str(mut buf, d)
		}
	}
	return inspect.sha256_bytes(buf)
}

fn build_library_entry(entry LibrarySpec, has_prov_notes bool, attested_cat string, cats []ProvenanceCategoryOwned) !LibraryEntry {
	validate_utf8_str(entry.module_name)!
	validate_utf8_str(entry.repo)!
	validate_utf8_str(entry.tag)!
	validate_utf8_str(entry.provenance)!
	if !is_valid_module_name(entry.module_name) {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'invalid bom module name')
	}
	if !is_valid_semver_tag(entry.tag) {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'invalid bom module tag')
	}
	if !is_non_blank(entry.provenance) {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'bom module provenance must be non-empty')
	}
	if has_prov_notes {
		if find_cat_index(cats, entry.provenance) < 0 {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'unknown provenance category on bom module')
		}
		if entry.slsa_attested && entry.provenance != attested_cat {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'slsa_attested=true conflicts with provenance category')
		}
		if !entry.slsa_attested && entry.provenance == attested_cat {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'slsa_attested=false conflicts with attested_category')
		}
	}

	mut deps := []string{cap: entry.dependencies.len}
	mut deps_ok := false
	defer {
		if !deps_ok {
			for s in deps {
				free_str(s)
			}
			unsafe { (&array(&deps)).free() }
		}
	}
	for d in entry.dependencies {
		validate_utf8_str(d)!
		if !is_valid_module_name(d) {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'invalid bom dependency module name')
		}
		deps << clone_str(d)
	}
	sort_strings_lex(mut deps)
	for i := 1; i < deps.len; i++ {
		if deps[i] == deps[i - 1] {
			return errors.new_literal(err_duplicate_entry, .conflict, 'duplicate dependency in bom module')
		}
	}
	deps_ok = true
	return LibraryEntry{
		module_name:   clone_str(entry.module_name)
		repo:          clone_str(entry.repo)
		tag:           clone_str(entry.tag)
		dependencies:  deps
		slsa_attested: entry.slsa_attested
		provenance:    clone_str(entry.provenance)
	}
}

// new_manifest validates a structured ManifestSpec and builds a canonically sorted BomManifest.
// Missing-dependency and cycle detection are deferred to analyze() so callers receive full diagnostic paths.
pub fn new_manifest(spec ManifestSpec, limits BomLimits) !BomManifest {
	limits.validate()!
	if spec.schema_version != bom_schema_version {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'unsupported bom schema_version')
	}
	validate_utf8_str(spec.organization)!
	validate_utf8_str(spec.attested_category)!

	has_prov_notes := spec.has_provenance_notes || spec.attested_category != ''
		|| spec.provenance_categories.len > 0
	if has_prov_notes {
		if !is_non_blank(spec.attested_category) || spec.provenance_categories.len == 0 {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'provenance_notes requires non-empty attested_category and categories')
		}
	}
	if spec.libraries.len == 0 {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'bom libraries must be non-empty')
	}
	if spec.libraries.len > limits.max_nodes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'bom libraries exceed max_nodes')
	}

	mut cats := []ProvenanceCategoryOwned{cap: spec.provenance_categories.len}
	mut libs := []LibraryEntry{cap: spec.libraries.len}
	mut org_owned := ''
	mut attested_owned := ''
	mut ok := false
	defer {
		if !ok {
			free_str(org_owned)
			free_str(attested_owned)
			for c in cats {
				free_str(c.name)
				free_str(c.description)
			}
			unsafe { cats.free() }
			for mut e in libs {
				free_str(e.module_name)
				free_str(e.repo)
				free_str(e.tag)
				free_str(e.provenance)
				free_string_slice(mut e.dependencies)
			}
			unsafe { libs.free() }
		}
	}

	if has_prov_notes {
		for c in spec.provenance_categories {
			validate_utf8_str(c.name)!
			validate_utf8_str(c.description)!
			if c.name == '' || !is_non_blank(c.description) {
				return errors.new_literal(err_invalid_schema, .invalid_input, 'invalid provenance category entry')
			}
			cats << ProvenanceCategoryOwned{
				name:        clone_str(c.name)
				description: clone_str(c.description)
			}
		}
		sort_cats_by_name(mut cats)
		for i := 1; i < cats.len; i++ {
			if cats[i].name == cats[i - 1].name {
				return errors.new_literal(err_duplicate_entry, .conflict, 'duplicate provenance category')
			}
		}
		if find_cat_index(cats, spec.attested_category) < 0 {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'attested_category missing from provenance categories')
		}
	}

	mut total_edges := 0
	for entry in spec.libraries {
		if entry.dependencies.len > limits.max_edges - total_edges {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'bom direct edges exceed max_edges')
		}
		total_edges += entry.dependencies.len
		libs << build_library_entry(entry, has_prov_notes, spec.attested_category, cats)!
	}

	sort_libs_by_module(mut libs)
	for i := 1; i < libs.len; i++ {
		if libs[i].module_name == libs[i - 1].module_name {
			return errors.new_literal(err_duplicate_entry, .conflict, 'duplicate module in bom')
		}
	}

	org_owned = clone_str(spec.organization)
	attested_owned = clone_str(spec.attested_category)
	digest := compute_manifest_digest(org_owned, attested_owned, cats, libs)!
	ok = true
	return BomManifest{
		organization:      org_owned
		attested_category: attested_owned
		categories:        cats
		libraries:         libs
		direct_edges:      total_edges
		digest:            digest
		initialized:       true
	}
}

// is_valid reports whether m is initialized.
pub fn (m &BomManifest) is_valid() bool {
	return m.initialized
}

// organization returns a borrowed view of the optional BOM organization label.
pub fn (m &BomManifest) organization() string {
	return m.organization
}

// attested_category returns a borrowed view of the optional provenance attested category.
pub fn (m &BomManifest) attested_category() string {
	return m.attested_category
}

// library_count returns the number of modules in m.
pub fn (m &BomManifest) library_count() int {
	return m.libraries.len
}

// direct_edge_count returns the total count of direct dependency edges in m.
pub fn (m &BomManifest) direct_edge_count() int {
	return m.direct_edges
}

// manifest_digest returns the canonical permutation-invariant SHA-256 digest of m.
pub fn (m &BomManifest) manifest_digest() inspect.Digest {
	return m.digest
}

// library_at returns a non-owning borrowed view of the library at canonical index.
pub fn (m &BomManifest) library_at(index int) !LibraryView {
	if !m.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized bom manifest')
	}
	if index < 0 || index >= m.libraries.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'bom library index out of bounds')
	}
	e := m.libraries[index]
	return LibraryView{
		module_name:   e.module_name
		repo:          e.repo
		tag:           e.tag
		dependencies:  e.dependencies
		slsa_attested: e.slsa_attested
		provenance:    e.provenance
	}
}

// find_library looks up a module by name in O(log N) and returns a borrowed view.
pub fn (m &BomManifest) find_library(module_name string) ?LibraryView {
	if !m.initialized {
		return none
	}
	idx := find_lib_index(m.libraries, module_name)
	if idx < 0 {
		return none
	}
	e := m.libraries[idx]
	return LibraryView{
		module_name:   e.module_name
		repo:          e.repo
		tag:           e.tag
		dependencies:  e.dependencies
		slsa_attested: e.slsa_attested
		provenance:    e.provenance
	}
}

// destroy releases all owned storage idempotently under -gc none.
pub fn (mut m BomManifest) destroy() {
	if !m.initialized {
		return
	}
	m.initialized = false
	free_str(m.organization)
	free_str(m.attested_category)
	free_categories(mut m.categories)
	free_library_entries(mut m.libraries)
	m.organization = ''
	m.attested_category = ''
	m.direct_edges = 0
	m.digest = inspect.Digest{}
}

// no_policy returns an explicitly initialized CoveragePolicy with policy_loaded == false.
// Zero-value CoveragePolicy{} remains invalid and fails closed.
pub fn no_policy() CoveragePolicy {
	return CoveragePolicy{
		policy_loaded: false
		initialized:   true
	}
}

// new_policy validates a structured PolicySpec and builds a canonically sorted CoveragePolicy.
pub fn new_policy(spec PolicySpec, limits BomLimits) !CoveragePolicy {
	limits.validate()!
	if spec.schema_version != policy_schema_version {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'unsupported policy schema_version')
	}
	if spec.historical_attestation_exceptions.len > limits.max_exceptions {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'policy exceptions exceed max_exceptions')
	}
	mut excs := []HistoricalExceptionOwned{cap: spec.historical_attestation_exceptions.len}
	mut ok := false
	defer {
		if !ok {
			for e in excs {
				free_str(e.module_name)
				free_str(e.tag)
				free_str(e.provenance)
				free_str(e.reason)
			}
			unsafe { excs.free() }
		}
	}
	for item in spec.historical_attestation_exceptions {
		validate_utf8_str(item.module_name)!
		validate_utf8_str(item.tag)!
		validate_utf8_str(item.provenance)!
		validate_utf8_str(item.reason)!
		if !is_valid_module_name(item.module_name) {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'invalid module name in policy exception')
		}
		if !is_valid_semver_tag(item.tag) {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'invalid tag in policy exception')
		}
		if !is_non_blank(item.provenance) {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'invalid provenance in policy exception')
		}
		excs << HistoricalExceptionOwned{
			module_name: clone_str(item.module_name)
			tag:         clone_str(item.tag)
			provenance:  clone_str(item.provenance)
			reason:      clone_str(item.reason)
		}
	}
	sort_excs_by_module(mut excs)
	for i := 1; i < excs.len; i++ {
		if excs[i].module_name == excs[i - 1].module_name {
			return errors.new_literal(err_duplicate_entry, .conflict, 'duplicate module in policy exceptions')
		}
	}
	ok = true
	return CoveragePolicy{
		policy_loaded:          true
		require_full_installed: spec.require_full_installed_coverage
		require_full_exercised: spec.require_full_exercised_coverage
		exceptions:             excs
		initialized:            true
	}
}

// is_valid reports whether p is initialized.
pub fn (p &CoveragePolicy) is_valid() bool {
	return p.initialized
}

// is_loaded reports whether p represents an explicit loaded policy (vs no_policy()).
pub fn (p &CoveragePolicy) is_loaded() bool {
	return p.initialized && p.policy_loaded
}

// require_full_installed reports whether the loaded policy requires 100% installed smoke coverage.
pub fn (p &CoveragePolicy) require_full_installed() bool {
	return p.initialized && p.policy_loaded && p.require_full_installed
}

// require_full_exercised reports whether the loaded policy requires 100% exercised smoke coverage.
pub fn (p &CoveragePolicy) require_full_exercised() bool {
	return p.initialized && p.policy_loaded && p.require_full_exercised
}

// exception_count returns the number of pinned historical attestation exceptions in p.
pub fn (p &CoveragePolicy) exception_count() int {
	return p.exceptions.len
}

// exception_at returns a non-owning borrowed view of exception at canonical index.
pub fn (p &CoveragePolicy) exception_at(index int) !HistoricalExceptionView {
	if !p.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized coverage policy')
	}
	if index < 0 || index >= p.exceptions.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'policy exception index out of bounds')
	}
	e := p.exceptions[index]
	return HistoricalExceptionView{
		module_name: e.module_name
		tag:         e.tag
		provenance:  e.provenance
		reason:      e.reason
	}
}

// destroy releases all owned storage idempotently under -gc none.
pub fn (mut p CoveragePolicy) destroy() {
	if !p.initialized {
		return
	}
	p.initialized = false
	p.policy_loaded = false
	p.require_full_installed = false
	p.require_full_exercised = false
	free_exceptions(mut p.exceptions)
}

// empty_smoke_matrix returns an explicitly initialized SmokeMatrix with 0 scenarios.
// Zero-value SmokeMatrix{} remains invalid and fails closed.
pub fn empty_smoke_matrix() SmokeMatrix {
	return SmokeMatrix{
		initialized: true
	}
}

fn has_duplicate_strings_sorted(sorted []string) bool {
	for i := 1; i < sorted.len; i++ {
		if sorted[i] == sorted[i - 1] {
			return true
		}
	}
	return false
}

fn build_smoke_scenario(sc SmokeScenarioSpec, seen_names []string, max_nodes int) !SmokeScenarioOwned {
	validate_utf8_str(sc.name)!
	if !is_non_blank(sc.name) {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'smoke scenario name must be non-empty')
	}
	for prev in seen_names {
		if prev == sc.name {
			return errors.new_literal(err_duplicate_entry, .conflict, 'duplicate smoke scenario name')
		}
	}
	if sc.root_modules.len == 0 {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'smoke scenario root_modules must be non-empty')
	}
	if sc.exercised_modules.len == 0 {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'smoke scenario exercised_modules must be non-empty')
	}
	if sc.root_modules.len > max_nodes || sc.exercised_modules.len > max_nodes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'smoke scenario modules exceed max_nodes')
	}

	mut roots := []string{cap: sc.root_modules.len}
	mut roots_check := []string{cap: sc.root_modules.len}
	mut exs := []string{cap: sc.exercised_modules.len}
	mut sc_ok := false
	defer {
		unsafe { (&array(&roots_check)).free() }
		if !sc_ok {
			for s in roots {
				free_str(s)
			}
			unsafe { (&array(&roots)).free() }
			for s in exs {
				free_str(s)
			}
			unsafe { (&array(&exs)).free() }
		}
	}
	for r in sc.root_modules {
		validate_utf8_str(r)!
		if !is_valid_module_name(r) {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'invalid root module in smoke scenario')
		}
		rc := clone_str(r)
		roots << rc
		roots_check << rc
	}
	sort_strings_lex(mut roots_check)
	if has_duplicate_strings_sorted(roots_check) {
		return errors.new_literal(err_duplicate_entry, .conflict, 'duplicate root module in smoke scenario')
	}
	for ex in sc.exercised_modules {
		validate_utf8_str(ex)!
		if !is_valid_module_name(ex) {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'invalid exercised module in smoke scenario')
		}
		exs << clone_str(ex)
	}
	sort_strings_lex(mut exs)
	if has_duplicate_strings_sorted(exs) {
		return errors.new_literal(err_duplicate_entry, .conflict, 'duplicate exercised module in smoke scenario')
	}
	sc_ok = true
	return SmokeScenarioOwned{
		name:              clone_str(sc.name)
		root_modules:      roots
		exercised_modules: exs
	}
}

// new_smoke_matrix validates a structured SmokeMatrixSpec (requiring >= 1 scenario).
pub fn new_smoke_matrix(spec SmokeMatrixSpec, limits BomLimits) !SmokeMatrix {
	limits.validate()!
	if spec.schema_version != smoke_schema_version {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'unsupported smoke matrix schema_version')
	}
	validate_utf8_str(spec.job_name)!
	if spec.scenarios.len == 0 {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'smoke matrix scenarios must be non-empty')
	}
	if spec.scenarios.len > limits.max_scenarios {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'smoke scenarios exceed max_scenarios')
	}

	mut scs := []SmokeScenarioOwned{cap: spec.scenarios.len}
	mut seen_names := []string{cap: spec.scenarios.len}
	mut job_owned := ''
	mut ok := false
	defer {
		unsafe { (&array(&seen_names)).free() }
		if !ok {
			free_str(job_owned)
			for mut s in scs {
				free_str(s.name)
				free_string_slice(mut s.root_modules)
				free_string_slice(mut s.exercised_modules)
			}
			unsafe { scs.free() }
		}
	}

	for sc in spec.scenarios {
		built := build_smoke_scenario(sc, seen_names, limits.max_nodes)!
		seen_names << built.name
		scs << built
	}

	job_owned = clone_str(spec.job_name)
	ok = true
	return SmokeMatrix{
		job_name:    job_owned
		scenarios:   scs
		initialized: true
	}
}

// is_valid reports whether s is initialized.
pub fn (s &SmokeMatrix) is_valid() bool {
	return s.initialized
}

// job_name returns a borrowed view of the optional smoke job identifier.
pub fn (s &SmokeMatrix) job_name() string {
	return s.job_name
}

// scenario_count returns the number of smoke scenarios in s.
pub fn (s &SmokeMatrix) scenario_count() int {
	return s.scenarios.len
}

// scenario_at returns a non-owning borrowed view of the scenario at index.
pub fn (s &SmokeMatrix) scenario_at(index int) !SmokeScenarioView {
	if !s.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized smoke matrix')
	}
	if index < 0 || index >= s.scenarios.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'smoke scenario index out of bounds')
	}
	sc := s.scenarios[index]
	return SmokeScenarioView{
		name:              sc.name
		root_modules:      sc.root_modules
		exercised_modules: sc.exercised_modules
	}
}

// destroy releases all owned storage idempotently under -gc none.
pub fn (mut s SmokeMatrix) destroy() {
	if !s.initialized {
		return
	}
	s.initialized = false
	free_str(s.job_name)
	s.job_name = ''
	free_scenarios(mut s.scenarios)
}
