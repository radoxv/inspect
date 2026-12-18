module bom

import base.errors
import codec.json as cjson

fn derive_json_limits(limits BomLimits) cjson.JsonLimits {
	max_toks_u64 := if limits.max_json_bytes > u64(10000000) {
		u64(10000000)
	} else {
		limits.max_json_bytes
	}
	mut max_members := 64
	if limits.max_nodes > max_members {
		max_members = limits.max_nodes
	}
	if limits.max_edges > max_members {
		max_members = limits.max_edges
	}
	if limits.max_scenarios > max_members {
		max_members = limits.max_scenarios
	}
	if limits.max_exceptions > max_members {
		max_members = limits.max_exceptions
	}
	if max_members > 1000000 {
		max_members = 1000000
	}
	return cjson.JsonLimits{
		max_bytes:        limits.max_json_bytes
		max_depth:        16
		max_tokens:       int(max_toks_u64) + 64
		max_string_bytes: limits.max_json_bytes
		max_members:      max_members
	}
}

fn map_cjson_error(err IError) IError {
	code := errors.code_of(err)
	errors.destroy_error(err)
	if code == cjson.err_limit_exceeded || code == cjson.err_depth_exceeded {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'json input exceeds configured limits')
	}
	if code == cjson.err_duplicate_key {
		return errors.new_literal(err_json_invalid, .corrupt, 'duplicate json object key rejected')
	}
	return errors.new_literal(err_json_invalid, .corrupt, 'invalid json input')
}

fn parse_strict_json(input []u8, limits BomLimits) !cjson.JsonDocument {
	if u64(input.len) > limits.max_json_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'json input exceeds max_json_bytes')
	}
	jlim := derive_json_limits(limits)
	return cjson.parse(input, jlim, .reject) or { return map_cjson_error(err) }
}

fn require_int_eq(view cjson.JsonView, expected i64) ! {
	if view.kind() != .number_val {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'expected integer schema_version')
	}
	val := view.as_i64() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_schema, .invalid_input, 'schema_version must be an exact integer')
	}
	if val != expected {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'unsupported schema_version')
	}
}

fn require_string_field(obj cjson.JsonView, key string) !string {
	v := obj.get(key) or {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'missing required string field')
	}
	if v.kind() != .string_val {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'expected json string field')
	}
	return v.as_string() or { return map_cjson_error(err) }
}

fn require_bool_flag(obj cjson.JsonView, key string) !int {
	v := obj.get(key) or {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'missing required boolean field')
	}
	if v.kind() != .bool_val {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'expected json boolean field')
	}
	val := v.as_bool() or { return map_cjson_error(err) }
	return if val { 1 } else { 0 }
}

fn parse_string_array_view(arr cjson.JsonView, max_len int) ![]string {
	if arr.kind() != .array_val {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'expected json string array')
	}
	n := arr.len()
	if n > max_len {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'json array length exceeds limit')
	}
	mut out := []string{cap: n}
	mut ok := false
	defer {
		if !ok {
			free_string_slice(mut out)
		}
	}
	for i in 0 .. n {
		elem := arr.at(i) or {
			return errors.new_literal(err_json_invalid, .corrupt, 'unexpected missing array element')
		}
		if elem.kind() != .string_val {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'array element must be a json string')
		}
		s := elem.as_string() or { return map_cjson_error(err) }
		out << s
	}
	ok = true
	return out
}

fn hex_nibble(b u8) u32 {
	if b >= `0` && b <= `9` {
		return u32(b - `0`)
	}
	if b >= `a` && b <= `f` {
		return u32(b - `a`) + 10
	}
	return u32(b - `A`) + 10
}

fn hex4_at(raw []u8, pos int) u32 {
	return (hex_nibble(raw[pos]) << 12) | (hex_nibble(raw[pos + 1]) << 8) | (hex_nibble(raw[pos + 2]) << 4) | hex_nibble(raw[pos + 3])
}

// decode_validated_json_string unescapes a token already validated by codec.json.Tokenizer.
fn decode_validated_json_string(raw []u8, start int, end int) string {
	s := start + 1
	e := end - 1
	if s >= e {
		return ''
	}
	mut buf := []u8{cap: e - s}
	defer {
		unsafe { buf.free() }
	}
	mut p := s
	for p < e {
		b := raw[p]
		if b != `\\` {
			buf << b
			p++
			continue
		}
		p++
		esc := raw[p]
		p++
		match esc {
			`"`, `\\`, `/` {
				buf << esc
			}
			`b` {
				buf << u8(0x08)
			}
			`f` {
				buf << u8(0x0c)
			}
			`n` {
				buf << u8(0x0a)
			}
			`r` {
				buf << u8(0x0d)
			}
			`t` {
				buf << u8(0x09)
			}
			`u` {
				code := hex4_at(raw, p)
				p += 4
				mut cp := code
				if code >= 0xd800 && code <= 0xdbff {
					low := hex4_at(raw, p + 2)
					p += 6
					cp = u32(0x10000) + ((code - u32(0xd800)) << 10) + (low - u32(0xdc00))
				}
				if cp <= 0x7f {
					buf << u8(cp)
				} else if cp <= 0x7ff {
					buf << u8(0xc0 | (cp >> 6))
					buf << u8(0x80 | (cp & 0x3f))
				} else if cp <= 0xffff {
					buf << u8(0xe0 | (cp >> 12))
					buf << u8(0x80 | ((cp >> 6) & 0x3f))
					buf << u8(0x80 | (cp & 0x3f))
				} else {
					buf << u8(0xf0 | (cp >> 18))
					buf << u8(0x80 | ((cp >> 12) & 0x3f))
					buf << u8(0x80 | ((cp >> 6) & 0x3f))
					buf << u8(0x80 | (cp & 0x3f))
				}
			}
			else {
				buf << esc
			}
		}
	}
	return buf.bytestr()
}

fn parse_provenance_categories_view(cats_view cjson.JsonView, limits BomLimits) ![]ProvenanceCategory {
	if cats_view.kind() != .object_val {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'provenance_notes.categories must be a json object')
	}
	raw := cats_view.raw_bytes() or { return map_cjson_error(err) }
	jlim := derive_json_limits(limits)
	mut tok := cjson.new_tokenizer(raw, jlim) or { return map_cjson_error(err) }
	first, has_first := tok.next() or { return map_cjson_error(err) }
	if !has_first || first.kind != .object_start {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'provenance_notes.categories must be a json object')
	}
	n := cats_view.len()
	mut out := []ProvenanceCategory{cap: n}
	mut ok := false
	defer {
		if !ok {
			for c in out {
				free_str(c.name)
				free_str(c.description)
			}
			unsafe { out.free() }
		}
	}
	for {
		tk, more := tok.next() or { return map_cjson_error(err) }
		if !more {
			break
		}
		if tk.kind == .object_end && tk.depth == 0 {
			break
		}
		if tk.kind != .key_name || tk.depth != 1 {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'invalid provenance_notes.categories structure')
		}
		val_tk, val_more := tok.next() or { return map_cjson_error(err) }
		if !val_more || val_tk.kind != .string_lit || val_tk.depth != 1 {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'provenance_notes.categories values must be strings')
		}
		k := decode_validated_json_string(raw, tk.start, tk.end)
		v := decode_validated_json_string(raw, val_tk.start, val_tk.end)
		out << ProvenanceCategory{
			name:        k
			description: v
		}
	}
	ok = true
	return out
}

fn parse_library_spec_view(entry cjson.JsonView, max_edges int) !LibrarySpec {
	if entry.kind() != .object_val {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'bom library entry must be a json object')
	}
	mut mod_name := ''
	mut repo := ''
	mut tag := ''
	mut prov := ''
	mut deps := []string{}
	mut entry_ok := false
	defer {
		if !entry_ok {
			free_str(mod_name)
			free_str(repo)
			free_str(tag)
			free_str(prov)
			free_string_slice(mut deps)
		}
	}
	mod_name = require_string_field(entry, 'module')!
	if repo_view := entry.get('repo') {
		if repo_view.kind() != .string_val {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'bom library repo must be a string')
		}
		repo = repo_view.as_string() or { return map_cjson_error(err) }
	}
	tag = require_string_field(entry, 'tag')!
	slsa := require_bool_flag(entry, 'slsa_attested')! != 0
	prov = require_string_field(entry, 'provenance')!
	deps_view := entry.get('dependencies') or {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'bom library missing dependencies array')
	}
	deps = parse_string_array_view(deps_view, max_edges)!
	entry_ok = true
	return LibrarySpec{
		module_name:   mod_name
		repo:          repo
		tag:           tag
		dependencies:  deps
		slsa_attested: slsa
		provenance:    prov
	}
}

fn parse_policy_exception_view(item cjson.JsonView) !HistoricalExceptionSpec {
	if item.kind() != .object_val {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'policy exception must be a json object')
	}
	mut mod_name := ''
	mut tag := ''
	mut prov := ''
	mut reason := ''
	mut item_ok := false
	defer {
		if !item_ok {
			free_str(mod_name)
			free_str(tag)
			free_str(prov)
			free_str(reason)
		}
	}
	mod_name = require_string_field(item, 'module')!
	tag = require_string_field(item, 'tag')!
	prov = require_string_field(item, 'provenance')!
	mut expected_keys := 3
	if reason_view := item.get('reason') {
		if reason_view.kind() != .string_val {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'policy exception reason must be a string')
		}
		reason = reason_view.as_string() or { return map_cjson_error(err) }
		expected_keys = 4
	}
	if item.len() != expected_keys {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'policy exception contains unsupported key')
	}
	item_ok = true
	return HistoricalExceptionSpec{
		module_name: mod_name
		tag:         tag
		provenance:  prov
		reason:      reason
	}
}

fn parse_smoke_scenario_view(item cjson.JsonView, max_nodes int) !SmokeScenarioSpec {
	if item.kind() != .object_val {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'smoke scenario must be a json object')
	}
	mut name := ''
	mut roots := []string{}
	mut exercised := []string{}
	mut item_ok := false
	defer {
		if !item_ok {
			free_str(name)
			free_string_slice(mut roots)
			free_string_slice(mut exercised)
		}
	}
	name = require_string_field(item, 'name')!
	roots_view := item.get('root_modules') or {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'smoke scenario missing root_modules')
	}
	ex_view := item.get('exercised_modules') or {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'smoke scenario missing exercised_modules')
	}
	if item.len() != 3 {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'smoke scenario contains unsupported key')
	}
	roots = parse_string_array_view(roots_view, max_nodes)!
	exercised = parse_string_array_view(ex_view, max_nodes)!
	item_ok = true
	return SmokeScenarioSpec{
		name:              name
		root_modules:      roots
		exercised_modules: exercised
	}
}

// parse_manifest_json strictly parses and validates a BOM JSON payload via codec.json (.reject duplicate keys).
pub fn parse_manifest_json(input []u8, limits BomLimits) !BomManifest {
	limits.validate()!
	mut doc := parse_strict_json(input, limits)!
	defer {
		doc.destroy()
	}
	root := doc.root() or { return map_cjson_error(err) }
	if root.kind() != .object_val {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'bom root must be a json object')
	}
	sv_view := root.get('schema_version') or {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'bom missing schema_version')
	}
	require_int_eq(sv_view, i64(bom_schema_version))!

	mut org := ''
	mut attested_cat := ''
	mut cats := []ProvenanceCategory{}
	mut libs_spec := []LibrarySpec{}
	defer {
		free_str(org)
		free_str(attested_cat)
		for c in cats {
			free_str(c.name)
			free_str(c.description)
		}
		unsafe { cats.free() }
		for mut ls in libs_spec {
			free_str(ls.module_name)
			free_str(ls.repo)
			free_str(ls.tag)
			free_str(ls.provenance)
			free_string_slice(mut ls.dependencies)
		}
		unsafe { libs_spec.free() }
	}

	if org_view := root.get('organization') {
		if org_view.kind() == .string_val {
			org = org_view.as_string() or { return map_cjson_error(err) }
		} else if org_view.kind() != .null_val {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'bom organization must be string or null')
		}
	}

	mut has_prov_notes := false
	if pn_view := root.get('provenance_notes') {
		has_prov_notes = true
		if pn_view.kind() != .object_val {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'bom provenance_notes must be a json object')
		}
		attested_cat = require_string_field(pn_view, 'attested_category')!
		if !is_non_blank(attested_cat) {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'bom provenance_notes.attested_category must be non-empty')
		}
		cats_view := pn_view.get('categories') or {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'bom provenance_notes missing categories')
		}
		cats = parse_provenance_categories_view(cats_view, limits)!
		if cats.len == 0 {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'bom provenance_notes.categories must be non-empty')
		}
	}

	libs_view := root.get('libraries') or {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'bom missing libraries array')
	}
	if libs_view.kind() != .array_val || libs_view.len() == 0 {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'bom libraries must be a non-empty json array')
	}
	n_libs := libs_view.len()
	if n_libs > limits.max_nodes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'bom libraries exceed max_nodes')
	}
	libs_spec = []LibrarySpec{cap: n_libs}
	for i in 0 .. n_libs {
		entry := libs_view.at(i) or {
			return errors.new_literal(err_json_invalid, .corrupt, 'unexpected missing library element')
		}
		libs_spec << parse_library_spec_view(entry, limits.max_edges)!
	}

	return new_manifest(ManifestSpec{
		schema_version:        bom_schema_version
		organization:          org
		has_provenance_notes:  has_prov_notes
		attested_category:     attested_cat
		provenance_categories: cats
		libraries:             libs_spec
	}, limits)
}

// parse_policy_json strictly parses a coverage policy JSON payload, rejecting missing or unknown keys.
pub fn parse_policy_json(input []u8, limits BomLimits) !CoveragePolicy {
	limits.validate()!
	mut doc := parse_strict_json(input, limits)!
	defer {
		doc.destroy()
	}
	root := doc.root() or { return map_cjson_error(err) }
	if root.kind() != .object_val {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'policy root must be a json object')
	}

	sv_view := root.get('schema_version') or {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'policy missing required key schema_version')
	}
	require_int_eq(sv_view, i64(policy_schema_version))!
	req_inst := require_bool_flag(root, 'require_full_installed_coverage')! != 0
	req_ex := require_bool_flag(root, 'require_full_exercised_coverage')! != 0
	exc_view := root.get('historical_attestation_exceptions') or {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'policy missing historical_attestation_exceptions')
	}
	// Duplicate keys were already rejected by codec.json (.reject), so len != 4 proves an unknown top-level key.
	if root.len() != 4 {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'policy contains unsupported top-level key')
	}
	if exc_view.kind() != .array_val {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'policy historical_attestation_exceptions must be an array')
	}
	n_exc := exc_view.len()
	if n_exc > limits.max_exceptions {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'policy exceptions exceed max_exceptions')
	}

	mut excs := []HistoricalExceptionSpec{cap: n_exc}
	defer {
		for e in excs {
			free_str(e.module_name)
			free_str(e.tag)
			free_str(e.provenance)
			free_str(e.reason)
		}
		unsafe { excs.free() }
	}
	for i in 0 .. n_exc {
		item := exc_view.at(i) or {
			return errors.new_literal(err_json_invalid, .corrupt, 'unexpected missing exception element')
		}
		excs << parse_policy_exception_view(item)!
	}

	return new_policy(PolicySpec{
		schema_version:                    policy_schema_version
		require_full_installed_coverage:   req_inst
		require_full_exercised_coverage:   req_ex
		historical_attestation_exceptions: excs
	}, limits)
}

// parse_smoke_matrix_json strictly parses a smoke matrix JSON payload, rejecting unknown keys.
pub fn parse_smoke_matrix_json(input []u8, limits BomLimits) !SmokeMatrix {
	limits.validate()!
	mut doc := parse_strict_json(input, limits)!
	defer {
		doc.destroy()
	}
	root := doc.root() or { return map_cjson_error(err) }
	if root.kind() != .object_val {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'smoke matrix root must be a json object')
	}
	sv_view := root.get('schema_version') or {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'smoke matrix missing schema_version')
	}
	require_int_eq(sv_view, i64(smoke_schema_version))!

	mut job_name := ''
	mut sc_specs := []SmokeScenarioSpec{}
	defer {
		free_str(job_name)
		for mut s in sc_specs {
			free_str(s.name)
			free_string_slice(mut s.root_modules)
			free_string_slice(mut s.exercised_modules)
		}
		unsafe { sc_specs.free() }
	}

	mut expected_top := 2
	if job_view := root.get('job_name') {
		if job_view.kind() != .string_val {
			return errors.new_literal(err_invalid_schema, .invalid_input, 'smoke matrix job_name must be a string')
		}
		job_name = job_view.as_string() or { return map_cjson_error(err) }
		expected_top = 3
	}
	sc_view := root.get('scenarios') or {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'smoke matrix missing scenarios array')
	}
	if root.len() != expected_top {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'smoke matrix contains unsupported top-level key')
	}
	if sc_view.kind() != .array_val || sc_view.len() == 0 {
		return errors.new_literal(err_invalid_schema, .invalid_input, 'smoke matrix scenarios must be a non-empty array')
	}
	n_sc := sc_view.len()
	if n_sc > limits.max_scenarios {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'smoke scenarios exceed max_scenarios')
	}
	sc_specs = []SmokeScenarioSpec{cap: n_sc}
	for i in 0 .. n_sc {
		item := sc_view.at(i) or {
			return errors.new_literal(err_json_invalid, .corrupt, 'unexpected missing scenario element')
		}
		sc_specs << parse_smoke_scenario_view(item, limits.max_nodes)!
	}

	return new_smoke_matrix(SmokeMatrixSpec{
		schema_version: smoke_schema_version
		job_name:       job_name
		scenarios:      sc_specs
	}, limits)
}
