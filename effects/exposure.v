module effects

import base.errors
import inspect

const exposure_baseline_header = 'inspect-public-unsafe/v1\n'

// ExposureLimits bounds the number of entries and total stored witness steps.
pub struct ExposureLimits {
pub:
	max_entries       int
	max_witness_steps int
}

// PublicUnsafeExposure is a borrowed view of a reachable unsafe, FFI, or unknown effect.
// witness holds declaration IDs from the unannotated public root to the terminal declaration.
pub struct PublicUnsafeExposure {
pub:
	canonical_module string
	receiver_type    string
	decl_name        string
	file_path        string
	effect           EffectFlag
	witness          []int
	terminal_span    inspect.Span
}

// PublicUnsafeReport owns exposure entries and does not retain the input project.
pub struct PublicUnsafeReport {
mut:
	entries           []PublicUnsafeExposure
	keys              []string
	noncallable_sites int
	valid             bool
}

struct ExposureSeed {
mut:
	mask         u32
	unsafe_span  inspect.Span
	ffi_span     inspect.Span
	unknown_span inspect.Span
}

fn (mut s ExposureSeed) record(effect EffectFlag, span inspect.Span) {
	bit := exposure_bit(effect)
	if s.mask & bit != 0 {
		return
	}
	s.mask |= bit
	match effect {
		.unsafe_fx { s.unsafe_span = span }
		.ffi_fx { s.ffi_span = span }
		.unknown_fx { s.unknown_span = span }
		else {}
	}
}

fn (s ExposureSeed) span_for(effect EffectFlag) inspect.Span {
	return match effect {
		.unsafe_fx { s.unsafe_span }
		.ffi_fx { s.ffi_span }
		else { s.unknown_span }
	}
}

fn exposure_bit(effect EffectFlag) u32 {
	return match effect {
		.unsafe_fx { effect_unsafe }
		.ffi_fx { effect_ffi }
		.unknown_fx { effect_unknown }
		else { u32(0) }
	}
}

fn exposure_callable(d inspect.Decl) bool {
	return d.kind in [.fn_decl, .method_decl, .c_fn_decl]
}

fn seed_public_exposure(proj &inspect.Project, graph &inspect.CallGraph, mapping []int, mut seeds []ExposureSeed) !int {
	mut noncallable_sites := 0
	for id, idx in mapping {
		if idx < 0 {
			continue
		}
		d := proj.decl_at(id)!
		if d.is_c_extern || d.kind == .c_fn_decl {
			seeds[id].record(.ffi_fx, d.span)
			seeds[id].record(.unknown_fx, d.span)
		}
		if d.attributes.is_unsafe || d.attributes.direct_array_access {
			seeds[id].record(.unsafe_fx, d.span)
		}
	}
	for i in 0 .. proj.unsafe_site_count() {
		s := proj.unsafe_site_at(i)!
		idx := unsafe_site_function_index(s.enclosing_decl_id, mapping)!
		if idx < 0 {
			noncallable_sites++
			continue
		}
		if s.kind == .c_call {
			seeds[idx].record(.ffi_fx, s.span)
			seeds[idx].record(.unknown_fx, s.span)
		} else if s.kind == .unset {
			seeds[idx].record(.unknown_fx, s.span)
		} else if !s.is_benign {
			seeds[idx].record(.unsafe_fx, s.span)
		}
	}
	for i in 0 .. proj.body_fact_count() {
		fact := proj.body_fact_at(i)!
		if fact.kind != .callback_or_fn_ref {
			continue
		}
		idx := unsafe_site_function_index(fact.decl_id, mapping)!
		if idx >= 0 {
			seeds[idx].record(.unknown_fx, fact.span)
		}
	}
	for i in 0 .. graph.edge_count() {
		edge := graph.edge_at(i)!
		idx := unsafe_site_function_index(edge.caller_decl_id, mapping)!
		if idx < 0 {
			return errors.new_literal(err_invalid_site_owner, .invalid_input, 'call edge has no callable declaration')
		}
		if edge.kind == .c_ffi {
			seeds[idx].record(.ffi_fx, edge.span)
		}
		if edge.kind in [.c_ffi, .dynamic_dispatch, .indirect_fn_ptr, .unset]
			|| edge.callee_decl_id < 0 || edge.callee_decl_id >= mapping.len
			|| mapping[edge.callee_decl_id] < 0 {
			seeds[idx].record(.unknown_fx, edge.span)
		}
	}
	return noncallable_sites
}

fn reverse_exposure_csr(head []int, to []int) ([]int, []int) {
	mut starts := []int{len: head.len}
	for id in to {
		starts[id + 1]++
	}
	for i in 1 .. starts.len {
		starts[i] += starts[i - 1]
	}
	mut cursor := starts.clone()
	defer { unsafe { cursor.free() } }
	mut callers := []int{len: to.len}
	for id in 0 .. head.len - 1 {
		for j in head[id] .. head[id + 1] {
			target := to[j]
			callers[cursor[target]] = id
			cursor[target]++
		}
	}
	return starts, callers
}

// Reverse multi-source BFS keeps the shortest next hop. Seed and predecessor
// order are declaration order (canonical file path, then source order).
fn exposure_next(seeds []ExposureSeed, effect EffectFlag, starts []int, callers []int) []int {
	mut queue := []int{cap: seeds.len}
	defer { unsafe { queue.free() } }
	mut next := []int{len: seeds.len, init: -1}
	bit := exposure_bit(effect)
	for id, seed in seeds {
		if seed.mask & bit != 0 {
			queue << id
			next[id] = id
		}
	}
	for i := 0; i < queue.len; i++ {
		callee := queue[i]
		for j in starts[callee] .. starts[callee + 1] {
			caller := callers[j]
			if next[caller] == -1 {
				next[caller] = callee
				queue << caller
			}
		}
	}
	return next
}

fn exposure_key(module_name string, receiver string, name string, path string, effect EffectFlag) !string {
	identity := '${module_name.len}:${module_name}${receiver.len}:${receiver}${name.len}:${name}${path.len}:${path}:${int(effect)}'
	raw := identity.bytes()
	defer {
		unsafe {
			raw.free()
			identity.free()
		}
	}
	return inspect.sha256_bytes(raw).hex()
}

// project_public_unsafe projects reachable effects for unannotated public functions.
// All C FFI and unresolved edges are conservative; no unknown is considered safe.
pub fn project_public_unsafe(proj &inspect.Project, graph &inspect.CallGraph, limits ExposureLimits) !PublicUnsafeReport {
	if !proj.is_valid() || !graph.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized project or call graph')
	}
	if !proj.project_digest().equal(graph.project_digest()) {
		return errors.new_literal(err_project_mismatch, .conflict, 'call graph does not match project digest')
	}
	if limits.max_entries <= 0 || limits.max_witness_steps <= 0 || proj.has_ambiguous_modules() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid exposure limits or ambiguous canonical modules')
	}
	n := proj.decl_count()
	mut mapping := []int{len: n, init: -1}
	mut roots := []int{cap: n}
	mut seeds := []ExposureSeed{len: n}
	defer {
		unsafe {
			mapping.free()
			roots.free()
			seeds.free()
		}
	}
	for i in 0 .. n {
		d := proj.decl_at(i)!
		if exposure_callable(d) {
			mapping[i] = i
		}
		if d.kind in [.fn_decl, .method_decl] && d.visibility in [.pub_vis, .pub_mut_vis]
			&& !d.attributes.is_unsafe {
			roots << i
		}
	}
	noncallable_sites := seed_public_exposure(proj, graph, mapping, mut seeds)!
	head, to := build_resolved_forward_csr(n, mapping, graph)!
	starts, callers := reverse_exposure_csr(head, to)
	unsafe {
		head.free()
		to.free()
	}
	defer {
		unsafe {
			starts.free()
			callers.free()
		}
	}
	mut report := PublicUnsafeReport{
		entries:           []PublicUnsafeExposure{cap: roots.len}
		keys:              []string{cap: roots.len}
		noncallable_sites: noncallable_sites
		valid:             true
	}
	unsafe {
		report.entries.flags.set(.noslices)
		report.keys.flags.set(.noslices)
	}
	mut ok := false
	defer {
		if !ok {
			report.destroy()
		}
	}
	mut used_steps := 0
	kinds := [EffectFlag.unsafe_fx, .ffi_fx, .unknown_fx]!
	for effect in kinds {
		next := exposure_next(seeds, effect, starts, callers)
		defer { unsafe { next.free() } }
		for root in roots {
			if next[root] < 0 {
				continue
			}
			mut tail := root
			mut steps := 1
			for next[tail] != tail {
				tail = next[tail]
				steps++
			}
			if report.entries.len >= limits.max_entries || steps > limits.max_witness_steps - used_steps {
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'public unsafe exposure limit exceeded')
			}
			d := proj.decl_at(root)!
			file := proj.file_at(d.file_index)!
			module_name := proj.canonical_module_at(d.file_index)!
			key := exposure_key(module_name, d.receiver_type, d.name, file.path, effect)!
			mut witness := []int{len: steps}
			mut hop := root
			for i in 0 .. steps {
				witness[i] = hop
				hop = next[hop]
			}
			report.keys << key
			report.entries << PublicUnsafeExposure{
				canonical_module: clone_str(module_name)
				receiver_type:    clone_str(d.receiver_type)
				decl_name:        clone_str(d.name)
				file_path:        clone_str(file.path)
				effect:           effect
				witness:          witness
				terminal_span:    seeds[tail].span_for(effect)
			}
			used_steps += steps
		}
	}
	report.keys.sort()
	ok = true
	return report
}

// len reports the number of exposures, including unknowns.
pub fn (r &PublicUnsafeReport) len() int {
	return r.entries.len
}

// noncallable_site_count counts located sites outside the callable graph.
pub fn (r &PublicUnsafeReport) noncallable_site_count() int {
	return r.noncallable_sites
}

// passed is false for an uninitialized report, exposure entry, or noncallable site.
pub fn (r &PublicUnsafeReport) passed() bool {
	return r.valid && r.entries.len == 0 && r.noncallable_sites == 0
}

// at returns the borrowed exposure at index.
pub fn (r &PublicUnsafeReport) at(index int) !PublicUnsafeExposure {
	if !r.valid {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized public unsafe report')
	}
	if index < 0 || index >= r.entries.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'public unsafe exposure index out of bounds')
	}
	return r.entries[index]
}

// destroy releases all owned exposure memory.
pub fn (mut r PublicUnsafeReport) destroy() {
	if !r.valid {
		return
	}
	for entry in r.entries {
		unsafe {
			entry.canonical_module.free()
			entry.receiver_type.free()
			entry.decl_name.free()
			entry.file_path.free()
			entry.witness.free()
		}
	}
	unsafe {
		r.entries.free()
		r.keys.free()
	}
	r = PublicUnsafeReport{}
}

// baseline_text returns owned canonical text for the exposure multiset.
pub fn (r &PublicUnsafeReport) baseline_text() !string {
	if !r.valid {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized public unsafe report')
	}
	if r.keys.len > (max_int - exposure_baseline_header.len - 1) / 65 {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'exposure baseline exceeds size limit')
	}
	mut buf := []u8{cap: exposure_baseline_header.len + r.keys.len * 65}
	defer { unsafe { buf.free() } }
	for i in 0 .. exposure_baseline_header.len {
		buf << exposure_baseline_header[i]
	}
	for key in r.keys {
		for i in 0 .. key.len {
			buf << key[i]
		}
		buf << `\n`
	}
	return buf.bytestr()
}

// ExposureBaselineDiff counts added and removed exposures; any addition violates the ratchet.
pub struct ExposureBaselineDiff {
pub:
	added   int
	removed int
}

fn compare_baseline_row(text string, start int, key string) int {
	for i in 0 .. 64 {
		if text[start + i] != key[i] {
			return if text[start + i] < key[i] { -1 } else { 1 }
		}
	}
	return 0
}

// compare_baseline rejects malformed or noncanonical baselines, then compares
// identities (canonical module, receiver, name, source path, effect), not positions.
pub fn (r &PublicUnsafeReport) compare_baseline(text string) !ExposureBaselineDiff {
	if !r.valid {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized public unsafe report')
	}
	start := exposure_baseline_header.len
	if !text.starts_with(exposure_baseline_header) || (text.len - start) % 65 != 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid public unsafe baseline header or length')
	}
	mut current := 0
	mut matches := 0
	for offset := start; offset < text.len; offset += 65 {
		for i in 0 .. 64 {
			b := text[offset + i]
			if !(b >= `0` && b <= `9`) && !(b >= `a` && b <= `f`) {
				return errors.new_literal(err_invalid_config, .invalid_input, 'invalid public unsafe baseline key')
			}
		}
		if text[offset + 64] != `\n` {
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid public unsafe baseline separator')
		}
		if offset > start {
			for i in 0 .. 64 {
				old := text[offset - 65 + i]
				now := text[offset + i]
				if old > now {
					return errors.new_literal(err_invalid_config, .invalid_input, 'public unsafe baseline is not sorted')
				}
				if old < now {
					break
				}
			}
		}
		for current < r.keys.len {
			cmp := compare_baseline_row(text, offset, r.keys[current])
			if cmp < 0 {
				break
			}
			current++
			if cmp == 0 {
				matches++
				break
			}
		}
	}
	return ExposureBaselineDiff{
		added:   r.keys.len - matches
		removed: (text.len - start) / 65 - matches
	}
}
