// Opt-in additive rename suggestion post-pass for inspect.api using local
// zero-alloc bounded Levenshtein distance and strict signature-bucket pre-filtering.
// Never modifies diff_surfaces or ApiDiff source/ABI compatibility verdicts.
module api

import base.errors
import inspect

// Hard fail-closed ceilings bounding rename working memory, pair evaluations, and DP rows.
pub const max_rename_candidates = 262_144
pub const max_rename_pair_evals = 4_000_000
pub const max_edit_string_units = 65536

// RenameMatchPolicy controls how compatible rename candidates within max_distance
// are matched into suggestions (fail-closed on .unset).
pub enum RenameMatchPolicy {
	unset
	one_to_one_greedy
	strict_unique_best
}

// RenamePolicy configures bounded edit-distance thresholds, suggestion caps,
// and ambiguity resolution for suggest_renames.
pub struct RenamePolicy {
pub:
	max_distance    int
	max_suggestions int
	match_policy    RenameMatchPolicy
}

// validate rejects invalid thresholds, caps, or .unset match_policy fail-closed.
pub fn (p RenamePolicy) validate() ! {
	if p.max_distance <= 0 || p.max_suggestions <= 0 || p.match_policy == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid rename policy')
	}
}

// EditDistanceResult reports whether two strings lie within the requested edit bound.
// When within_bound is true, distance holds the exact edit distance (0..max_distance);
// when within_bound is false, distance is -1.
pub struct EditDistanceResult {
pub:
	within_bound bool
	distance     int
}

// RenameSuggestion records one heuristic candidate rename between removed and added symbols.
pub struct RenameSuggestion {
pub:
	module_name   string
	kind          inspect.DeclKind
	receiver_type string
	old_name      string
	new_name      string
	old_symbol    string
	new_symbol    string
	distance      int
	ambiguous     bool
}

// RenameReport holds deterministic rename suggestions produced by suggest_renames.
pub struct RenameReport {
mut:
	suggestions     []RenameSuggestion
	removed_total   int
	added_total     int
	ambiguous_total int
	initialized     bool
}

struct SymbolBucketEntry {
	sym_idx      int
	param_arity  int
	return_arity int
	unit_len     int
	is_ascii     bool
}

struct RenameCandidate {
	rem_pos int
	add_pos int
	old_idx int
	new_idx int
	dist    int
}

fn free_rename_suggestions(mut items []RenameSuggestion) {
	for s in items {
		unsafe {
			s.module_name.free()
			s.receiver_type.free()
			s.old_name.free()
			s.new_name.free()
			s.old_symbol.free()
			s.new_symbol.free()
		}
	}
	unsafe { items.free() }
	items = []RenameSuggestion{}
}

fn is_ascii_str(s string) bool {
	for i in 0 .. s.len {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// decode_utf8_units_into decodes UTF-8 scalar values into out without reallocating out
// (caller sizes out.len >= s.len) and returns unit count. Malformed UTF-8 bytes map
// injectively to 0x110000 + u32(byte), preserving exact string identity and metric laws.
fn decode_utf8_units_into(s string, mut out []u32) int {
	mut i := 0
	mut n := 0
	for i < s.len {
		b0 := s[i]
		if b0 < 0x80 {
			out[n] = u32(b0)
			n++
			i++
			continue
		}
		if b0 >= 0xC2 && b0 <= 0xDF && s.len - i >= 2 {
			b1 := s[i + 1]
			if (b1 & 0xC0) == 0x80 {
				out[n] = (u32(b0 & 0x1F) << 6) | u32(b1 & 0x3F)
				n++
				i += 2
				continue
			}
		} else if b0 >= 0xE0 && b0 <= 0xEF && s.len - i >= 3 {
			b1 := s[i + 1]
			b2 := s[i + 2]
			if (b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80 && !(b0 == 0xE0 && b1 < 0xA0)
				&& !(b0 == 0xED && b1 >= 0xA0) {
				out[n] = (u32(b0 & 0x0F) << 12) | (u32(b1 & 0x3F) << 6) | u32(b2 & 0x3F)
				n++
				i += 3
				continue
			}
		} else if b0 >= 0xF0 && b0 <= 0xF4 && s.len - i >= 4 {
			b1 := s[i + 1]
			b2 := s[i + 2]
			b3 := s[i + 3]
			if (b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80 && (b3 & 0xC0) == 0x80
				&& !(b0 == 0xF0 && b1 < 0x90) && !(b0 == 0xF4 && b1 >= 0x90) {
				out[n] = (u32(b0 & 0x07) << 18) | (u32(b1 & 0x3F) << 12) | (u32(b2 & 0x3F) << 6) | u32(b3 & 0x3F)
				n++
				i += 4
				continue
			}
		}
		out[n] = u32(0x110000) + u32(b0)
		n++
		i++
	}
	return n
}

fn count_utf8_units(s string) int {
	mut i := 0
	mut n := 0
	for i < s.len {
		b0 := s[i]
		if b0 < 0x80 {
			n++
			i++
			continue
		}
		if b0 >= 0xC2 && b0 <= 0xDF && s.len - i >= 2 {
			b1 := s[i + 1]
			if (b1 & 0xC0) == 0x80 {
				n++
				i += 2
				continue
			}
		} else if b0 >= 0xE0 && b0 <= 0xEF && s.len - i >= 3 {
			b1 := s[i + 1]
			b2 := s[i + 2]
			if (b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80 && !(b0 == 0xE0 && b1 < 0xA0)
				&& !(b0 == 0xED && b1 >= 0xA0) {
				n++
				i += 3
				continue
			}
		} else if b0 >= 0xF0 && b0 <= 0xF4 && s.len - i >= 4 {
			b1 := s[i + 1]
			b2 := s[i + 2]
			b3 := s[i + 3]
			if (b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80 && (b3 & 0xC0) == 0x80
				&& !(b0 == 0xF0 && b1 < 0x90) && !(b0 == 0xF4 && b1 >= 0x90) {
				n++
				i += 4
				continue
			}
		}
		n++
		i++
	}
	return n
}

fn banded_levenshtein_ascii_buf(a string, b string, k int, mut row_a []int, mut row_b []int) int {
	if a.len < b.len {
		return banded_levenshtein_ascii_buf(b, a, k, mut row_a, mut row_b)
	}
	m := a.len
	n := b.len
	if m - n > k {
		return -1
	}
	if k == 0 {
		return if a == b { 0 } else { -1 }
	}
	if n == 0 {
		return m
	}
	inf := if k < max_int { k + 1 } else { max_int }
	for j in 0 .. n + 1 {
		row_a[j] = if j <= k { j } else { inf }
	}
	for i in 1 .. m + 1 {
		j_lo := if i > k { i - k } else { 1 }
		j_hi := if n - i > k { i + k } else { n }
		c_a := a[i - 1]
		use_b := (i & 1) == 1
		if use_b {
			row_b[0] = if i <= k { i } else { inf }
			if j_lo > 1 {
				row_b[j_lo - 1] = inf
			}
			if j_hi <= n && j_hi - (i - 1) > k {
				row_a[j_hi] = inf
			}
			mut row_min := row_b[0]
			for j in j_lo .. j_hi + 1 {
				del := if row_a[j] < inf { row_a[j] + 1 } else { inf }
				ins := if row_b[j - 1] < inf { row_b[j - 1] + 1 } else { inf }
				sub_cost := if c_a == b[j - 1] { 0 } else { 1 }
				sub := if row_a[j - 1] < inf { row_a[j - 1] + sub_cost } else { inf }
				mut best := del
				if ins < best {
					best = ins
				}
				if sub < best {
					best = sub
				}
				row_b[j] = best
				if best < row_min {
					row_min = best
				}
			}
			if row_min > k {
				return -1
			}
		} else {
			row_a[0] = if i <= k { i } else { inf }
			if j_lo > 1 {
				row_a[j_lo - 1] = inf
			}
			if j_hi <= n && j_hi - (i - 1) > k {
				row_b[j_hi] = inf
			}
			mut row_min := row_a[0]
			for j in j_lo .. j_hi + 1 {
				del := if row_b[j] < inf { row_b[j] + 1 } else { inf }
				ins := if row_a[j - 1] < inf { row_a[j - 1] + 1 } else { inf }
				sub_cost := if c_a == b[j - 1] { 0 } else { 1 }
				sub := if row_b[j - 1] < inf { row_b[j - 1] + sub_cost } else { inf }
				mut best := del
				if ins < best {
					best = ins
				}
				if sub < best {
					best = sub
				}
				row_a[j] = best
				if best < row_min {
					row_min = best
				}
			}
			if row_min > k {
				return -1
			}
		}
	}
	ans := if (m & 1) == 1 { row_b[n] } else { row_a[n] }
	return if ans <= k { ans } else { -1 }
}

fn banded_levenshtein_u32_buf(a []u32, m int, b []u32, n int, k int, mut row_a []int, mut row_b []int) int {
	if m < n {
		return banded_levenshtein_u32_buf(b, n, a, m, k, mut row_a, mut row_b)
	}
	if m - n > k {
		return -1
	}
	if k == 0 {
		if m != n {
			return -1
		}
		for i in 0 .. m {
			if a[i] != b[i] {
				return -1
			}
		}
		return 0
	}
	if n == 0 {
		return m
	}
	inf := if k < max_int { k + 1 } else { max_int }
	for j in 0 .. n + 1 {
		row_a[j] = if j <= k { j } else { inf }
	}
	for i in 1 .. m + 1 {
		j_lo := if i > k { i - k } else { 1 }
		j_hi := if n - i > k { i + k } else { n }
		c_a := a[i - 1]
		use_b := (i & 1) == 1
		if use_b {
			row_b[0] = if i <= k { i } else { inf }
			if j_lo > 1 {
				row_b[j_lo - 1] = inf
			}
			if j_hi <= n && j_hi - (i - 1) > k {
				row_a[j_hi] = inf
			}
			mut row_min := row_b[0]
			for j in j_lo .. j_hi + 1 {
				del := if row_a[j] < inf { row_a[j] + 1 } else { inf }
				ins := if row_b[j - 1] < inf { row_b[j - 1] + 1 } else { inf }
				sub_cost := if c_a == b[j - 1] { 0 } else { 1 }
				sub := if row_a[j - 1] < inf { row_a[j - 1] + sub_cost } else { inf }
				mut best := del
				if ins < best {
					best = ins
				}
				if sub < best {
					best = sub
				}
				row_b[j] = best
				if best < row_min {
					row_min = best
				}
			}
			if row_min > k {
				return -1
			}
		} else {
			row_a[0] = if i <= k { i } else { inf }
			if j_lo > 1 {
				row_a[j_lo - 1] = inf
			}
			if j_hi <= n && j_hi - (i - 1) > k {
				row_b[j_hi] = inf
			}
			mut row_min := row_a[0]
			for j in j_lo .. j_hi + 1 {
				del := if row_b[j] < inf { row_b[j] + 1 } else { inf }
				ins := if row_a[j - 1] < inf { row_a[j - 1] + 1 } else { inf }
				sub_cost := if c_a == b[j - 1] { 0 } else { 1 }
				sub := if row_b[j - 1] < inf { row_b[j - 1] + sub_cost } else { inf }
				mut best := del
				if ins < best {
					best = ins
				}
				if sub < best {
					best = sub
				}
				row_a[j] = best
				if best < row_min {
					row_min = best
				}
			}
			if row_min > k {
				return -1
			}
		}
	}
	ans := if (m & 1) == 1 { row_b[n] } else { row_a[n] }
	return if ans <= k { ans } else { -1 }
}

// bounded_levenshtein computes exact Unicode scalar Levenshtein edit distance
// up to max_distance in O(min(m, n) * (2*max_distance + 1)) time.
// Rejects negative max_distance fail-closed with err_invalid_config (90201) and
// inputs exceeding max_edit_string_units with err_limit_exceeded (90203).
pub fn bounded_levenshtein(a string, b string, max_distance int) !EditDistanceResult {
	if max_distance < 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_distance must be >= 0')
	}
	if a == b {
		return EditDistanceResult{
			within_bound: true
			distance:     0
		}
	}
	if max_distance == 0 {
		return EditDistanceResult{
			within_bound: false
			distance:     -1
		}
	}
	a_ascii := is_ascii_str(a)
	b_ascii := is_ascii_str(b)
	if a_ascii && b_ascii {
		min_len := if a.len < b.len { a.len } else { b.len }
		max_len := if a.len > b.len { a.len } else { b.len }
		if max_len > max_edit_string_units {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'string length exceeds max_edit_string_units')
		}
		if max_len - min_len > max_distance {
			return EditDistanceResult{
				within_bound: false
				distance:     -1
			}
		}
		mut row_a := []int{len: min_len + 1}
		mut row_b := []int{len: min_len + 1}
		defer {
			unsafe {
				row_a.free()
				row_b.free()
			}
		}
		d := banded_levenshtein_ascii_buf(a, b, max_distance, mut row_a, mut row_b)
		if d < 0 {
			return EditDistanceResult{
				within_bound: false
				distance:     -1
			}
		}
		return EditDistanceResult{
			within_bound: true
			distance:     d
		}
	}
	if a.len > max_edit_string_units * 4 || b.len > max_edit_string_units * 4 {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'string byte length exceeds max_edit_string_units ceiling')
	}
	mut ua := []u32{len: a.len}
	mut ub := []u32{len: b.len}
	defer {
		unsafe {
			ua.free()
			ub.free()
		}
	}
	ma := decode_utf8_units_into(a, mut ua)
	nb := decode_utf8_units_into(b, mut ub)
	min_len := if ma < nb { ma } else { nb }
	max_len := if ma > nb { ma } else { nb }
	if max_len > max_edit_string_units {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'decoded scalar length exceeds max_edit_string_units')
	}
	if max_len - min_len > max_distance {
		return EditDistanceResult{
			within_bound: false
			distance:     -1
		}
	}
	mut row_a := []int{len: min_len + 1}
	mut row_b := []int{len: min_len + 1}
	defer {
		unsafe {
			row_a.free()
			row_b.free()
		}
	}
	d := banded_levenshtein_u32_buf(ua, ma, ub, nb, max_distance, mut row_a, mut row_b)
	if d < 0 {
		return EditDistanceResult{
			within_bound: false
			distance:     -1
		}
	}
	return EditDistanceResult{
		within_bound: true
		distance:     d
	}
}

fn skip_return_comment_or_ws(rt string, pos int, end int) int {
	mut i := pos
	for i < end {
		ch := rt[i]
		if ch == ` ` || ch == `\t` || ch == `\r` || ch == `\n` {
			i++
			continue
		}
		if end - i >= 2 && ch == `/` && rt[i + 1] == `/` {
			i += 2
			for i < end && rt[i] != `\n` {
				i++
			}
			continue
		}
		if end - i >= 2 && ch == `/` && rt[i + 1] == `*` {
			i += 2
			mut nest := 1
			for i < end && nest > 0 {
				if end - i >= 2 && rt[i] == `/` && rt[i + 1] == `*` {
					nest++
					i += 2
				} else if end - i >= 2 && rt[i] == `*` && rt[i + 1] == `/` {
					nest--
					i += 2
				} else {
					i++
				}
			}
			continue
		}
		break
	}
	return i
}

fn calc_return_arity(sym &Signature) int {
	if sym.kind != .fn_decl && sym.kind != .method_decl && sym.kind != .c_fn_decl {
		return 0
	}
	rt := sym.return_type
	s := skip_return_comment_or_ws(rt, 0, rt.len)
	if s >= rt.len {
		return 0
	}
	// Find last non-whitespace/non-comment byte by scanning forward cleanly.
	mut last_tok_end := s
	mut scan := s
	for scan < rt.len {
		next_s := skip_return_comment_or_ws(rt, scan, rt.len)
		if next_s >= rt.len {
			break
		}
		scan = next_s + 1
		last_tok_end = scan
	}
	e := last_tok_end
	if s >= e {
		return 0
	}
	if rt[s] == `(` && rt[e - 1] == `)` {
		// Check whether outer '(' closes at e - 1 (multi-return tuple) while ignoring comments/literals.
		mut depth := 0
		mut outer_spans_all := true
		mut commas := 0
		mut inner_non_ws := false
		mut idx := s
		for idx < e {
			next_idx := skip_return_comment_or_ws(rt, idx, e)
			if next_idx >= e {
				break
			}
			idx = next_idx
			ch := rt[idx]
			if ch == `'` || ch == `"` {
				quote := ch
				inner_non_ws = true
				idx++
				for idx < e {
					if rt[idx] == `\\` && e - idx >= 2 {
						idx += 2
						continue
					}
					if rt[idx] == quote {
						idx++
						break
					}
					idx++
				}
				continue
			}
			if ch == `(` || ch == `[` || ch == `{` {
				if idx > s {
					inner_non_ws = true
				}
				depth++
			} else if ch == `)` || ch == `]` || ch == `}` {
				depth--
				if depth == 0 && idx < e - 1 {
					outer_spans_all = false
					break
				}
			} else if depth == 1 && ch == `,` {
				commas++
			} else if idx > s && idx < e - 1 {
				inner_non_ws = true
			}
			idx++
		}
		if outer_spans_all && depth == 0 {
			if !inner_non_ws {
				return 0
			}
			return commas + 1
		}
	}
	return 1
}

fn compare_bucket_key(a SymbolBucketEntry, syms_a []Signature, b SymbolBucketEntry, syms_b []Signature) int {
	sa := syms_a[a.sym_idx]
	sb := syms_b[b.sym_idx]
	if sa.module_name < sb.module_name {
		return -1
	}
	if sa.module_name > sb.module_name {
		return 1
	}
	if int(sa.kind) < int(sb.kind) {
		return -1
	}
	if int(sa.kind) > int(sb.kind) {
		return 1
	}
	if sa.receiver_type < sb.receiver_type {
		return -1
	}
	if sa.receiver_type > sb.receiver_type {
		return 1
	}
	if a.param_arity < b.param_arity {
		return -1
	}
	if a.param_arity > b.param_arity {
		return 1
	}
	if a.return_arity < b.return_arity {
		return -1
	}
	if a.return_arity > b.return_arity {
		return 1
	}
	return 0
}

fn compare_bucket_entry_full(a SymbolBucketEntry, b SymbolBucketEntry, syms []Signature) int {
	bk := compare_bucket_key(a, syms, b, syms)
	if bk != 0 {
		return bk
	}
	if a.unit_len < b.unit_len {
		return -1
	}
	if a.unit_len > b.unit_len {
		return 1
	}
	na := syms[a.sym_idx].name
	nb := syms[b.sym_idx].name
	if na < nb {
		return -1
	}
	if na > nb {
		return 1
	}
	return 0
}

fn sift_down_bucket_entries(mut entries []SymbolBucketEntry, syms []Signature, start int, end int) {
	if end < 1 {
		return
	}
	max_parent := (end - 1) / 2
	mut root := start
	for root <= max_parent {
		child := root * 2 + 1
		mut swap_i := root
		if compare_bucket_entry_full(entries[swap_i], entries[child], syms) < 0 {
			swap_i = child
		}
		if child < end
			&& compare_bucket_entry_full(entries[swap_i], entries[child + 1], syms) < 0 {
			swap_i = child + 1
		}
		if swap_i == root {
			return
		}
		tmp := entries[root]
		entries[root] = entries[swap_i]
		entries[swap_i] = tmp
		root = swap_i
	}
}

fn heapsort_bucket_entries(mut entries []SymbolBucketEntry, syms []Signature) {
	if entries.len < 2 {
		return
	}
	mut start := (entries.len - 2) / 2
	for start >= 0 {
		sift_down_bucket_entries(mut entries, syms, start, entries.len - 1)
		start--
	}
	mut end := entries.len - 1
	for end > 0 {
		tmp := entries[end]
		entries[end] = entries[0]
		entries[0] = tmp
		end--
		sift_down_bucket_entries(mut entries, syms, 0, end)
	}
}

fn compare_rename_candidate(a RenameCandidate, b RenameCandidate, old_syms []Signature, new_syms []Signature) int {
	if a.dist < b.dist {
		return -1
	}
	if a.dist > b.dist {
		return 1
	}
	oa := old_syms[a.old_idx]
	ob := old_syms[b.old_idx]
	if oa.module_name < ob.module_name {
		return -1
	}
	if oa.module_name > ob.module_name {
		return 1
	}
	if int(oa.kind) < int(ob.kind) {
		return -1
	}
	if int(oa.kind) > int(ob.kind) {
		return 1
	}
	if oa.receiver_type < ob.receiver_type {
		return -1
	}
	if oa.receiver_type > ob.receiver_type {
		return 1
	}
	if oa.name < ob.name {
		return -1
	}
	if oa.name > ob.name {
		return 1
	}
	na := new_syms[a.new_idx].name
	nb := new_syms[b.new_idx].name
	if na < nb {
		return -1
	}
	if na > nb {
		return 1
	}
	return 0
}

fn sift_down_candidates(mut cands []RenameCandidate, old_syms []Signature, new_syms []Signature, start int, end int) {
	if end < 1 {
		return
	}
	max_parent := (end - 1) / 2
	mut root := start
	for root <= max_parent {
		child := root * 2 + 1
		mut swap_i := root
		if compare_rename_candidate(cands[swap_i], cands[child], old_syms, new_syms) < 0 {
			swap_i = child
		}
		if child < end
			&& compare_rename_candidate(cands[swap_i], cands[child + 1], old_syms, new_syms) < 0 {
			swap_i = child + 1
		}
		if swap_i == root {
			return
		}
		tmp := cands[root]
		cands[root] = cands[swap_i]
		cands[swap_i] = tmp
		root = swap_i
	}
}

fn heapsort_candidates(mut cands []RenameCandidate, old_syms []Signature, new_syms []Signature) {
	if cands.len < 2 {
		return
	}
	mut start := (cands.len - 2) / 2
	for start >= 0 {
		sift_down_candidates(mut cands, old_syms, new_syms, start, cands.len - 1)
		start--
	}
	mut end := cands.len - 1
	for end > 0 {
		tmp := cands[end]
		cands[end] = cands[0]
		cands[0] = tmp
		end--
		sift_down_candidates(mut cands, old_syms, new_syms, 0, end)
	}
}

fn bsearch_unit_len_lower(entries []SymbolBucketEntry, start int, end int, target_len int) int {
	mut lo := start
	mut hi := end
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if entries[mid].unit_len < target_len {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo
}

// suggest_renames runs an opt-in additive rename suggestion post-pass between old_s
// and new_s without altering diff_surfaces verdicts. Candidate pairs are pre-filtered
// strictly by (module_name, kind, receiver_type, param_arity, return_arity) and length
// window before computing zero-alloc banded Levenshtein distance.
pub fn suggest_renames(old_s &ApiSurface, new_s &ApiSurface, policy RenamePolicy) !RenameReport {
	if !old_s.is_valid() || !new_s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized api surface')
	}
	policy.validate()!

	// Reject duplicate canonical symbol keys fail-closed to guarantee logical 1-to-1 matching.
	for idx in 1 .. old_s.symbols.len {
		if compare_sym_key(old_s.symbols[idx - 1], old_s.symbols[idx]) == 0 {
			return errors.new_literal(err_invalid_config, .invalid_input, 'duplicate canonical symbol key in old api surface')
		}
	}
	for idx in 1 .. new_s.symbols.len {
		if compare_sym_key(new_s.symbols[idx - 1], new_s.symbols[idx]) == 0 {
			return errors.new_literal(err_invalid_config, .invalid_input, 'duplicate canonical symbol key in new api surface')
		}
	}

	mut removed := []SymbolBucketEntry{cap: 16}
	mut added := []SymbolBucketEntry{cap: 16}
	unsafe {
		removed.flags.set(.noslices)
		added.flags.set(.noslices)
	}
	defer {
		unsafe {
			removed.free()
			added.free()
		}
	}

	// Linear merge identical to diff_surfaces to extract exact removed and added symbol sets.
	mut i := 0
	mut j := 0
	mut max_unit_len := 0
	mut max_byte_len := 0
	mut has_non_ascii := false
	for i < old_s.symbols.len && j < new_s.symbols.len {
		cmp := compare_sym_key(old_s.symbols[i], new_s.symbols[j])
		if cmp < 0 {
			sym := &old_s.symbols[i]
			ascii := is_ascii_str(sym.name)
			ulen := if ascii { sym.name.len } else { count_utf8_units(sym.name) }
			if ulen > max_unit_len {
				max_unit_len = ulen
			}
			if sym.name.len > max_byte_len {
				max_byte_len = sym.name.len
			}
			if !ascii {
				has_non_ascii = true
			}
			removed << SymbolBucketEntry{
				sym_idx:      i
				param_arity:  sym.params.len
				return_arity: calc_return_arity(sym)
				unit_len:     ulen
				is_ascii:     ascii
			}
			i++
		} else if cmp > 0 {
			sym := &new_s.symbols[j]
			ascii := is_ascii_str(sym.name)
			ulen := if ascii { sym.name.len } else { count_utf8_units(sym.name) }
			if ulen > max_unit_len {
				max_unit_len = ulen
			}
			if sym.name.len > max_byte_len {
				max_byte_len = sym.name.len
			}
			if !ascii {
				has_non_ascii = true
			}
			added << SymbolBucketEntry{
				sym_idx:      j
				param_arity:  sym.params.len
				return_arity: calc_return_arity(sym)
				unit_len:     ulen
				is_ascii:     ascii
			}
			j++
		} else {
			i++
			j++
		}
	}
	for i < old_s.symbols.len {
		sym := &old_s.symbols[i]
		ascii := is_ascii_str(sym.name)
		ulen := if ascii { sym.name.len } else { count_utf8_units(sym.name) }
		if ulen > max_unit_len {
			max_unit_len = ulen
		}
		if sym.name.len > max_byte_len {
			max_byte_len = sym.name.len
		}
		if !ascii {
			has_non_ascii = true
		}
		removed << SymbolBucketEntry{
			sym_idx:      i
			param_arity:  sym.params.len
			return_arity: calc_return_arity(sym)
			unit_len:     ulen
			is_ascii:     ascii
		}
		i++
	}
	for j < new_s.symbols.len {
		sym := &new_s.symbols[j]
		ascii := is_ascii_str(sym.name)
		ulen := if ascii { sym.name.len } else { count_utf8_units(sym.name) }
		if ulen > max_unit_len {
			max_unit_len = ulen
		}
		if sym.name.len > max_byte_len {
			max_byte_len = sym.name.len
		}
		if !ascii {
			has_non_ascii = true
		}
		added << SymbolBucketEntry{
			sym_idx:      j
			param_arity:  sym.params.len
			return_arity: calc_return_arity(sym)
			unit_len:     ulen
			is_ascii:     ascii
		}
		j++
	}

	if removed.len == 0 || added.len == 0 {
		return RenameReport{
			suggestions:     []RenameSuggestion{}
			removed_total:   removed.len
			added_total:     added.len
			ambiguous_total: 0
			initialized:     true
		}
	}

	if max_unit_len > max_edit_string_units
		|| (has_non_ascii && max_byte_len > max_edit_string_units * 4) {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'symbol name exceeds max_edit_string_units')
	}

	heapsort_bucket_entries(mut removed, old_s.symbols)
	heapsort_bucket_entries(mut added, new_s.symbols)

	// Reusable zero-alloc DP rows and optional UTF-8 decode buffers across all candidate pairs.
	decode_cap := if has_non_ascii { max_byte_len } else { 0 }
	mut row_a := []int{len: max_unit_len + 1}
	mut row_b := []int{len: max_unit_len + 1}
	mut ua_buf := []u32{len: decode_cap}
	mut ub_buf := []u32{len: decode_cap}
	defer {
		unsafe {
			row_a.free()
			row_b.free()
			ua_buf.free()
			ub_buf.free()
		}
	}

	k := policy.max_distance
	mut old_best_dist := []int{len: removed.len, init: max_int}
	mut old_best_count := []int{len: removed.len}
	mut old_best_add := []int{len: removed.len, init: -1}
	mut new_best_dist := []int{len: added.len, init: max_int}
	mut new_best_count := []int{len: added.len}
	mut new_best_rem := []int{len: added.len, init: -1}
	defer {
		unsafe {
			old_best_dist.free()
			old_best_count.free()
			old_best_add.free()
			new_best_dist.free()
			new_best_count.free()
			new_best_rem.free()
		}
	}

	mut candidates := []RenameCandidate{cap: 16}
	unsafe { candidates.flags.set(.noslices) }
	defer {
		unsafe { candidates.free() }
	}

	// Merge-join matching compatibility buckets in O((R + A) log(R + A) + valid pairs).
	mut pair_evals := 0
	mut ri := 0
	mut ai := 0
	for ri < removed.len && ai < added.len {
		cmp := compare_bucket_key(removed[ri], old_s.symbols, added[ai], new_s.symbols)
		if cmp < 0 {
			ri++
			continue
		}
		if cmp > 0 {
			ai++
			continue
		}
		r_start := ri
		for ri < removed.len
			&& compare_bucket_key(removed[r_start], old_s.symbols, removed[ri], old_s.symbols) == 0 {
			ri++
		}
		a_start := ai
		for ai < added.len
			&& compare_bucket_key(added[a_start], new_s.symbols, added[ai], new_s.symbols) == 0 {
			ai++
		}

		// Within the compatible bucket, added[a_start..ai] is sorted by (unit_len, name).
		for rp in r_start .. ri {
			rem_e := removed[rp]
			rem_name := old_s.symbols[rem_e.sym_idx].name
			min_len := if rem_e.unit_len > k { rem_e.unit_len - k } else { 0 }
			max_len := if rem_e.unit_len <= max_int - k { rem_e.unit_len + k } else { max_int }
			mut ap := bsearch_unit_len_lower(added, a_start, ai, min_len)
			mut rem_decoded := false
			mut rem_u_len := 0
			for ap < ai && added[ap].unit_len <= max_len {
				if pair_evals >= max_rename_pair_evals {
					return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'rename pair evaluation count exceeds max_rename_pair_evals')
				}
				pair_evals++
				add_e := added[ap]
				add_name := new_s.symbols[add_e.sym_idx].name
				if rem_name == add_name {
					ap++
					continue
				}
				mut dist := -1
				if rem_e.is_ascii && add_e.is_ascii {
					dist = banded_levenshtein_ascii_buf(rem_name, add_name, k, mut row_a, mut
						row_b)
				} else {
					if !rem_decoded {
						rem_u_len = decode_utf8_units_into(rem_name, mut ua_buf)
						rem_decoded = true
					}
					add_u_len := decode_utf8_units_into(add_name, mut ub_buf)
					dist = banded_levenshtein_u32_buf(ua_buf, rem_u_len, ub_buf, add_u_len,
						k, mut row_a, mut row_b)
				}
				if dist > 0 && dist <= k {
					if dist < old_best_dist[rp] {
						old_best_dist[rp] = dist
						old_best_count[rp] = 1
						old_best_add[rp] = ap
					} else if dist == old_best_dist[rp] {
						old_best_count[rp]++
					}
					if dist < new_best_dist[ap] {
						new_best_dist[ap] = dist
						new_best_count[ap] = 1
						new_best_rem[ap] = rp
					} else if dist == new_best_dist[ap] {
						new_best_count[ap]++
					}
					if policy.match_policy == .one_to_one_greedy {
						if candidates.len >= max_rename_candidates {
							return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'rename candidate count exceeds max_rename_candidates')
						}
						candidates << RenameCandidate{
							rem_pos: rp
							add_pos: ap
							old_idx: rem_e.sym_idx
							new_idx: add_e.sym_idx
							dist:    dist
						}
					}
				}
				ap++
			}
		}
	}

	mut suggestions := []RenameSuggestion{cap: 16}
	unsafe { suggestions.flags.set(.noslices) }
	mut ok := false
	defer {
		if !ok {
			free_rename_suggestions(mut suggestions)
		}
	}

	mut ambiguous_total := 0
	for rp in 0 .. removed.len {
		if old_best_count[rp] == 0 {
			continue
		}
		best_ap := old_best_add[rp]
		is_mutually_unique := old_best_count[rp] == 1 && best_ap >= 0
			&& new_best_count[best_ap] == 1 && new_best_rem[best_ap] == rp
			&& new_best_dist[best_ap] == old_best_dist[rp]
		if !is_mutually_unique {
			ambiguous_total++
		}
	}

	if policy.match_policy == .strict_unique_best {
		mut unique_cands := []RenameCandidate{cap: 16}
		unsafe { unique_cands.flags.set(.noslices) }
		defer {
			unsafe { unique_cands.free() }
		}
		for rp in 0 .. removed.len {
			if old_best_count[rp] != 1 {
				continue
			}
			ap := old_best_add[rp]
			if ap < 0 || new_best_count[ap] != 1 || new_best_rem[ap] != rp
				|| new_best_dist[ap] != old_best_dist[rp] {
				continue
			}
			unique_cands << RenameCandidate{
				rem_pos: rp
				add_pos: ap
				old_idx: removed[rp].sym_idx
				new_idx: added[ap].sym_idx
				dist:    old_best_dist[rp]
			}
		}
		heapsort_candidates(mut unique_cands, old_s.symbols, new_s.symbols)
		if unique_cands.len > policy.max_suggestions {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'rename suggestion count exceeds max_suggestions')
		}
		for c in unique_cands {
			osym := &old_s.symbols[c.old_idx]
			nsym := &new_s.symbols[c.new_idx]
			suggestions << RenameSuggestion{
				module_name:   clone_str(osym.module_name)
				kind:          osym.kind
				receiver_type: clone_str(osym.receiver_type)
				old_name:      clone_str(osym.name)
				new_name:      clone_str(nsym.name)
				old_symbol:    format_sym_name(osym)
				new_symbol:    format_sym_name(nsym)
				distance:      c.dist
				ambiguous:     false
			}
		}
	} else {
		heapsort_candidates(mut candidates, old_s.symbols, new_s.symbols)
		mut used_rem := []bool{len: removed.len}
		mut used_add := []bool{len: added.len}
		defer {
			unsafe {
				used_rem.free()
				used_add.free()
			}
		}
		for c in candidates {
			if used_rem[c.rem_pos] || used_add[c.add_pos] {
				continue
			}
			if suggestions.len + 1 > policy.max_suggestions {
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'rename suggestion count exceeds max_suggestions')
			}
			used_rem[c.rem_pos] = true
			used_add[c.add_pos] = true
			is_ambig := old_best_count[c.rem_pos] > 1 || new_best_count[c.add_pos] > 1
				|| c.dist > old_best_dist[c.rem_pos] || c.dist > new_best_dist[c.add_pos]
			osym := &old_s.symbols[c.old_idx]
			nsym := &new_s.symbols[c.new_idx]
			suggestions << RenameSuggestion{
				module_name:   clone_str(osym.module_name)
				kind:          osym.kind
				receiver_type: clone_str(osym.receiver_type)
				old_name:      clone_str(osym.name)
				new_name:      clone_str(nsym.name)
				old_symbol:    format_sym_name(osym)
				new_symbol:    format_sym_name(nsym)
				distance:      c.dist
				ambiguous:     is_ambig
			}
		}
	}

	ok = true
	return RenameReport{
		suggestions:     suggestions
		removed_total:   removed.len
		added_total:     added.len
		ambiguous_total: ambiguous_total
		initialized:     true
	}
}

// is_valid reports whether r is initialized.
pub fn (r &RenameReport) is_valid() bool {
	return r.initialized
}

// suggestion_count returns the number of emitted rename suggestions.
pub fn (r &RenameReport) suggestion_count() int {
	return r.suggestions.len
}

// suggestion_at returns a non-owning borrowed view of suggestion at index.
pub fn (r &RenameReport) suggestion_at(index int) !RenameSuggestion {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized rename report')
	}
	if index < 0 || index >= r.suggestions.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'rename suggestion index out of bounds')
	}
	return r.suggestions[index]
}

// removed_count returns the total number of removed symbols examined.
pub fn (r &RenameReport) removed_count() int {
	return r.removed_total
}

// added_count returns the total number of added symbols examined.
pub fn (r &RenameReport) added_count() int {
	return r.added_total
}

// ambiguous_count returns the count of removed symbols with tied or contested best matches.
pub fn (r &RenameReport) ambiguous_count() int {
	return r.ambiguous_total
}

// is_complete_rename_proof always returns false: edit-distance suggestions are heuristic
// hints and never waive .source_breaking API compatibility verdicts.
pub fn (r &RenameReport) is_complete_rename_proof() bool {
	return false
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut r RenameReport) destroy() {
	if !r.initialized {
		return
	}
	free_rename_suggestions(mut r.suggestions)
	r.removed_total = 0
	r.added_total = 0
	r.ambiguous_total = 0
	r.initialized = false
}
