module api

import check
import inspect

fn rlaw_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn rlaw_source_limits() inspect.SourceLimits {
	return inspect.SourceLimits{
		max_files:      32
		max_file_bytes: 1048576
		max_tokens:     32768
		max_decls:      1024
		max_calls:      1024
		max_imports:    256
		max_body_facts: 1024
		max_findings:   512
	}
}

fn rlaw_api_limits() ApiLimits {
	return ApiLimits{
		max_symbols: 512
		max_changes: 512
	}
}

// Completely independent reference UTF-8 scalar decoder for differential testing
// (never calls production decode_utf8_units_into).
fn oracle_decode_utf8_ref(s string) []u32 {
	mut out := []u32{cap: s.len}
	mut i := 0
	for i < s.len {
		b0 := int(s[i])
		if b0 <= 0x7F {
			out << u32(b0)
			i++
		} else if b0 >= 0xC2 && b0 <= 0xDF && s.len - i >= 2 {
			b1 := int(s[i + 1])
			if b1 >= 0x80 && b1 <= 0xBF {
				out << u32(((b0 - 0xC0) << 6) + (b1 - 0x80))
				i += 2
			} else {
				out << u32(0x110000 + b0)
				i++
			}
		} else if b0 >= 0xE0 && b0 <= 0xEF && s.len - i >= 3 {
			b1 := int(s[i + 1])
			b2 := int(s[i + 2])
			lo1 := if b0 == 0xE0 { 0xA0 } else { 0x80 }
			hi1 := if b0 == 0xED { 0x9F } else { 0xBF }
			if b1 >= lo1 && b1 <= hi1 && b2 >= 0x80 && b2 <= 0xBF {
				out << u32(((b0 - 0xE0) << 12) + ((b1 - 0x80) << 6) + (b2 - 0x80))
				i += 3
			} else {
				out << u32(0x110000 + b0)
				i++
			}
		} else if b0 >= 0xF0 && b0 <= 0xF4 && s.len - i >= 4 {
			b1 := int(s[i + 1])
			b2 := int(s[i + 2])
			b3 := int(s[i + 3])
			lo1 := if b0 == 0xF0 { 0x90 } else { 0x80 }
			hi1 := if b0 == 0xF4 { 0x8F } else { 0xBF }
			if b1 >= lo1 && b1 <= hi1 && b2 >= 0x80 && b2 <= 0xBF && b3 >= 0x80 && b3 <= 0xBF {
				out << u32(((b0 - 0xF0) << 18) + ((b1 - 0x80) << 12) + ((b2 - 0x80) << 6) + (b3 - 0x80))
				i += 4
			} else {
				out << u32(0x110000 + b0)
				i++
			}
		} else {
			out << u32(0x110000 + b0)
			i++
		}
	}
	return out
}

// Independent full 2D O(m * n) Wagner-Fischer DP oracle over independently decoded Unicode units.
fn oracle_wagner_fischer_full(a string, b string) int {
	ua := oracle_decode_utf8_ref(a)
	ub := oracle_decode_utf8_ref(b)
	defer {
		unsafe {
			ua.free()
			ub.free()
		}
	}
	m := ua.len
	n := ub.len
	cols := n + 1
	mut dp := []int{len: (m + 1) * cols}
	defer {
		unsafe { dp.free() }
	}
	for i in 0 .. m + 1 {
		dp[i * cols] = i
	}
	for j in 0 .. n + 1 {
		dp[j] = j
	}
	for i in 1 .. m + 1 {
		for j in 1 .. n + 1 {
			cost := if ua[i - 1] == ub[j - 1] { 0 } else { 1 }
			del := dp[(i - 1) * cols + j] + 1
			ins := dp[i * cols + (j - 1)] + 1
			sub := dp[(i - 1) * cols + (j - 1)] + cost
			mut best := del
			if ins < best {
				best = ins
			}
			if sub < best {
				best = sub
			}
			dp[i * cols + j] = best
		}
	}
	return dp[m * cols + n]
}

fn owned_bytes_str(b0 u8, b1 u8, b2 u8, b3 u8, n int) string {
	mut buf := []u8{len: n}
	defer {
		unsafe { buf.free() }
	}
	if n >= 1 {
		buf[0] = b0
	}
	if n >= 2 {
		buf[1] = b1
	}
	if n >= 3 {
		buf[2] = b2
	}
	if n >= 4 {
		buf[3] = b3
	}
	return buf.bytestr()
}

fn test_law_utf8_boundary_scalars_and_malformed_injectivity() ! {
	// Independent boundary byte sequences: valid 3/4-byte scalars, surrogates, overlongs, >U+10FFFF, truncated, U+FFFD
	u0800 := owned_bytes_str(0xE0, 0xA0, 0x80, 0, 3)
	ud7ff := owned_bytes_str(0xED, 0x9F, 0xBF, 0, 3)
	surr := owned_bytes_str(0xED, 0xA0, 0x80, 0, 3)
	ue000 := owned_bytes_str(0xEE, 0x80, 0x80, 0, 3)
	u10000 := owned_bytes_str(0xF0, 0x90, 0x80, 0x80, 4)
	u10ffff := owned_bytes_str(0xF4, 0x8F, 0xBF, 0xBF, 4)
	gt_max := owned_bytes_str(0xF4, 0x90, 0x80, 0x80, 4)
	over3 := owned_bytes_str(0xE0, 0x80, 0x80, 0, 3)
	trunc := owned_bytes_str(0xE2, 0x82, 0, 0, 2)
	bff := owned_bytes_str(0xFF, 0, 0, 0, 1)
	bfe := owned_bytes_str(0xFE, 0, 0, 0, 1)
	ufffd := owned_bytes_str(0xEF, 0xBF, 0xBD, 0, 3)
	defer {
		unsafe {
			u0800.free()
			ud7ff.free()
			surr.free()
			ue000.free()
			u10000.free()
			u10ffff.free()
			gt_max.free()
			over3.free()
			trunc.free()
			bff.free()
			bfe.free()
			ufffd.free()
		}
	}
	assert count_utf8_units(u0800) == 1
	assert count_utf8_units(ud7ff) == 1
	assert count_utf8_units(surr) == 3
	assert count_utf8_units(ue000) == 1
	assert count_utf8_units(u10000) == 1
	assert count_utf8_units(u10ffff) == 1
	assert count_utf8_units(gt_max) == 4
	assert count_utf8_units(over3) == 3
	assert count_utf8_units(trunc) == 2

	// Valid single scalars differ by 1
	r_valid := bounded_levenshtein(u0800, u10ffff, 1)!
	assert r_valid.within_bound && r_valid.distance == 1

	// Distinct malformed bytes differ by 1, and malformed byte != actual U+FFFD
	r_mf := bounded_levenshtein(bff, bfe, 1)!
	assert r_mf.within_bound && r_mf.distance == 1
	r_rep := bounded_levenshtein(bff, ufffd, 1)!
	assert r_rep.within_bound && r_rep.distance == 1
	assert bounded_levenshtein(bff, ufffd, 0)!.within_bound == false

	// Surrogate (3 malformed units) vs valid U+D7FF (1 unit) has distance 3
	r_surr := bounded_levenshtein(surr, ud7ff, 3)!
	assert r_surr.within_bound && r_surr.distance == 3
	r_surr2 := bounded_levenshtein(surr, ud7ff, 2)!
	assert !r_surr2.within_bound && r_surr2.distance == -1
}

fn make_rand_ascii(raw_len u64, raw_chars u64, max_len int, alpha_size int) string {
	slen := int(raw_len % u64(max_len + 1))
	if slen == 0 {
		return ''
	}
	mut buf := []u8{len: slen}
	defer {
		unsafe { buf.free() }
	}
	mut bits := raw_chars
	for i in 0 .. slen {
		buf[i] = u8(`a` + int(bits % u64(alpha_size)))
		bits = (bits >> 2) ^ (bits * u64(6364136223846793005) + u64(1442695040888963407))
	}
	return buf.bytestr()
}

fn test_law_banded_levenshtein_matches_full_wagner_fischer_oracle() ! {
	seed := check.new_seed(90274, 1, .xoshiro256ss_v1) or { panic(err) }
	mut rng := seed.rng() or { panic(err) }

	for _ in 0 .. 120 {
		sa := make_rand_ascii(rng.next_u64() or { panic(err) }, rng.next_u64() or { panic(err) },
			18, 4)
		sb := make_rand_ascii(rng.next_u64() or { panic(err) }, rng.next_u64() or { panic(err) },
			18, 4)
		full_d := oracle_wagner_fischer_full(sa, sb)
		// Symmetry on full oracle
		assert full_d == oracle_wagner_fischer_full(sb, sa)

		for k in 0 .. 7 {
			res_ab := bounded_levenshtein(sa, sb, k) or {
				unsafe {
					sa.free()
					sb.free()
				}
				return err
			}
			res_ba := bounded_levenshtein(sb, sa, k) or {
				unsafe {
					sa.free()
					sb.free()
				}
				return err
			}
			assert res_ab.within_bound == (full_d <= k)
			assert res_ba.within_bound == res_ab.within_bound
			if full_d <= k {
				assert res_ab.distance == full_d
				assert res_ba.distance == full_d
			}
		}
		unsafe {
			sa.free()
			sb.free()
		}
	}

	// UTF-8 corpus differential check against full Wagner-Fischer DP
	utf8_corpus := ['café', 'cafe', 'cafés', 'naïve', 'naive', 'αβγδ', 'αβδ', 'αεγδ',
		'']
	defer {
		unsafe { (&array(&utf8_corpus)).free() }
	}
	for a in utf8_corpus {
		for b in utf8_corpus {
			full_d := oracle_wagner_fischer_full(a, b)
			for k in 0 .. 6 {
				res := bounded_levenshtein(a, b, k)!
				assert res.within_bound == (full_d <= k)
				if full_d <= k {
					assert res.distance == full_d
				}
			}
		}
	}
}

struct OracleRenamePair {
	old_idx int
	new_idx int
	dist    int
	ambig   bool
}

fn oracle_compare_pair(a OracleRenamePair, b OracleRenamePair, old_s &ApiSurface, new_s &ApiSurface) int {
	if a.dist < b.dist {
		return -1
	}
	if a.dist > b.dist {
		return 1
	}
	oa := old_s.symbols[a.old_idx]
	ob := old_s.symbols[b.old_idx]
	if oa.module_name != ob.module_name {
		return if oa.module_name < ob.module_name { -1 } else { 1 }
	}
	if int(oa.kind) != int(ob.kind) {
		return if int(oa.kind) < int(ob.kind) { -1 } else { 1 }
	}
	if oa.receiver_type != ob.receiver_type {
		return if oa.receiver_type < ob.receiver_type { -1 } else { 1 }
	}
	if oa.name != ob.name {
		return if oa.name < ob.name { -1 } else { 1 }
	}
	na := new_s.symbols[a.new_idx].name
	nb := new_s.symbols[b.new_idx].name
	if na != nb {
		return if na < nb { -1 } else { 1 }
	}
	return 0
}

// Independent return-arity helper for differential oracle (never calls production calc_return_arity).
fn oracle_return_arity(sym &Signature) int {
	if sym.kind != .fn_decl && sym.kind != .method_decl && sym.kind != .c_fn_decl {
		return 0
	}
	trimmed := sym.return_type.trim_space()
	defer {
		unsafe { trimmed.free() }
	}
	if trimmed == '' {
		return 0
	}
	if trimmed[0] != `(` || trimmed[trimmed.len - 1] != `)` {
		return 1
	}
	mut depth := 0
	mut commas := 0
	for i in 0 .. trimmed.len {
		ch := trimmed[i]
		if ch == `(` {
			depth++
		} else if ch == `)` {
			depth--
			if depth == 0 && i < trimmed.len - 1 {
				return 1
			}
		} else if depth == 1 && ch == `,` {
			commas++
		}
	}
	return commas + 1
}

struct OracleRenameResult {
mut:
	pairs      []OracleRenamePair
	ambig_syms int
}

// Independent brute-force O(R * A * m * n) pairwise oracle over all removed x added pairs.
fn oracle_suggest_renames(old_s &ApiSurface, new_s &ApiSurface, max_dist int, strict_unique bool) OracleRenameResult {
	mut rem := []int{cap: old_s.symbols.len}
	mut add := []int{cap: new_s.symbols.len}
	defer {
		unsafe {
			rem.free()
			add.free()
		}
	}
	for i in 0 .. old_s.symbols.len {
		osym := old_s.symbols[i]
		mut matched := false
		for j in 0 .. new_s.symbols.len {
			nsym := new_s.symbols[j]
			if osym.module_name == nsym.module_name && osym.receiver_type == nsym.receiver_type
				&& osym.name == nsym.name && osym.kind == nsym.kind {
				matched = true
				break
			}
		}
		if !matched {
			rem << i
		}
	}
	for j in 0 .. new_s.symbols.len {
		nsym := new_s.symbols[j]
		mut matched := false
		for i in 0 .. old_s.symbols.len {
			osym := old_s.symbols[i]
			if osym.module_name == nsym.module_name && osym.receiver_type == nsym.receiver_type
				&& osym.name == nsym.name && osym.kind == nsym.kind {
				matched = true
				break
			}
		}
		if !matched {
			add << j
		}
	}

	mut obest_d := []int{len: rem.len, init: max_int}
	mut obest_c := []int{len: rem.len}
	mut obest_a := []int{len: rem.len, init: -1}
	mut nbest_d := []int{len: add.len, init: max_int}
	mut nbest_c := []int{len: add.len}
	mut nbest_r := []int{len: add.len, init: -1}
	defer {
		unsafe {
			obest_d.free()
			obest_c.free()
			obest_a.free()
			nbest_d.free()
			nbest_c.free()
			nbest_r.free()
		}
	}

	mut all_pairs := []OracleRenamePair{cap: 64}
	unsafe { all_pairs.flags.set(.noslices) }
	defer {
		unsafe { all_pairs.free() }
	}

	for rp, oi in rem {
		osym := &old_s.symbols[oi]
		for ap, ni in add {
			nsym := &new_s.symbols[ni]
			if osym.module_name != nsym.module_name || osym.kind != nsym.kind
				|| osym.receiver_type != nsym.receiver_type || osym.params.len != nsym.params.len
				|| oracle_return_arity(osym) != oracle_return_arity(nsym) || osym.name == nsym.name {
				continue
			}
			d := oracle_wagner_fischer_full(osym.name, nsym.name)
			if d > 0 && d <= max_dist {
				if d < obest_d[rp] {
					obest_d[rp] = d
					obest_c[rp] = 1
					obest_a[rp] = ap
				} else if d == obest_d[rp] {
					obest_c[rp]++
				}
				if d < nbest_d[ap] {
					nbest_d[ap] = d
					nbest_c[ap] = 1
					nbest_r[ap] = rp
				} else if d == nbest_d[ap] {
					nbest_c[ap]++
				}
				all_pairs << OracleRenamePair{
					old_idx: oi
					new_idx: ni
					dist:    d
					ambig:   false
				}
			}
		}
	}

	mut ambig_syms := 0
	for rp in 0 .. rem.len {
		if obest_c[rp] == 0 {
			continue
		}
		ap := obest_a[rp]
		if !(obest_c[rp] == 1 && ap >= 0 && nbest_c[ap] == 1 && nbest_r[ap] == rp
			&& nbest_d[ap] == obest_d[rp]) {
			ambig_syms++
		}
	}

	// Simple O(C^2) independent insertion sort by canonical order
	for i in 1 .. all_pairs.len {
		cur := all_pairs[i]
		mut j := i - 1
		for j >= 0 && oracle_compare_pair(all_pairs[j], cur, old_s, new_s) > 0 {
			all_pairs[j + 1] = all_pairs[j]
			j--
		}
		all_pairs[j + 1] = cur
	}

	mut out := []OracleRenamePair{cap: all_pairs.len}
	unsafe { out.flags.set(.noslices) }
	if strict_unique {
		for rp, oi in rem {
			if obest_c[rp] != 1 {
				continue
			}
			ap := obest_a[rp]
			if ap < 0 || nbest_c[ap] != 1 || nbest_r[ap] != rp || nbest_d[ap] != obest_d[rp] {
				continue
			}
			out << OracleRenamePair{
				old_idx: oi
				new_idx: add[ap]
				dist:    obest_d[rp]
				ambig:   false
			}
		}
		for i in 1 .. out.len {
			cur := out[i]
			mut j := i - 1
			for j >= 0 && oracle_compare_pair(out[j], cur, old_s, new_s) > 0 {
				out[j + 1] = out[j]
				j--
			}
			out[j + 1] = cur
		}
		return OracleRenameResult{
			pairs:      out
			ambig_syms: ambig_syms
		}
	}

	mut used_r := []bool{len: old_s.symbols.len}
	mut used_a := []bool{len: new_s.symbols.len}
	defer {
		unsafe {
			used_r.free()
			used_a.free()
		}
	}
	for p in all_pairs {
		if used_r[p.old_idx] || used_a[p.new_idx] {
			continue
		}
		used_r[p.old_idx] = true
		used_a[p.new_idx] = true
		mut rp := -1
		for idx, oi in rem {
			if oi == p.old_idx {
				rp = idx
				break
			}
		}
		mut ap := -1
		for idx, ni in add {
			if ni == p.new_idx {
				ap = idx
				break
			}
		}
		is_ambig := obest_c[rp] > 1 || nbest_c[ap] > 1 || p.dist > obest_d[rp]
			|| p.dist > nbest_d[ap]
		out << OracleRenamePair{
			old_idx: p.old_idx
			new_idx: p.new_idx
			dist:    p.dist
			ambig:   is_ambig
		}
	}
	return OracleRenameResult{
		pairs:      out
		ambig_syms: ambig_syms
	}
}

fn test_law_suggest_renames_matches_full_pairwise_dp_oracle() ! {
	old_m1 := 'module core\npub fn calc_a(x int) int { return x }\npub fn calc_b(x int) int { return x }\npub fn tie_1(x int) int { return x }\npub fn tie_2(x int) int { return x }\npub fn multi(a int) (int, int) { return a, a }\npub fn kept(x int) int { return x }\npub struct Box {\npub:\n\tv int\n}\npub fn (b Box) flush_a() {}\npub fn (b Box) flush_b() {}\npub enum Mode {\n\tunset\n\tfast\n}\n'
	old_m2 := 'module net\npub fn calc_a(x int) int { return x }\npub fn dial_tcp(host string) int { return 0 }\n'

	new_m1 := 'module core\npub fn calc_aa(x int) int { return x }\npub fn calc_bx(x int) int { return x }\npub fn tie_3(x int) int { return x }\npub fn tie_4(x int) int { return x }\npub fn multi2(a int) (int, int) { return a, a }\npub fn kept(x int) int { return x }\npub fn wrong_arity(x int, y int) int { return x + y }\npub struct Box {\npub:\n\tv int\n}\npub struct Box2 {\npub:\n\tv int\n}\npub fn (b Box) flush_aa() {}\npub fn (b Box2) flush_b2() {}\npub enum Modes {\n\tunset\n\tfast\n}\n'
	new_m2 := 'module net\npub fn calc_z(x int) int { return x }\npub fn dial_udp(host string) int { return 0 }\n'

	in_old := [
		inspect.SourceInput{
			path:    'core.v'
			content: old_m1
		},
		inspect.SourceInput{
			path:    'net.v'
			content: old_m2
		},
	]
	in_new := [
		inspect.SourceInput{
			path:    'core.v'
			content: new_m1
		},
		inspect.SourceInput{
			path:    'net.v'
			content: new_m2
		},
	]
	defer {
		unsafe {
			in_old.free()
			in_new.free()
		}
	}

	mut p_old := inspect.parse_project(rlaw_pin(), in_old, rlaw_source_limits())!
	defer {
		p_old.destroy()
	}
	mut p_new := inspect.parse_project(rlaw_pin(), in_new, rlaw_source_limits())!
	defer {
		p_new.destroy()
	}
	mut s_old := extract_surface(&p_old, rlaw_api_limits())!
	defer {
		s_old.destroy()
	}
	mut s_new := extract_surface(&p_new, rlaw_api_limits())!
	defer {
		s_new.destroy()
	}

	for max_d in 1 .. 5 {
		// Check .one_to_one_greedy against brute-force oracle
		mut rep_g := suggest_renames(&s_old, &s_new, RenamePolicy{
			max_distance:    max_d
			max_suggestions: 64
			match_policy:    .one_to_one_greedy
		})!
		oracle_g := oracle_suggest_renames(&s_old, &s_new, max_d, false)
		assert rep_g.suggestion_count() == oracle_g.pairs.len
		assert rep_g.ambiguous_count() == oracle_g.ambig_syms
		for i in 0 .. oracle_g.pairs.len {
			s := rep_g.suggestion_at(i)!
			o := oracle_g.pairs[i]
			assert s.old_name == s_old.symbols[o.old_idx].name
			assert s.new_name == s_new.symbols[o.new_idx].name
			assert s.module_name == s_old.symbols[o.old_idx].module_name
			assert s.kind == s_old.symbols[o.old_idx].kind
			assert s.receiver_type == s_old.symbols[o.old_idx].receiver_type
			assert s.distance == o.dist
			assert s.ambiguous == o.ambig
		}
		rep_g.destroy()
		unsafe { oracle_g.pairs.free() }

		// Check .strict_unique_best against brute-force oracle
		mut rep_s := suggest_renames(&s_old, &s_new, RenamePolicy{
			max_distance:    max_d
			max_suggestions: 64
			match_policy:    .strict_unique_best
		})!
		oracle_s := oracle_suggest_renames(&s_old, &s_new, max_d, true)
		assert rep_s.suggestion_count() == oracle_s.pairs.len
		assert rep_s.ambiguous_count() == oracle_s.ambig_syms
		for i in 0 .. oracle_s.pairs.len {
			s := rep_s.suggestion_at(i)!
			o := oracle_s.pairs[i]
			assert s.old_name == s_old.symbols[o.old_idx].name
			assert s.new_name == s_new.symbols[o.new_idx].name
			assert s.distance == o.dist
			assert !s.ambiguous
		}
		rep_s.destroy()
		unsafe { oracle_s.pairs.free() }
	}
}
