module api

import base.errors
import check
import inspect

fn law_cache_pin_a() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn law_cache_pin_b() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000002'
		c_compiler:  'clang'
		target_os:   'windows'
		target_arch: 'x86_64'
	}
}

fn law_cache_src_limits() inspect.SourceLimits {
	return inspect.SourceLimits{
		max_files:      16
		max_file_bytes: 2 * 1024 * 1024
		max_tokens:     100000
		max_decls:      2048
		max_calls:      2048
		max_imports:    256
		max_body_facts: 2048
		max_findings:   1024
	}
}

fn law_cache_api_limits() ApiLimits {
	return ApiLimits{
		max_symbols: 2048
		max_changes: 2048
	}
}

fn law_append_str(mut buf []u8, s string) {
	for i in 0 .. s.len {
		buf << s[i]
	}
}

fn law_append_num(mut buf []u8, v int) {
	if v == 0 {
		buf << `0`
		return
	}
	mut digits := []u8{cap: 16}
	unsafe { digits.flags.set(.noslices) }
	defer {
		unsafe { digits.free() }
	}
	mut x := v
	for x > 0 {
		digits << u8(`0` + (x % 10))
		x /= 10
	}
	for i := digits.len - 1; i >= 0; i-- {
		buf << digits[i]
	}
}

fn gen_revision_source(ver int, sym_count int) string {
	mut buf := []u8{cap: sym_count * 220}
	unsafe { buf.flags.set(.noslices) }
	law_append_str(mut buf, 'module rev\n\n')
	for i in 0 .. sym_count {
		// Remove one symbol on odd versions, add one on even versions to exercise cmp < 0 and cmp > 0.
		if i == 0 && (ver % 2 == 1) {
			continue
		}
		kind_sel := i % 3
		changed := (i % 5) == 0 && ((i + ver) % 3 == 0)
		if kind_sel == 0 {
			law_append_str(mut buf, '// S_')
			law_append_num(mut buf, i)
			law_append_str(mut buf, '\npub struct S_')
			law_append_num(mut buf, i)
			law_append_str(mut buf, ' {\npub:\n')
			if changed && (ver % 2 == 1) {
				law_append_str(mut buf, '\tb u64\n\ta u8\n\tc u32\n')
			} else if changed {
				law_append_str(mut buf, '\ta u8\n\tb u64\n\tc u64\n\td u16\n')
			} else {
				law_append_str(mut buf, '\ta u8\n\tb u64\n\tc u32\n')
			}
			law_append_str(mut buf, '}\n')
		} else if kind_sel == 1 {
			law_append_str(mut buf, '// E_')
			law_append_num(mut buf, i)
			law_append_str(mut buf, '\npub enum E_')
			law_append_num(mut buf, i)
			law_append_str(mut buf, ' {\n\tunset\n')
			if changed && (ver % 2 == 1) {
				law_append_str(mut buf, '\tv2\n\tv1\n\tv3\n')
			} else if changed {
				law_append_str(mut buf, '\tv1\n\tv2\n\tv3\n\tv4\n')
			} else {
				law_append_str(mut buf, '\tv1\n\tv2\n\tv3\n')
			}
			law_append_str(mut buf, '}\n')
		} else {
			if changed && (ver >= 3) {
				law_append_str(mut buf, '// Cost: O(n), alloc=unbounded, concurrency=single_owner, error_atomic=false\n')
			} else {
				law_append_str(mut buf, '// Cost: O(1), alloc=zero, concurrency=pure_reentrant, error_atomic=true\n')
			}
			law_append_str(mut buf, 'pub fn fn_')
			law_append_num(mut buf, i)
			if changed && (ver % 2 == 0) {
				law_append_str(mut buf, '(a i64, b u32) i64 {\n\treturn 0\n}\n')
			} else {
				law_append_str(mut buf, '(a int, b u32) int {\n\treturn 0\n}\n')
			}
		}
	}
	if ver % 2 == 1 {
		law_append_str(mut buf, 'pub fn extra_v')
		law_append_num(mut buf, ver)
		law_append_str(mut buf, '() {}\n')
	}
	res := buf.bytestr()
	unsafe { buf.free() }
	return res
}

fn check_cached_matches_uncached(old_s &ApiSurface, new_s &ApiSurface, pol DiffPolicy, mut cache DiffCache) ! {
	mut ref_ok := false
	mut ref_err := 0
	mut ref_diff := ApiDiff{}
	if mut d := diff_surfaces(old_s, new_s, pol) {
		ref_ok = true
		ref_diff = d
	} else {
		ref_err = errors.code_of(err)
		errors.destroy_error(err)
	}
	defer {
		if ref_ok {
			ref_diff.destroy()
		}
	}

	mut cat_ok := false
	mut cat_err := 0
	mut cat_diff := ApiDiff{}
	if mut d := diff_surfaces_cached(old_s, new_s, pol, mut cache) {
		cat_ok = true
		cat_diff = d
	} else {
		cat_err = errors.code_of(err)
		errors.destroy_error(err)
	}
	defer {
		if cat_ok {
			cat_diff.destroy()
		}
	}

	assert ref_ok == cat_ok
	if !ref_ok {
		assert ref_err == cat_err
		return
	}
	assert ref_diff.overall_compat() == cat_diff.overall_compat()
	assert ref_diff.is_source_compatible() == cat_diff.is_source_compatible()
	assert ref_diff.abi_checked() == cat_diff.abi_checked()
	assert ref_diff.is_abi_compatible() == cat_diff.is_abi_compatible()
	assert ref_diff.change_count() == cat_diff.change_count()
	for idx in 0 .. ref_diff.change_count() {
		ca := ref_diff.change_at(idx)!
		cb := cat_diff.change_at(idx)!
		assert ca.kind == cb.kind
		assert ca.compat == cb.compat
		assert ca.symbol_name == cb.symbol_name
		assert ca.detail == cb.detail
	}
}

fn law_extract_into(mut out []ApiSurface, pin inspect.ToolchainPin, src string) ! {
	inputs := [
		inspect.SourceInput{
			path:    'rev.v'
			content: src
		},
	]!
	input_view := array{
		data:         unsafe { &inputs[0] }
		len:          1
		cap:          1
		element_size: int(sizeof(inspect.SourceInput))
		flags:        .nofree | .nogrow
	}
	mut proj := &inspect.Project{}
	defer {
		proj.destroy()
		unsafe { free(proj) }
	}
	p := inspect.parse_project(pin, unsafe { *(&[]inspect.SourceInput(&input_view)) },
		law_cache_src_limits())!
	unsafe {
		*proj = p
	}
	surf := extract_surface(proj, law_cache_api_limits())!
	out << surf
}

fn test_law_diff_cache_multi_version_differential_oracle() ! {
	num_vers := 8
	sym_count := 36
	mut surfs := []ApiSurface{cap: num_vers * 2}
	defer {
		for mut s in surfs {
			s.destroy()
		}
		unsafe { surfs.free() }
	}

	for v in 0 .. num_vers {
		src := gen_revision_source(v, sym_count)
		law_extract_into(mut surfs, law_cache_pin_a(), src) or {
			unsafe { src.free() }
			return err
		}
		law_extract_into(mut surfs, law_cache_pin_b(), src) or {
			unsafe { src.free() }
			return err
		}
		unsafe { src.free() }
	}

	// Test across small, medium, and large capacities and BOTH .fifo and .lru policies!
	caps := [1, 4, 16, 128]
	defer {
		unsafe { caps.free() }
	}
	evictions := [DiffCacheEvictionPolicy.fifo, .lru]
	defer {
		unsafe { evictions.free() }
	}

	seed := check.new_seed(72, 95, .xoshiro256ss_v1)!
	mut rng := seed.rng()!
	total_surfs := surfs.len

	for ev in evictions {
		for max_e in caps {
			mut cache := new_diff_cache(DiffCacheConfig{
				max_entries:     max_e
				eviction_policy: ev
			})!
			mut prev_total := u64(0)
			for step in 0 .. 40 {
				a := int((rng.next_u64()!) % u64(total_surfs))
				b := int((rng.next_u64()!) % u64(total_surfs))
				strict := if (step % 2) == 0 {
					DiffStrictness.source_and_abi
				} else {
					DiffStrictness.source_only
				}
				max_ch := if (step % 7) == 0 { 2 } else { 256 }
				pol := DiffPolicy{
					strictness:  strict
					max_changes: max_ch
				}
				check_cached_matches_uncached(unsafe { &surfs[a] }, unsafe { &surfs[b] },
					pol, mut cache)!
				assert_cache_internal_invariants(&cache)
				cur_total := cache.hits() + cache.misses()
				assert cur_total >= prev_total
				prev_total = cur_total
			}
			cache.destroy()
		}
	}
}

// Independent structural invariant verifier for DiffCache internal tables,
// linear-probe reachability, refcount conservation, order list, and free lists.
fn assert_cache_internal_invariants(c &DiffCache) {
	assert c.initialized
	assert c.entry_count >= 0 && c.entry_count <= c.max_entries
	assert c.entries.len <= c.max_entries
	assert c.surfaces.len <= 32
	assert c.surface_syms <= c.max_surface_syms

	// 1. Verify doubly-linked order list has exact length == entry_count and no cycles.
	mut visited_order := []bool{len: c.entries.len, init: false}
	defer {
		unsafe { visited_order.free() }
	}
	mut cur := c.head_order
	mut prev := -1
	mut order_cnt := 0
	for cur >= 0 {
		assert cur < c.entries.len
		assert !visited_order[cur]
		assert c.entries[cur].occupied
		assert c.entries[cur].prev_order == prev
		visited_order[cur] = true
		prev = cur
		cur = c.entries[cur].next_order
		order_cnt++
	}
	assert prev == c.tail_order
	assert order_cnt == c.entry_count

	// 2. Verify every occupied pair entry is reachable in open-addressed pair table,
	// and count exact references to policies and sigs.
	mut expected_pol_refs := []int{len: c.policies.len, init: 0}
	mut expected_sig_refs := []int{len: c.sigs.len, init: 0}
	defer {
		unsafe {
			expected_pol_refs.free()
			expected_sig_refs.free()
		}
	}
	mut live_entries := 0
	for slot in 0 .. c.entries.len {
		if !c.entries[slot].occupied {
			continue
		}
		live_entries++
		e := &c.entries[slot]
		found := c.find_pair_slot(e.policy_id, e.old_sig_id, e.new_sig_id, e.hash)
		assert found == slot
		expected_pol_refs[int(e.policy_id)]++
		expected_sig_refs[int(e.old_sig_id)]++
		expected_sig_refs[int(e.new_sig_id)]++
	}
	assert live_entries == c.entry_count

	// 3. Account for surface-cache references and surface_syms sum.
	mut total_sf_syms := 0
	for sf in c.surfaces {
		total_sf_syms += sf.sym_ids.len
		for sid in sf.sym_ids {
			expected_sig_refs[int(sid)]++
		}
	}
	assert total_sf_syms == c.surface_syms

	// 4. Verify exact sig refcounts, sig_table reachability, and free_sigs uniqueness.
	mut counted_live_sigs := 0
	for sid in 0 .. c.sigs.len {
		if c.sigs[sid].occupied {
			counted_live_sigs++
			assert c.sigs[sid].ref_count == expected_sig_refs[sid]
			assert c.sigs[sid].ref_count > 0
			mut pos := int(c.sigs[sid].hash & u64(c.sig_table_mask))
			mut reached := false
			for {
				s2 := c.sig_table[pos]
				if s2 < 0 {
					break
				}
				if s2 == sid {
					reached = true
					break
				}
				pos = (pos + 1) & c.sig_table_mask
			}
			assert reached
		} else {
			assert c.sigs[sid].ref_count == 0
			assert expected_sig_refs[sid] == 0
		}
	}
	assert counted_live_sigs == c.live_sigs
	assert counted_live_sigs + c.free_sigs.len == c.sigs.len
	mut seen_free_sig := []bool{len: c.sigs.len, init: false}
	defer {
		unsafe { seen_free_sig.free() }
	}
	for fsid in c.free_sigs {
		assert fsid >= 0 && fsid < c.sigs.len && !c.sigs[fsid].occupied && !seen_free_sig[fsid]
		seen_free_sig[fsid] = true
	}

	// 5. Verify exact policy refcounts and free_policies uniqueness.
	mut live_pols := 0
	for pid in 0 .. c.policies.len {
		if c.policies[pid].occupied {
			live_pols++
			assert c.policies[pid].ref_count == expected_pol_refs[pid]
			assert c.policies[pid].ref_count > 0
		} else {
			assert c.policies[pid].ref_count == 0
			assert expected_pol_refs[pid] == 0
		}
	}
	assert live_pols + c.free_policies.len == c.policies.len
	mut seen_free_pol := []bool{len: c.policies.len, init: false}
	defer {
		unsafe { seen_free_pol.free() }
	}
	for fpid in c.free_policies {
		assert fpid >= 0 && fpid < c.policies.len && !c.policies[fpid].occupied
			&& !seen_free_pol[fpid]
		seen_free_pol[fpid] = true
	}
}

fn test_law_diff_cache_surface_eviction_and_hash_table_stress() ! {
	// Generate 40 distinct surfaces (> 32 surface cache cap) to exercise BOTH the
	// 32-surface FIFO ceiling AND pair-table/sig-table rehashing (> 256 initial cap).
	mut surfs := []ApiSurface{cap: 40}
	defer {
		for mut s in surfs {
			s.destroy()
		}
		unsafe { surfs.free() }
	}
	for k in 0 .. 40 {
		mut buf := []u8{cap: 256}
		unsafe { buf.flags.set(.noslices) }
		law_append_str(mut buf, 'module stress\n\npub struct Box {\npub:\n\tf_')
		law_append_num(mut buf, k)
		law_append_str(mut buf, ' u64\n}\n\npub fn f_')
		law_append_num(mut buf, k)
		law_append_str(mut buf, '(x int) int {\n\treturn x\n}\n')
		src := buf.bytestr()
		unsafe { buf.free() }
		law_extract_into(mut surfs, law_cache_pin_a(), src) or {
			unsafe { src.free() }
			return err
		}
		unsafe { src.free() }
	}

	// 1) Capacity 64 (max_surface_syms = 256, 2 syms/surface => 40 surfaces hits 32-surface ceiling!).
	mut cache64 := new_diff_cache(DiffCacheConfig{
		max_entries:     64
		eviction_policy: .lru
	})!
	defer {
		cache64.destroy()
	}
	pol := DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 64
	}
	for i in 0 .. surfs.len {
		next := (i + 1) % surfs.len
		check_cached_matches_uncached(unsafe { &surfs[i] }, unsafe { &surfs[next] },
			pol, mut cache64)!
		check_cached_matches_uncached(unsafe { &surfs[i] }, unsafe { &surfs[i] }, pol, mut
			cache64)!
		assert_cache_internal_invariants(&cache64)
	}
	assert cache64.surfaces.len == 32
	assert cache64.evictions() > 0

	// 2) Capacity 320 (> 256 initial pair-table cap) forcing rehash_pair_table & rehash_sig_table!
	mut cache320 := new_diff_cache(DiffCacheConfig{
		max_entries:     320
		eviction_policy: .lru
	})!
	defer {
		cache320.destroy()
	}
	for a in 0 .. 26 {
		for b in a .. 26 {
			check_cached_matches_uncached(unsafe { &surfs[a] }, unsafe { &surfs[b] }, pol, mut
				cache320)!
		}
		assert_cache_internal_invariants(&cache320)
	}
	assert cache320.table.len >= 1024
	assert cache320.len() == 320 && cache320.evictions() > 0
}
