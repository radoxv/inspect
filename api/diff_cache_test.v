module api

import base.errors
import inspect

fn cache_pin_linux() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn cache_pin_darwin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'clang'
		target_os:   'darwin'
		target_arch: 'arm64'
	}
}

fn cache_src_limits() inspect.SourceLimits {
	return inspect.SourceLimits{
		max_files:      16
		max_file_bytes: 1048576
		max_tokens:     32768
		max_decls:      1024
		max_calls:      1024
		max_imports:    128
		max_body_facts: 1024
		max_findings:   512
	}
}

fn cache_api_limits() ApiLimits {
	return ApiLimits{
		max_symbols: 1024
		max_changes: 1024
	}
}

fn extract_into(mut out []ApiSurface, pin inspect.ToolchainPin, src string) ! {
	inputs := [
		inspect.SourceInput{
			path:    'demo.v'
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
		cache_src_limits())!
	unsafe {
		*proj = p
	}
	surf := extract_surface(proj, cache_api_limits())!
	out << surf
}

fn assert_api_diffs_identical(a &ApiDiff, b &ApiDiff) ! {
	assert a.is_valid() && b.is_valid()
	assert a.overall_compat() == b.overall_compat()
	assert a.is_source_compatible() == b.is_source_compatible()
	assert a.abi_checked() == b.abi_checked()
	assert a.is_abi_compatible() == b.is_abi_compatible()
	assert a.change_count() == b.change_count()
	for i in 0 .. a.change_count() {
		ca := a.change_at(i)!
		cb := b.change_at(i)!
		assert ca.kind == cb.kind
		assert ca.compat == cb.compat
		assert ca.symbol_name == cb.symbol_name
		assert ca.detail == cb.detail
	}
}

fn test_diff_cache_zero_value_invalid_configs_and_error_atomicity() ! {
	// Zero value accessors & fail-closed operations.
	mut zero_c := DiffCache{}
	assert !zero_c.is_valid()
	assert zero_c.len() == 0
	assert zero_c.cap() == 0
	assert zero_c.eviction_policy() == .unset
	assert zero_c.hits() == 0
	assert zero_c.misses() == 0
	assert zero_c.evictions() == 0
	if _ := zero_c.clear() {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	zero_c.destroy()
	zero_c.destroy()

	// Invalid configs fail closed.
	bad_cfgs := [
		DiffCacheConfig{},
		DiffCacheConfig{
			max_entries:     0
			eviction_policy: .lru
		},
		DiffCacheConfig{
			max_entries:     -5
			eviction_policy: .fifo
		},
		DiffCacheConfig{
			max_entries:     max_diff_cache_entries + 1
			eviction_policy: .lru
		},
		DiffCacheConfig{
			max_entries:     16
			eviction_policy: .unset
		},
	]
	defer {
		unsafe { bad_cfgs.free() }
	}
	for cfg in bad_cfgs {
		if mut c := new_diff_cache(cfg) {
			c.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_config
			errors.destroy_error(err)
		}
	}

	// Error atomicity: rejected calls leave cache stats untouched.
	mut surfs := []ApiSurface{cap: 1}
	defer {
		for mut s in surfs {
			s.destroy()
		}
		unsafe { surfs.free() }
	}
	extract_into(mut surfs, cache_pin_linux(), 'module m\n\npub fn f(x int) int {\n\treturn x\n}\n')!
	mut cache := new_diff_cache(DiffCacheConfig{
		max_entries:     8
		eviction_policy: .lru
	})!
	defer {
		cache.destroy()
	}

	// Zero surface rejected without mutating cache.
	zero_s := ApiSurface{}
	if mut d := diff_surfaces_cached(&zero_s, unsafe { &surfs[0] }, DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 16
	}, mut cache)
	{
		d.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	assert cache.len() == 0 && cache.hits() == 0 && cache.misses() == 0

	// Uninitialized cache rejected.
	if mut d := diff_surfaces_cached(unsafe { &surfs[0] }, unsafe { &surfs[0] }, DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 16
	}, mut zero_c)
	{
		d.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	// Invalid DiffPolicy rejected without mutating cache.
	if mut d := diff_surfaces_cached(unsafe { &surfs[0] }, unsafe { &surfs[0] }, DiffPolicy{
		strictness:  .unset
		max_changes: 16
	}, mut cache)
	{
		d.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	assert cache.len() == 0 && cache.hits() == 0 && cache.misses() == 0
}

fn test_diff_cache_deterministic_fifo_vs_lru_eviction() ! {
	mut surfs := []ApiSurface{cap: 3}
	defer {
		for mut s in surfs {
			s.destroy()
		}
		unsafe { surfs.free() }
	}
	extract_into(mut surfs, cache_pin_linux(), 'module m\n\npub fn a(x int) int {\n\treturn x\n}\n')!
	extract_into(mut surfs, cache_pin_linux(), 'module m\n\npub fn b(x int) int {\n\treturn x\n}\n')!
	extract_into(mut surfs, cache_pin_linux(), 'module m\n\npub fn c(x int) int {\n\treturn x\n}\n')!
	s_a := unsafe { &surfs[0] }
	s_b := unsafe { &surfs[1] }
	s_c := unsafe { &surfs[2] }
	pol := DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 16
	}

	// 1) FIFO with max_entries = 2: insert A, insert B, hit A (does NOT refresh A), insert C -> evicts A!
	mut fifo := new_diff_cache(DiffCacheConfig{
		max_entries:     2
		eviction_policy: .fifo
	})!
	defer {
		fifo.destroy()
	}
	mut d1 := diff_surfaces_cached(s_a, s_a, pol, mut fifo)!
	d1.destroy()
	mut d2 := diff_surfaces_cached(s_b, s_b, pol, mut fifo)!
	d2.destroy()
	assert fifo.len() == 2 && fifo.misses() == 2 && fifo.hits() == 0 && fifo.evictions() == 0
	mut d3 := diff_surfaces_cached(s_a, s_a, pol, mut fifo)!
	d3.destroy()
	assert fifo.hits() == 1
	mut d4 := diff_surfaces_cached(s_c, s_c, pol, mut fifo)!
	d4.destroy()
	assert fifo.len() == 2 && fifo.evictions() == 1
	// Lookup A must MISS under FIFO because A was oldest inserted.
	misses_before_a := fifo.misses()
	mut d5 := diff_surfaces_cached(s_a, s_a, pol, mut fifo)!
	d5.destroy()
	assert fifo.misses() == misses_before_a + 1

	// 2) LRU with max_entries = 2: insert A, insert B, hit A (promotes A to MRU), insert C -> evicts B!
	mut lru := new_diff_cache(DiffCacheConfig{
		max_entries:     2
		eviction_policy: .lru
	})!
	defer {
		lru.destroy()
	}
	mut l1 := diff_surfaces_cached(s_a, s_a, pol, mut lru)!
	l1.destroy()
	mut l2 := diff_surfaces_cached(s_b, s_b, pol, mut lru)!
	l2.destroy()
	mut l3 := diff_surfaces_cached(s_a, s_a, pol, mut lru)!
	l3.destroy()
	assert lru.hits() == 1
	mut l4 := diff_surfaces_cached(s_c, s_c, pol, mut lru)!
	l4.destroy()
	assert lru.len() == 2 && lru.evictions() == 1
	// Lookup A must HIT under LRU; lookup B must MISS!
	hits_before_a := lru.hits()
	mut l5 := diff_surfaces_cached(s_a, s_a, pol, mut lru)!
	l5.destroy()
	assert lru.hits() == hits_before_a + 1
	misses_before_b := lru.misses()
	mut l6 := diff_surfaces_cached(s_b, s_b, pol, mut lru)!
	l6.destroy()
	assert lru.misses() == misses_before_b + 1
}

fn test_diff_cache_strictness_toolchain_pin_and_max_changes_isolation() ! {
	old_src := 'module demo\n\npub struct Packet {\npub:\n\ta u8\n\tb u64\n}\n\npub fn calc(a int, b int) int {\n\treturn a + b\n}\n'
	new_src := 'module demo\n\npub struct Packet {\npub:\n\tb u64\n\ta u8\n}\n\npub fn calc(a i64, b f64) u64 {\n\treturn 0\n}\n'

	mut surfs := []ApiSurface{cap: 4}
	defer {
		for mut s in surfs {
			s.destroy()
		}
		unsafe { surfs.free() }
	}
	extract_into(mut surfs, cache_pin_linux(), old_src)!
	extract_into(mut surfs, cache_pin_linux(), new_src)!
	extract_into(mut surfs, cache_pin_darwin(), old_src)!
	extract_into(mut surfs, cache_pin_darwin(), new_src)!
	s_old_lin := unsafe { &surfs[0] }
	s_new_lin := unsafe { &surfs[1] }
	s_old_dar := unsafe { &surfs[2] }
	s_new_dar := unsafe { &surfs[3] }

	mut cache := new_diff_cache(DiffCacheConfig{
		max_entries:     64
		eviction_policy: .lru
	})!
	defer {
		cache.destroy()
	}

	pol_src := DiffPolicy{
		strictness:  .source_only
		max_changes: 32
	}
	pol_abi := DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 32
	}

	// Strictness isolation: source_only vs source_and_abi must NEVER cross-contaminate.
	mut ref_src := diff_surfaces(s_old_lin, s_new_lin, pol_src)!
	defer {
		ref_src.destroy()
	}
	mut ref_abi := diff_surfaces(s_old_lin, s_new_lin, pol_abi)!
	defer {
		ref_abi.destroy()
	}
	assert ref_src.change_count() != ref_abi.change_count()

	mut c_src1 := diff_surfaces_cached(s_old_lin, s_new_lin, pol_src, mut cache)!
	defer {
		c_src1.destroy()
	}
	assert_api_diffs_identical(&ref_src, &c_src1)!

	mut c_abi1 := diff_surfaces_cached(s_old_lin, s_new_lin, pol_abi, mut cache)!
	defer {
		c_abi1.destroy()
	}
	assert_api_diffs_identical(&ref_abi, &c_abi1)!

	// Second pass must HIT both strictly separated policy keys.
	hits_before := cache.hits()
	mut c_src2 := diff_surfaces_cached(s_old_lin, s_new_lin, pol_src, mut cache)!
	defer {
		c_src2.destroy()
	}
	mut c_abi2 := diff_surfaces_cached(s_old_lin, s_new_lin, pol_abi, mut cache)!
	defer {
		c_abi2.destroy()
	}
	assert_api_diffs_identical(&ref_src, &c_src2)!
	assert_api_diffs_identical(&ref_abi, &c_abi2)!
	assert cache.hits() == hits_before + 4

	// ToolchainPin isolation: darwin/arm64/clang pair must NOT hit linux/x86_64/gcc entry.
	misses_before_pin := cache.misses()
	mut c_dar := diff_surfaces_cached(s_old_dar, s_new_dar, pol_abi, mut cache)!
	defer {
		c_dar.destroy()
	}
	assert_api_diffs_identical(&ref_abi, &c_dar)!
	assert cache.misses() == misses_before_pin + 2

	// max_changes enforcement: strict transactional atomicity on both cold MISS and warm HIT!
	mut fresh := new_diff_cache(DiffCacheConfig{
		max_entries:     16
		eviction_policy: .lru
	})!
	defer {
		fresh.destroy()
	}
	// calc produces 3 changes and Packet produces 1. Tight cap max_changes = 1 fails on calc
	// and MUST leave the cold cache 100% untouched (0 entries, 0 misses, 0 surfaces, 0 sigs).
	if mut tight_miss := diff_surfaces_cached(s_old_lin, s_new_lin, DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 1
	}, mut fresh)
	{
		tight_miss.destroy()
		assert false, 'expected err_limit_exceeded on tight max_changes'
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert fresh.len() == 0 && fresh.hits() == 0 && fresh.misses() == 0 && fresh.evictions() == 0
	assert fresh.surfaces.len == 0 && fresh.live_sigs == 0

	// Full diff must now succeed with ALL 4 changes.
	mut full_ok := diff_surfaces_cached(s_old_lin, s_new_lin, pol_abi, mut fresh)!
	defer {
		full_ok.destroy()
	}
	assert_api_diffs_identical(&ref_abi, &full_ok)!
	warm_len := fresh.len()
	warm_hits := fresh.hits()
	warm_misses := fresh.misses()
	warm_ev := fresh.evictions()
	warm_head := fresh.head_order
	warm_tail := fresh.tail_order

	// Subsequent warm diff with max_changes = 2 MUST fail with err_limit_exceeded AND leave
	// hits, misses, evictions, len, and LRU order (head/tail) 100% untouched!
	if mut tight_hit := diff_surfaces_cached(s_old_lin, s_new_lin, DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 2
	}, mut fresh)
	{
		tight_hit.destroy()
		assert false, 'expected err_limit_exceeded on warm cache hit with tight max_changes'
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert fresh.len() == warm_len && fresh.hits() == warm_hits && fresh.misses() == warm_misses
	assert fresh.evictions() == warm_ev && fresh.head_order == warm_head
		&& fresh.tail_order == warm_tail

	// clear() with max_entries >= 4 (surface cache active) and 2 ToolchainPins must
	// cleanly release all surfaces, sigs, and policies and remain reusable with exact parity.
	cache.clear()!
	assert cache.is_valid() && cache.len() == 0 && cache.hits() == 0 && cache.misses() == 0
	assert cache.evictions() == 0 && cache.surfaces.len == 0 && cache.live_sigs == 0
	mut post_clr_lin := diff_surfaces_cached(s_old_lin, s_new_lin, pol_abi, mut cache)!
	defer {
		post_clr_lin.destroy()
	}
	mut post_clr_dar := diff_surfaces_cached(s_old_dar, s_new_dar, pol_abi, mut cache)!
	defer {
		post_clr_dar.destroy()
	}
	assert_api_diffs_identical(&ref_abi, &post_clr_lin)!
	assert_api_diffs_identical(&ref_abi, &post_clr_dar)!
	assert cache.len() == 4 && cache.misses() == 4 && cache.hits() == 0
}

fn test_diff_cache_doc_digest_delta_clear_and_max_entries_one() ! {
	// Parameter-name-only / doc-only delta changes surface_digest while per-symbol diff is empty.
	mut surfs := []ApiSurface{cap: 2}
	defer {
		for mut s in surfs {
			s.destroy()
		}
		unsafe { surfs.free() }
	}
	extract_into(mut surfs, cache_pin_linux(), 'module m\n\n// doc v1\npub fn add(a int, b int) int {\n\treturn a + b\n}\n')!
	extract_into(mut surfs, cache_pin_linux(), 'module m\n\n// doc v2\npub fn add(x int, y int) int {\n\treturn x + y\n}\n')!
	s1 := unsafe { &surfs[0] }
	s2 := unsafe { &surfs[1] }
	pol := DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 16
	}
	mut ref_d := diff_surfaces(s1, s2, pol)!
	defer {
		ref_d.destroy()
	}

	mut cache := new_diff_cache(DiffCacheConfig{
		max_entries:     1
		eviction_policy: .lru
	})!
	defer {
		cache.destroy()
	}
	mut c_d1 := diff_surfaces_cached(s1, s2, pol, mut cache)!
	defer {
		c_d1.destroy()
	}
	assert_api_diffs_identical(&ref_d, &c_d1)!
	assert c_d1.overall_compat() == .behavioral_risk
	assert c_d1.change_count() == 1

	// Clear resets counters and entries while keeping capacity & policy valid.
	cache.clear()!
	assert cache.is_valid()
	assert cache.len() == 0
	assert cache.cap() == 1
	assert cache.eviction_policy() == .lru
	assert cache.hits() == 0 && cache.misses() == 0 && cache.evictions() == 0

	mut c_d2 := diff_surfaces_cached(s1, s2, pol, mut cache)!
	defer {
		c_d2.destroy()
	}
	assert_api_diffs_identical(&ref_d, &c_d2)!
	assert cache.len() == 1 && cache.misses() == 1

	cache.destroy()
	cache.destroy()
	assert !cache.is_valid()
	if _ := cache.clear() {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}

fn test_diff_cache_lru_stale_hit_id_no_aba_corruption() ! {
	mut surfs := []ApiSurface{cap: 6}
	defer {
		for mut s in surfs {
			s.destroy()
		}
		unsafe { surfs.free() }
	}
	extract_into(mut surfs, cache_pin_linux(), 'module m\n\npub fn x() int { return 1 }\n')!
	extract_into(mut surfs, cache_pin_linux(), 'module m\n\npub fn y() int { return 2 }\n')!
	extract_into(mut surfs, cache_pin_linux(), 'module m\n\npub fn a() int { return 10 }\npub fn b() int { return 20 }\npub fn c() int { return 30 }\npub fn d() int { return 40 }\npub fn y() int { return 2 }\n')!
	extract_into(mut surfs, cache_pin_linux(), 'module m\n\npub fn e() int { return 50 }\n')!
	extract_into(mut surfs, cache_pin_linux(), 'module m\n\npub fn d() int { return 40 }\n')!
	extract_into(mut surfs, cache_pin_linux(), 'module m\n\npub fn c() int { return 30 }\n')!

	s_x := unsafe { &surfs[0] }
	s_y := unsafe { &surfs[1] }
	s_batch := unsafe { &surfs[2] }
	s_e := unsafe { &surfs[3] }
	s_d := unsafe { &surfs[4] }
	s_c := unsafe { &surfs[5] }

	pol := DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 16
	}
	// max_entries = 2 (< 4 so surface index is inactive); warm LRU with [x (LRU), y (MRU)].
	mut lru := new_diff_cache(DiffCacheConfig{
		max_entries:     2
		eviction_policy: .lru
	})!
	defer {
		lru.destroy()
	}
	mut d1 := diff_surfaces_cached(s_x, s_x, pol, mut lru)!
	d1.destroy()
	mut d2 := diff_surfaces_cached(s_y, s_y, pol, mut lru)!
	d2.destroy()

	// Diff [a, b, c, d, y]: a..d miss and evict x, y, a, b (recycling y's freed sig_id for c);
	// y was a Phase-1 hit but was evicted before Phase-2 reaches y, so its stale sig_id
	// must NOT falsely promote c over d (MRU)! Final LRU order MUST be [c (LRU), d (MRU)].
	mut d3 := diff_surfaces_cached(s_batch, s_batch, pol, mut lru)!
	d3.destroy()

	// Insert e: MUST evict c (LRU), retaining [d, e].
	mut d4 := diff_surfaces_cached(s_e, s_e, pol, mut lru)!
	d4.destroy()

	hits_before_d := lru.hits()
	mut d5 := diff_surfaces_cached(s_d, s_d, pol, mut lru)!
	d5.destroy()
	assert lru.hits() == hits_before_d + 1

	misses_before_c := lru.misses()
	mut d6 := diff_surfaces_cached(s_c, s_c, pol, mut lru)!
	d6.destroy()
	assert lru.misses() == misses_before_c + 1
}
