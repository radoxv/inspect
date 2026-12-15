module api

import base.errors
import inspect

fn rename_test_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn rename_source_limits() inspect.SourceLimits {
	return inspect.SourceLimits{
		max_files:      32
		max_file_bytes: 1048576
		max_tokens:     16384
		max_decls:      512
		max_calls:      1024
		max_imports:    256
		max_body_facts: 1024
		max_findings:   512
	}
}

fn rename_api_limits() ApiLimits {
	return ApiLimits{
		max_symbols: 256
		max_changes: 256
	}
}

fn test_rename_zero_values_and_invalid_policies_fail_closed() {
	mut zero_r := RenameReport{}
	assert !zero_r.is_valid()
	assert zero_r.suggestion_count() == 0
	assert zero_r.removed_count() == 0
	assert zero_r.added_count() == 0
	assert zero_r.ambiguous_count() == 0
	assert !zero_r.is_complete_rename_proof()
	zero_r.destroy()
	zero_r.destroy()

	if _ := zero_r.suggestion_at(0) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	mut zero_s := ApiSurface{}
	if mut rep := suggest_renames(&zero_s, &zero_s, RenamePolicy{
		max_distance:    2
		max_suggestions: 16
		match_policy:    .one_to_one_greedy
	})
	{
		rep.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}

	// Negative max_distance in bounded_levenshtein
	if _ := bounded_levenshtein('a', 'b', -1) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// Invalid RenamePolicy variants
	bad_policies := [
		RenamePolicy{
			max_distance:    0
			max_suggestions: 8
			match_policy:    .one_to_one_greedy
		},
		RenamePolicy{
			max_distance:    -2
			max_suggestions: 8
			match_policy:    .one_to_one_greedy
		},
		RenamePolicy{
			max_distance:    2
			max_suggestions: 0
			match_policy:    .one_to_one_greedy
		},
		RenamePolicy{
			max_distance:    2
			max_suggestions: 8
			match_policy:    .unset
		},
	]
	defer {
		unsafe { bad_policies.free() }
	}
	for pol in bad_policies {
		if _ := pol.validate() {
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_config
			errors.destroy_error(err)
		}
	}
}

fn test_bounded_levenshtein_ascii_utf8_and_malformed_bytes() ! {
	r0 := bounded_levenshtein('alpha', 'alpha', 0)!
	assert r0.within_bound && r0.distance == 0

	r1 := bounded_levenshtein('alpha', 'aloha', 0)!
	assert !r1.within_bound && r1.distance == -1

	r2 := bounded_levenshtein('alpha', 'aloha', 1)!
	assert r2.within_bound && r2.distance == 1

	r3 := bounded_levenshtein('kitten', 'sitting', 2)!
	assert !r3.within_bound && r3.distance == -1

	r4 := bounded_levenshtein('kitten', 'sitting', 3)!
	assert r4.within_bound && r4.distance == 3

	// UTF-8 rune distance: 'café' (5 bytes, 4 runes) vs 'cafe' (4 bytes, 4 runes) == 1
	ru := bounded_levenshtein('café', 'cafe', 1)!
	assert ru.within_bound && ru.distance == 1

	// 2-byte Greek UTF-8 ('αβγ' vs 'αδγ' == 1) and 3-byte CJK UTF-8 ('日本語' vs '日本話' == 1)
	rg := bounded_levenshtein('αβγ', 'αδγ', 1)!
	assert rg.within_bound && rg.distance == 1
	rcjk := bounded_levenshtein('日本語', '日本話', 1)!
	assert rcjk.within_bound && rcjk.distance == 1

	// Mixed long ASCII vs short UTF-8 (guards decode buffer sizing!)
	rmix := bounded_levenshtein('compute_very_long_ascii_identifier', 'café', 3)!
	assert !rmix.within_bound && rmix.distance == -1

	// Malformed UTF-8 bytes remain strictly injective (overlong NUL != real NUL)
	overlong_bytes := [u8(0xC0), 0x80]
	nul_bytes := [u8(0x00)]
	defer {
		unsafe {
			overlong_bytes.free()
			nul_bytes.free()
		}
	}
	overlong_s := overlong_bytes.bytestr()
	nul_s := nul_bytes.bytestr()
	defer {
		unsafe {
			overlong_s.free()
			nul_s.free()
		}
	}
	rmal := bounded_levenshtein(overlong_s, nul_s, 1)!
	assert !rmal.within_bound && rmal.distance == -1
	rmal2 := bounded_levenshtein(overlong_s, nul_s, 2)!
	assert rmal2.within_bound && rmal2.distance == 2
}

fn test_suggest_renames_prefilter_invariance_and_multi_return() ! {
	old_src := 'module demo\n\npub fn compute_sum(a int, b int) int {\n\treturn a + b\n}\n\npub fn pair_vals(a int) (int, string) {\n\treturn a, ""\n}\n\npub fn arity_mismatch(a int) int {\n\treturn a\n}\n\npub struct Packet {\npub:\n\tx int\n}\n\npub fn (b Packet) reset_val() {}\n'
	new_src := 'module demo\n\npub fn compute_sums(a int, b int) int {\n\treturn a + b\n}\n\npub fn pair_val(a int) (int, string) {\n\treturn a, ""\n}\n\npub fn arity_mismatch2(a int, b int) int {\n\treturn a + b\n}\n\npub fn arity_mismatch3(a int) (int, int) {\n\treturn a, a\n}\n\npub struct Packets {\npub:\n\tx int\n}\n\npub fn (b Packet) reset_vals() {}\n\npub fn (b Other) reset_val2() {}\n'

	in_old := [
		inspect.SourceInput{
			path:    'demo.v'
			content: old_src
		},
	]
	in_new := [
		inspect.SourceInput{
			path:    'demo.v'
			content: new_src
		},
	]
	defer {
		unsafe {
			in_old.free()
			in_new.free()
		}
	}
	mut p_old := inspect.parse_project(rename_test_pin(), in_old, rename_source_limits())!
	defer {
		p_old.destroy()
	}
	mut p_new := inspect.parse_project(rename_test_pin(), in_new, rename_source_limits())!
	defer {
		p_new.destroy()
	}
	mut s_old := extract_surface(&p_old, rename_api_limits())!
	defer {
		s_old.destroy()
	}
	mut s_new := extract_surface(&p_new, rename_api_limits())!
	defer {
		s_new.destroy()
	}

	// Capture ApiDiff BEFORE suggest_renames
	mut d_before := diff_surfaces(&s_old, &s_new, DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 64
	})!
	defer {
		d_before.destroy()
	}

	mut rep := suggest_renames(&s_old, &s_new, RenamePolicy{
		max_distance:    2
		max_suggestions: 32
		match_policy:    .one_to_one_greedy
	})!
	defer {
		rep.destroy()
		rep.destroy()
	}

	assert rep.is_valid()
	assert !rep.is_complete_rename_proof()
	// Expected matches (all dist=1, unambiguous):
	// 1. fn compute_sum -> compute_sums (dist 1)
	// 2. fn pair_vals -> pair_val (dist 1, return_arity=2)
	// 3. method Packet.reset_val -> Packet.reset_vals (dist 1, Other.reset_val2 filtered out!)
	// 4. struct Packet -> Packets (dist 1)
	// arity_mismatch NOT matched to arity_mismatch2 (param arity 1 vs 2) or arity_mismatch3 (return arity 1 vs 2)!
	assert rep.suggestion_count() == 4
	assert rep.ambiguous_count() == 0

	s0 := rep.suggestion_at(0)!
	assert s0.old_name == 'compute_sum' && s0.new_name == 'compute_sums' && s0.distance == 1
	assert s0.old_symbol == 'demo.compute_sum' && s0.new_symbol == 'demo.compute_sums'
	assert !s0.ambiguous

	s1 := rep.suggestion_at(1)!
	assert s1.old_name == 'pair_vals' && s1.new_name == 'pair_val' && s1.distance == 1

	s2 := rep.suggestion_at(2)!
	assert s2.kind == .method_decl && s2.receiver_type == 'Packet'
	assert s2.old_name == 'reset_val' && s2.new_name == 'reset_vals' && s2.distance == 1
	assert s2.old_symbol == 'demo.Packet.reset_val'

	s3 := rep.suggestion_at(3)!
	assert s3.kind == .struct_decl && s3.old_name == 'Packet' && s3.new_name == 'Packets'

	// Byte-for-byte ApiDiff invariance AFTER suggest_renames (both .source_and_abi and .source_only)
	mut d_after := diff_surfaces(&s_old, &s_new, DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 64
	})!
	defer {
		d_after.destroy()
	}
	assert d_before.overall_compat() == d_after.overall_compat()
	assert d_before.overall_compat() == .source_breaking
	assert d_before.is_source_compatible() == d_after.is_source_compatible()
	assert d_before.abi_checked() == d_after.abi_checked()
	assert d_before.is_abi_compatible() == d_after.is_abi_compatible()
	assert d_before.change_count() == d_after.change_count()
	for i in 0 .. d_before.change_count() {
		cb := d_before.change_at(i)!
		ca := d_after.change_at(i)!
		assert cb.kind == ca.kind
		assert cb.compat == ca.compat
		assert cb.symbol_name == ca.symbol_name
		assert cb.detail == ca.detail
	}

	mut d_src_only := diff_surfaces(&s_old, &s_new, DiffPolicy{
		strictness:  .source_only
		max_changes: 64
	})!
	defer {
		d_src_only.destroy()
	}
	assert !d_src_only.abi_checked()
	assert d_src_only.is_abi_compatible() == none
	assert !d_src_only.is_source_compatible()

	// Out-of-bounds accessor fails closed
	if _ := rep.suggestion_at(4) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}

	// max_suggestions limit exceeded fails closed
	if mut capped := suggest_renames(&s_old, &s_new, RenamePolicy{
		max_distance:    2
		max_suggestions: 2
		match_policy:    .one_to_one_greedy
	})
	{
		capped.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}

fn test_suggest_renames_cross_module_isolation_and_tie_breaking_policies() ! {
	// Cross-module isolation: mod_a.alpha vs mod_b.aloha must NOT match!
	in_old := [
		inspect.SourceInput{
			path:    'a.v'
			content: 'module mod_a\npub fn alpha(x int) int { return x }\npub fn foo1(x int) int { return x }\n'
		},
	]
	in_new := [
		inspect.SourceInput{
			path:    'a.v'
			content: 'module mod_a\npub fn foo3(x int) int { return x }\npub fn foo2(x int) int { return x }\n'
		},
		inspect.SourceInput{
			path:    'b.v'
			content: 'module mod_b\npub fn aloha(x int) int { return x }\n'
		},
	]
	defer {
		unsafe {
			in_old.free()
			in_new.free()
		}
	}
	mut p_old := inspect.parse_project(rename_test_pin(), in_old, rename_source_limits())!
	defer {
		p_old.destroy()
	}
	mut p_new := inspect.parse_project(rename_test_pin(), in_new, rename_source_limits())!
	defer {
		p_new.destroy()
	}
	mut s_old := extract_surface(&p_old, rename_api_limits())!
	defer {
		s_old.destroy()
	}
	mut s_new := extract_surface(&p_new, rename_api_limits())!
	defer {
		s_new.destroy()
	}

	// Greedy 1-to-1 breaks tie foo1 -> foo2 (since 'foo2' < 'foo3') and sets ambiguous = true
	mut rep_greedy := suggest_renames(&s_old, &s_new, RenamePolicy{
		max_distance:    1
		max_suggestions: 16
		match_policy:    .one_to_one_greedy
	})!
	defer {
		rep_greedy.destroy()
	}
	assert rep_greedy.suggestion_count() == 1
	assert rep_greedy.ambiguous_count() == 1
	sg := rep_greedy.suggestion_at(0)!
	assert sg.module_name == 'mod_a'
	assert sg.old_name == 'foo1' && sg.new_name == 'foo2' && sg.distance == 1
	assert sg.ambiguous == true

	// strict_unique_best suppresses the ambiguous tie completely
	mut rep_strict := suggest_renames(&s_old, &s_new, RenamePolicy{
		max_distance:    1
		max_suggestions: 16
		match_policy:    .strict_unique_best
	})!
	defer {
		rep_strict.destroy()
	}
	assert rep_strict.suggestion_count() == 0
	assert rep_strict.ambiguous_count() == 1
}

fn test_suggest_renames_fn_return_comments_contention_and_ownership() ! {
	// 1. Function-valued return type (arity 1) vs void (arity 0) and commented tuple (arity 2)
	fn_old := 'module demo\npub fn factory() fn (int) int { return fn (x int) int { return x } }\npub fn commented(a int) (int /* first, numeric */, string) { return a, "" }\n'
	fn_new := 'module demo\npub fn factory2() {}\npub fn factory3() fn (string) bool { return fn (s string) bool { return s == "" } }\npub fn commented2(a int) (int, string) { return a, "" }\npub fn commented3(a int) (int, int, string) { return a, a, "" }\n'
	in_fn_old := [inspect.SourceInput{
		path:    'fn.v'
		content: fn_old
	}]
	in_fn_new := [inspect.SourceInput{
		path:    'fn.v'
		content: fn_new
	}]
	defer {
		unsafe {
			in_fn_old.free()
			in_fn_new.free()
		}
	}
	mut pf_old := inspect.parse_project(rename_test_pin(), in_fn_old, rename_source_limits())!
	defer {
		pf_old.destroy()
	}
	mut pf_new := inspect.parse_project(rename_test_pin(), in_fn_new, rename_source_limits())!
	defer {
		pf_new.destroy()
	}
	mut sf_old := extract_surface(&pf_old, rename_api_limits())!
	mut sf_new := extract_surface(&pf_new, rename_api_limits())!
	mut rep_fn := suggest_renames(&sf_old, &sf_new, RenamePolicy{
		max_distance:    1
		max_suggestions: 16
		match_policy:    .one_to_one_greedy
	})!
	// Destroy BOTH surfaces BEFORE reading RenameReport to prove independent ownership under LSan!
	sf_old.destroy()
	sf_new.destroy()
	defer {
		rep_fn.destroy()
	}
	assert rep_fn.suggestion_count() == 2
	// commented -> commented2 (arity 2, NOT commented3 of arity 3); factory -> factory3 (arity 1, NOT void factory2)
	assert rep_fn.suggestion_at(0)!.old_name == 'commented'
	assert rep_fn.suggestion_at(0)!.new_name == 'commented2'
	assert rep_fn.suggestion_at(1)!.old_name == 'factory'
	assert rep_fn.suggestion_at(1)!.new_name == 'factory3'

	// 2. Many-to-one and contention chain tables:
	//    (a) {foo1, foo2} -> {foo3} (k=1): greedy emits foo1->foo3 (ambig=true, count=2); strict emits 0 (count=2)
	//    (b) {aa, ab} -> {ac, ba} (k=1): greedy emits aa->ac (ambig=true, count=2); strict emits 0 (count=2)
	//    (c) {aa, abb} -> {ab, abcd} (k=2): greedy emits aa->ab, abb->abcd (both ambig=true, count=2); strict emits 0
	in_c1_old := [inspect.SourceInput{
		path:    'c.v'
		content: 'module m1\npub fn foo1() {}\npub fn foo2() {}\n'
	}, inspect.SourceInput{
		path:    'c3.v'
		content: 'module m3\npub fn aa() {}\npub fn ab() {}\n'
	}]
	in_c1_new := [inspect.SourceInput{
		path:    'c.v'
		content: 'module m1\npub fn foo3() {}\n'
	}, inspect.SourceInput{
		path:    'c3.v'
		content: 'module m3\npub fn ac() {}\npub fn ba() {}\n'
	}]
	in_c2_old := [inspect.SourceInput{
		path:    'c2.v'
		content: 'module m2\npub fn aa() {}\npub fn abb() {}\n'
	}]
	in_c2_new := [inspect.SourceInput{
		path:    'c2.v'
		content: 'module m2\npub fn ab() {}\npub fn abcd() {}\n'
	}]
	defer {
		unsafe {
			in_c1_old.free()
			in_c1_new.free()
			in_c2_old.free()
			in_c2_new.free()
		}
	}
	mut pc_old := inspect.parse_project(rename_test_pin(), in_c1_old, rename_source_limits())!
	defer {
		pc_old.destroy()
	}
	mut pc_new := inspect.parse_project(rename_test_pin(), in_c1_new, rename_source_limits())!
	defer {
		pc_new.destroy()
	}
	mut sc_old := extract_surface(&pc_old, rename_api_limits())!
	defer {
		sc_old.destroy()
	}
	mut sc_new := extract_surface(&pc_new, rename_api_limits())!
	defer {
		sc_new.destroy()
	}
	mut rg1 := suggest_renames(&sc_old, &sc_new, RenamePolicy{
		max_distance:    1
		max_suggestions: 16
		match_policy:    .one_to_one_greedy
	})!
	defer {
		rg1.destroy()
	}
	assert rg1.ambiguous_count() == 4
	assert rg1.suggestion_count() == 2
	assert rg1.suggestion_at(0)!.old_name == 'foo1' && rg1.suggestion_at(0)!.new_name == 'foo3'
	assert rg1.suggestion_at(0)!.ambiguous == true
	assert rg1.suggestion_at(1)!.old_name == 'aa' && rg1.suggestion_at(1)!.new_name == 'ac'
	assert rg1.suggestion_at(1)!.ambiguous == true

	mut rs1 := suggest_renames(&sc_old, &sc_new, RenamePolicy{
		max_distance:    1
		max_suggestions: 16
		match_policy:    .strict_unique_best
	})!
	defer {
		rs1.destroy()
	}
	assert rs1.suggestion_count() == 0
	assert rs1.ambiguous_count() == 4

	mut pc2_old := inspect.parse_project(rename_test_pin(), in_c2_old, rename_source_limits())!
	defer {
		pc2_old.destroy()
	}
	mut pc2_new := inspect.parse_project(rename_test_pin(), in_c2_new, rename_source_limits())!
	defer {
		pc2_new.destroy()
	}
	mut sc2_old := extract_surface(&pc2_old, rename_api_limits())!
	defer {
		sc2_old.destroy()
	}
	mut sc2_new := extract_surface(&pc2_new, rename_api_limits())!
	defer {
		sc2_new.destroy()
	}
	mut rg2 := suggest_renames(&sc2_old, &sc2_new, RenamePolicy{
		max_distance:    2
		max_suggestions: 16
		match_policy:    .one_to_one_greedy
	})!
	defer {
		rg2.destroy()
	}
	assert rg2.ambiguous_count() == 2
	assert rg2.suggestion_count() == 2
	assert rg2.suggestion_at(0)!.old_name == 'aa' && rg2.suggestion_at(0)!.new_name == 'ab'
	assert rg2.suggestion_at(0)!.ambiguous == true
	assert rg2.suggestion_at(1)!.old_name == 'abb' && rg2.suggestion_at(1)!.new_name == 'abcd'
	assert rg2.suggestion_at(1)!.ambiguous == true

	mut rs2 := suggest_renames(&sc2_old, &sc2_new, RenamePolicy{
		max_distance:    2
		max_suggestions: 16
		match_policy:    .strict_unique_best
	})!
	defer {
		rs2.destroy()
	}
	assert rs2.suggestion_count() == 0
	assert rs2.ambiguous_count() == 2

	// 3. Duplicate canonical symbol keys fail closed with err_invalid_config (90201)
	dup_in := [inspect.SourceInput{
		path:    'd1.v'
		content: 'module dup\npub fn same() {}\n'
	}, inspect.SourceInput{
		path:    'd2.v'
		content: 'module dup\npub fn same() {}\n'
	}]
	defer {
		unsafe { dup_in.free() }
	}
	mut p_dup := inspect.parse_project(rename_test_pin(), dup_in, rename_source_limits())!
	defer {
		p_dup.destroy()
	}
	mut s_dup := extract_surface(&p_dup, rename_api_limits())!
	defer {
		s_dup.destroy()
	}
	if mut bad := suggest_renames(&s_dup, &sc_new, RenamePolicy{
		max_distance:    1
		max_suggestions: 16
		match_policy:    .one_to_one_greedy
	})
	{
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// 4. Growth past initial cap 16 (20 suggestions) + cap-error rollback under LSan
	big_old := 'module big\npub fn f00() {}\npub fn f01() {}\npub fn f02() {}\npub fn f03() {}\npub fn f04() {}\npub fn f05() {}\npub fn f06() {}\npub fn f07() {}\npub fn f08() {}\npub fn f09() {}\npub fn f10() {}\npub fn f11() {}\npub fn f12() {}\npub fn f13() {}\npub fn f14() {}\npub fn f15() {}\npub fn f16() {}\npub fn f17() {}\npub fn f18() {}\npub fn f19() {}\n'
	big_new := 'module big\npub fn g00() {}\npub fn g01() {}\npub fn g02() {}\npub fn g03() {}\npub fn g04() {}\npub fn g05() {}\npub fn g06() {}\npub fn g07() {}\npub fn g08() {}\npub fn g09() {}\npub fn g10() {}\npub fn g11() {}\npub fn g12() {}\npub fn g13() {}\npub fn g14() {}\npub fn g15() {}\npub fn g16() {}\npub fn g17() {}\npub fn g18() {}\npub fn g19() {}\n'
	in_bo := [inspect.SourceInput{
		path:    'big.v'
		content: big_old
	}]
	in_bn := [inspect.SourceInput{
		path:    'big.v'
		content: big_new
	}]
	defer {
		unsafe {
			in_bo.free()
			in_bn.free()
		}
	}
	mut pbo := inspect.parse_project(rename_test_pin(), in_bo, rename_source_limits())!
	defer {
		pbo.destroy()
	}
	mut pbn := inspect.parse_project(rename_test_pin(), in_bn, rename_source_limits())!
	defer {
		pbn.destroy()
	}
	mut sbo := extract_surface(&pbo, rename_api_limits())!
	defer {
		sbo.destroy()
	}
	mut sbn := extract_surface(&pbn, rename_api_limits())!
	defer {
		sbn.destroy()
	}
	mut r_big := suggest_renames(&sbo, &sbn, RenamePolicy{
		max_distance:    1
		max_suggestions: 20
		match_policy:    .strict_unique_best
	})!
	assert r_big.suggestion_count() == 20
	r_big.destroy()

	if mut r_cap := suggest_renames(&sbo, &sbn, RenamePolicy{
		max_distance:    1
		max_suggestions: 19
		match_policy:    .one_to_one_greedy
	})
	{
		r_cap.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}
