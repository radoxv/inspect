module api

import inspect

fn law_pin() inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn law_source_limits() inspect.SourceLimits {
	return inspect.SourceLimits{
		max_files:      32
		max_file_bytes: 1048576
		max_tokens:     10000
		max_decls:      500
		max_calls:      1000
		max_imports:    200
		max_body_facts: 1000
		max_findings:   500
	}
}

fn law_api_limits() ApiLimits {
	return ApiLimits{
		max_symbols: 128
		max_changes: 128
	}
}

fn test_law_diff_reflexivity() ! {
	src := 'module demo\n\n// add sums two ints.\npub fn add(a int, b int) int {\n\treturn a + b\n}\n\n// Point is a 2D point.\npub struct Point {\npub:\n\tx int\n\ty int\n}\n'
	mut inputs := [
		inspect.SourceInput{
			path:    'demo.v'
			content: src
		},
	]
	defer {
		unsafe { inputs.free() }
	}
	mut proj := inspect.parse_project(law_pin(), inputs, law_source_limits())!
	defer {
		proj.destroy()
	}
	mut surf := extract_surface(&proj, law_api_limits())!
	defer {
		surf.destroy()
	}

	mut d := diff_surfaces(&surf, &surf, DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 32
	})!
	defer {
		d.destroy()
	}
	assert d.overall_compat() == .identical
	assert d.change_count() == 0
	assert d.is_source_compatible()
	abi_ok := d.is_abi_compatible() or {
		assert false
		return
	}
	assert abi_ok
}

fn test_law_surface_digest_invariant_to_private_bodies() ! {
	src1 := 'module demo\n\n// add sums two ints.\npub fn add(a int, b int) int {\n\treturn a + b\n}\n\nfn priv_helper() int {\n\treturn 1\n}\n'
	src2 := 'module demo\n\nfn priv_other(x int) int {\n\treturn x * 2\n}\n\n// add sums two ints.\npub fn add(a int, b int) int {\n\tmut y := a + b\n\treturn y\n}\n'

	mut in1 := [
		inspect.SourceInput{
			path:    'a.v'
			content: src1
		},
	]
	defer {
		unsafe { in1.free() }
	}
	mut p1 := inspect.parse_project(law_pin(), in1, law_source_limits())!
	defer {
		p1.destroy()
	}
	mut in2 := [
		inspect.SourceInput{
			path:    'b.v'
			content: src2
		},
	]
	defer {
		unsafe { in2.free() }
	}
	mut p2 := inspect.parse_project(law_pin(), in2, law_source_limits())!
	defer {
		p2.destroy()
	}

	mut s1 := extract_surface(&p1, law_api_limits())!
	defer {
		s1.destroy()
	}
	mut s2 := extract_surface(&p2, law_api_limits())!
	defer {
		s2.destroy()
	}

	d1 := s1.surface_digest()
	d2 := s2.surface_digest()
	assert d1.equal(d2)
}

fn test_law_source_vs_abi_orthogonality() ! {
	old_src := 'module demo\n\npub struct Header {\npub:\n\ttag u8\n\tid u64\n}\n'
	new_src := 'module demo\n\npub struct Header {\npub:\n\tid u64\n\ttag u8\n}\n'

	mut in1 := [
		inspect.SourceInput{
			path:    'h.v'
			content: old_src
		},
	]
	defer {
		unsafe { in1.free() }
	}
	mut p1 := inspect.parse_project(law_pin(), in1, law_source_limits())!
	defer {
		p1.destroy()
	}
	mut in2 := [
		inspect.SourceInput{
			path:    'h.v'
			content: new_src
		},
	]
	defer {
		unsafe { in2.free() }
	}
	mut p2 := inspect.parse_project(law_pin(), in2, law_source_limits())!
	defer {
		p2.destroy()
	}

	mut s1 := extract_surface(&p1, law_api_limits())!
	defer {
		s1.destroy()
	}
	mut s2 := extract_surface(&p2, law_api_limits())!
	defer {
		s2.destroy()
	}

	mut d := diff_surfaces(&s1, &s2, DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 16
	})!
	defer {
		d.destroy()
	}
	assert d.overall_compat() == .abi_breaking
	assert d.is_source_compatible()
	abi_ok := d.is_abi_compatible() or {
		assert false
		return
	}
	assert !abi_ok
}

fn test_law_cost_contract_weakening() ! {
	old_src := 'module demo\n\n// Cost: O(1), alloc=zero, concurrency=thread_safe, error_atomic=true\npub fn op() {}\n'
	new_src := 'module demo\n\n// Cost: O(n), alloc=unbounded, concurrency=single_owner, error_atomic=false\npub fn op() {}\n'

	mut in1 := [
		inspect.SourceInput{
			path:    'c.v'
			content: old_src
		},
	]
	defer {
		unsafe { in1.free() }
	}
	mut p1 := inspect.parse_project(law_pin(), in1, law_source_limits())!
	defer {
		p1.destroy()
	}
	mut in2 := [
		inspect.SourceInput{
			path:    'c.v'
			content: new_src
		},
	]
	defer {
		unsafe { in2.free() }
	}
	mut p2 := inspect.parse_project(law_pin(), in2, law_source_limits())!
	defer {
		p2.destroy()
	}

	mut s1 := extract_surface(&p1, law_api_limits())!
	defer {
		s1.destroy()
	}
	mut s2 := extract_surface(&p2, law_api_limits())!
	defer {
		s2.destroy()
	}

	mut d := diff_surfaces(&s1, &s2, DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 16
	})!
	defer {
		d.destroy()
	}
	assert d.overall_compat() == .behavioral_risk
	assert d.is_source_compatible()
	abi_ok := d.is_abi_compatible() or {
		assert false
		return
	}
	assert abi_ok
	assert d.change_count() == 1
	ch := d.change_at(0)!
	assert ch.kind == .cost_contract_weakened
}

fn test_law_enum_insertion_shifts_abi_and_digest_diff_never_identical() ! {
	old_src := 'module demo\n\npub enum Stage {\n\tunset\n\tfirst\n\tsecond\n}\n'
	new_src := 'module demo\n\npub enum Stage {\n\tunset\n\tinserted\n\tfirst\n\tsecond\n}\n'

	in1 := [inspect.SourceInput{
		path:    'e.v'
		content: old_src
	}]
	defer {
		unsafe { in1.free() }
	}
	in2 := [inspect.SourceInput{
		path:    'e.v'
		content: new_src
	}]
	defer {
		unsafe { in2.free() }
	}
	mut p1 := inspect.parse_project(law_pin(), in1, law_source_limits())!
	defer {
		p1.destroy()
	}
	mut p2 := inspect.parse_project(law_pin(), in2, law_source_limits())!
	defer {
		p2.destroy()
	}
	mut s1 := extract_surface(&p1, law_api_limits())!
	defer {
		s1.destroy()
	}
	mut s2 := extract_surface(&p2, law_api_limits())!
	defer {
		s2.destroy()
	}
	assert !s1.surface_digest().equal(s2.surface_digest())

	mut d := diff_surfaces(&s1, &s2, DiffPolicy{
		strictness:  .source_and_abi
		max_changes: 16
	})!
	defer {
		d.destroy()
	}
	assert d.overall_compat() != .identical
	assert d.overall_compat() == .abi_breaking
	abi_ok := d.is_abi_compatible() or {
		assert false
		return
	}
	assert !abi_ok
}
