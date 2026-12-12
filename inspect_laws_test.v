module inspect

import base.errors
import check

fn law_pin() ToolchainPin {
	return ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn law_limits() SourceLimits {
	return SourceLimits{
		max_files:      16
		max_file_bytes: 1048576
		max_tokens:     10000
		max_decls:      500
		max_calls:      1000
		max_imports:    200
		max_body_facts: 1000
		max_findings:   500
	}
}

fn test_law_sha256_avalanche_and_hex_roundtrip() {
	seed := check.new_seed(42, 7, .xoshiro256ss_v1) or { panic(err) }
	mut rng := seed.rng() or { panic(err) }
	mut buf := []u8{len: 128}
	defer {
		unsafe { buf.free() }
	}
	for trial in 0 .. 25 {
		n := check.sample_bytes_into(mut rng, 1, 128, mut buf) or { panic(err) }
		view := unsafe { buf[..n] }
		d1 := sha256_bytes(view)
		assert d1.is_valid()

		h := d1.hex() or { panic(err) }
		d2 := digest_from_hex(h) or { panic(err) }
		unsafe { h.free() }
		assert d1.equal(d2)

		// Single-bit flip avalanche
		bit_idx := trial % (n * 8)
		byte_pos := bit_idx / 8
		bit_mask := u8(1) << u8(bit_idx % 8)
		buf[byte_pos] ^= bit_mask
		d_flipped := sha256_bytes(unsafe { buf[..n] })
		buf[byte_pos] ^= bit_mask
		assert !d1.equal(d_flipped)
	}
}

fn test_law_deterministic_parse_and_digest_permutation_invariance() {
	f_a := SourceInput{
		path:    'a.v'
		content: 'module alpha\n\n// foo returns 1.\npub fn foo() int {\n\treturn 1\n}\n'
	}
	f_b := SourceInput{
		path:    'b.v'
		content: 'module alpha\n\npub enum Mode {\n\tfast\n\tsafe\n}\n'
	}
	files1 := [f_a, f_b]
	mut p1 := parse_project(law_pin(), files1, law_limits()) or { panic(err) }
	unsafe { files1.free() }
	files2 := [f_b, f_a]
	mut p2 := parse_project(law_pin(), files2, law_limits()) or { panic(err) }
	unsafe { files2.free() }

	// Canonical project_digest is invariant to input file ordering
	assert p1.project_digest().equal(p2.project_digest())
	assert p1.decl_count() == p2.decl_count()

	// Every decl, unsafe site, call edge, body fact has valid 1-based span within file bounds
	for i in 0 .. p1.decl_count() {
		d := p1.decl_at(i) or { panic(err) }
		f := p1.file_at(d.span.file_index) or { panic(err) }
		assert d.span.line >= 1 && d.span.col >= 1
		assert 0 <= d.span.start_byte && d.span.start_byte <= d.span.end_byte
		assert d.span.end_byte <= f.byte_len
	}
	for i in 0 .. p1.body_fact_count() {
		bf := p1.body_fact_at(i) or { panic(err) }
		f := p1.file_at(bf.span.file_index) or { panic(err) }
		assert bf.span.line >= 1 && bf.span.col >= 1
		assert 0 <= bf.span.start_byte && bf.span.start_byte <= bf.span.end_byte
		assert bf.span.end_byte <= f.byte_len
	}
	p2.destroy()
	p1.destroy()
}

fn test_law_callgraph_conservatism_and_zero_value_fail_closed() {
	zero_cg := CallGraph{}
	assert !zero_cg.is_valid()
	assert !zero_cg.is_conservative_for_dynamic_dispatch()
	mut got_el := true
	mut el := zero_cg.callees_of(0) or {
		got_el = false
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
		EdgeList{}
	}
	if got_el {
		el.destroy()
		assert false
	}

	src := 'module m\ninterface I { step() }\nfn run(x I, cb fn ()) {\n\tx.step()\n\tcb()\n\tC.abort()\n}\n'
	files := [SourceInput{
		path:    'm.v'
		content: src
	}]
	mut proj := parse_project(law_pin(), files, law_limits()) or { panic(err) }
	unsafe { files.free() }
	mut cg := build_call_graph(&proj) or { panic(err) }
	assert cg.is_conservative_for_dynamic_dispatch()
	mut expected_unknown := 0
	for i in 0 .. cg.edge_count() {
		e := cg.edge_at(i) or { panic(err) }
		if e.callee_decl_id == -1 || e.kind == .dynamic_dispatch || e.kind == .indirect_fn_ptr
			|| e.kind == .c_ffi {
			expected_unknown++
		}
	}
	assert cg.unknown_edge_count() == expected_unknown
	assert cg.unknown_edge_count() == 3
	cg.destroy()
	proj.destroy()
}
