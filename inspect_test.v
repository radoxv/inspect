module inspect

import base.errors

fn sample_pin() ToolchainPin {
	return ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'c53fad0000000000000000000000000000000001'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
}

fn default_limits() SourceLimits {
	return SourceLimits{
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

fn test_sha256_nist_vectors_and_boundaries() ! {
	// Empty vector
	d_empty := sha256_bytes([]u8{})
	assert d_empty.is_valid()
	h_empty := d_empty.hex()!
	assert h_empty == 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
	unsafe { h_empty.free() }

	// "abc" vector
	abc_bytes := 'abc'.bytes()
	d_abc := sha256_bytes(abc_bytes)
	unsafe { abc_bytes.free() }
	h_abc := d_abc.hex()!
	assert h_abc == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
	unsafe { h_abc.free() }

	// 56-byte two-block boundary
	msg56 := 'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'.bytes()
	d56 := sha256_bytes(msg56)
	unsafe { msg56.free() }
	h56 := d56.hex()!
	assert h56 == '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1'
	unsafe { h56.free() }

	// 55-byte single-block boundary, 63-byte, 64-byte, and 128-byte multi-block boundaries
	mut msg55 := []u8{len: 55, init: u8(`a`)}
	d55 := sha256_bytes(msg55)
	unsafe { msg55.free() }
	h55 := d55.hex()!
	assert h55 == '9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318'
	unsafe { h55.free() }

	mut msg63 := []u8{len: 63, init: u8(`a`)}
	d63 := sha256_bytes(msg63)
	unsafe { msg63.free() }
	h63 := d63.hex()!
	assert h63 == '7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34'
	unsafe { h63.free() }

	mut msg64 := []u8{len: 64, init: u8(`a`)}
	d64 := sha256_bytes(msg64)
	unsafe { msg64.free() }
	h64 := d64.hex()!
	assert h64 == 'ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb'
	unsafe { h64.free() }

	mut msg128 := []u8{len: 128, init: u8(`a`)}
	d128 := sha256_bytes(msg128)
	unsafe { msg128.free() }
	h128 := d128.hex()!
	assert h128 == '6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e'
	unsafe { h128.free() }
}

fn test_digest_hex_and_format_atomicity() ! {
	// Invalid hex fails closed
	if _ := digest_from_hex('zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz') {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_digest
		errors.destroy_error(err)
	}

	if _ := digest_from_hex('abcd') {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_digest
		errors.destroy_error(err)
	}

	// Valid round-trip
	d := digest_from_hex('BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD')!
	mut out := []u8{len: 64}
	defer {
		unsafe { out.free() }
	}
	n := d.format_hex_into(mut out)!
	assert n == 64
	out_str := out.bytestr()
	assert out_str == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
	unsafe {
		out_str.free()
	}

	// Undersized buffer leaves sentinel bytes untouched
	mut small := []u8{len: 63, init: u8(0x5a)}
	if _ := d.format_hex_into(mut small) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	for b in small {
		assert b == u8(0x5a)
	}
	unsafe { small.free() }

	// Uninitialized digest fails closed
	mut zero_d := Digest{}
	assert !zero_d.is_valid()
	if _ := zero_d.hex() {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}

fn test_parse_project_extracts_decls_imports_facts_and_spans() {
	src := 'module demo\n\nimport base.errors\n\n// add adds two integers.\npub fn add(a int, b int) int {\n\tmut items := []int{cap: 2}\n\tdefer {\n\t\titems.destroy()\n\t}\n\titems << a\n\treturn b\n}\n\nstruct Box {\npub:\n\tval int\nmut:\n\tcount int\n}\n'
	files := [SourceInput{
		path:    'demo.v'
		content: src
	}]
	mut proj := parse_project(sample_pin(), files, default_limits()) or {
		unsafe { files.free() }
		panic(err)
	}
	unsafe { files.free() }
	assert proj.is_valid()
	assert proj.project_digest().is_valid()
	assert proj.file_count() == 1
	assert proj.decl_count() == 2

	f0 := proj.file_at(0) or { panic(err) }
	assert f0.module_name == 'demo'
	assert f0.imports.len == 1
	assert f0.imports[0].module_path == 'base.errors'

	d0 := proj.decl_at(0) or { panic(err) }
	assert d0.name == 'add'
	assert d0.kind == .fn_decl
	assert d0.visibility == .pub_vis
	assert d0.has_doc
	assert d0.params.len == 2
	assert d0.return_type == 'int'
	assert d0.span.line >= 1 && d0.span.col >= 1
	assert 0 <= d0.span.start_byte && d0.span.start_byte <= d0.span.end_byte
	assert d0.span.end_byte <= f0.byte_len

	d1 := proj.decl_at(1) or { panic(err) }
	assert d1.name == 'Box'
	assert d1.kind == .struct_decl
	assert d1.fields.len == 2
	assert d1.fields[0].is_pub && !d1.fields[0].is_mut
	assert !d1.fields[1].is_pub && d1.fields[1].is_mut

	found := proj.find_decl('demo', '', 'add') or {
		assert false
		return
	}
	assert found.id == d0.id
	assert proj.body_fact_count() >= 3

	// Idempotent double destroy
	proj.destroy()
	proj.destroy()
	assert !proj.is_valid()
}

fn test_parse_unsafe_declaration_facts() ! {
	src := 'module m
@[packed; typedef]
pub union C.Pair {
	value &int = unsafe { nil }
}
// lock retains its doc through stacked attributes.
@[unsafe]
@[direct_array_access; manualfree]
fn (p Pair) lock() {
	unsafe // separate the keyword from the brace
	{
		defer { unsafe { nil } }
	}
}
const c = (
	unsafe { nil }
)
struct Ordinary {}
'
	inputs := [SourceInput{ path: 'm.v', content: src }]
	defer { unsafe { inputs.free() } }
	mut p := parse_project(sample_pin(), inputs, default_limits())!
	defer { p.destroy() }
	pair := p.decl_at(0)!
	method := p.decl_at(1)!
	c := p.decl_at(2)!
	ordinary := p.decl_at(3)!
	assert pair.kind == .struct_decl && pair.is_union && pair.name == 'C.Pair'
	assert pair.attributes.is_packed && pair.attributes.is_typedef
	assert method.name == 'lock' && method.has_doc && method.has_unsafe_body
	assert method.attributes.is_unsafe && method.attributes.direct_array_access
		&& method.attributes.is_manualfree
	assert !c.attributes.is_unsafe && !ordinary.attributes.is_packed && !ordinary.is_union
	assert p.unsafe_site_count() == 4
	assert p.fact_gaps_count() == 0 && !p.claims_complete_safety()
	mut seen_owners := [0, 0, 0]!
	for i in 0 .. p.unsafe_site_count() {
		site := p.unsafe_site_at(i)!
		owner := p.decl_at(site.enclosing_decl_id)!
		assert site.kind == .unsafe_block
		assert owner.span.start_byte <= site.span.start_byte && site.span.end_byte <= owner.span.end_byte
		text := src[site.span.start_byte..site.span.end_byte]
		assert text == 'unsafe { nil }'
			|| text == 'unsafe // separate the keyword from the brace\n\t{\n\t\tdefer { unsafe { nil } }\n\t}'
		unsafe { text.free() }
		seen_owners[owner.id]++
	}
	assert seen_owners == [1, 2, 1]!
}

fn test_parse_rejects_unbalanced_delimiters() {
	sources := ['module m\nfn f() { unsafe { nil }', 'module m\nfn f() { unsafe { (nil } }',
		'module m\n@[unsafe\nfn f() {}', 'module m\nstruct S { field &int = unsafe { nil }',
		'module m\nconst c = unsafe { [1) }']!
	for src in sources {
		inputs := [SourceInput{ path: 'm.v', content: src }]
		if mut p := parse_project(sample_pin(), inputs, default_limits()) {
			p.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_parse_failed
			errors.destroy_error(err)
		}
		unsafe { inputs.free() }
	}
}

fn test_parse_unsafe_inventory_does_not_hide_mixed_operations() ! {
	files := [
		SourceInput{
			path:    'm.v'
			content: 'module m\nfn f() {\n unsafe { x.free(); free(p); v_realloc(p, n); a.realloc_data(n); tos5(p); &u8(p) }\n unsafe {\n  x.free()\n  *p = 1\n }\n}\n'
		},
	]
	defer { unsafe { files.free() } }
	mut p := parse_project(sample_pin(), files, default_limits())!
	defer { p.destroy() }
	block := p.unsafe_site_at(0)!
	assert block.idiom == .pointer_cast && !block.is_benign
	names := ['x.free', 'free', 'v_realloc', 'a.realloc_data', 'tos5', '&u8']!
	assert p.unsafe_site_count() == names.len + 3
	for i, name in names {
		site := p.unsafe_site_at(i + 1)!
		assert site.symbol == name && !site.is_benign
	}
	mixed := p.unsafe_site_at(names.len + 1)!
	assert mixed.kind == .unsafe_block && !mixed.is_benign
}

fn test_parse_interpolations_and_unowned_sites() ! {
	src := r"module m
__global first = unsafe { nil }
__global second = unsafe { nil }
struct Record {
	value int = unsafe { C.default_value() }
}
fn render() string {
	return 'outer ${unsafe { 'nested }' }}'
}
"
	files := [SourceInput{ path: 'm.v', content: src }]
	defer { unsafe { files.free() } }
	mut p := parse_project(sample_pin(), files, default_limits())!
	defer { p.destroy() }
	assert p.fact_gaps_count() == 2
	mut unowned := 0
	mut ffi := 0
	mut interpolation := 0
	for i in 0 .. p.unsafe_site_count() {
		site := p.unsafe_site_at(i)!
		if site.span.line == 2 || site.span.line == 3 {
			assert site.enclosing_decl_id == -1
			unowned++
		} else if site.kind == .c_call {
			assert site.symbol == 'C.default_value'
			assert p.decl_at(site.enclosing_decl_id)!.name == 'Record'
			ffi++
		} else if site.span.line == 8 {
			assert p.decl_at(site.enclosing_decl_id)!.name == 'render'
			text := src[site.span.start_byte..site.span.end_byte]
			assert text == "unsafe { 'nested }' }"
			unsafe { text.free() }
			interpolation++
		}
	}
	assert unowned == 2 && ffi == 1 && interpolation == 1
}

fn test_parse_project_fail_closed_cases() ! {
	bad_pin := ToolchainPin{
		v_version:   '0.5.3'
		v_commit:    'gggggggggggggggggggggggggggggggggggggggg'
		c_compiler:  'gcc'
		target_os:   'linux'
		target_arch: 'x86_64'
	}
	files := [SourceInput{
		path:    'a.v'
		content: 'module a\n'
	}]
	if mut p := parse_project(bad_pin, files, default_limits()) {
		p.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	unsafe { files.free() }

	dup_files := [
		SourceInput{
			path:    'a.v'
			content: 'module a\n'
		},
		SourceInput{
			path:    'a.v'
			content: 'module a\n'
		},
	]
	if mut p := parse_project(sample_pin(), dup_files, default_limits()) {
		p.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_source
		errors.destroy_error(err)
	}
	unsafe { dup_files.free() }

	mut lim := default_limits()
	lim = SourceLimits{
		max_files:      1
		max_file_bytes: lim.max_file_bytes
		max_tokens:     lim.max_tokens
		max_decls:      lim.max_decls
		max_calls:      lim.max_calls
		max_imports:    lim.max_imports
		max_body_facts: lim.max_body_facts
		max_findings:   lim.max_findings
	}
	two_files := [
		SourceInput{
			path:    'a.v'
			content: 'module a\n'
		},
		SourceInput{
			path:    'b.v'
			content: 'module a\n'
		},
	]
	if mut p := parse_project(sample_pin(), two_files, lim) {
		p.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	unsafe { two_files.free() }

	bad_comment := [SourceInput{
		path:    'bad.v'
		content: 'module a\n/* unterminated'
	}]
	if mut p := parse_project(sample_pin(), bad_comment, default_limits()) {
		p.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_parse_failed
		errors.destroy_error(err)
	}
	unsafe { bad_comment.free() }
}

fn test_callgraph_and_scan() {
	src := 'module demo\n\ninterface Runner {\n\trun()\n}\n\nfn helper() {}\n\npub fn entry(r Runner, cb fn (int) int) {\n\thelper()\n\tr.run()\n\tC.puts(0)\n\tunsafe {\n\t\t_ = cb(1)\n\t}\n}\n'
	files := [SourceInput{
		path:    'cg.v'
		content: src
	}]
	mut proj := parse_project(sample_pin(), files, default_limits()) or {
		unsafe { files.free() }
		panic(err)
	}
	unsafe { files.free() }

	mut cg := build_call_graph(&proj) or { panic(err) }
	assert cg.is_valid()
	assert cg.is_conservative_for_dynamic_dispatch()
	assert cg.project_digest().equal(proj.project_digest())
	assert cg.unknown_edge_count() == 3 // r.run() dynamic, C.puts() c_ffi, cb() indirect_fn_ptr

	entry_decl := proj.find_decl('demo', '', 'entry') or {
		assert false
		return
	}
	mut callees := cg.callees_of(entry_decl.id) or { panic(err) }
	assert callees.len() == 4
	callees.destroy()

	helper_decl := proj.find_decl('demo', '', 'helper') or {
		assert false
		return
	}
	mut callers := cg.callers_of(helper_decl.id) or { panic(err) }
	assert callers.len() == 1
	callers.destroy()
	cg.destroy()

	rules := [
		RuleSpec{
			id:       'unsafe-audit'
			kind:     .unsafe_audit
			severity: .warning
			enabled:  true
		},
		RuleSpec{
			id:       'bare-c-ffi'
			kind:     .bare_c_ffi
			severity: .error_sev
			enabled:  true
		},
	]
	cfg := ScanConfig{
		rules:            rules
		max_findings:     32
		fail_on_severity: .error_sev
	}
	mut rep := scan(&proj, cfg) or {
		unsafe { rules.free() }
		panic(err)
	}
	unsafe { rules.free() }
	assert rep.is_valid()
	assert !rep.is_complete_safety_proof()
	assert !rep.passed()
	assert rep.finding_count() >= 2
	rep.destroy()
	proj.destroy()
}

fn test_struct_fields_with_brackets_and_maps() ! {
	src := 'module demo\n\nstruct Packet {\n\tpayload []u8\n\titems   []string\n\tlookup  map[string]int\n\tfixed   [4]u8\n\topt     ?[]u8\n}\n'
	files := [SourceInput{
		path:    'pkt.v'
		content: src
	}]
	mut proj := parse_project(sample_pin(), files, default_limits()) or {
		unsafe { files.free() }
		return err
	}
	unsafe { files.free() }
	defer {
		proj.destroy()
	}

	d := proj.decl_at(0)!
	assert d.kind == .struct_decl
	assert d.fields.len == 5
	assert d.fields[0].name == 'payload' && d.fields[0].type_expr == '[]u8'
	assert d.fields[1].name == 'items' && d.fields[1].type_expr == '[]string'
	assert d.fields[2].name == 'lookup' && d.fields[2].type_expr == 'map[string]int'
	assert d.fields[3].name == 'fixed' && d.fields[3].type_expr == '[4]u8'
	assert d.fields[4].name == 'opt' && d.fields[4].type_expr == '?[]u8'
}

fn test_for_loop_forms_track_in_loop() ! {
	src := 'module demo\n\nfn loops(xs []int, mut n int) {\n\tmut a := []int{cap: 1}\n\tfor i in 0 .. n {\n\t\ta << i\n\t}\n\tfor _, x in xs {\n\t\ta << x\n\t}\n\tfor i := 0; i < n; i++ {\n\t\ta << i\n\t}\n\tfor n > 0 {\n\t\ta << n\n\t\tn--\n\t}\n}\n'
	files := [SourceInput{
		path:    'loops.v'
		content: src
	}]
	mut proj := parse_project(sample_pin(), files, default_limits()) or {
		unsafe { files.free() }
		return err
	}
	unsafe { files.free() }
	defer {
		proj.destroy()
	}

	mut in_loop_appends := 0
	for i in 0 .. proj.body_fact_count() {
		bf := proj.body_fact_at(i)!
		if bf.kind == .local_alloc && bf.symbol == '<<' && bf.in_loop {
			in_loop_appends++
		}
	}
	assert in_loop_appends == 4
}

fn test_invalid_utf8_in_second_file_no_leak() {
	mut bad_bytes := []u8{len: 2, init: u8(0xff)}
	bad_str := bad_bytes.bytestr()
	unsafe { bad_bytes.free() }
	files := [
		SourceInput{
			path:    'a.v'
			content: 'module a\nfn ok() {}\n'
		},
		SourceInput{
			path:    'b.v'
			content: bad_str
		},
	]
	if mut p := parse_project(sample_pin(), files, default_limits()) {
		p.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_source
		errors.destroy_error(err)
	}
	unsafe {
		bad_str.free()
		files.free()
	}
}

fn test_canonical_file_ordering_independent_of_input_order() ! {
	fa := SourceInput{
		path:    'a.v'
		content: 'module a\nfn alpha() int {\n\treturn 1\n}\n'
	}
	fb := SourceInput{
		path:    'b.v'
		content: 'module b\nfn beta() int {\n\treturn 2\n}\n'
	}
	ab := [fa, fb]
	ba := [fb, fa]

	mut p_ab := parse_project(sample_pin(), ab, default_limits()) or {
		unsafe {
			ab.free()
			ba.free()
		}
		return err
	}
	unsafe { ab.free() }
	defer {
		p_ab.destroy()
	}
	mut p_ba := parse_project(sample_pin(), ba, default_limits()) or {
		unsafe { ba.free() }
		return err
	}
	unsafe { ba.free() }
	defer {
		p_ba.destroy()
	}

	assert p_ab.project_digest().equal(p_ba.project_digest())
	assert p_ab.decl_count() == p_ba.decl_count()
	for i in 0 .. p_ab.decl_count() {
		da := p_ab.decl_at(i)!
		db := p_ba.decl_at(i)!
		assert da.id == db.id
		assert da.file_index == db.file_index
		assert da.name == db.name
	}
}

fn find_decl_in_file(proj &Project, path string, name string) !Decl {
	for i in 0 .. proj.decl_count() {
		d := proj.decl_at(i)!
		f := proj.file_at(d.file_index)!
		if f.path == path && d.name == name {
			return d
		}
	}
	return errors.new_literal(err_out_of_bounds, .invalid_input, 'decl not found')
}

fn test_homonymous_imported_modules_disambiguation_and_ambiguity() ! {
	fx := SourceInput{
		path:    'x/util/util.v'
		content: 'module util\npub fn helper() int {\n\treturn 1\n}\npub fn only_x() int {\n\treturn 10\n}\n'
	}
	fy := SourceInput{
		path:    'y/util/util.v'
		content: 'module util\npub fn helper() int {\n\treturn 2\n}\npub fn only_y() int {\n\treturn 20\n}\n'
	}

	// 1. Aliased imports resolve deterministically to the exact canonical module,
	// regardless of input file ordering or lexicographic module path ordering.
	f_aliased := SourceInput{
		path:    'app/main.v'
		content: 'module app\nimport x.util\nimport y.util as yutil\npub fn run() {\n\t_ = util.helper()\n\t_ = yutil.helper()\n\t_ = util.only_y()\n}\n'
	}
	perms := [
		[fx, fy, f_aliased],
		[fy, fx, f_aliased],
		[f_aliased, fy, fx],
	]
	defer {
		for p in perms {
			unsafe { p.free() }
		}
		unsafe { perms.free() }
	}
	for files in perms {
		mut proj := parse_project(sample_pin(), files, default_limits())!
		mut cg := build_call_graph(&proj) or {
			proj.destroy()
			return err
		}
		dx := find_decl_in_file(&proj, 'x/util/util.v', 'helper') or {
			cg.destroy()
			proj.destroy()
			return err
		}
		dy := find_decl_in_file(&proj, 'y/util/util.v', 'helper') or {
			cg.destroy()
			proj.destroy()
			return err
		}
		run_d := find_decl_in_file(&proj, 'app/main.v', 'run') or {
			cg.destroy()
			proj.destroy()
			return err
		}
		mut callees := cg.callees_of(run_d.id) or {
			cg.destroy()
			proj.destroy()
			return err
		}
		assert callees.len() == 3
		e0 := callees.at(0)!
		e1 := callees.at(1)!
		e2 := callees.at(2)!
		assert e0.callee_name == 'util.helper' && e0.callee_decl_id == dx.id
		assert e1.callee_name == 'yutil.helper' && e1.callee_decl_id == dy.id
		// Calling a symbol that only exists in y.util via x.util stays unresolved (-1).
		assert e2.callee_name == 'util.only_y' && e2.callee_decl_id == -1
		assert cg.unknown_edge_count() == 1
		callees.destroy()
		cg.destroy()
		proj.destroy()
	}

	// 2. Unaliased colliding imports (import x.util + import y.util) must stay
	// ambiguous (callee_decl_id == -1) independent of import order and file order.
	f_collide_xy := SourceInput{
		path:    'app/main.v'
		content: 'module app\nimport x.util\nimport y.util\npub fn run() {\n\t_ = util.helper()\n}\n'
	}
	f_collide_yx := SourceInput{
		path:    'app/main.v'
		content: 'module app\nimport y.util\nimport x.util\npub fn run() {\n\t_ = util.helper()\n}\n'
	}
	collide_cases := [
		[fx, fy, f_collide_xy],
		[fy, fx, f_collide_xy],
		[fx, fy, f_collide_yx],
		[fy, fx, f_collide_yx],
	]
	defer {
		for p in collide_cases {
			unsafe { p.free() }
		}
		unsafe { collide_cases.free() }
	}
	for files in collide_cases {
		mut proj := parse_project(sample_pin(), files, default_limits())!
		mut cg := build_call_graph(&proj) or {
			proj.destroy()
			return err
		}
		run_d := find_decl_in_file(&proj, 'app/main.v', 'run') or {
			cg.destroy()
			proj.destroy()
			return err
		}
		mut callees := cg.callees_of(run_d.id) or {
			cg.destroy()
			proj.destroy()
			return err
		}
		assert callees.len() == 1
		e0 := callees.at(0)!
		assert e0.callee_name == 'util.helper' && e0.callee_decl_id == -1
		assert cg.unknown_edge_count() == 1
		callees.destroy()
		cg.destroy()
		proj.destroy()
	}

	// 3. Importing an absent homonymous module (z.util) must never falsely bind to x.util or y.util.
	f_absent := SourceInput{
		path:    'app/main.v'
		content: 'module app\nimport z.util\npub fn run() {\n\t_ = util.helper()\n}\n'
	}
	absent_files := [fx, fy, f_absent]
	mut proj_absent := parse_project(sample_pin(), absent_files, default_limits()) or {
		unsafe { absent_files.free() }
		return err
	}
	unsafe { absent_files.free() }
	defer {
		proj_absent.destroy()
	}
	mut cg_absent := build_call_graph(&proj_absent)!
	defer {
		cg_absent.destroy()
	}
	assert cg_absent.edge_count() == 1
	assert cg_absent.edge_at(0)!.callee_decl_id == -1
	assert cg_absent.unknown_edge_count() == 1

	// 4. Non-canonical homonymous modules (two directories or flat duplicates with the
	// same short module name) stay ambiguous (-1) independent of file order.
	f_dir_a := SourceInput{
		path:    'pkg_a/u.v'
		content: 'module util\npub fn helper() int {\n\treturn 1\n}\n'
	}
	f_dir_b := SourceInput{
		path:    'pkg_b/u.v'
		content: 'module util\npub fn helper() int {\n\treturn 2\n}\n'
	}
	f_call_x := SourceInput{
		path:    'app/main.v'
		content: 'module app\nimport x.util\npub fn run() {\n\t_ = util.helper()\n}\n'
	}
	amb_sets := [
		[f_dir_a, f_dir_b, f_call_x],
		[f_dir_b, f_dir_a, f_call_x],
		[
			SourceInput{
				path:    'u1.v'
				content: 'module util\npub fn helper() int {\n\treturn 1\n}\n'
			},
			SourceInput{
				path:    'u2.v'
				content: 'module util\npub fn helper() int {\n\treturn 2\n}\n'
			},
			f_call_x,
		],
	]
	defer {
		for s in amb_sets {
			unsafe { s.free() }
		}
		unsafe { amb_sets.free() }
	}
	for files in amb_sets {
		mut proj := parse_project(sample_pin(), files, default_limits())!
		mut cg := build_call_graph(&proj) or {
			proj.destroy()
			return err
		}
		assert cg.edge_count() == 1
		assert cg.edge_at(0)!.callee_decl_id == -1
		assert cg.unknown_edge_count() == 1
		cg.destroy()
		proj.destroy()
	}
}

fn test_same_module_qualified_struct_param_no_leak() ! {
	src := 'module foo\n\npub struct Bar {\n\tx int\n}\n\npub fn (b Bar) ping() int {\n\treturn b.x\n}\n\npub fn run(x foo.Bar) int {\n\treturn x.ping()\n}\n'
	other := 'module bar\n\npub struct Baz {\n\ty int\n}\n\npub fn (b Baz) pong() int {\n\treturn b.y\n}\n'
	caller := 'module foo\n\nimport bar\n\npub fn run_ext(z bar.Baz) int {\n\treturn z.pong()\n}\n'
	files := [
		SourceInput{
			path:    'foo/foo.v'
			content: src
		},
		SourceInput{
			path:    'bar/bar.v'
			content: other
		},
		SourceInput{
			path:    'foo/ext.v'
			content: caller
		},
	]
	mut proj := parse_project(sample_pin(), files, default_limits()) or {
		unsafe { files.free() }
		return err
	}
	unsafe { files.free() }
	defer {
		proj.destroy()
	}
	mut cg := build_call_graph(&proj)!
	defer {
		cg.destroy()
	}
	ping_d := find_decl_in_file(&proj, 'foo/foo.v', 'ping')!
	run_d := find_decl_in_file(&proj, 'foo/foo.v', 'run')!
	mut callees := cg.callees_of(run_d.id)!
	defer {
		callees.destroy()
	}
	assert callees.len() == 1
	assert callees.at(0)!.callee_decl_id == ping_d.id

	pong_d := find_decl_in_file(&proj, 'bar/bar.v', 'pong')!
	ext_d := find_decl_in_file(&proj, 'foo/ext.v', 'run_ext')!
	mut ext_callees := cg.callees_of(ext_d.id)!
	defer {
		ext_callees.destroy()
	}
	assert ext_callees.len() == 1
	assert ext_callees.at(0)!.callee_decl_id == pong_d.id
}

fn test_dotdot_path_normalization_resolves_same_module_and_imported_calls() ! {
	files := [
		SourceInput{
			path:    'pkg/core/a.v'
			content: 'module core\n\npub fn helper() int {\n\treturn 42\n}\n'
		},
		SourceInput{
			path:    'pkg/sub/../core/b.v'
			content: 'module core\n\npub fn same_mod_caller() int {\n\treturn helper()\n}\n'
		},
		SourceInput{
			path:    'app/main.v'
			content: 'module app\n\nimport pkg.core\n\npub fn run() int {\n\treturn core.same_mod_caller()\n}\n'
		},
	]
	mut proj := parse_project(sample_pin(), files, default_limits()) or {
		unsafe { files.free() }
		return err
	}
	unsafe { files.free() }
	defer {
		proj.destroy()
	}
	mut cg := build_call_graph(&proj)!
	defer {
		cg.destroy()
	}
	helper_d := find_decl_in_file(&proj, 'pkg/core/a.v', 'helper')!
	caller_d := find_decl_in_file(&proj, 'pkg/sub/../core/b.v', 'same_mod_caller')!
	run_d := find_decl_in_file(&proj, 'app/main.v', 'run')!

	mut c1 := cg.callees_of(caller_d.id)!
	defer {
		c1.destroy()
	}
	assert c1.len() == 1
	assert c1.at(0)!.callee_decl_id == helper_d.id

	mut c2 := cg.callees_of(run_d.id)!
	defer {
		c2.destroy()
	}
	assert c2.len() == 1
	assert c2.at(0)!.callee_decl_id == caller_d.id

	// Leading '..' retains ordinary qualification so `../x/util/util.v` does NOT falsely
	// match an absent `import z.util` via flat-file fallback.
	parent_files := [
		SourceInput{
			path:    '../x/util/util.v'
			content: 'module util\npub fn helper() int {\n\treturn 1\n}\n'
		},
		SourceInput{
			path:    'app/main.v'
			content: 'module app\nimport z.util\npub fn run() int {\n\treturn util.helper()\n}\n'
		},
	]
	mut p_par := parse_project(sample_pin(), parent_files, default_limits()) or {
		unsafe { parent_files.free() }
		return err
	}
	unsafe { parent_files.free() }
	defer {
		p_par.destroy()
	}
	mut cg_par := build_call_graph(&p_par)!
	defer {
		cg_par.destroy()
	}
	assert cg_par.edge_count() == 1
	assert cg_par.edge_at(0)!.callee_decl_id == -1

	// Drive-relative parent-escaped files (C:../util.v, C:../../util/util.v) must also
	// NOT bind to an unrelated dotted import (import z.util) via Tier 3 flat-file fallback.
	for drv_path in ['C:../util.v', 'C:../../util/util.v'] {
		drv_files := [
			SourceInput{
				path:    drv_path
				content: 'module util\npub fn helper() int {\n\treturn 1\n}\n'
			},
			SourceInput{
				path:    'app/main.v'
				content: 'module app\nimport z.util\npub fn run() int {\n\treturn util.helper()\n}\n'
			},
		]
		mut p_drv := parse_project(sample_pin(), drv_files, default_limits()) or {
			unsafe { drv_files.free() }
			return err
		}
		unsafe { drv_files.free() }
		mut cg_drv := build_call_graph(&p_drv) or {
			p_drv.destroy()
			return err
		}
		assert cg_drv.edge_count() == 1
		assert cg_drv.edge_at(0)!.callee_decl_id == -1
		cg_drv.destroy()
		p_drv.destroy()
	}

	// Windows drive roots, drive-root files, repeated POSIX slashes, and UNC roots.
	d_c := path_dir_norm('C:\\..\\pkg\\core\\a.v')
	d_c_low := path_dir_norm('c:/pkg/sub/../core/b.v')
	d_c_root := path_dir_norm('C:\\a.v')
	d_c_root_norm := path_dir_norm('C:\\tmp\\..\\a.v')
	d_c_rel := path_dir_norm('C:a.v')
	d_d := path_dir_norm('D:\\..\\pkg\\core\\b.v')
	d_posix := path_dir_norm('/../pkg/core/a.v')
	d_posix_triple := path_dir_norm('///pkg/core/a.v')
	q_posix_triple := qual_module_name_parser('///pkg/core/a.v', 'core')
	d_rel := path_dir_norm('pkg/core/a.v')
	d_unc := path_dir_norm('\\\\srv\\share\\..\\pkg\\core\\a.v')
	defer {
		unsafe {
			d_c.free()
			d_c_low.free()
			d_c_root.free()
			d_c_root_norm.free()
			d_c_rel.free()
			d_d.free()
			d_posix.free()
			d_posix_triple.free()
			q_posix_triple.free()
			d_rel.free()
			d_unc.free()
		}
	}
	assert d_c == 'C:/pkg/core'
	assert d_c_low == 'C:/pkg/core'
	assert d_c_root == 'C:/'
	assert d_c_root_norm == 'C:/'
	assert d_c_rel == 'C:'
	assert d_c_root != d_c_rel
	assert d_d == 'D:/pkg/core'
	assert d_c != d_d
	assert d_posix == '/pkg/core'
	assert d_posix_triple == '/pkg/core'
	assert q_posix_triple == 'pkg.core'
	assert d_posix != d_rel
	assert d_unc == '//srv/share/pkg/core'

	// Absent imported module (import z.util when only x/util exists) must NOT fall through
	// to x.util.Buf.ping() on struct method resolution.
	abs_mth_files := [
		SourceInput{
			path:    'x/util/buf.v'
			content: 'module util\npub struct Buf {}\npub fn (b Buf) ping() int {\n\treturn 1\n}\n'
		},
		SourceInput{
			path:    'app/main.v'
			content: 'module app\nimport z.util\npub fn run(b util.Buf) int {\n\treturn b.ping()\n}\n'
		},
	]
	mut p_abs_m := parse_project(sample_pin(), abs_mth_files, default_limits()) or {
		unsafe { abs_mth_files.free() }
		return err
	}
	unsafe { abs_mth_files.free() }
	defer {
		p_abs_m.destroy()
	}
	mut cg_abs_m := build_call_graph(&p_abs_m)!
	defer {
		cg_abs_m.destroy()
	}
	assert cg_abs_m.edge_count() == 1
	assert cg_abs_m.edge_at(0)!.callee_decl_id == -1

	// Homonymous modules in different directories resolve their own struct methods
	// and respect aliased imports.
	hom_files := [
		SourceInput{
			path:    'x/util/buf.v'
			content: 'module util\npub struct Buf {}\npub fn (b Buf) ping() int {\n\treturn 1\n}\npub fn run_x(b Buf) int {\n\treturn b.ping()\n}\n'
		},
		SourceInput{
			path:    'y/util/buf.v'
			content: 'module util\npub struct Buf {}\npub fn (b Buf) ping() int {\n\treturn 2\n}\npub fn run_y(b Buf) int {\n\treturn b.ping()\n}\n'
		},
		SourceInput{
			path:    'app/main.v'
			content: 'module app\nimport y.util as yu\npub fn run_app(b yu.Buf) int {\n\treturn b.ping()\n}\n'
		},
	]
	mut p_hom := parse_project(sample_pin(), hom_files, default_limits()) or {
		unsafe { hom_files.free() }
		return err
	}
	unsafe { hom_files.free() }
	defer {
		p_hom.destroy()
	}
	mut cg_hom := build_call_graph(&p_hom)!
	defer {
		cg_hom.destroy()
	}
	ping_x := find_decl_in_file(&p_hom, 'x/util/buf.v', 'ping')!
	run_x := find_decl_in_file(&p_hom, 'x/util/buf.v', 'run_x')!
	ping_y := find_decl_in_file(&p_hom, 'y/util/buf.v', 'ping')!
	run_y := find_decl_in_file(&p_hom, 'y/util/buf.v', 'run_y')!
	run_app := find_decl_in_file(&p_hom, 'app/main.v', 'run_app')!

	mut cx := cg_hom.callees_of(run_x.id)!
	defer {
		cx.destroy()
	}
	assert cx.len() == 1 && cx.at(0)!.callee_decl_id == ping_x.id

	mut cy := cg_hom.callees_of(run_y.id)!
	defer {
		cy.destroy()
	}
	assert cy.len() == 1 && cy.at(0)!.callee_decl_id == ping_y.id

	mut capp := cg_hom.callees_of(run_app.id)!
	defer {
		capp.destroy()
	}
	assert capp.len() == 1 && capp.at(0)!.callee_decl_id == ping_y.id
}
