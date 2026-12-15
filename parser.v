module inspect

import base.errors
import kernels.bytes

enum TokKind {
	eof
	ident
	number
	str_lit
	kw_module
	kw_import
	kw_as
	kw_pub
	kw_mut
	kw_fn
	kw_struct
	kw_enum
	kw_interface
	kw_type
	kw_const
	kw_unsafe
	kw_defer
	kw_for
	kw_return
	kw_or
	kw_spawn
	kw_go
	kw_lock
	kw_rlock
	lbrace
	rbrace
	lparen
	rparen
	lbracket
	rbracket
	colon
	comma
	dot
	amp
	bang
	qmark
	eq
	coloneq
	lshift
	semi
	line_comment
	other
}

struct Tok {
	kind  TokKind
	start int
	end   int
	line  int
	col   int
}

fn clone_str(s string) string {
	if s == '' {
		return ''
	}
	return s.clone()
}

fn substr_owned(s string, start int, end int) string {
	if end <= start || start < 0 || end > s.len {
		return ''
	}
	return s[start..end]
}

fn join_toks_owned(s string, a Tok, sep string, b Tok) string {
	alen := a.end - a.start
	blen := b.end - b.start
	total := alen + sep.len + blen
	if total == 0 {
		return ''
	}
	mut buf := []u8{len: total}
	defer {
		unsafe { buf.free() }
	}
	mut pos := 0
	for i in a.start .. a.end {
		buf[pos] = s[i]
		pos++
	}
	for i in 0 .. sep.len {
		buf[pos] = sep[i]
		pos++
	}
	for i in b.start .. b.end {
		buf[pos] = s[i]
		pos++
	}
	return buf.bytestr()
}

fn tok_eq(s string, t Tok, lit string) bool {
	tlen := t.end - t.start
	if tlen != lit.len {
		return false
	}
	for i in 0 .. tlen {
		if s[t.start + i] != lit[i] {
			return false
		}
	}
	return true
}

fn str_has_interp(s string, t Tok) bool {
	if t.end - t.start < 4 {
		return false
	}
	for i := t.start; i + 1 < t.end; i++ {
		if s[i] == `$` && s[i + 1] == `{` {
			return true
		}
	}
	return false
}

fn is_ident_start(b u8) bool {
	return (b >= `a` && b <= `z`) || (b >= `A` && b <= `Z`) || b == `_`
}

fn is_ident_cont(b u8) bool {
	return is_ident_start(b) || (b >= `0` && b <= `9`)
}

fn classify_kw(s string, start int, end int) TokKind {
	n := end - start
	match n {
		2 {
			if s[start] == `a` && s[start + 1] == `s` {
				return .kw_as
			}
			if s[start] == `f` && s[start + 1] == `n` {
				return .kw_fn
			}
			if s[start] == `g` && s[start + 1] == `o` {
				return .kw_go
			}
			if s[start] == `o` && s[start + 1] == `r` {
				return .kw_or
			}
		}
		3 {
			if s[start] == `f` && s[start + 1] == `o` && s[start + 2] == `r` {
				return .kw_for
			}
			if s[start] == `m` && s[start + 1] == `u` && s[start + 2] == `t` {
				return .kw_mut
			}
			if s[start] == `p` && s[start + 1] == `u` && s[start + 2] == `b` {
				return .kw_pub
			}
		}
		4 {
			if s[start] == `e` && s[start + 1] == `n` && s[start + 2] == `u` && s[start + 3] == `m` {
				return .kw_enum
			}
			if s[start] == `l` && s[start + 1] == `o` && s[start + 2] == `c` && s[start + 3] == `k` {
				return .kw_lock
			}
			if s[start] == `t` && s[start + 1] == `y` && s[start + 2] == `p` && s[start + 3] == `e` {
				return .kw_type
			}
		}
		5 {
			if s[start] == `c` && s[start + 1] == `o` && s[start + 2] == `n` && s[start + 3] == `s`
				&& s[start + 4] == `t` {
				return .kw_const
			}
			if s[start] == `d` && s[start + 1] == `e` && s[start + 2] == `f` && s[start + 3] == `e`
				&& s[start + 4] == `r` {
				return .kw_defer
			}
			if s[start] == `r` && s[start + 1] == `l` && s[start + 2] == `o` && s[start + 3] == `c`
				&& s[start + 4] == `k` {
				return .kw_rlock
			}
			if s[start] == `s` && s[start + 1] == `p` && s[start + 2] == `a` && s[start + 3] == `w`
				&& s[start + 4] == `n` {
				return .kw_spawn
			}
			if s[start] == `u` && s[start + 1] == `n` && s[start + 2] == `i` && s[start + 3] == `o`
				&& s[start + 4] == `n` {
				return .kw_struct
			}
		}
		6 {
			if s[start] == `i` && s[start + 1] == `m` && s[start + 2] == `p` && s[start + 3] == `o`
				&& s[start + 4] == `r` && s[start + 5] == `t` {
				return .kw_import
			}
			if s[start] == `m` && s[start + 1] == `o` && s[start + 2] == `d` && s[start + 3] == `u`
				&& s[start + 4] == `l` && s[start + 5] == `e` {
				return .kw_module
			}
			if s[start] == `r` && s[start + 1] == `e` && s[start + 2] == `t` && s[start + 3] == `u`
				&& s[start + 4] == `r` && s[start + 5] == `n` {
				return .kw_return
			}
			if s[start] == `s` && s[start + 1] == `t` && s[start + 2] == `r` && s[start + 3] == `u`
				&& s[start + 4] == `c` && s[start + 5] == `t` {
				return .kw_struct
			}
			if s[start] == `u` && s[start + 1] == `n` && s[start + 2] == `s` && s[start + 3] == `a`
				&& s[start + 4] == `f` && s[start + 5] == `e` {
				return .kw_unsafe
			}
		}
		9 {
			if s[start] == `i` && s[start + 1] == `n` && s[start + 2] == `t` && s[start + 3] == `e`
				&& s[start + 4] == `r` && s[start + 5] == `f` && s[start + 6] == `a`
				&& s[start + 7] == `c` && s[start + 8] == `e` {
				return .kw_interface
			}
		}
		else {}
	}
	return .ident
}

struct ParseCounters {
mut:
	total_tokens  int
	total_imports int
}

struct BodyOutcome {
mut:
	has_unsafe   bool
	has_empty_or bool
}

fn lex_source(content string, max_tokens int, mut cnt ParseCounters) !([]Tok, int) {
	n := content.len
	init_cap := if n / 4 > 16 { n / 4 } else { 16 }
	mut toks := []Tok{cap: init_cap}
	unsafe { toks.flags.set(.noslices) }
	mut ok := false
	defer {
		if !ok {
			unsafe { toks.free() }
		}
	}

	mut i := 0
	mut line := 1
	mut col := 1
	mut line_count := if n == 0 { 0 } else { 1 }

	for i < n {
		b := content[i]
		if b == ` ` || b == `\t` || b == `\r` {
			i++
			col++
			continue
		}
		if b == `\n` {
			i++
			line++
			col = 1
			if i < n {
				line_count++
			}
			continue
		}
		if b == `/` && i + 1 < n && content[i + 1] == `/` {
			start_line := line
			start_col := col
			i += 2
			col += 2
			cstart := i
			for i < n && content[i] != `\n` {
				i++
				col++
			}
			cend := i
			cnt.total_tokens++
			if cnt.total_tokens > max_tokens {
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'token count exceeds max_tokens')
			}
			toks << Tok{
				kind:  .line_comment
				start: cstart
				end:   cend
				line:  start_line
				col:   start_col
			}
			continue
		}
		if b == `/` && i + 1 < n && content[i + 1] == `*` {
			mut depth := 1
			i += 2
			col += 2
			for i < n && depth > 0 {
				if content[i] == `/` && i + 1 < n && content[i + 1] == `*` {
					depth++
					i += 2
					col += 2
					continue
				}
				if content[i] == `*` && i + 1 < n && content[i + 1] == `/` {
					depth--
					i += 2
					col += 2
					continue
				}
				if content[i] == `\n` {
					i++
					line++
					col = 1
					if i < n {
						line_count++
					}
					continue
				}
				i++
				col++
			}
			if depth > 0 {
				return errors.new_literal(err_parse_failed, .invalid_input, 'unterminated block comment')
			}
			continue
		}
		if (b == `r` || b == `c`) && i + 1 < n && (content[i + 1] == `'` || content[i + 1] == `"`) {
			is_raw := b == `r`
			quote := content[i + 1]
			start := i
			start_line := line
			start_col := col
			i += 2
			col += 2
			mut closed := false
			for i < n {
				ch := content[i]
				if !is_raw && ch == `\\` && i + 1 < n {
					if content[i + 1] == `\n` {
						line++
						col = 1
						line_count++
					} else {
						col += 2
					}
					i += 2
					continue
				}
				if ch == `\n` {
					i++
					line++
					col = 1
					if i < n {
						line_count++
					}
					continue
				}
				i++
				col++
				if ch == quote {
					closed = true
					break
				}
			}
			if !closed {
				return errors.new_literal(err_parse_failed, .invalid_input, 'unterminated string literal')
			}
			cnt.total_tokens++
			if cnt.total_tokens > max_tokens {
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'token count exceeds max_tokens')
			}
			toks << Tok{
				kind:  .str_lit
				start: start
				end:   i
				line:  start_line
				col:   start_col
			}
			continue
		}
		if b == `'` || b == `"` || b == `\`` {
			quote := b
			start := i
			start_line := line
			start_col := col
			i++
			col++
			mut closed := false
			for i < n {
				ch := content[i]
				if ch == `\\` && i + 1 < n {
					if content[i + 1] == `\n` {
						line++
						col = 1
						line_count++
					} else {
						col += 2
					}
					i += 2
					continue
				}
				if ch == `\n` {
					i++
					line++
					col = 1
					if i < n {
						line_count++
					}
					continue
				}
				i++
				col++
				if ch == quote {
					closed = true
					break
				}
			}
			if !closed {
				return errors.new_literal(err_parse_failed, .invalid_input, 'unterminated string literal')
			}
			cnt.total_tokens++
			if cnt.total_tokens > max_tokens {
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'token count exceeds max_tokens')
			}
			toks << Tok{
				kind:  .str_lit
				start: start
				end:   i
				line:  start_line
				col:   start_col
			}
			continue
		}
		if is_ident_start(b) {
			start := i
			start_line := line
			start_col := col
			for i < n && is_ident_cont(content[i]) {
				i++
				col++
			}
			cnt.total_tokens++
			if cnt.total_tokens > max_tokens {
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'token count exceeds max_tokens')
			}
			toks << Tok{
				kind:  classify_kw(content, start, i)
				start: start
				end:   i
				line:  start_line
				col:   start_col
			}
			continue
		}
		if b >= `0` && b <= `9` {
			start := i
			start_line := line
			start_col := col
			for i < n && (is_ident_cont(content[i]) || content[i] == `.`) {
				if content[i] == `.` && i + 1 < n && !(content[i + 1] >= `0` && content[i + 1] <= `9`) {
					break
				}
				i++
				col++
			}
			cnt.total_tokens++
			if cnt.total_tokens > max_tokens {
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'token count exceeds max_tokens')
			}
			toks << Tok{
				kind:  .number
				start: start
				end:   i
				line:  start_line
				col:   start_col
			}
			continue
		}

		start := i
		start_line := line
		start_col := col
		mut kind := TokKind.other
		if b == `:` && i + 1 < n && content[i + 1] == `=` {
			kind = .coloneq
			i += 2
			col += 2
		} else if b == `<` && i + 1 < n && content[i + 1] == `<` {
			kind = .lshift
			i += 2
			col += 2
		} else {
			kind = match b {
				`{` { TokKind.lbrace }
				`}` { TokKind.rbrace }
				`(` { TokKind.lparen }
				`)` { TokKind.rparen }
				`[` { TokKind.lbracket }
				`]` { TokKind.rbracket }
				`:` { TokKind.colon }
				`,` { TokKind.comma }
				`.` { TokKind.dot }
				`&` { TokKind.amp }
				`!` { TokKind.bang }
				`?` { TokKind.qmark }
				`=` { TokKind.eq }
				`;` { TokKind.semi }
				else { TokKind.other }
			}
			i++
			col++
		}
		cnt.total_tokens++
		if cnt.total_tokens > max_tokens {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'token count exceeds max_tokens')
		}
		toks << Tok{
			kind:  kind
			start: start
			end:   i
			line:  start_line
			col:   start_col
		}
	}

	ok = true
	return toks, line_count
}

fn make_span(file_idx int, start_tok Tok, end_tok Tok) Span {
	return Span{
		file_index: file_idx
		start_byte: start_tok.start
		end_byte:   end_tok.end
		line:       start_tok.line
		col:        start_tok.col
	}
}

fn format_tok_range_owned(content string, toks []Tok, start_idx int, end_idx int) string {
	if start_idx >= end_idx || start_idx < 0 || end_idx > toks.len {
		return ''
	}
	s := toks[start_idx].start
	e := toks[end_idx - 1].end
	return substr_owned(content, s, e)
}

fn build_doc_text(content string, toks []Tok, doc_indices []int) string {
	if doc_indices.len == 0 {
		return ''
	}
	mut total := 0
	for idx in doc_indices {
		t := toks[idx]
		mut s := t.start
		if s < t.end && content[s] == ` ` {
			s++
		}
		total += (t.end - s) + 1
	}
	if total <= 1 {
		return ''
	}
	mut buf := []u8{cap: total}
	unsafe { buf.flags.set(.noslices) }
	defer {
		unsafe { buf.free() }
	}
	for k, idx in doc_indices {
		t := toks[idx]
		mut s := t.start
		if s < t.end && content[s] == ` ` {
			s++
		}
		for p in s .. t.end {
			buf << content[p]
		}
		if k + 1 < doc_indices.len {
			buf << `\n`
		}
	}
	return buf.bytestr()
}

fn skip_balanced(toks []Tok, start int, open_k TokKind, close_k TokKind) int {
	if start >= toks.len || toks[start].kind != open_k {
		return start
	}
	mut depth := 1
	mut i := start + 1
	for i < toks.len && depth > 0 {
		if toks[i].kind == open_k {
			depth++
		} else if toks[i].kind == close_k {
			depth--
		}
		i++
	}
	return i
}

fn parse_params(content string, toks []Tok, lparen_idx int, decl_id int, file_idx int, max_facts int, mut body_facts []BodyFact) !([]ParamSpec, int) {
	rparen_idx := skip_balanced(toks, lparen_idx, .lparen, .rparen)
	end_inner := if rparen_idx > lparen_idx { rparen_idx - 1 } else { lparen_idx }
	mut params := []ParamSpec{cap: 4}
	unsafe { params.flags.set(.noslices) }
	mut ok := false
	defer {
		if !ok {
			for p in params {
				unsafe {
					p.name.free()
					p.type_expr.free()
				}
			}
			unsafe { params.free() }
		}
	}

	mut i := lparen_idx + 1
	for i < end_inner {
		mut p_start := i
		mut depth_p := 0
		mut depth_b := 0
		for i < end_inner {
			k := toks[i].kind
			if k == .lparen {
				depth_p++
			} else if k == .rparen && depth_p > 0 {
				depth_p--
			} else if k == .lbracket {
				depth_b++
			} else if k == .rbracket && depth_b > 0 {
				depth_b--
			} else if k == .comma && depth_p == 0 && depth_b == 0 {
				break
			}
			i++
		}
		p_end := i
		if i < end_inner && toks[i].kind == .comma {
			i++
		}
		if p_start >= p_end {
			continue
		}
		mut is_mut := false
		if toks[p_start].kind == .kw_mut {
			is_mut = true
			p_start++
		}
		if p_start >= p_end {
			continue
		}
		pname := substr_owned(content, toks[p_start].start, toks[p_start].end)
		mut t_start := p_start + 1
		mut is_ref := false
		if t_start < p_end && toks[t_start].kind == .amp {
			is_ref = true
		}
		mut t_expr := format_tok_range_owned(content, toks, t_start, p_end)
		if t_expr == '' {
			t_expr = clone_str(pname)
		}
		if t_start < p_end && toks[t_start].kind == .kw_fn {
			if body_facts.len + 1 > max_facts {
				unsafe {
					pname.free()
					t_expr.free()
				}
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'body fact count exceeds max_body_facts')
			}
			body_facts << BodyFact{
				decl_id:     decl_id
				file_index:  file_idx
				kind:        .callback_or_fn_ref
				symbol:      clone_str(pname)
				target_type: clone_str(t_expr)
				span:        make_span(file_idx, toks[p_start], toks[p_end - 1])
			}
		}
		params << ParamSpec{
			name:      pname
			type_expr: t_expr
			is_mut:    is_mut
			is_ref:    is_ref
		}
	}
	ok = true
	return params, rparen_idx
}

fn is_non_call_keyword(k TokKind) bool {
	return k in [.kw_fn, .kw_for, .kw_return, .kw_unsafe, .kw_defer, .kw_or, .kw_spawn, .kw_go,
		.kw_lock, .kw_rlock, .kw_struct, .kw_enum, .kw_interface, .kw_type, .kw_const, .kw_mut,
		.kw_pub, .kw_as, .kw_import, .kw_module]
}

fn is_control_ident(content string, t Tok) bool {
	return tok_eq(content, t, 'if') || tok_eq(content, t, 'match') || tok_eq(content, t, 'select')
		|| tok_eq(content, t, 'sizeof') || tok_eq(content, t, 'typeof') || tok_eq(content, t, 'isreftype')
		|| tok_eq(content, t, 'assert') || tok_eq(content, t, 'dump')
}

fn parse_fn_body(content string, toks []Tok, lbrace_idx int, decl_id int, file_idx int, ret_type string, limits SourceLimits, mut unsafe_sites []UnsafeSite, mut call_edges []CallEdge, mut body_facts []BodyFact, mut outcome BodyOutcome) !int {
	mut loop_braces := []int{cap: 8}
	mut or_braces := []int{cap: 8}
	mut unsafe_braces := []int{cap: 4}
	mut defer_braces := []int{cap: 4}
	unsafe {
		loop_braces.flags.set(.noslices)
		or_braces.flags.set(.noslices)
		unsafe_braces.flags.set(.noslices)
		defer_braces.flags.set(.noslices)
	}
	defer {
		unsafe {
			loop_braces.free()
			or_braces.free()
			unsafe_braces.free()
			defer_braces.free()
		}
	}

	mut brace_depth := 1
	mut i := lbrace_idx + 1
	mut pending_for := false
	mut pending_or := false
	mut pending_unsafe := false
	mut pending_defer := false

	for i < toks.len && brace_depth > 0 {
		t := toks[i]
		match t.kind {
			.lbrace {
				brace_depth++
				if pending_for {
					loop_braces << brace_depth
					pending_for = false
				}
				if pending_or {
					or_braces << brace_depth
					pending_or = false
					if i + 1 < toks.len && toks[i + 1].kind == .rbrace {
						outcome.has_empty_or = true
					}
				}
				if pending_unsafe {
					unsafe_braces << brace_depth
					pending_unsafe = false
				}
				if pending_defer {
					defer_braces << brace_depth
					pending_defer = false
				}
				i++
				continue
			}
			.rbrace {
				if loop_braces.len > 0 && loop_braces[loop_braces.len - 1] == brace_depth {
					loop_braces.delete(loop_braces.len - 1)
				}
				if or_braces.len > 0 && or_braces[or_braces.len - 1] == brace_depth {
					or_braces.delete(or_braces.len - 1)
				}
				if unsafe_braces.len > 0 && unsafe_braces[unsafe_braces.len - 1] == brace_depth {
					unsafe_braces.delete(unsafe_braces.len - 1)
				}
				if defer_braces.len > 0 && defer_braces[defer_braces.len - 1] == brace_depth {
					defer_braces.delete(defer_braces.len - 1)
				}
				brace_depth--
				i++
				continue
			}
			.kw_for {
				pending_for = true
				i++
				continue
			}
			.kw_or {
				pending_or = true
				i++
				continue
			}
			.kw_unsafe {
				if i + 1 < toks.len && toks[i + 1].kind == .lbrace {
					pending_unsafe = true
					outcome.has_unsafe = true
					unsafe_sites << UnsafeSite{
						id:                unsafe_sites.len
						file_index:        file_idx
						enclosing_decl_id: decl_id
						kind:              .unsafe_block
						symbol:            clone_str('unsafe')
						span:              make_span(file_idx, t, toks[i + 1])
					}
				}
				i++
				continue
			}
			.kw_defer {
				if i + 1 < toks.len && toks[i + 1].kind == .lbrace {
					pending_defer = true
				}
				i++
				continue
			}
			.kw_spawn, .kw_go, .kw_lock, .kw_rlock {
				if body_facts.len + 1 > limits.max_body_facts {
					return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'body fact count exceeds max_body_facts')
				}
				body_facts << BodyFact{
					decl_id:         decl_id
					file_index:      file_idx
					kind:            .spawn_or_lock
					symbol:          substr_owned(content, t.start, t.end)
					in_loop:         loop_braces.len > 0
					in_error_branch: or_braces.len > 0
					span:            make_span(file_idx, t, t)
				}
				i++
				continue
			}
			.lshift {
				if body_facts.len + 1 > limits.max_body_facts {
					return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'body fact count exceeds max_body_facts')
				}
				body_facts << BodyFact{
					decl_id:         decl_id
					file_index:      file_idx
					kind:            .local_alloc
					symbol:          clone_str('<<')
					in_loop:         loop_braces.len > 0
					in_error_branch: or_braces.len > 0
					span:            make_span(file_idx, t, t)
				}
				i++
				continue
			}
			.str_lit {
				if str_has_interp(content, t) {
					if body_facts.len + 1 > limits.max_body_facts {
						return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'body fact count exceeds max_body_facts')
					}
					body_facts << BodyFact{
						decl_id:         decl_id
						file_index:      file_idx
						kind:            .local_alloc
						symbol:          clone_str('str_interp')
						in_loop:         loop_braces.len > 0
						in_error_branch: or_braces.len > 0
						span:            make_span(file_idx, t, t)
					}
				}
				i++
				continue
			}
			.lbracket {
				// Detect []T{...} slice literal allocation
				if toks.len - i > 3 && toks[i + 1].kind == .rbracket && toks[i + 2].kind == .ident
					&& toks[i + 3].kind == .lbrace {
					if body_facts.len + 1 > limits.max_body_facts {
						return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'body fact count exceeds max_body_facts')
					}
					body_facts << BodyFact{
						decl_id:         decl_id
						file_index:      file_idx
						kind:            .local_alloc
						symbol:          substr_owned(content, t.start, toks[i + 2].end)
						in_loop:         loop_braces.len > 0
						in_error_branch: or_braces.len > 0
						span:            make_span(file_idx, t, toks[i + 3])
					}
				}
				i++
				continue
			}
			.kw_return {
				if toks.len - i > 1 && toks[i + 1].kind == .ident {
					next_t := toks[i + 1]
					if tok_eq(content, next_t, 'error')
						|| (tok_eq(content, next_t, 'errors') && toks.len - i > 3
							&& toks[i + 2].kind == .dot) {
						if body_facts.len + 1 > limits.max_body_facts {
							return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'body fact count exceeds max_body_facts')
						}
						body_facts << BodyFact{
							decl_id:         decl_id
							file_index:      file_idx
							kind:            .error_return
							symbol:          substr_owned(content, next_t.start, next_t.end)
							in_loop:         loop_braces.len > 0
							in_error_branch: or_braces.len > 0
							span:            make_span(file_idx, t, next_t)
						}
					} else if toks.len - i <= 2 || (toks[i + 2].kind != .lparen
						&& toks[i + 2].kind != .lbrace) {
						if body_facts.len + 1 > limits.max_body_facts {
							return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'body fact count exceeds max_body_facts')
						}
						body_facts << BodyFact{
							decl_id:         decl_id
							file_index:      file_idx
							kind:            .return_expr
							symbol:          substr_owned(content, next_t.start, next_t.end)
							target_type:     clone_str(ret_type)
							in_loop:         loop_braces.len > 0
							in_error_branch: or_braces.len > 0
							span:            make_span(file_idx, t, next_t)
						}
					}
				}
				i++
				continue
			}
			.ident {
				// Check var copy: lhs := rhs (where rhs is simple ident)
				if toks.len - i > 2 && toks[i + 1].kind == .coloneq && toks[i + 2].kind == .ident {
					rhs := toks[i + 2]
					after_rhs := if toks.len - i > 3 { toks[i + 3].kind } else { TokKind.eof }
					if after_rhs !in [.lparen, .lbrace, .lbracket, .dot] {
						if body_facts.len + 1 > limits.max_body_facts {
							return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'body fact count exceeds max_body_facts')
						}
						body_facts << BodyFact{
							decl_id:         decl_id
							file_index:      file_idx
							kind:            .var_copy
							symbol:          substr_owned(content, t.start, t.end)
							target_type:     substr_owned(content, rhs.start, rhs.end)
							in_loop:         loop_braces.len > 0
							in_error_branch: or_braces.len > 0
							span:            make_span(file_idx, t, rhs)
						}
					}
				}
				// Check C.<name>(...) or recv.method(...) or name(...)
				if toks.len - i > 3 && toks[i + 1].kind == .dot && toks[i + 2].kind == .ident
					&& toks[i + 3].kind == .lparen {
					recv := t
					mth := toks[i + 2]
					if tok_eq(content, recv, 'C') {
						cname := join_toks_owned(content, recv, '.', mth)
						outcome.has_unsafe = true
						unsafe_sites << UnsafeSite{
							id:                unsafe_sites.len
							file_index:        file_idx
							enclosing_decl_id: decl_id
							kind:              .c_call
							symbol:            clone_str(cname)
							span:              make_span(file_idx, recv, toks[i + 3])
						}
						if call_edges.len + 1 > limits.max_calls {
							unsafe { cname.free() }
							return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'call count exceeds max_calls')
						}
						call_edges << CallEdge{
							caller_decl_id: decl_id
							callee_name:    cname
							callee_decl_id: -1
							kind:           .c_ffi
							span:           make_span(file_idx, recv, toks[i + 3])
						}
						i += 3
						continue
					}
					is_free := tok_eq(content, mth, 'free')
					is_destroy := tok_eq(content, mth, 'destroy')
					if is_free || is_destroy {
						if body_facts.len + 1 > limits.max_body_facts {
							return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'body fact count exceeds max_body_facts')
						}
						fkind := if defer_braces.len > 0 {
							BodyFactKind.defer_release
						} else {
							BodyFactKind.direct_release
						}
						body_facts << BodyFact{
							decl_id:         decl_id
							file_index:      file_idx
							kind:            fkind
							symbol:          substr_owned(content, recv.start, recv.end)
							in_loop:         loop_braces.len > 0
							in_error_branch: or_braces.len > 0
							span:            make_span(file_idx, recv, toks[i + 3])
						}
						if is_free {
							outcome.has_unsafe = true
							unsafe_sites << UnsafeSite{
								id:                unsafe_sites.len
								file_index:        file_idx
								enclosing_decl_id: decl_id
								kind:              .raw_free
								symbol:            join_toks_owned(content, recv, '.',
									mth)
								span:              make_span(file_idx, recv, toks[i + 3])
							}
						}
					} else if tok_eq(content, mth, 'clone') {
						if body_facts.len + 1 > limits.max_body_facts {
							return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'body fact count exceeds max_body_facts')
						}
						body_facts << BodyFact{
							decl_id:         decl_id
							file_index:      file_idx
							kind:            .local_alloc
							symbol:          clone_str('clone')
							in_loop:         loop_braces.len > 0
							in_error_branch: or_braces.len > 0
							span:            make_span(file_idx, recv, toks[i + 3])
						}
					}
					if tok_eq(content, recv, 'os') || tok_eq(content, recv, 'io')
						|| tok_eq(content, recv, 'net') || tok_eq(content, recv, 'http') {
						if body_facts.len + 1 > limits.max_body_facts {
							return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'body fact count exceeds max_body_facts')
						}
						body_facts << BodyFact{
							decl_id:         decl_id
							file_index:      file_idx
							kind:            .io_or_os_call
							symbol:          join_toks_owned(content, recv, '.', mth)
							in_loop:         loop_braces.len > 0
							in_error_branch: or_braces.len > 0
							span:            make_span(file_idx, recv, toks[i + 3])
						}
					}
					if tok_eq(content, recv, 'stdatomic') {
						if body_facts.len + 1 > limits.max_body_facts {
							return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'body fact count exceeds max_body_facts')
						}
						body_facts << BodyFact{
							decl_id:         decl_id
							file_index:      file_idx
							kind:            .spawn_or_lock
							symbol:          join_toks_owned(content, recv, '.', mth)
							in_loop:         loop_braces.len > 0
							in_error_branch: or_braces.len > 0
							span:            make_span(file_idx, recv, toks[i + 3])
						}
					}
					if call_edges.len + 1 > limits.max_calls {
						return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'call count exceeds max_calls')
					}
					full_call := join_toks_owned(content, recv, '.', mth)
					call_edges << CallEdge{
						caller_decl_id: decl_id
						callee_name:    full_call
						callee_decl_id: -1
						kind:           .method_static
						span:           make_span(file_idx, recv, toks[i + 3])
					}
					i += 3
					continue
				}
				if i + 1 < toks.len && toks[i + 1].kind == .lparen && !is_control_ident(content, t)
					&& (i == 0 || toks[i - 1].kind != .dot) {
					if unsafe_braces.len > 0 && tok_eq(content, t, 'voidptr') {
						outcome.has_unsafe = true
						unsafe_sites << UnsafeSite{
							id:                unsafe_sites.len
							file_index:        file_idx
							enclosing_decl_id: decl_id
							kind:              .pointer_cast
							symbol:            clone_str('voidptr')
							span:              make_span(file_idx, t, toks[i + 1])
						}
					}
					if tok_eq(content, t, 'malloc') || tok_eq(content, t, 'vcalloc') {
						if body_facts.len + 1 > limits.max_body_facts {
							return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'body fact count exceeds max_body_facts')
						}
						body_facts << BodyFact{
							decl_id:         decl_id
							file_index:      file_idx
							kind:            .local_alloc
							symbol:          substr_owned(content, t.start, t.end)
							in_loop:         loop_braces.len > 0
							in_error_branch: or_braces.len > 0
							span:            make_span(file_idx, t, toks[i + 1])
						}
					}
					if call_edges.len + 1 > limits.max_calls {
						return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'call count exceeds max_calls')
					}
					call_edges << CallEdge{
						caller_decl_id: decl_id
						callee_name:    substr_owned(content, t.start, t.end)
						callee_decl_id: -1
						kind:           .direct
						span:           make_span(file_idx, t, toks[i + 1])
					}
					i++
					continue
				}
				i++
				continue
			}
			else {
				if !is_non_call_keyword(t.kind) && t.kind != .line_comment {
					pending_or = false
					pending_unsafe = false
					pending_defer = false
				}
				i++
			}
		}
	}
	return i
}

fn parse_struct_fields(content string, toks []Tok, lbrace_idx int, file_idx int) !([]FieldDecl, int) {
	mut fields := []FieldDecl{cap: 8}
	unsafe { fields.flags.set(.noslices) }
	mut ok := false
	defer {
		if !ok {
			for f in fields {
				unsafe {
					f.name.free()
					f.type_expr.free()
				}
			}
			unsafe { fields.free() }
		}
	}

	mut sec_pub := false
	mut sec_mut := false
	mut i := lbrace_idx + 1
	mut depth := 1
	for i < toks.len && depth > 0 {
		t := toks[i]
		if t.kind == .lbrace {
			depth++
			i++
			continue
		}
		if t.kind == .rbrace {
			depth--
			i++
			continue
		}
		if depth != 1 || t.kind == .line_comment {
			i++
			continue
		}
		if t.kind == .kw_pub && i + 1 < toks.len && toks[i + 1].kind == .colon {
			sec_pub = true
			sec_mut = false
			i += 2
			continue
		}
		if t.kind == .kw_mut && i + 1 < toks.len && toks[i + 1].kind == .colon {
			sec_pub = false
			sec_mut = true
			i += 2
			continue
		}
		if t.kind == .kw_pub && toks.len - i > 2 && toks[i + 1].kind == .kw_mut
			&& toks[i + 2].kind == .colon {
			sec_pub = true
			sec_mut = true
			i += 3
			continue
		}
		if t.kind == .ident && i + 1 < toks.len && toks[i + 1].kind == .colon {
			sec_pub = false
			sec_mut = false
			i += 2
			continue
		}
		if t.kind == .ident {
			fname_tok := t
			fline := t.line
			mut j := i + 1
			t_start := j
			mut paren_depth := 0
			for j < toks.len && toks[j].line == fline && toks[j].kind != .rbrace
				&& toks[j].kind != .eq && toks[j].kind != .line_comment {
				tk := toks[j].kind
				if tk == .other && tok_eq(content, toks[j], '@') {
					break
				}
				if tk == .lparen {
					paren_depth++
					j++
					continue
				}
				if tk == .rparen {
					if paren_depth > 0 {
						paren_depth--
					}
					j++
					continue
				}
				if tk == .lbracket {
					mut allow_bracket := j == t_start
					if !allow_bracket && j > t_start {
						prev := toks[j - 1]
						allow_bracket = prev.kind in [.rbracket, .qmark, .bang, .amp]
							|| tok_eq(content, prev, 'map')
							|| (paren_depth > 0 && prev.kind in [.lparen, .comma])
					}
					if !allow_bracket {
						break
					}
					mut bdepth := 1
					j++
					for j < toks.len && bdepth > 0 && toks[j].line == fline
						&& toks[j].kind != .rbrace {
						if toks[j].kind == .lbracket {
							bdepth++
						} else if toks[j].kind == .rbracket {
							bdepth--
						}
						j++
					}
					continue
				}
				j++
			}
			if j > t_start {
				fields << FieldDecl{
					name:      substr_owned(content, fname_tok.start, fname_tok.end)
					type_expr: format_tok_range_owned(content, toks, t_start, j)
					is_pub:    sec_pub
					is_mut:    sec_mut
					span:      make_span(file_idx, fname_tok, toks[j - 1])
				}
			}
			for i < toks.len && toks[i].line == fline && toks[i].kind != .rbrace {
				if toks[i].kind == .lbrace {
					depth++
				}
				i++
			}
			continue
		}
		i++
	}
	ok = true
	return fields, i
}

fn parse_enum_variants(content string, toks []Tok, lbrace_idx int) ([]string, int) {
	mut variants := []string{cap: 8}
	unsafe { variants.flags.set(.noslices) }
	mut i := lbrace_idx + 1
	mut depth := 1
	for i < toks.len && depth > 0 {
		t := toks[i]
		if t.kind == .lbrace {
			depth++
			i++
			continue
		}
		if t.kind == .rbrace {
			depth--
			i++
			continue
		}
		if depth == 1 && t.kind == .ident {
			variants << substr_owned(content, t.start, t.end)
			v_line := t.line
			i++
			for i < toks.len && toks[i].line == v_line && toks[i].kind != .rbrace {
				i++
			}
			continue
		}
		i++
	}
	return variants, i
}

struct RecvVar {
	decl_id int
	name    string
}

fn parse_file_into(file_idx int, content string, toks []Tok, limits SourceLimits, mut cnt ParseCounters, mut decls []Decl, mut unsafe_sites []UnsafeSite, mut call_edges []CallEdge, mut body_facts []BodyFact, mut recv_vars []RecvVar) !(string, []ImportDecl) {
	mut file_mod := clone_str('main')
	mut imports := []ImportDecl{cap: 8}
	unsafe { imports.flags.set(.noslices) }
	mut doc_indices := []int{cap: 8}
	unsafe { doc_indices.flags.set(.noslices) }
	mut ok := false
	defer {
		unsafe { doc_indices.free() }
		if !ok {
			unsafe { file_mod.free() }
			for imp in imports {
				unsafe {
					imp.module_path.free()
					imp.alias.free()
				}
			}
			unsafe { imports.free() }
		}
	}

	mut i := 0
	mut last_doc_line := -1
	for i < toks.len {
		t := toks[i]
		if t.kind == .line_comment {
			if last_doc_line != -1 && t.line > last_doc_line + 1 {
				doc_indices.clear()
			}
			doc_indices << i
			last_doc_line = t.line
			i++
			continue
		}
		if t.kind == .other && tok_eq(content, t, '@') && i + 1 < toks.len
			&& toks[i + 1].kind == .lbracket {
			i = skip_balanced(toks, i + 1, .lbracket, .rbracket)
			continue
		}
		if t.kind == .kw_module && i + 1 < toks.len && toks[i + 1].kind == .ident {
			doc_indices.clear()
			last_doc_line = -1
			unsafe { file_mod.free() }
			file_mod = substr_owned(content, toks[i + 1].start, toks[i + 1].end)
			i += 2
			continue
		}
		if t.kind == .kw_import && i + 1 < toks.len && toks[i + 1].kind == .ident {
			doc_indices.clear()
			last_doc_line = -1
			cnt.total_imports++
			if cnt.total_imports > limits.max_imports {
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'import count exceeds max_imports')
			}
			start_t := t
			mut j := i + 1
			for toks.len - j > 2 && toks[j + 1].kind == .dot && toks[j + 2].kind == .ident {
				j += 2
			}
			mod_path := format_tok_range_owned(content, toks, i + 1, j + 1)
			mut end_t := toks[j]
			j++
			mut alias_str := ''
			if j + 1 < toks.len && toks[j].kind == .kw_as && toks[j + 1].kind == .ident {
				alias_str = substr_owned(content, toks[j + 1].start, toks[j + 1].end)
				end_t = toks[j + 1]
				j += 2
			}
			if j < toks.len && toks[j].kind == .lbrace {
				j = skip_balanced(toks, j, .lbrace, .rbrace)
			}
			imports << ImportDecl{
				module_path: mod_path
				alias:       alias_str
				span:        make_span(file_idx, start_t, end_t)
			}
			i = j
			continue
		}

		mut vis := Visibility.private_vis
		decl_start_tok := t
		if t.kind == .kw_pub {
			if i + 1 < toks.len && toks[i + 1].kind == .kw_mut {
				vis = .pub_mut_vis
				i += 2
			} else {
				vis = .pub_vis
				i++
			}
		}
		if i >= toks.len {
			break
		}
		dt := toks[i]
		match dt.kind {
			.kw_fn {
				if decls.len + 1 > limits.max_decls {
					return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'decl count exceeds max_decls')
				}
				decl_id := decls.len
				mut d_kind := DeclKind.fn_decl
				mut recv_type := ''
				mut recv_var := ''
				mut recv_mut := false
				mut is_c := false
				mut is_gen := false
				mut j := i + 1

				if j < toks.len && toks[j].kind == .lparen {
					d_kind = .method_decl
					rp := skip_balanced(toks, j, .lparen, .rparen)
					mut rk := j + 1
					if rk < rp - 1 && toks[rk].kind == .kw_mut {
						recv_mut = true
						rk++
					}
					if rk < rp - 1 {
						if toks[rk].kind == .ident {
							recv_var = substr_owned(content, toks[rk].start, toks[rk].end)
						}
						rk++ // skip receiver var name
					}
					if rk < rp - 1 && toks[rk].kind == .amp {
						rk++
					}
					if rk < rp - 1 {
						recv_type = format_tok_range_owned(content, toks, rk, rp - 1)
					}
					j = rp
				}

				mut fn_name := ''
				if toks.len - j > 2 && toks[j].kind == .ident && tok_eq(content, toks[j], 'C')
					&& toks[j + 1].kind == .dot && toks[j + 2].kind == .ident {
					d_kind = .c_fn_decl
					is_c = true
					fn_name = join_toks_owned(content, toks[j], '.', toks[j + 2])
					j += 3
				} else if j < toks.len && toks[j].kind == .ident {
					fn_name = substr_owned(content, toks[j].start, toks[j].end)
					j++
				} else {
					unsafe {
						recv_type.free()
						recv_var.free()
					}
					return errors.new_literal(err_parse_failed, .invalid_input, 'malformed fn declaration')
				}

				if j < toks.len && toks[j].kind == .lbracket {
					is_gen = true
					j = skip_balanced(toks, j, .lbracket, .rbracket)
				}

				mut params := []ParamSpec{}
				if j < toks.len && toks[j].kind == .lparen {
					params, j = parse_params(content, toks, j, decl_id, file_idx, limits.max_body_facts, mut
						body_facts) or {
						unsafe {
							recv_type.free()
							recv_var.free()
							fn_name.free()
						}
						return err
					}
				}

				mut ret_result := false
				mut ret_option := false
				mut ret_start := j
				decl_line := dt.line
				mut ret_paren_depth := 0
				for j < toks.len && toks[j].kind != .lbrace
					&& (toks[j].line == decl_line || !is_c) {
					if is_c && toks[j].line != decl_line {
						break
					}
					if toks[j].kind == .lparen {
						ret_paren_depth++
						j++
						continue
					}
					if toks[j].kind == .rparen && ret_paren_depth > 0 {
						ret_paren_depth--
						j++
						continue
					}
					if toks[j].kind == .kw_fn {
						is_fn_type := (ret_paren_depth > 0 || toks[j].line == decl_line)
							&& toks.len - j >= 2 && toks[j + 1].kind == .lparen
						if !is_fn_type {
							break
						}
						j++
						continue
					}
					if ret_paren_depth == 0
						&& (toks[j].kind == .kw_pub || toks[j].kind == .kw_struct
							|| toks[j].kind == .kw_enum || toks[j].kind == .kw_interface
							|| toks[j].kind == .kw_type || toks[j].kind == .kw_const) {
						break
					}
					j++
				}
				if ret_start < j && toks[ret_start].kind == .bang {
					ret_result = true
					ret_start++
				} else if ret_start < j && toks[ret_start].kind == .qmark {
					ret_option = true
					ret_start++
				}
				ret_type := format_tok_range_owned(content, toks, ret_start, j)

				doc_text := build_doc_text(content, toks, doc_indices)
				has_doc := doc_indices.len > 0
				doc_indices.clear()
				last_doc_line = -1

				mut outcome := BodyOutcome{}
				mut end_tok := if j > 0 { toks[j - 1] } else { dt }
				if j < toks.len && toks[j].kind == .lbrace {
					after_body := parse_fn_body(content, toks, j, decl_id, file_idx, ret_type,
						limits, mut unsafe_sites, mut call_edges, mut body_facts, mut outcome) or {
						unsafe {
							recv_type.free()
							recv_var.free()
							fn_name.free()
							ret_type.free()
							doc_text.free()
						}
						for p in params {
							unsafe {
								p.name.free()
								p.type_expr.free()
							}
						}
						unsafe { params.free() }
						return err
					}
					end_tok = toks[after_body - 1]
					j = after_body
				}

				if recv_var != '' {
					recv_vars << RecvVar{
						decl_id: decl_id
						name:    recv_var
					}
				}
				decls << Decl{
					id:                 decl_id
					file_index:         file_idx
					module_name:        clone_str(file_mod)
					kind:               d_kind
					visibility:         vis
					name:               fn_name
					receiver_type:      recv_type
					receiver_mut:       recv_mut
					return_type:        ret_type
					returns_result:     ret_result
					returns_option:     ret_option
					is_generic:         is_gen
					is_c_extern:        is_c
					params:             params
					has_doc:            has_doc
					doc_text:           doc_text
					has_unsafe_body:    outcome.has_unsafe
					has_empty_or_block: outcome.has_empty_or
					span:               make_span(file_idx, decl_start_tok, end_tok)
				}
				i = j
				continue
			}
			.kw_struct {
				if decls.len + 1 > limits.max_decls {
					return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'decl count exceeds max_decls')
				}
				mut j := i + 1
				if j >= toks.len || toks[j].kind != .ident {
					return errors.new_literal(err_parse_failed, .invalid_input, 'malformed struct declaration')
				}
				sname := substr_owned(content, toks[j].start, toks[j].end)
				j++
				mut is_gen := false
				if j < toks.len && toks[j].kind == .lbracket {
					is_gen = true
					j = skip_balanced(toks, j, .lbracket, .rbracket)
				}
				mut fields := []FieldDecl{}
				mut end_tok := toks[j - 1]
				if j < toks.len && toks[j].kind == .lbrace {
					fields, j = parse_struct_fields(content, toks, j, file_idx) or {
						unsafe { sname.free() }
						return err
					}
					end_tok = toks[j - 1]
				}
				doc_text := build_doc_text(content, toks, doc_indices)
				has_doc := doc_indices.len > 0
				doc_indices.clear()
				last_doc_line = -1
				decls << Decl{
					id:          decls.len
					file_index:  file_idx
					module_name: clone_str(file_mod)
					kind:        .struct_decl
					visibility:  vis
					name:        sname
					is_generic:  is_gen
					fields:      fields
					has_doc:     has_doc
					doc_text:    doc_text
					span:        make_span(file_idx, decl_start_tok, end_tok)
				}
				i = j
				continue
			}
			.kw_enum {
				if decls.len + 1 > limits.max_decls {
					return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'decl count exceeds max_decls')
				}
				mut j := i + 1
				if j >= toks.len || toks[j].kind != .ident {
					return errors.new_literal(err_parse_failed, .invalid_input, 'malformed enum declaration')
				}
				ename := substr_owned(content, toks[j].start, toks[j].end)
				j++
				mut variants := []string{}
				mut end_tok := toks[j - 1]
				if j < toks.len && toks[j].kind == .lbrace {
					variants, j = parse_enum_variants(content, toks, j)
					end_tok = toks[j - 1]
				}
				doc_text := build_doc_text(content, toks, doc_indices)
				has_doc := doc_indices.len > 0
				doc_indices.clear()
				last_doc_line = -1
				decls << Decl{
					id:            decls.len
					file_index:    file_idx
					module_name:   clone_str(file_mod)
					kind:          .enum_decl
					visibility:    vis
					name:          ename
					enum_variants: variants
					has_doc:       has_doc
					doc_text:      doc_text
					span:          make_span(file_idx, decl_start_tok, end_tok)
				}
				i = j
				continue
			}
			.kw_interface {
				if decls.len + 1 > limits.max_decls {
					return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'decl count exceeds max_decls')
				}
				mut j := i + 1
				if j >= toks.len || toks[j].kind != .ident {
					return errors.new_literal(err_parse_failed, .invalid_input, 'malformed interface declaration')
				}
				iname := substr_owned(content, toks[j].start, toks[j].end)
				j++
				mut is_gen := false
				if j < toks.len && toks[j].kind == .lbracket {
					is_gen = true
					j = skip_balanced(toks, j, .lbracket, .rbracket)
				}
				mut end_tok := toks[j - 1]
				if j < toks.len && toks[j].kind == .lbrace {
					j = skip_balanced(toks, j, .lbrace, .rbrace)
					end_tok = toks[j - 1]
				}
				doc_text := build_doc_text(content, toks, doc_indices)
				has_doc := doc_indices.len > 0
				doc_indices.clear()
				last_doc_line = -1
				decls << Decl{
					id:          decls.len
					file_index:  file_idx
					module_name: clone_str(file_mod)
					kind:        .interface_decl
					visibility:  vis
					name:        iname
					is_generic:  is_gen
					has_doc:     has_doc
					doc_text:    doc_text
					span:        make_span(file_idx, decl_start_tok, end_tok)
				}
				i = j
				continue
			}
			.kw_type {
				if decls.len + 1 > limits.max_decls {
					return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'decl count exceeds max_decls')
				}
				mut j := i + 1
				if j >= toks.len || toks[j].kind != .ident {
					return errors.new_literal(err_parse_failed, .invalid_input, 'malformed type declaration')
				}
				tname := substr_owned(content, toks[j].start, toks[j].end)
				tline := toks[j].line
				j++
				for j < toks.len && toks[j].line == tline {
					j++
				}
				end_tok := toks[j - 1]
				doc_text := build_doc_text(content, toks, doc_indices)
				has_doc := doc_indices.len > 0
				doc_indices.clear()
				last_doc_line = -1
				decls << Decl{
					id:          decls.len
					file_index:  file_idx
					module_name: clone_str(file_mod)
					kind:        .type_alias
					visibility:  vis
					name:        tname
					has_doc:     has_doc
					doc_text:    doc_text
					span:        make_span(file_idx, decl_start_tok, end_tok)
				}
				i = j
				continue
			}
			.kw_const {
				mut j := i + 1
				if j < toks.len && toks[j].kind == .lparen {
					rp := skip_balanced(toks, j, .lparen, .rparen)
					mut k := j + 1
					for k < rp - 1 {
						if toks[k].kind == .ident {
							if decls.len + 1 > limits.max_decls {
								return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'decl count exceeds max_decls')
							}
							cname := substr_owned(content, toks[k].start, toks[k].end)
							cline := toks[k].line
							decls << Decl{
								id:          decls.len
								file_index:  file_idx
								module_name: clone_str(file_mod)
								kind:        .const_decl
								visibility:  vis
								name:        cname
								span:        make_span(file_idx, toks[k], toks[k])
							}
							for k < rp - 1 && toks[k].line == cline {
								k++
							}
						} else {
							k++
						}
					}
					doc_indices.clear()
					last_doc_line = -1
					i = rp
					continue
				} else if j < toks.len && toks[j].kind == .ident {
					if decls.len + 1 > limits.max_decls {
						return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'decl count exceeds max_decls')
					}
					cname := substr_owned(content, toks[j].start, toks[j].end)
					cline := toks[j].line
					for j < toks.len && toks[j].line == cline {
						j++
					}
					doc_text := build_doc_text(content, toks, doc_indices)
					has_doc := doc_indices.len > 0
					doc_indices.clear()
					last_doc_line = -1
					decls << Decl{
						id:          decls.len
						file_index:  file_idx
						module_name: clone_str(file_mod)
						kind:        .const_decl
						visibility:  vis
						name:        cname
						has_doc:     has_doc
						doc_text:    doc_text
						span:        make_span(file_idx, decl_start_tok, toks[j - 1])
					}
					i = j
					continue
				}
				doc_indices.clear()
				last_doc_line = -1
				i++
				continue
			}
			else {
				doc_indices.clear()
				last_doc_line = -1
				i++
			}
		}
	}
	ok = true
	return file_mod, imports
}

fn strip_type_prefix(t string) string {
	mut s := 0
	if t.len >= 4 && t[0] == `m` && t[1] == `u` && t[2] == `t` && t[3] == ` ` {
		s = 4
	}
	if s < t.len && t[s] == `&` {
		s++
	}
	return t[s..]
}

fn is_interface_type(decls []Decl, type_name string) bool {
	if type_name == '' {
		return false
	}
	for d in decls {
		if d.kind == .interface_decl && d.name == type_name {
			return true
		}
	}
	return false
}

fn has_declared_struct(decls []Decl, caller_mod string, type_expr string) (bool, string, string) {
	if type_expr == '' {
		return false, '', ''
	}
	mut dot_pos := -1
	for i in 0 .. type_expr.len {
		if type_expr[i] == `.` {
			dot_pos = i
			break
		}
	}
	if dot_pos > 0 && dot_pos + 1 < type_expr.len {
		mod_part := type_expr[..dot_pos]
		name_part := type_expr[dot_pos + 1..]
		for d in decls {
			if d.kind == .struct_decl && d.module_name == mod_part && d.name == name_part {
				return true, mod_part, name_part
			}
		}
		unsafe {
			mod_part.free()
			name_part.free()
		}
		return false, '', ''
	}
	for d in decls {
		if d.kind == .struct_decl && d.module_name == caller_mod && d.name == type_expr {
			return true, caller_mod, type_expr
		}
	}
	return false, '', ''
}

fn import_short_name(module_path string) string {
	mut last_dot := -1
	for i in 0 .. module_path.len {
		if module_path[i] == `.` {
			last_dot = i
		}
	}
	if last_dot >= 0 && last_dot + 1 < module_path.len {
		return module_path[last_dot + 1..]
	}
	return clone_str(module_path)
}

fn is_path_sep_parser(b u8) bool {
	return b == `/` || b == `\\`
}

fn seg_equals_parser(s string, start int, end int, target string) bool {
	if end - start != target.len {
		return false
	}
	for i in 0 .. target.len {
		if s[start + i] != target[i] {
			return false
		}
	}
	return true
}

fn path_dir_norm(path string) string {
	mut dir_end := -1
	for i := path.len - 1; i >= 0; i-- {
		if is_path_sep_parser(path[i]) {
			dir_end = i
			break
		}
	}
	if dir_end <= 0 {
		return ''
	}
	mut seg_count := 0
	mut total_len := 0
	mut idx := 0
	for idx < dir_end {
		for idx < dir_end && is_path_sep_parser(path[idx]) {
			idx++
		}
		if idx >= dir_end {
			break
		}
		seg_start := idx
		for idx < dir_end && !is_path_sep_parser(path[idx]) {
			idx++
		}
		seg_end := idx
		if seg_end - seg_start == 1 && path[seg_start] == `.` {
			continue
		}
		if seg_count > 0 {
			total_len++
		}
		total_len += seg_end - seg_start
		seg_count++
	}
	if seg_count == 0 {
		return ''
	}
	mut buf := []u8{cap: total_len}
	mut wrote_any := false
	idx = 0
	for idx < dir_end {
		for idx < dir_end && is_path_sep_parser(path[idx]) {
			idx++
		}
		if idx >= dir_end {
			break
		}
		seg_start := idx
		for idx < dir_end && !is_path_sep_parser(path[idx]) {
			idx++
		}
		seg_end := idx
		if seg_end - seg_start == 1 && path[seg_start] == `.` {
			continue
		}
		if wrote_any {
			buf << `/`
		}
		for k in seg_start .. seg_end {
			buf << path[k]
		}
		wrote_any = true
	}
	res := buf.bytestr()
	unsafe { buf.free() }
	return res
}

fn qual_module_name_parser(path string, mod_name string) string {
	mut dir_end := -1
	for i := path.len - 1; i >= 0; i-- {
		if is_path_sep_parser(path[i]) {
			dir_end = i
			break
		}
	}
	if dir_end <= 0 {
		return clone_str(mod_name)
	}
	mut seg_count := 0
	mut last_start := -1
	mut last_end := -1
	mut total_len := 0
	mut idx := 0
	for idx < dir_end {
		for idx < dir_end && is_path_sep_parser(path[idx]) {
			idx++
		}
		if idx >= dir_end {
			break
		}
		seg_start := idx
		for idx < dir_end && !is_path_sep_parser(path[idx]) {
			idx++
		}
		seg_end := idx
		if seg_end - seg_start == 1 && path[seg_start] == `.` {
			continue
		}
		if seg_count > 0 {
			total_len++
		}
		total_len += seg_end - seg_start
		seg_count++
		last_start = seg_start
		last_end = seg_end
	}
	if seg_count < 2 || last_start < 0 || !seg_equals_parser(path, last_start, last_end, mod_name) {
		return clone_str(mod_name)
	}
	mut buf := []u8{cap: total_len}
	mut wrote_any := false
	idx = 0
	for idx < dir_end {
		for idx < dir_end && is_path_sep_parser(path[idx]) {
			idx++
		}
		if idx >= dir_end {
			break
		}
		seg_start := idx
		for idx < dir_end && !is_path_sep_parser(path[idx]) {
			idx++
		}
		seg_end := idx
		if seg_end - seg_start == 1 && path[seg_start] == `.` {
			continue
		}
		if wrote_any {
			buf << `.`
		}
		for k in seg_start .. seg_end {
			buf << path[k]
		}
		wrote_any = true
	}
	res := buf.bytestr()
	unsafe { buf.free() }
	return res
}

fn str_has_dot_parser(s string) bool {
	for i in 0 .. s.len {
		if s[i] == `.` {
			return true
		}
	}
	return false
}

fn is_dot_suffix_parser(full string, suffix string) bool {
	if suffix.len >= full.len || suffix == '' {
		return false
	}
	offset := full.len - suffix.len
	if full[offset - 1] != `.` {
		return false
	}
	for i in 0 .. suffix.len {
		if full[offset + i] != suffix[i] {
			return false
		}
	}
	return true
}

// resolve_imported_fn_decl resolves `recv_name.mth_name()` against imports in
// caller_file_idx, returning -1 conservatively whenever multiple imports share
// the qualifier or multiple homonymous modules/declarations could match.
fn resolve_imported_fn_decl(files []SourceFile, file_canon []string, file_dir []string, decls []Decl, caller_file_idx int, recv_name string, mth_name string) int {
	mut matched_imp_path := ''
	mut matched_imp_count := 0
	for imp in files[caller_file_idx].imports {
		short_name := import_short_name(imp.module_path)
		qual := if imp.alias != '' { imp.alias } else { short_name }
		if qual == recv_name {
			if matched_imp_count == 0 {
				matched_imp_path = imp.module_path
				matched_imp_count = 1
			} else if imp.module_path != matched_imp_path {
				matched_imp_count++
			}
		}
		unsafe { short_name.free() }
		if matched_imp_count > 1 {
			return -1
		}
	}
	if matched_imp_count != 1 {
		return -1
	}

	short_name := import_short_name(matched_imp_path)
	defer {
		unsafe { short_name.free() }
	}

	// Tier 1: exact canonical module match (e.g. `x/util/*.v` -> `x.util`).
	mut target_dir := ''
	mut dir_count := 0
	for fi in 0 .. files.len {
		if file_canon[fi] == matched_imp_path {
			if dir_count == 0 {
				target_dir = file_dir[fi]
				dir_count = 1
			} else if file_dir[fi] != target_dir {
				return -1
			}
		}
	}

	// Tier 2: canonical dot-suffix match (e.g. `src/x/util/*.v` -> `src.x.util` for `x.util`).
	if dir_count == 0 {
		for fi in 0 .. files.len {
			if is_dot_suffix_parser(file_canon[fi], matched_imp_path) {
				if dir_count == 0 {
					target_dir = file_dir[fi]
					dir_count = 1
				} else if file_dir[fi] != target_dir {
					return -1
				}
			}
		}
	}

	// Tier 3: flat-file short-name fallback for dotted imports only when no
	// file in the project declares a conflicting qualified module with the
	// same short name and all matching files live in a single directory.
	if dir_count == 0 && str_has_dot_parser(matched_imp_path) {
		for fi in 0 .. files.len {
			if files[fi].module_name == short_name {
				if file_canon[fi] != short_name {
					return -1
				}
				if dir_count == 0 {
					target_dir = file_dir[fi]
					dir_count = 1
				} else if file_dir[fi] != target_dir {
					return -1
				}
			}
		}
	}

	if dir_count != 1 {
		return -1
	}

	mut target_id := -1
	mut match_count := 0
	for d in decls {
		if d.kind == .fn_decl && d.name == mth_name && d.module_name == short_name
			&& d.file_index >= 0 && d.file_index < files.len && file_dir[d.file_index] == target_dir {
			target_id = d.id
			match_count++
			if match_count > 1 {
				return -1
			}
		}
	}
	if match_count == 1 {
		return target_id
	}
	return -1
}

fn resolve_call_edges(files []SourceFile, decls []Decl, recv_vars []RecvVar, mut edges []CallEdge) {
	mut file_canon := []string{cap: files.len}
	mut file_dir := []string{cap: files.len}
	for f in files {
		file_canon << qual_module_name_parser(f.path, f.module_name)
		file_dir << path_dir_norm(f.path)
	}
	defer {
		unsafe {
			file_canon.free()
			file_dir.free()
		}
	}
	for idx in 0 .. edges.len {
		e := edges[idx]
		if e.kind == .c_ffi {
			continue
		}
		if e.caller_decl_id < 0 || e.caller_decl_id >= decls.len {
			continue
		}
		caller := decls[e.caller_decl_id]
		if e.kind == .direct {
			mut is_fn_ptr := false
			for p in caller.params {
				if p.name == e.callee_name && p.type_expr.len >= 2 && p.type_expr[0] == `f`
					&& p.type_expr[1] == `n` {
					is_fn_ptr = true
					break
				}
			}
			if is_fn_ptr {
				edges[idx] = CallEdge{
					caller_decl_id: e.caller_decl_id
					callee_name:    e.callee_name
					callee_decl_id: -1
					kind:           .indirect_fn_ptr
					span:           e.span
				}
				continue
			}
			mut target_id := -1
			mut match_count := 0
			for d in decls {
				if (d.kind == .fn_decl || d.kind == .c_fn_decl) && d.name == e.callee_name
					&& d.module_name == caller.module_name && d.file_index >= 0
					&& d.file_index < files.len && caller.file_index >= 0
					&& caller.file_index < files.len
					&& file_dir[d.file_index] == file_dir[caller.file_index] {
					target_id = d.id
					match_count++
					if match_count > 1 {
						target_id = -1
						break
					}
				}
			}
			edges[idx] = CallEdge{
				caller_decl_id: e.caller_decl_id
				callee_name:    e.callee_name
				callee_decl_id: target_id
				kind:           .direct
				span:           e.span
			}
		} else if e.kind == .method_static {
			mut dot_pos := -1
			for k in 0 .. e.callee_name.len {
				if e.callee_name[k] == `.` {
					dot_pos = k
					break
				}
			}
			if dot_pos <= 0 || dot_pos + 1 >= e.callee_name.len {
				continue
			}
			recv_name := e.callee_name[..dot_pos]
			mth_name := e.callee_name[dot_pos + 1..]
			defer {
				unsafe {
					recv_name.free()
					mth_name.free()
				}
			}
			mut recv_type := ''
			if caller.kind == .method_decl {
				for rv in recv_vars {
					if rv.decl_id == caller.id && rv.name == recv_name {
						recv_type = strip_type_prefix(caller.receiver_type)
						break
					}
				}
			}
			if recv_type == '' {
				for p in caller.params {
					if p.name == recv_name {
						recv_type = strip_type_prefix(p.type_expr)
						break
					}
				}
			}
			if recv_type != '' && is_interface_type(decls, recv_type) {
				unsafe { recv_type.free() }
				edges[idx] = CallEdge{
					caller_decl_id: e.caller_decl_id
					callee_name:    e.callee_name
					callee_decl_id: -1
					kind:           .dynamic_dispatch
					span:           e.span
				}
				continue
			}
			mut target_id := -1
			if recv_type != '' {
				is_struct, struct_mod, struct_name := has_declared_struct(decls, caller.module_name,
					recv_type)
				if is_struct {
					for d in decls {
						if d.kind == .method_decl && d.name == mth_name
							&& d.module_name == struct_mod && d.receiver_type == struct_name {
							target_id = d.id
							break
						}
					}
					if struct_mod != caller.module_name {
						unsafe {
							struct_mod.free()
							struct_name.free()
						}
					}
				}
				unsafe { recv_type.free() }
			} else if caller.span.file_index >= 0 && caller.span.file_index < files.len {
				// Check if receiver is a module import qualifier in the caller's file (mod.fn_name).
				target_id = resolve_imported_fn_decl(files, file_canon, file_dir, decls,
					caller.span.file_index, recv_name, mth_name)
			}
			edges[idx] = CallEdge{
				caller_decl_id: e.caller_decl_id
				callee_name:    e.callee_name
				callee_decl_id: target_id
				kind:           .method_static
				span:           e.span
			}
		}
	}
}

fn compute_project_digest(pin ToolchainPin, files []SourceFile) Digest {
	mut st := new_sha256_state()
	st.update_str(pin.v_version)
	st.update_u8(0)
	st.update_str(pin.v_commit)
	st.update_u8(0)
	st.update_str(pin.c_compiler)
	st.update_u8(0)
	st.update_str(pin.target_os)
	st.update_u8(0)
	st.update_str(pin.target_arch)
	st.update_u8(0)

	mut order := []int{len: files.len}
	defer {
		unsafe { order.free() }
	}
	for i in 0 .. files.len {
		order[i] = i
	}
	for i in 1 .. order.len {
		key := order[i]
		mut j := i - 1
		for j >= 0 && files[order[j]].path > files[key].path {
			order[j + 1] = order[j]
			j--
		}
		order[j + 1] = key
	}
	for idx in order {
		f := files[idx]
		st.update_str(f.path)
		st.update_u8(0)
		d := f.content_digest.bytes()
		for b in d {
			st.update_u8(b)
		}
	}
	return st.finalize()
}

fn parse_project_impl(pin ToolchainPin, files []SourceInput, limits SourceLimits) !Project {
	for i in 0 .. files.len {
		f := files[i]
		if f.path == '' {
			return errors.new_literal(err_invalid_source, .invalid_input, 'source file path cannot be empty')
		}
		for j in 0 .. i {
			if files[j].path == f.path {
				return errors.new_literal(err_invalid_source, .invalid_input, 'duplicate source file path')
			}
		}
		if u64(f.content.len) > limits.max_file_bytes {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'file size exceeds max_file_bytes')
		}
		raw_bytes := f.content.bytes()
		bytes.validate_utf8(raw_bytes) or {
			errors.destroy_error(err)
			unsafe { raw_bytes.free() }
			return errors.new_literal(err_invalid_source, .invalid_input, 'source file is not valid UTF-8')
		}
		unsafe { raw_bytes.free() }
	}

	mut sorted_indices := []int{len: files.len}
	for i in 0 .. files.len {
		sorted_indices[i] = i
	}
	for i in 1 .. sorted_indices.len {
		key := sorted_indices[i]
		mut j := i - 1
		for j >= 0 && files[sorted_indices[j]].path > files[key].path {
			sorted_indices[j + 1] = sorted_indices[j]
			j--
		}
		sorted_indices[j + 1] = key
	}

	mut pin_cloned := clone_pin(pin)
	mut out_files := []SourceFile{cap: files.len}
	mut out_decls := []Decl{cap: 16}
	mut out_unsafe := []UnsafeSite{cap: 8}
	mut out_edges := []CallEdge{cap: 16}
	mut out_facts := []BodyFact{cap: 16}
	mut recv_vars := []RecvVar{cap: 16}
	unsafe {
		out_files.flags.set(.noslices)
		out_decls.flags.set(.noslices)
		out_unsafe.flags.set(.noslices)
		out_edges.flags.set(.noslices)
		out_facts.flags.set(.noslices)
		recv_vars.flags.set(.noslices)
	}
	mut ok := false
	defer {
		unsafe { sorted_indices.free() }
		for rv in recv_vars {
			unsafe { rv.name.free() }
		}
		unsafe { recv_vars.free() }
		if !ok {
			destroy_pin(pin_cloned)
			for mut f in out_files {
				unsafe {
					f.path.free()
					f.module_name.free()
				}
				for imp in f.imports {
					unsafe {
						imp.module_path.free()
						imp.alias.free()
					}
				}
				unsafe { f.imports.free() }
			}
			unsafe { out_files.free() }
			for mut d in out_decls {
				unsafe {
					d.module_name.free()
					d.name.free()
					d.receiver_type.free()
					d.return_type.free()
					d.doc_text.free()
				}
				for param in d.params {
					unsafe {
						param.name.free()
						param.type_expr.free()
					}
				}
				unsafe { d.params.free() }
				for fld in d.fields {
					unsafe {
						fld.name.free()
						fld.type_expr.free()
					}
				}
				unsafe { d.fields.free() }
				unsafe { d.enum_variants.free() }
			}
			unsafe { out_decls.free() }
			for s in out_unsafe {
				unsafe { s.symbol.free() }
			}
			unsafe { out_unsafe.free() }
			free_call_edges(mut out_edges)
			unsafe { out_edges.free() }
			for bf in out_facts {
				unsafe {
					bf.symbol.free()
					bf.target_type.free()
				}
			}
			unsafe { out_facts.free() }
		}
	}

	mut cnt := ParseCounters{}

	for file_idx, src_idx in sorted_indices {
		f := files[src_idx]
		toks, line_count := lex_source(f.content, limits.max_tokens, mut cnt)!
		decl_start := out_decls.len
		file_mod, imports := parse_file_into(file_idx, f.content, toks, limits, mut cnt, mut
			out_decls, mut out_unsafe, mut out_edges, mut out_facts, mut recv_vars) or {
			unsafe { toks.free() }
			return err
		}
		unsafe { toks.free() }

		raw_bytes := f.content.bytes()
		c_digest := sha256_bytes(raw_bytes)
		unsafe { raw_bytes.free() }

		out_files << SourceFile{
			path:           clone_str(f.path)
			module_name:    file_mod
			content_digest: c_digest
			byte_len:       f.content.len
			line_count:     line_count
			imports:        imports
			decl_start:     decl_start
			decl_count:     out_decls.len - decl_start
		}
	}

	resolve_call_edges(out_files, out_decls, recv_vars, mut out_edges)
	proj_digest := compute_project_digest(pin_cloned, out_files)
	ok = true
	return Project{
		pin:          pin_cloned
		digest:       proj_digest
		files:        out_files
		decls:        out_decls
		unsafe_sites: out_unsafe
		call_edges:   out_edges
		body_facts:   out_facts
		initialized:  true
	}
}
