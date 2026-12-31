module inspect

import base.errors
import kernels.bytes

enum TokKind {
	eof
	ident
	number
	str_lit
	str_interp
	kw_module
	kw_import
	kw_as
	kw_pub
	kw_mut
	kw_fn
	kw_struct
	kw_union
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
				return .kw_union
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
	fact_gaps     int
	total_tokens  int
	total_imports int
}

struct BodyOutcome {
mut:
	has_unsafe   bool
	has_empty_or bool
}

struct InterpolationFrame {
	quote u8
mut:
	brace_depth int
}

fn lex_source(content string, max_tokens int, mut cnt ParseCounters) !([]Tok, int) {
	n := content.len
	init_cap := if n / 4 > 16 { n / 4 } else { 16 }
	mut toks := []Tok{cap: init_cap}
	mut interpolations := []InterpolationFrame{cap: 4}
	unsafe {
		toks.flags.set(.noslices)
		interpolations.flags.set(.noslices)
	}
	mut ok := false
	defer {
		unsafe { interpolations.free() }
		if !ok {
			unsafe { toks.free() }
		}
	}

	mut i := 0
	mut line := 1
	mut col := 1
	mut line_count := if n == 0 { 0 } else { 1 }
	mut resume_quote := u8(0)

	for i < n {
		b := content[i]
		if resume_quote == 0 && (b == ` ` || b == `\t` || b == `\r`) {
			i++
			col++
			continue
		}
		if resume_quote == 0 && b == `\n` {
			i++
			line++
			col = 1
			if i < n {
				line_count++
			}
			continue
		}
		if resume_quote == 0 && b == `/` && i + 1 < n && content[i + 1] == `/` {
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
		if resume_quote == 0 && b == `/` && i + 1 < n && content[i + 1] == `*` {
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
		prefixed := (b == `r` || b == `c`) && i + 1 < n
			&& (content[i + 1] == `'` || content[i + 1] == `"`)
		if resume_quote != 0 || prefixed || b == `'` || b == `"` || b == `\`` {
			start := i
			start_line := line
			start_col := col
			mut quote := b
			mut is_raw := false
			mut allow_interp := false
			if resume_quote != 0 {
				quote = resume_quote
				resume_quote = 0
				allow_interp = true
			} else {
				if prefixed {
					is_raw = b == `r`
					quote = content[i + 1]
					i++
					col++
				}
				allow_interp = !prefixed && quote != `\``
				i++
				col++
			}
			mut terminated := false
			mut kind := TokKind.str_lit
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
				if allow_interp && ch == `$` && i + 1 < n && content[i + 1] == `{` {
					// The ordinary token loop handles the expression and its braces.
					interpolations << InterpolationFrame{ quote: quote }
					kind = .str_interp
					terminated = true
					i++
					col++
					break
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
					terminated = true
					break
				}
			}
			if !terminated {
				return errors.new_literal(err_parse_failed, .invalid_input, 'unterminated string literal')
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
		if interpolations.len > 0 {
			frame := interpolations.len - 1
			if kind == .lbrace {
				interpolations[frame].brace_depth++
			} else if kind == .rbrace {
				interpolations[frame].brace_depth--
				if interpolations[frame].brace_depth == 0 {
					resume_quote = interpolations.pop().quote
				}
			}
		}
	}

	if resume_quote != 0 || interpolations.len > 0 {
		return errors.new_literal(err_parse_failed, .invalid_input, 'unterminated string interpolation')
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

// Each opener first links to the previous opener, then stores its exclusive end.
fn balanced_ends(toks []Tok) ![]int {
	mut ends := []int{len: toks.len}
	mut top := -1
	for i, t in toks {
		match t.kind {
			.lparen, .lbracket, .lbrace {
				ends[i] = top
				top = i
			}
			.rparen, .rbracket, .rbrace {
				want := match t.kind {
					.rparen { TokKind.lparen }
					.rbracket { TokKind.lbracket }
					else { TokKind.lbrace }
				}
				if top < 0 || toks[top].kind != want {
					unsafe { ends.free() }
					return errors.new_literal(err_parse_failed, .invalid_input, 'mismatched source delimiter')
				}
				previous := ends[top]
				ends[top] = i + 1
				top = previous
			}
			else {}
		}
	}
	if top != -1 {
		unsafe { ends.free() }
		return errors.new_literal(err_parse_failed, .invalid_input, 'unclosed source delimiter')
	}
	return ends
}

fn parse_params(content string, toks []Tok, ends []int, lparen_idx int, decl_id int, file_idx int, max_facts int, mut body_facts []BodyFact) !([]ParamSpec, int) {
	if lparen_idx >= toks.len || toks[lparen_idx].kind != .lparen {
		return []ParamSpec{}, lparen_idx
	}
	rparen_idx := ends[lparen_idx]
	end_inner := rparen_idx - 1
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
		.kw_lock, .kw_rlock, .kw_struct, .kw_union, .kw_enum, .kw_interface, .kw_type, .kw_const,
		.kw_mut, .kw_pub, .kw_as, .kw_import, .kw_module]
}

fn is_control_ident(content string, t Tok) bool {
	return tok_eq(content, t, 'if') || tok_eq(content, t, 'match') || tok_eq(content, t, 'select')
		|| tok_eq(content, t, 'sizeof') || tok_eq(content, t, 'typeof') || tok_eq(content, t, 'isreftype')
		|| tok_eq(content, t, 'assert') || tok_eq(content, t, 'dump')
}

fn unsafe_brace(toks []Tok, i int) int {
	mut j := i + 1
	for j < toks.len && toks[j].kind == .line_comment {
		j++
	}
	return if j < toks.len && toks[j].kind == .lbrace { j } else { -1 }
}

fn is_call_name(kind TokKind) bool {
	return kind in [.ident, .kw_lock, .kw_rlock]
}

fn call_open(toks []Tok, ends []int, name int) int {
	mut i := name + 1
	if i < toks.len && toks[i].kind == .lbracket {
		i = ends[i]
	}
	return if i < toks.len && toks[i].kind == .lparen { i } else { -1 }
}

struct UnsafeBlockShape {
	idiom  UnsafeIdiom
	benign bool
}

fn pointer_intrinsic(content string, t Tok) bool {
	return tok_eq(content, t, 'voidptr') || tok_eq(content, t, 'byteptr')
		|| tok_eq(content, t, 'charptr') || tok_eq(content, t, 'tos')
		|| tok_eq(content, t, 'tos2') || tok_eq(content, t, 'tos3')
		|| tok_eq(content, t, 'tos4') || tok_eq(content, t, 'tos5')
		|| tok_eq(content, t, 'tos_clone') || tok_eq(content, t, 'tos_lit')
}

fn release_intrinsic(content string, t Tok) bool {
	return tok_eq(content, t, 'free') || tok_eq(content, t, 'v_realloc')
		|| tok_eq(content, t, 'realloc_data')
}

fn explicit_pointer_cast(toks []Tok, i int) int {
	mut j := i + 1
	if j >= toks.len || toks[i].end != toks[j].start {
		return -1
	}
	for j < toks.len {
		if toks[j].kind == .amp {
			j++
		} else if j + 1 < toks.len && toks[j].kind == .lbracket && toks[j + 1].kind == .rbracket {
			j += 2
		} else {
			break
		}
	}
	if j >= toks.len || toks[j].kind != .ident {
		return -1
	}
	j++
	if j + 1 < toks.len && toks[j].kind == .dot && toks[j + 1].kind == .ident {
		j += 2
	}
	return if j < toks.len && toks[j].kind == .lparen { j } else { -1 }
}

fn bookkeeping_end(content string, toks []Tok, at int, end int) int {
	if toks[at].kind != .ident {
		return -1
	}
	mut i := at + 1
	for i < end {
		if i + 2 < end && toks[i].kind == .lbracket
			&& toks[i + 1].kind in [.ident, .number] && toks[i + 2].kind == .rbracket {
			i += 3
			continue
		}
		if i + 1 >= end || toks[i].kind != .dot || toks[i + 1].kind != .ident {
			return -1
		}
		method := toks[i + 1]
		if i + 3 < end && tok_eq(content, method, 'free') && toks[i + 2].kind == .lparen
			&& toks[i + 3].kind == .rparen {
			return i + 4
		}
		if i + 7 < end && tok_eq(content, method, 'flags') && toks[i + 2].kind == .dot
			&& (tok_eq(content, toks[i + 3], 'set') || tok_eq(content, toks[i + 3], 'clear'))
			&& toks[i + 4].kind == .lparen && toks[i + 5].kind == .dot
			&& tok_eq(content, toks[i + 6], 'noslices') && toks[i + 7].kind == .rparen {
			return i + 8
		}
		i += 2
	}
	return -1
}

fn unsafe_block_shape(content string, toks []Tok, ends []int, brace int) UnsafeBlockShape {
	end := ends[brace] - 1
	mut i := brace + 1
	for i < end && toks[i].kind == .line_comment {
		i++
	}
	if i < end && tok_eq(content, toks[i], 'nil') {
		mut after := i + 1
		for after < end && toks[after].kind in [.line_comment, .semi] {
			after++
		}
		if after == end {
			return UnsafeBlockShape{ idiom: .nil_literal, benign: true }
		}
	}
	mut saw_release := false
	mut saw_flags := false
	mut saw_pointer := false
	mut pure := i < end
	for j := i; j < end; {
		t := toks[j]
		if t.kind in [.line_comment, .semi] {
			j++
			continue
		}
		if t.kind == .kw_unsafe {
			nested := unsafe_brace(toks, j)
			if nested > j {
				pure = false
				j = ends[nested]
				continue
			}
		}
		if j + 3 < end && tok_eq(content, t, 'C') && toks[j + 1].kind == .dot
			&& toks[j + 2].kind == .ident && toks[j + 3].kind == .lparen {
			return UnsafeBlockShape{ idiom: .c_call }
		}
		if pure {
			next := bookkeeping_end(content, toks, j, end)
			if next > j && (next == end || toks[next].kind in [.semi, .line_comment]
				|| toks[next].line > toks[next - 1].line) {
				if toks[next - 2].kind == .lparen {
					saw_release = true
				} else {
					saw_flags = true
				}
				j = next
				continue
			}
			pure = false
		}
		if j + 1 < end && toks[j + 1].kind == .lparen {
			saw_release = saw_release || release_intrinsic(content, t)
			saw_flags = saw_flags || (j >= brace + 5 && toks[j - 1].kind == .dot
				&& tok_eq(content, toks[j - 2], 'flags')
				&& (tok_eq(content, t, 'set') || tok_eq(content, t, 'clear')))
			saw_pointer = saw_pointer || pointer_intrinsic(content, t)
				|| tok_eq(content, t, 'vbytes') || tok_eq(content, t, 'vmemcpy')
				|| tok_eq(content, t, 'vmemmove') || tok_eq(content, t, 'vmemset')
		}
		if t.kind == .amp && j + 1 < end
			&& (explicit_pointer_cast(toks, j) >= 0 || j == i) {
			saw_pointer = true
		}
		if j == i && t.kind == .other && tok_eq(content, t, '*') {
			saw_pointer = true
		}
		j++
	}
	idiom := if saw_pointer {
		UnsafeIdiom.pointer_cast
	} else if saw_release {
		UnsafeIdiom.teardown_release
	} else if saw_flags {
		UnsafeIdiom.slice_flag
	} else {
		UnsafeIdiom.other
	}
	return UnsafeBlockShape{ idiom: idiom, benign: pure && (saw_release || saw_flags) }
}

struct UnsafeScope {
	end    int
	benign bool
}

fn append_unsafe_block(mut sites []UnsafeSite, file_idx int, decl_id int, start Tok, end Tok, shape UnsafeBlockShape) {
	sites << UnsafeSite{
		id:                sites.len
		file_index:        file_idx
		enclosing_decl_id: decl_id
		kind:              .unsafe_block
		idiom:             shape.idiom
		is_benign:         shape.benign
		symbol:            clone_str('unsafe')
		span:              make_span(file_idx, start, end)
	}
}

fn parse_fn_body(content string, toks []Tok, ends []int, lbrace_idx int, decl_id int, file_idx int, ret_type string, limits SourceLimits, mut unsafe_sites []UnsafeSite, mut call_edges []CallEdge, mut body_facts []BodyFact, mut outcome BodyOutcome) !int {
	mut loop_braces := []int{cap: 8}
	mut or_braces := []int{cap: 8}
	mut unsafe_scopes := []UnsafeScope{cap: 4}
	mut defer_braces := []int{cap: 4}
	unsafe {
		loop_braces.flags.set(.noslices)
		or_braces.flags.set(.noslices)
		unsafe_scopes.flags.set(.noslices)
		defer_braces.flags.set(.noslices)
	}
	defer {
		unsafe {
			loop_braces.free()
			or_braces.free()
			unsafe_scopes.free()
			defer_braces.free()
		}
	}

	mut brace_depth := 1
	mut i := lbrace_idx + 1
	mut pending_for := false
	mut pending_or := false
	mut pending_defer := false

	for i < toks.len && brace_depth > 0 {
		t := toks[i]
		kind := if t.kind in [.kw_lock, .kw_rlock] && i > 0 && toks[i - 1].kind == .dot {
			TokKind.ident
		} else {
			t.kind
		}
		match kind {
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
				if unsafe_scopes.len > 0 && unsafe_scopes[unsafe_scopes.len - 1].end == i + 1 {
					unsafe_scopes.pop()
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
				brace := unsafe_brace(toks, i)
				if brace >= 0 {
					shape := unsafe_block_shape(content, toks, ends, brace)
					unsafe_scopes << UnsafeScope{ end: ends[brace], benign: shape.benign }
					outcome.has_unsafe = true
					append_unsafe_block(mut unsafe_sites, file_idx, decl_id, t, toks[ends[brace] - 1], shape)
				}
				i++
				continue
			}
			.amp {
				if unsafe_scopes.len > 0 {
					cast_end := explicit_pointer_cast(toks, i)
					if cast_end >= 0 {
						unsafe_sites << UnsafeSite{
							id:                unsafe_sites.len
							file_index:        file_idx
							enclosing_decl_id: decl_id
							kind:              .pointer_cast
							symbol:            format_tok_range_owned(content, toks, i, cast_end)
							span:              make_span(file_idx, t, toks[cast_end])
						}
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
			.str_lit, .str_interp {
				if t.kind == .str_interp {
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
				bookkeeping := unsafe_scopes.len > 0 && unsafe_scopes[unsafe_scopes.len - 1].benign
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
				if toks.len - i > 3 && toks[i + 1].kind == .dot && is_call_name(toks[i + 2].kind)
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
								is_benign:         bookkeeping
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
					if unsafe_scopes.len > 0 && tok_eq(content, mth, 'realloc_data') {
						unsafe_sites << UnsafeSite{
							id:                unsafe_sites.len
							file_index:        file_idx
							enclosing_decl_id: decl_id
							kind:              .raw_free
							symbol:            join_toks_owned(content, recv, '.', mth)
							span:              make_span(file_idx, recv, toks[i + 3])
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
						kind:           if i > 0 && toks[i - 1].kind == .dot {
							.indirect_fn_ptr
						} else {
							.method_static
						}
						span:           make_span(file_idx, recv, toks[i + 3])
					}
					i += 3
					continue
				}
				open := call_open(toks, ends, i)
				if open > 0 && (open != i + 1 || (i > 0 && toks[i - 1].kind == .dot)) {
					if call_edges.len >= limits.max_calls {
						return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'call count exceeds max_calls')
					}
					call_edges << CallEdge{
						caller_decl_id: decl_id
						callee_name:    substr_owned(content, t.start, t.end)
						callee_decl_id: -1
						kind:           .indirect_fn_ptr
						span:           make_span(file_idx, t, toks[open])
					}
					if i > 0 && toks[i - 1].kind == .dot && release_intrinsic(content, t) {
						outcome.has_unsafe = true
						unsafe_sites << UnsafeSite{
							id:                unsafe_sites.len
							file_index:        file_idx
							enclosing_decl_id: decl_id
							kind:              .raw_free
							is_benign:         bookkeeping && tok_eq(content, t, 'free')
							symbol:            substr_owned(content, t.start, t.end)
							span:              make_span(file_idx, t, toks[open])
						}
					}
					i++
					continue
				}
				if i + 1 < toks.len && toks[i + 1].kind == .lparen && !is_control_ident(content, t)
					&& (i == 0 || toks[i - 1].kind != .dot) {
					if unsafe_scopes.len > 0 && (pointer_intrinsic(content, t) || release_intrinsic(content, t)) {
						outcome.has_unsafe = true
						unsafe_sites << UnsafeSite{
							id:                unsafe_sites.len
							file_index:        file_idx
							enclosing_decl_id: decl_id
							kind:              if release_intrinsic(content, t) {
								.raw_free
							} else {
								.pointer_cast
							}
							symbol:            substr_owned(content, t.start, t.end)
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

fn read_attribute_flags(content string, toks []Tok, ends []int, start int) u8 {
	mut flags := u8(0)
	mut at_name := true
	for i := start + 1; i < ends[start] - 1; {
		t := toks[i]
		if t.kind == .line_comment {
			i++
			continue
		}
		if at_name {
			flags |= if t.kind == .kw_unsafe {
				u8(1)
			} else if tok_eq(content, t, 'direct_array_access') {
				u8(2)
			} else if tok_eq(content, t, 'manualfree') {
				u8(4)
			} else if tok_eq(content, t, 'packed') {
				u8(8)
			} else if tok_eq(content, t, 'typedef') {
				u8(16)
			} else {
				u8(0)
			}
		}
		at_name = t.kind in [.semi, .comma]
		i = if ends[i] > 0 { ends[i] } else { i + 1 }
	}
	return flags
}

fn decl_attributes(flags u8) DeclAttributes {
	return DeclAttributes{
		is_unsafe:           flags & 1 != 0
		direct_array_access: flags & 2 != 0
		is_manualfree:       flags & 4 != 0
		is_packed:           flags & 8 != 0
		is_typedef:          flags & 16 != 0
	}
}

fn const_decl_end(toks []Tok, ends []int, name int, limit int) int {
	mut i := name + 1
	if i < limit && toks[i].kind == .eq {
		i++
		for i < limit && toks[i].kind == .line_comment {
			i++
		}
	}
	for i < limit && toks[i].kind !in [.line_comment, .semi, .rbrace] {
		i = if ends[i] > 0 { ends[i] } else { i + 1 }
		if i >= limit || toks[i].line != toks[i - 1].line {
			break
		}
	}
	return i
}

fn collect_other_unsafe_sites(file_idx int, content string, toks []Tok, ends []int, decls []Decl, decl_start int, site_start int, mut sites []UnsafeSite) int {
	mut gaps := 0
	mut d := decl_start
	mut s := site_start
	existing_end := sites.len
	for i, token in toks {
		mut brace := -1
		mut kind := UnsafeKind.unset
		mut last := token
		if token.kind == .kw_unsafe {
			brace = unsafe_brace(toks, i)
			if brace >= 0 {
				kind = .unsafe_block
				last = toks[ends[brace] - 1]
			}
		} else if token.kind == .ident && tok_eq(content, token, 'C') && toks.len - i > 3
			&& (i == 0 || toks[i - 1].kind !in [.kw_fn, .dot])
			&& toks[i + 1].kind == .dot && is_call_name(toks[i + 2].kind)
			&& toks[i + 3].kind == .lparen {
			kind = .c_call
			last = toks[i + 3]
		}
		if kind == .unset {
			continue
		}
		for s < existing_end && sites[s].span.start_byte < token.start {
			s++
		}
		if s < existing_end && sites[s].span.start_byte == token.start && sites[s].kind == kind {
			continue
		}
		for d < decls.len && decls[d].span.end_byte <= token.start {
			d++
		}
		mut owner := -1
		if d < decls.len && decls[d].span.start_byte <= token.start
			&& last.end <= decls[d].span.end_byte {
			owner = decls[d].id
		}
		if kind == .unsafe_block {
			if owner < 0 {
				gaps++
			}
			append_unsafe_block(mut sites, file_idx, owner, token, last, unsafe_block_shape(content, toks, ends, brace))
		} else {
			sites << UnsafeSite{
				id:                sites.len
				file_index:        file_idx
				enclosing_decl_id: owner
				kind:              .c_call
				symbol:            join_toks_owned(content, token, '.', toks[i + 2])
				span:              make_span(file_idx, token, last)
			}
		}
	}
	return gaps
}

fn parse_file_into(file_idx int, content string, toks []Tok, ends []int, limits SourceLimits, mut cnt ParseCounters, mut decls []Decl, mut unsafe_sites []UnsafeSite, mut call_edges []CallEdge, mut body_facts []BodyFact, mut recv_vars []RecvVar, mut imports []ImportDecl, mut doc_indices []int) !string {
	mut file_mod := clone_str('main')
	doc_indices.clear()
	mut ok := false
	defer {
		if !ok {
			unsafe { file_mod.free() }
			for imp in imports {
				unsafe {
					imp.module_path.free()
					imp.alias.free()
				}
			}
		}
	}

	mut i := 0
	mut last_doc_line := -1
	mut attr_flags := u8(0)
	decl_start := decls.len
	site_start := unsafe_sites.len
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
			attr_flags |= read_attribute_flags(content, toks, ends, i + 1)
			i = ends[i + 1]
			continue
		}
		attributes := decl_attributes(attr_flags)
		attr_flags = 0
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
				j = ends[j]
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
					rp := ends[j]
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
				} else if j < toks.len
					&& (toks[j].kind == .ident || toks[j].kind == .kw_lock || toks[j].kind == .kw_rlock) {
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
					j = ends[j]
				}

				params, after_params := parse_params(content, toks, ends, j, decl_id, file_idx,
					limits.max_body_facts, mut body_facts) or {
					unsafe {
						recv_type.free()
						recv_var.free()
						fn_name.free()
					}
					return err
				}
				j = after_params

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
						&& (toks[j].kind == .kw_pub || toks[j].kind == .kw_struct || toks[j].kind == .kw_union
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
					after_body := parse_fn_body(content, toks, ends, j, decl_id, file_idx, ret_type,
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
					attributes:         attributes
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
			.kw_struct, .kw_union {
				if decls.len + 1 > limits.max_decls {
					return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'decl count exceeds max_decls')
				}
				mut j := i + 1
				if j >= toks.len || toks[j].kind != .ident {
					return errors.new_literal(err_parse_failed, .invalid_input, 'malformed struct declaration')
				}
				name_start := j
				j += if toks.len - j > 2 && toks[j + 1].kind == .dot
					&& toks[j + 2].kind == .ident {
					3
				} else {
					1
				}
				sname := format_tok_range_owned(content, toks, name_start, j)
				mut is_gen := false
				if j < toks.len && toks[j].kind == .lbracket {
					is_gen = true
					j = ends[j]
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
					is_union:    dt.kind == .kw_union
					attributes:  attributes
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
					attributes:    attributes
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
					j = ends[j]
				}
				mut end_tok := toks[j - 1]
				if j < toks.len && toks[j].kind == .lbrace {
					j = ends[j]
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
					attributes:  attributes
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
					attributes:  attributes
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
					rp := ends[j]
					mut k := j + 1
					for k < rp - 1 {
						if toks[k].kind == .ident {
							if decls.len + 1 > limits.max_decls {
								return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'decl count exceeds max_decls')
							}
							cname := substr_owned(content, toks[k].start, toks[k].end)
							end := const_decl_end(toks, ends, k, rp - 1)
							decls << Decl{
								id:          decls.len
								file_index:  file_idx
								module_name: clone_str(file_mod)
								kind:        .const_decl
								visibility:  vis
								name:        cname
								attributes:  attributes
								span:        make_span(file_idx, toks[k], toks[end - 1])
							}
							k = end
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
					j = const_decl_end(toks, ends, j, toks.len)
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
						attributes:  attributes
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
	cnt.fact_gaps += collect_other_unsafe_sites(file_idx, content, toks, ends, decls, decl_start,
		site_start, mut unsafe_sites)
	ok = true
	return file_mod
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

fn is_ascii_alpha_parser(b u8) bool {
	return (b >= `a` && b <= `z`) || (b >= `A` && b <= `Z`)
}

fn ascii_upper_parser(b u8) u8 {
	if b >= `a` && b <= `z` {
		return b - 32
	}
	return b
}

enum PathRootKindParser {
	relative
	posix_abs
	win_drive_abs
	win_drive_rel
	unc_abs
}

struct PathSegParser {
	start int
	end   int
}

struct NormPathInfoParser {
	root_kind       PathRootKindParser
	drive_letter    u8
	unc_end         int
	leading_parents int
mut:
	segs []PathSegParser
}

fn is_dotdot_parser(s string, start int, end int) bool {
	return end - start == 2 && s[start] == `.` && s[start + 1] == `.`
}

fn starts_with_parent_dir_parser(dir string) bool {
	mut off := 0
	if dir.len >= 2 && is_ascii_alpha_parser(dir[0]) && dir[1] == `:` {
		off = 2
	}
	rem := dir.len - off
	if rem == 2 && dir[off] == `.` && dir[off + 1] == `.` {
		return true
	}
	return rem >= 3 && dir[off] == `.` && dir[off + 1] == `.` && dir[off + 2] == `/`
}

fn find_unc_root_end_parser(path string, dir_end int) int {
	// Valid UNC prefix requires exactly two leading separators (not 3+, which is POSIX '/')
	// followed by a non-empty server segment, a separator, and a non-empty share segment.
	if dir_end < 5 || !is_path_sep_parser(path[0]) || !is_path_sep_parser(path[1])
		|| is_path_sep_parser(path[2]) {
		return -1
	}
	mut p := 2
	for p < dir_end && !is_path_sep_parser(path[p]) {
		p++
	}
	if p == 2 || p >= dir_end {
		return -1
	}
	for p < dir_end && is_path_sep_parser(path[p]) {
		p++
	}
	share_start := p
	for p < dir_end && !is_path_sep_parser(path[p]) {
		p++
	}
	if p == share_start {
		return -1
	}
	return p
}

fn parse_norm_dir_parser(path string, dir_end int) NormPathInfoParser {
	mut root_kind := PathRootKindParser.relative
	mut drive_letter := u8(0)
	mut unc_end := 0
	mut idx := 0

	if dir_end >= 2 && is_ascii_alpha_parser(path[0]) && path[1] == `:` {
		drive_letter = ascii_upper_parser(path[0])
		if path.len >= 3 && is_path_sep_parser(path[2]) {
			root_kind = .win_drive_abs
			idx = if dir_end >= 3 { 3 } else { dir_end }
			for idx < dir_end && is_path_sep_parser(path[idx]) {
				idx++
			}
		} else {
			root_kind = .win_drive_rel
			idx = 2
		}
	} else {
		unc_end = find_unc_root_end_parser(path, dir_end)
		if unc_end > 0 {
			root_kind = .unc_abs
			idx = unc_end
			for idx < dir_end && is_path_sep_parser(path[idx]) {
				idx++
			}
		} else if dir_end >= 1 && is_path_sep_parser(path[0]) {
			root_kind = .posix_abs
			idx = 1
			for idx < dir_end && is_path_sep_parser(path[idx]) {
				idx++
			}
		}
	}

	is_abs := root_kind in [.posix_abs, .win_drive_abs, .unc_abs]
	mut segs := []PathSegParser{cap: 8}
	unsafe { segs.flags.set(.noslices) }
	mut leading_parents := 0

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
		if is_dotdot_parser(path, seg_start, seg_end) {
			if segs.len > 0 {
				segs.pop()
			} else if !is_abs {
				leading_parents++
			}
			continue
		}
		segs << PathSegParser{
			start: seg_start
			end:   seg_end
		}
	}
	return NormPathInfoParser{
		root_kind:       root_kind
		drive_letter:    drive_letter
		unc_end:         unc_end
		leading_parents: leading_parents
		segs:            segs
	}
}

fn path_dir_norm(path string) string {
	mut dir_end := -1
	for i := path.len - 1; i >= 0; i-- {
		if is_path_sep_parser(path[i]) {
			dir_end = i
			break
		}
	}
	if dir_end < 0 {
		if path.len >= 2 && is_ascii_alpha_parser(path[0]) && path[1] == `:` {
			mut dbuf := []u8{len: 2, cap: 2}
			dbuf[0] = ascii_upper_parser(path[0])
			dbuf[1] = `:`
			res := dbuf.bytestr()
			unsafe { dbuf.free() }
			return res
		}
		return ''
	}
	if dir_end == 0 {
		return clone_str('/')
	}
	mut info := parse_norm_dir_parser(path, dir_end)
	defer {
		unsafe { info.segs.free() }
	}
	if info.root_kind == .relative && info.leading_parents == 0 && info.segs.len == 0 {
		return ''
	}
	mut cap_est := 4 + info.unc_end + info.leading_parents * 3
	for seg in info.segs {
		cap_est += (seg.end - seg.start) + 1
	}
	mut buf := []u8{cap: cap_est}
	unsafe { buf.flags.set(.noslices) }
	mut need_sep := false
	match info.root_kind {
		.posix_abs {
			buf << `/`
		}
		.win_drive_abs {
			buf << info.drive_letter
			buf << `:`
			buf << `/`
		}
		.win_drive_rel {
			buf << info.drive_letter
			buf << `:`
		}
		.unc_abs {
			buf << `/`
			buf << `/`
			mut p := 2
			for p < info.unc_end && is_path_sep_parser(path[p]) {
				p++
			}
			mut prev_sep := false
			for p < info.unc_end {
				if is_path_sep_parser(path[p]) {
					if !prev_sep {
						buf << `/`
						prev_sep = true
					}
				} else {
					buf << path[p]
					prev_sep = false
				}
				p++
			}
			need_sep = buf.len > 2
		}
		.relative {}
	}
	for _ in 0 .. info.leading_parents {
		if need_sep {
			buf << `/`
		}
		buf << `.`
		buf << `.`
		need_sep = true
	}
	for seg in info.segs {
		if need_sep {
			buf << `/`
		}
		for k in seg.start .. seg.end {
			buf << path[k]
		}
		need_sep = true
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
	mut info := parse_norm_dir_parser(path, dir_end)
	defer {
		unsafe { info.segs.free() }
	}
	if info.segs.len < 2 {
		return clone_str(mod_name)
	}
	last := info.segs[info.segs.len - 1]
	if !seg_equals_parser(path, last.start, last.end, mod_name) {
		return clone_str(mod_name)
	}
	mut total_len := info.segs.len - 1
	for seg in info.segs {
		total_len += seg.end - seg.start
	}
	mut buf := []u8{cap: total_len}
	for i, seg in info.segs {
		if i > 0 {
			buf << `.`
		}
		for k in seg.start .. seg.end {
			buf << path[k]
		}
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

fn imp_short_start_parser(module_path string) int {
	mut start := 0
	for i in 0 .. module_path.len {
		if module_path[i] == `.` {
			start = i + 1
		}
	}
	return start
}

fn slice_eq_slice_parser(a string, a_start int, a_end int, b string, b_start int, b_end int) bool {
	if a_end - a_start != b_end - b_start {
		return false
	}
	for i in 0 .. a_end - a_start {
		if a[a_start + i] != b[b_start + i] {
			return false
		}
	}
	return true
}

enum ImportLookupStatusParser {
	no_import
	resolved
	unresolved_or_ambiguous
}

// resolve_imported_module_dir resolves an import qualifier `qual_str[q_start..q_end]`
// in caller_file_idx to a unique (target_dir, short_module_name) borrowed from
// file_dir/files, distinguishing `.no_import` from `.unresolved_or_ambiguous`.
fn resolve_imported_module_dir(files []SourceFile, file_canon []string, file_dir []string, caller_file_idx int, qual_str string, q_start int, q_end int) (ImportLookupStatusParser, string, string) {
	if caller_file_idx < 0 || caller_file_idx >= files.len {
		return .no_import, '', ''
	}
	mut matched_imp_path := ''
	mut matched_imp_count := 0
	for imp in files[caller_file_idx].imports {
		matched := if imp.alias != '' {
			seg_equals_parser(qual_str, q_start, q_end, imp.alias)
		} else {
			ss := imp_short_start_parser(imp.module_path)
			slice_eq_slice_parser(qual_str, q_start, q_end, imp.module_path, ss, imp.module_path.len)
		}
		if matched {
			if matched_imp_count == 0 {
				matched_imp_path = imp.module_path
				matched_imp_count = 1
			} else if imp.module_path != matched_imp_path {
				matched_imp_count++
			}
		}
		if matched_imp_count > 1 {
			return .unresolved_or_ambiguous, '', ''
		}
	}
	if matched_imp_count == 0 {
		return .no_import, '', ''
	}

	short_start := imp_short_start_parser(matched_imp_path)

	// Tier 1: exact canonical module match (e.g. `x/util/*.v` -> `x.util`).
	mut target_dir := ''
	mut target_mod := ''
	mut dir_count := 0
	for fi in 0 .. files.len {
		if file_canon[fi] == matched_imp_path {
			if dir_count == 0 {
				target_dir = file_dir[fi]
				target_mod = files[fi].module_name
				dir_count = 1
			} else if file_dir[fi] != target_dir {
				return .unresolved_or_ambiguous, '', ''
			}
		}
	}

	// Tier 2: canonical dot-suffix match (e.g. `src/x/util/*.v` -> `src.x.util` for `x.util`).
	if dir_count == 0 {
		for fi in 0 .. files.len {
			if is_dot_suffix_parser(file_canon[fi], matched_imp_path) {
				if dir_count == 0 {
					target_dir = file_dir[fi]
					target_mod = files[fi].module_name
					dir_count = 1
				} else if file_dir[fi] != target_dir {
					return .unresolved_or_ambiguous, '', ''
				}
			}
		}
	}

	// Tier 3: flat-file short-name fallback for dotted imports only when no
	// file in the project declares a conflicting qualified module with the
	// same short name, the candidate is not parent-escaped, and all matching
	// files live in a single directory.
	if dir_count == 0 && str_has_dot_parser(matched_imp_path) {
		for fi in 0 .. files.len {
			if slice_eq_slice_parser(files[fi].module_name, 0, files[fi].module_name.len,
				matched_imp_path, short_start, matched_imp_path.len) {
				if file_canon[fi] != files[fi].module_name
					|| starts_with_parent_dir_parser(file_dir[fi]) {
					return .unresolved_or_ambiguous, '', ''
				}
				if dir_count == 0 {
					target_dir = file_dir[fi]
					target_mod = files[fi].module_name
					dir_count = 1
				} else if file_dir[fi] != target_dir {
					return .unresolved_or_ambiguous, '', ''
				}
			}
		}
	}

	if dir_count != 1 {
		return .unresolved_or_ambiguous, '', ''
	}
	return .resolved, target_dir, target_mod
}

// resolve_imported_fn_decl resolves `recv_name.mth_name()` against imports in
// caller_file_idx, returning -1 conservatively whenever multiple imports share
// the qualifier or multiple homonymous modules/declarations could match.
fn resolve_imported_fn_decl(files []SourceFile, file_canon []string, file_dir []string, decls []Decl, caller_file_idx int, recv_name string, mth_name string) int {
	status, target_dir, short_name := resolve_imported_module_dir(files, file_canon, file_dir,
		caller_file_idx, recv_name, 0, recv_name.len)
	if status != .resolved {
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

// resolve_struct_method_decl resolves `recv_type.mth_name()` using normalized
// module-directory identity and caller-file import disambiguation. Returns -1
// conservatively when an import is absent/ambiguous or multiple matches exist.
fn resolve_struct_method_decl(files []SourceFile, file_canon []string, file_dir []string, decls []Decl, caller_file_idx int, caller_mod string, recv_type string, mth_name string) int {
	if recv_type == '' || caller_file_idx < 0 || caller_file_idx >= files.len {
		return -1
	}
	mut dot_pos := -1
	for i in 0 .. recv_type.len {
		if recv_type[i] == `.` {
			dot_pos = i
			break
		}
	}
	mut target_dir := ''
	mut target_mod := ''
	mut type_start := 0
	mut has_target := false

	if dot_pos > 0 && dot_pos + 1 < recv_type.len {
		type_start = dot_pos + 1
		imp_status, imp_dir, imp_mod := resolve_imported_module_dir(files, file_canon, file_dir,
			caller_file_idx, recv_type, 0, dot_pos)
		match imp_status {
			.resolved {
				target_dir = imp_dir
				target_mod = imp_mod
				has_target = true
			}
			.unresolved_or_ambiguous {
				return -1
			}
			.no_import {
				if seg_equals_parser(recv_type, 0, dot_pos, caller_mod) {
					target_dir = file_dir[caller_file_idx]
					target_mod = caller_mod
					has_target = true
				} else {
					// Unimported qualified fallback only if no import declared the qualifier
					// and a single unique directory defines it.
					mut dir_count := 0
					for d in decls {
						if d.kind == .struct_decl && d.file_index >= 0 && d.file_index < files.len
							&& seg_equals_parser(recv_type, 0, dot_pos, d.module_name)
							&& seg_equals_parser(recv_type, type_start, recv_type.len, d.name) {
							if dir_count == 0 {
								target_dir = file_dir[d.file_index]
								target_mod = d.module_name
								dir_count = 1
							} else if file_dir[d.file_index] != target_dir {
								return -1
							}
						}
					}
					has_target = dir_count == 1
				}
			}
		}
	} else {
		target_dir = file_dir[caller_file_idx]
		target_mod = caller_mod
		has_target = true
	}

	if !has_target {
		return -1
	}

	mut struct_found := false
	for d in decls {
		if d.kind == .struct_decl && d.file_index >= 0 && d.file_index < files.len
			&& d.module_name == target_mod && file_dir[d.file_index] == target_dir
			&& seg_equals_parser(recv_type, type_start, recv_type.len, d.name) {
			struct_found = true
			break
		}
	}
	if !struct_found {
		return -1
	}

	mut target_id := -1
	mut match_count := 0
	for d in decls {
		if d.kind == .method_decl && d.file_index >= 0 && d.file_index < files.len
			&& d.name == mth_name && d.module_name == target_mod
			&& file_dir[d.file_index] == target_dir
			&& seg_equals_parser(recv_type, type_start, recv_type.len, d.receiver_type) {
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

fn canonical_modules(files []SourceFile, raw_names []string, dirs []string) ([]string, bool) {
	mut best := []string{len: files.len}
	defer { unsafe { (&array(&best)).free() } }
	mut import_count := 0
	for f in files {
		import_count += f.imports.len
	}
	mut imports := []string{cap: import_count}
	defer { unsafe { (&array(&imports)).free() } }
	for f in files {
		for imp in f.imports {
			if str_has_dot_parser(imp.module_path) {
				imports << imp.module_path
			}
		}
	}
	imports.sort()
	for i, path in imports {
		if (i > 0 && path == imports[i - 1]) || path in raw_names {
			continue
		}
		mut candidate := -1
		for j, raw in raw_names {
			short := files[j].module_name
			if (path == short || is_dot_suffix_parser(path, short)) && is_dot_suffix_parser(raw, path) {
				if candidate >= 0 && dirs[candidate] != dirs[j] {
					candidate = -1
					break
				}
				candidate = j
			}
		}
		if candidate >= 0 {
			for j, raw in raw_names {
				if dirs[candidate] == dirs[j] && is_dot_suffix_parser(raw, path)
					&& (best[j] == '' || path.len < best[j].len) {
					best[j] = path
				}
			}
		}
	}
	mut names := []string{cap: files.len}
	for i, raw in raw_names {
		names << clone_str(if best[i] != '' { best[i] } else { raw })
	}
	for i, name in names {
		if str_has_dot_parser(name) {
			for j in i + 1 .. names.len {
				if name == names[j] && dirs[i] != dirs[j] {
					return names, true
				}
			}
		}
	}
	return names, false
}

fn resolve_call_edges(files []SourceFile, decls []Decl, recv_vars []RecvVar, mut edges []CallEdge) ([]string, bool) {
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
				target_id = resolve_struct_method_decl(files, file_canon, file_dir, decls,
					caller.file_index, caller.module_name, recv_type, mth_name)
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
	return canonical_modules(files, file_canon, file_dir)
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
	mut doc_indices := []int{cap: 8}
	unsafe {
		out_files.flags.set(.noslices)
		out_decls.flags.set(.noslices)
		out_unsafe.flags.set(.noslices)
		out_edges.flags.set(.noslices)
		out_facts.flags.set(.noslices)
		recv_vars.flags.set(.noslices)
		doc_indices.flags.set(.noslices)
	}
	mut ok := false
	defer {
		unsafe {
			sorted_indices.free()
			doc_indices.free()
		}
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
		ends := balanced_ends(toks) or {
			unsafe { toks.free() }
			return err
		}
		decl_start := out_decls.len
		mut imports := []ImportDecl{cap: 8}
		unsafe { imports.flags.set(.noslices) }
		file_mod := parse_file_into(file_idx, f.content, toks, ends, limits, mut cnt, mut out_decls, mut
			out_unsafe, mut out_edges, mut out_facts, mut recv_vars, mut imports, mut doc_indices) or {
			unsafe {
				imports.free()
				ends.free()
				toks.free()
			}
			return err
		}
		unsafe {
			ends.free()
			toks.free()
		}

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

	modules, ambiguous_modules := resolve_call_edges(out_files, out_decls, recv_vars, mut out_edges)
	proj_digest := compute_project_digest(pin_cloned, out_files)
	ok = true
	return Project{
		pin:               pin_cloned
		digest:            proj_digest
		files:             out_files
		decls:             out_decls
		unsafe_sites:      out_unsafe
		call_edges:        out_edges
		body_facts:        out_facts
		file_modules:      modules
		ambiguous_modules: ambiguous_modules
		fact_gaps:         cnt.fact_gaps
		initialized:       true
	}
}
