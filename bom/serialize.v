module bom

import base.errors
import codec.json as cjson

const bom_hex_lower = '0123456789abcdef'

struct JsonSink {
	max_bytes    u64
	measure_only bool
mut:
	dst []u8
	pos int
}

fn (mut s JsonSink) reserve(extra int) ! {
	if extra < 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'negative json write length')
	}
	// Reserve 32 bytes below max_int for NUL-terminated string conversion and array header overhead.
	if extra > (max_int - 32) - s.pos {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'emitted json exceeds addressable limit')
	}
	if u64(extra) > s.max_bytes || u64(s.pos) > s.max_bytes - u64(extra) {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'emitted json exceeds max_json_bytes')
	}
	if !s.measure_only && s.pos + extra > s.dst.len {
		return errors.new_literal(err_buffer_too_small, .limit_exceeded, 'destination buffer too small')
	}
}

fn (mut s JsonSink) put_u8(b u8) ! {
	s.reserve(1)!
	if !s.measure_only {
		s.dst[s.pos] = b
	}
	s.pos++
}

fn (mut s JsonSink) put_raw(raw string) ! {
	s.reserve(raw.len)!
	if !s.measure_only {
		for i in 0 .. raw.len {
			s.dst[s.pos + i] = raw[i]
		}
	}
	s.pos += raw.len
}

fn (mut s JsonSink) put_bool(v bool) ! {
	if v {
		s.put_raw('true')!
	} else {
		s.put_raw('false')!
	}
}

fn (mut s JsonSink) put_int(v int) ! {
	if v == 0 {
		s.put_u8(`0`)!
		return
	}
	mut neg := false
	mut cur := u64(0)
	if v < 0 {
		neg = true
		cur = u64(-(i64(v)))
	} else {
		cur = u64(v)
	}
	mut tmp := [24]u8{}
	mut n := 0
	for cur > 0 {
		tmp[n] = u8(`0` + (cur % 10))
		cur /= 10
		n++
	}
	total := n + (if neg { 1 } else { 0 })
	s.reserve(total)!
	if !s.measure_only {
		mut p := s.pos
		if neg {
			s.dst[p] = `-`
			p++
		}
		for i := n - 1; i >= 0; i-- {
			s.dst[p] = tmp[i]
			p++
		}
	}
	s.pos += total
}

fn (mut s JsonSink) put_json_str(val string) ! {
	s.put_u8(`"`)!
	for i in 0 .. val.len {
		b := val[i]
		match b {
			`"` {
				s.put_raw('\\"')!
			}
			`\\` {
				s.put_raw('\\\\')!
			}
			0x08 {
				s.put_raw('\\b')!
			}
			0x0c {
				s.put_raw('\\f')!
			}
			`\n` {
				s.put_raw('\\n')!
			}
			`\r` {
				s.put_raw('\\r')!
			}
			`\t` {
				s.put_raw('\\t')!
			}
			else {
				if b < 0x20 {
					s.reserve(6)!
					if !s.measure_only {
						s.dst[s.pos] = `\\`
						s.dst[s.pos + 1] = `u`
						s.dst[s.pos + 2] = `0`
						s.dst[s.pos + 3] = `0`
						s.dst[s.pos + 4] = bom_hex_lower[b >> 4]
						s.dst[s.pos + 5] = bom_hex_lower[b & 0x0f]
					}
					s.pos += 6
				} else {
					s.put_u8(b)!
				}
			}
		}
	}
	s.put_u8(`"`)!
}

fn (mut s JsonSink) put_key(k string) ! {
	s.put_json_str(k)!
	s.put_u8(`:`)!
}

fn (mut s JsonSink) put_str_array(items []string) ! {
	s.put_u8(`[`)!
	for i, item in items {
		if i > 0 {
			s.put_u8(`,`)!
		}
		s.put_json_str(item)!
	}
	s.put_u8(`]`)!
}

fn stale_status_str(st StaleExceptionStatus) string {
	return match st {
		.removed_from_bom { 'removed_from_bom' }
		.now_attested { 'now_attested' }
		.unset { 'unset' }
	}
}

fn att_mode_str(m AttestationMode) string {
	return match m {
		.strict { 'strict' }
		.informative { 'informative' }
		.unset { 'unset' }
	}
}

fn write_report_json(mut s JsonSink, r &BomReport) ! {
	s.put_u8(`{`)!
	s.put_key('schema_version')!
	s.put_int(report_schema_version)!
	s.put_u8(`,`)!
	s.put_key('ok')!
	s.put_bool(r.diagnostics.len == 0)!

	// inputs section (caller-supplied metadata; null when policy/smoke_job absent)
	s.put_u8(`,`)!
	s.put_key('inputs')!
	s.put_u8(`{`)!
	s.put_key('bom')!
	s.put_json_str(r.input_bom)!
	s.put_u8(`,`)!
	s.put_key('workflow')!
	s.put_json_str(r.input_workflow)!
	s.put_u8(`,`)!
	s.put_key('policy')!
	if r.policy_loaded {
		s.put_json_str(r.input_policy)!
	} else {
		s.put_raw('null')!
	}
	s.put_u8(`,`)!
	s.put_key('smoke_job')!
	if r.input_smoke_job != '' {
		s.put_json_str(r.input_smoke_job)!
	} else {
		s.put_raw('null')!
	}
	s.put_u8(`}`)!

	// graph section
	s.put_u8(`,`)!
	s.put_key('graph')!
	s.put_u8(`{`)!
	s.put_key('acyclic')!
	s.put_bool(r.graph.acyclic)!
	s.put_u8(`,`)!
	s.put_key('complete')!
	s.put_bool(r.graph.complete)!
	s.put_u8(`,`)!
	s.put_key('nodes_count')!
	s.put_int(r.graph.nodes_count)!
	s.put_u8(`,`)!
	s.put_key('direct_edges_count')!
	s.put_int(r.graph.direct_edges_count)!
	s.put_u8(`,`)!
	s.put_key('transitive_pairs_count')!
	if r.graph.has_dag_metrics {
		s.put_int(r.graph.transitive_pairs_count)!
	} else {
		s.put_raw('null')!
	}
	s.put_u8(`,`)!
	s.put_key('max_depth')!
	if r.graph.has_dag_metrics {
		s.put_int(r.graph.max_dag_depth)!
	} else {
		s.put_raw('null')!
	}
	s.put_u8(`,`)!
	s.put_key('missing_dependencies')!
	s.put_u8(`[`)!
	for i, md in r.missing_deps {
		if i > 0 {
			s.put_u8(`,`)!
		}
		s.put_u8(`{`)!
		s.put_key('module')!
		s.put_json_str(md.module_name)!
		s.put_u8(`,`)!
		s.put_key('missing_dependency')!
		s.put_json_str(md.missing_dependency)!
		s.put_u8(`,`)!
		s.put_key('path')!
		s.put_u8(`[`)!
		s.put_json_str(md.module_name)!
		s.put_u8(`,`)!
		s.put_json_str(md.missing_dependency)!
		s.put_u8(`]`)!
		s.put_u8(`,`)!
		s.put_key('path_text')!
		s.put_json_str(md.path_text)!
		s.put_u8(`}`)!
	}
	s.put_u8(`]`)!
	s.put_u8(`,`)!
	s.put_key('shortest_cycle')!
	if r.shortest_cycle_nodes.len > 0 {
		s.put_str_array(r.shortest_cycle_nodes)!
	} else {
		s.put_raw('null')!
	}
	s.put_u8(`,`)!
	s.put_key('shortest_cycle_text')!
	if r.shortest_cycle_nodes.len > 0 {
		s.put_json_str(r.shortest_cycle_str)!
	} else {
		s.put_raw('null')!
	}
	s.put_u8(`}`)!

	// attestations section
	s.put_u8(`,`)!
	s.put_key('attestations')!
	s.put_u8(`{`)!
	s.put_key('source')!
	s.put_json_str('bom_metadata_flags')!
	s.put_u8(`,`)!
	s.put_key('signature_check')!
	s.put_json_str('not_run')!
	s.put_u8(`,`)!
	s.put_key('mode')!
	s.put_json_str(att_mode_str(r.att_mode))!
	s.put_u8(`,`)!
	s.put_key('declared_attested_count')!
	s.put_int(r.declared_attested.len)!
	s.put_u8(`,`)!
	s.put_key('declared_unattested_count')!
	s.put_int(r.declared_unattested.len)!
	s.put_u8(`,`)!
	s.put_key('declared_attested_modules')!
	s.put_str_array(r.declared_attested)!
	s.put_u8(`,`)!
	s.put_key('declared_unattested_modules')!
	s.put_str_array(r.declared_unattested)!
	s.put_u8(`,`)!
	s.put_key('all_positive_chains_count')!
	if r.has_chain_metrics {
		s.put_int(r.all_positive.len)!
	} else {
		s.put_raw('null')!
	}
	s.put_u8(`,`)!
	s.put_key('all_positive_chains')!
	if r.has_chain_metrics {
		s.put_str_array(r.all_positive)!
	} else {
		s.put_raw('null')!
	}
	s.put_u8(`,`)!
	s.put_key('chains_with_unattested_ancestors_count')!
	if r.has_chain_metrics {
		s.put_int(r.chains_unattested)!
	} else {
		s.put_raw('null')!
	}
	s.put_u8(`,`)!
	s.put_key('policy_loaded')!
	s.put_bool(r.policy_loaded)!
	s.put_u8(`,`)!
	s.put_key('accepted_historical_exceptions')!
	s.put_u8(`[`)!
	for i, x in r.accepted_excs {
		if i > 0 {
			s.put_u8(`,`)!
		}
		s.put_u8(`{`)!
		s.put_key('module')!
		s.put_json_str(x.module_name)!
		s.put_u8(`,`)!
		s.put_key('tag')!
		s.put_json_str(x.tag)!
		s.put_u8(`,`)!
		s.put_key('provenance')!
		s.put_json_str(x.provenance)!
		s.put_u8(`,`)!
		s.put_key('reason')!
		s.put_json_str(x.reason)!
		s.put_u8(`}`)!
	}
	s.put_u8(`]`)!
	s.put_u8(`,`)!
	s.put_key('unexpected_unattested')!
	s.put_u8(`[`)!
	for i, x in r.unexpected_unatt {
		if i > 0 {
			s.put_u8(`,`)!
		}
		s.put_u8(`{`)!
		s.put_key('module')!
		s.put_json_str(x.module_name)!
		s.put_u8(`,`)!
		s.put_key('tag')!
		s.put_json_str(x.tag)!
		s.put_u8(`,`)!
		s.put_key('provenance')!
		s.put_json_str(x.provenance)!
		s.put_u8(`,`)!
		s.put_key('detail')!
		s.put_json_str(x.detail)!
		s.put_u8(`}`)!
	}
	s.put_u8(`]`)!
	s.put_u8(`,`)!
	s.put_key('stale_policy_exceptions')!
	s.put_u8(`[`)!
	for i, x in r.stale_excs {
		if i > 0 {
			s.put_u8(`,`)!
		}
		s.put_u8(`{`)!
		s.put_key('module')!
		s.put_json_str(x.module_name)!
		s.put_u8(`,`)!
		s.put_key('tag')!
		s.put_json_str(x.tag)!
		s.put_u8(`,`)!
		s.put_key('provenance')!
		s.put_json_str(x.provenance)!
		s.put_u8(`,`)!
		s.put_key('status')!
		s.put_json_str(stale_status_str(x.status))!
		if x.status == .now_attested {
			s.put_u8(`,`)!
			s.put_key('current_tag')!
			s.put_json_str(x.current_tag)!
		}
		s.put_u8(`}`)!
	}
	s.put_u8(`]`)!
	s.put_u8(`,`)!
	s.put_key('module_chains')!
	if r.has_chain_metrics {
		s.put_u8(`[`)!
		for i, ch in r.module_chains {
			if i > 0 {
				s.put_u8(`,`)!
			}
			s.put_u8(`{`)!
			s.put_key('module')!
			s.put_json_str(ch.module_name)!
			s.put_u8(`,`)!
			s.put_key('dependencies')!
			s.put_int(ch.transitive_dep_count)!
			s.put_u8(`,`)!
			s.put_key('historical')!
			s.put_u8(`[`)!
			for j, up in ch.paths {
				if j > 0 {
					s.put_u8(`,`)!
				}
				s.put_json_str(up.target_module)!
			}
			s.put_u8(`]`)!
			s.put_u8(`,`)!
			s.put_key('historical_paths')!
			s.put_u8(`[`)!
			for j, up in ch.paths {
				if j > 0 {
					s.put_u8(`,`)!
				}
				s.put_u8(`{`)!
				s.put_key('module')!
				s.put_json_str(up.target_module)!
				s.put_u8(`,`)!
				s.put_key('hops')!
				s.put_int(up.hops)!
				s.put_u8(`,`)!
				s.put_key('path')!
				s.put_str_array(up.path)!
				s.put_u8(`,`)!
				s.put_key('path_text')!
				s.put_json_str(up.path_text)!
				s.put_u8(`}`)!
			}
			s.put_u8(`]`)!
			s.put_u8(`,`)!
			s.put_key('all_flags')!
			s.put_bool(ch.all_flags)!
			s.put_u8(`,`)!
			s.put_key('signature_check')!
			s.put_json_str('not_run')!
			s.put_u8(`}`)!
		}
		s.put_u8(`]`)!
	} else {
		s.put_raw('null')!
	}
	s.put_u8(`}`)!

	// smoke_coverage section
	sm := r.smoke_summary_val
	s.put_u8(`,`)!
	s.put_key('smoke_coverage')!
	s.put_u8(`{`)!
	s.put_key('scenario_count')!
	s.put_int(sm.scenario_count)!
	s.put_u8(`,`)!
	s.put_key('require_full_installed_coverage')!
	s.put_bool(sm.require_full_installed)!
	s.put_u8(`,`)!
	s.put_key('require_full_exercised_coverage')!
	s.put_bool(sm.require_full_exercised)!
	s.put_u8(`,`)!
	s.put_key('total_modules')!
	s.put_int(sm.total_modules)!
	s.put_u8(`,`)!
	s.put_key('installed_union_count')!
	if sm.has_installed_union {
		s.put_int(sm.installed_union_count)!
	} else {
		s.put_raw('null')!
	}
	s.put_u8(`,`)!
	s.put_key('installed_union')!
	if sm.has_installed_union {
		s.put_str_array(r.installed_union_mod)!
	} else {
		s.put_raw('null')!
	}
	s.put_u8(`,`)!
	s.put_key('missing_installed')!
	if sm.has_installed_union {
		s.put_str_array(r.missing_inst_mod)!
	} else {
		s.put_raw('null')!
	}
	s.put_u8(`,`)!
	s.put_key('installed_only_union')!
	if sm.has_installed_union {
		s.put_str_array(r.installed_only_mod)!
	} else {
		s.put_raw('null')!
	}
	s.put_u8(`,`)!
	s.put_key('exercised_union_count')!
	s.put_int(sm.exercised_union_count)!
	s.put_u8(`,`)!
	s.put_key('exercised_union')!
	s.put_str_array(r.exercised_union_mod)!
	s.put_u8(`,`)!
	s.put_key('missing_exercised')!
	s.put_str_array(r.missing_ex_mod)!
	s.put_u8(`,`)!
	s.put_key('scenarios')!
	s.put_u8(`[`)!
	for i, sc in r.scenario_reports {
		if i > 0 {
			s.put_u8(`,`)!
		}
		s.put_u8(`{`)!
		s.put_key('name')!
		s.put_json_str(sc.name)!
		s.put_u8(`,`)!
		s.put_key('root_modules')!
		s.put_str_array(sc.root_modules)!
		s.put_u8(`,`)!
		s.put_key('installed_count')!
		if sc.has_installed {
			s.put_int(sc.installed_modules.len)!
		} else {
			s.put_raw('null')!
		}
		s.put_u8(`,`)!
		s.put_key('installed_modules')!
		if sc.has_installed {
			s.put_str_array(sc.installed_modules)!
		} else {
			s.put_raw('null')!
		}
		s.put_u8(`,`)!
		s.put_key('exercised_count')!
		s.put_int(sc.exercised_modules.len)!
		s.put_u8(`,`)!
		s.put_key('exercised_modules')!
		s.put_str_array(sc.exercised_modules)!
		s.put_u8(`,`)!
		s.put_key('installed_only_count')!
		if sc.has_installed {
			s.put_int(sc.installed_only_modules.len)!
		} else {
			s.put_raw('null')!
		}
		s.put_u8(`,`)!
		s.put_key('installed_only_modules')!
		if sc.has_installed {
			s.put_str_array(sc.installed_only_modules)!
		} else {
			s.put_raw('null')!
		}
		s.put_u8(`}`)!
	}
	s.put_u8(`]`)!
	s.put_u8(`}`)!

	// errors section
	s.put_u8(`,`)!
	s.put_key('errors')!
	s.put_u8(`[`)!
	for i, d in r.diagnostics {
		if i > 0 {
			s.put_u8(`,`)!
		}
		s.put_json_str(d.detail)!
	}
	s.put_u8(`]`)!
	s.put_u8(`}`)!
}

fn self_validate_json_bytes(buf []u8, max_json_bytes u64) ! {
	// Derive structural bounds directly from the measured byte length so any report
	// within max_json_bytes never trips an arbitrary lower token/member cap.
	bound := if buf.len > max_int - 16 { max_int } else { buf.len + 16 }
	jlim := cjson.JsonLimits{
		max_bytes:        max_json_bytes
		max_depth:        16
		max_tokens:       bound
		max_string_bytes: max_json_bytes
		max_members:      bound
	}
	mut parsed := cjson.parse(buf, jlim, .reject) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == cjson.err_limit_exceeded || code == cjson.err_depth_exceeded {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'emitted bom report exceeds json structural limits')
		}
		return errors.new_literal(err_json_invalid, .corrupt, 'emitted bom report failed strict json self-validation')
	}
	parsed.destroy()
}

// to_json_into writes deterministic RFC 8259 JSON into caller-supplied dst without allocating.
// Error-atomic: preflights exact length and limits before mutating any byte of dst.
pub fn (r &BomReport) to_json_into(mut dst []u8, max_json_bytes u64) !int {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized bom report')
	}
	if max_json_bytes == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_json_bytes must be > 0')
	}
	mut measure := JsonSink{
		max_bytes:    max_json_bytes
		measure_only: true
	}
	write_report_json(mut measure, r)!
	if measure.pos > dst.len {
		return errors.new_literal(err_buffer_too_small, .limit_exceeded, 'destination buffer too small for bom report json')
	}
	mut writer := JsonSink{
		max_bytes:    max_json_bytes
		measure_only: false
		dst:          dst
	}
	write_report_json(mut writer, r)!
	return writer.pos
}

// to_json allocates and returns a caller-owned deterministic RFC 8259 JSON string,
// self-validated through strict codec.json.parse(..., .reject).
// Under -gc none, free the returned string with unsafe { s.free() }.
pub fn (r &BomReport) to_json(max_json_bytes u64) !string {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized bom report')
	}
	if max_json_bytes == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_json_bytes must be > 0')
	}
	mut measure := JsonSink{
		max_bytes:    max_json_bytes
		measure_only: true
	}
	write_report_json(mut measure, r)!
	mut buf := []u8{len: measure.pos}
	defer {
		unsafe { buf.free() }
	}
	mut writer := JsonSink{
		max_bytes:    max_json_bytes
		measure_only: false
		dst:          buf
	}
	write_report_json(mut writer, r)!
	self_validate_json_bytes(buf, max_json_bytes)!
	return buf.bytestr()
}
