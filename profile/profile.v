// Module profile manages representative PGO/LTO workload attribution (bench),
// safe CPU ISA specialization with mandatory scalar fallback (kernels.cpu),
// compiler vectorization remark parsing, and .text I-cache code-size analysis.
module profile

import base.errors
import bench
import bench.analysis
import inspect
import inspect.builds
import kernels.cpu
import math
import memory

// Stable error codes for module inspect.profile (90700..90799).
pub const err_invalid_config = 90701
pub const err_uninitialized = 90702
pub const err_non_representative = 90703
pub const err_non_portable_flag = 90704
pub const err_missing_fallback = 90705
pub const err_limit_exceeded = 90706
pub const err_out_of_bounds = 90707

// OptMode declares explicit PGO/LTO optimization strategy fail-closed.
pub enum OptMode {
	unset
	baseline_o2
	lto_thin
	lto_full
	pgo_generate
	pgo_use
	pgo_lto
}

// FallbackPolicy enforces mandatory scalar baseline presence during ISA selection.
pub enum FallbackPolicy {
	unset
	require_scalar_fallback
}

// RemarkStatus classifies one parsed compiler vectorization remark.
pub enum RemarkStatus {
	unset
	vectorized
	missed
	analysis_note
}

// WorkloadSpec binds a PGO/LTO profile to a representative workload and bench.Environment.
pub struct WorkloadSpec {
pub:
	name                    string
	workload_digest         inspect.Digest
	sample_count            int
	env                     bench.Environment
	representative_attested bool
}

// ProfileData owns a validated PGO/LTO workload profile summary bound to a BuildPlan cache_key.
pub struct ProfileData {
mut:
	plan_key       inspect.Digest
	workload_name  string
	profile_digest inspect.Digest
	opt_mode       OptMode
	p50_val_ns     f64
	representative bool
	initialized    bool
}

// collect_profile validates plan, workload representativeness, and summary (valid, count match, finite non-negative p50).
pub fn collect_profile(plan &builds.BuildPlan, workload WorkloadSpec, mode OptMode, summary analysis.DistributionSummary) !ProfileData {
	if !plan.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized build plan')
	}
	if mode == .unset || workload.name == '' || !workload.workload_digest.is_valid()
		|| workload.sample_count <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid profile inputs')
	}
	if !workload.representative_attested || !workload.env.is_valid() {
		return errors.new_literal(err_non_representative, .invalid_input, 'workload must be representative with valid bench.Environment')
	}
	if !summary.valid || summary.count != workload.sample_count || math.is_nan(summary.p50)
		|| math.is_inf(summary.p50, 0) || summary.p50 < 0.0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid distribution summary')
	}
	p50_canon := if summary.p50 == 0.0 { 0.0 } else { summary.p50 }

	plan_key := plan.cache_key()
	buf_len := 8 + 32 + 4 + workload.name.len + 32 + 4 + 1 + 1 + 8 + 8
	mut buf := []u8{len: buf_len}
	defer {
		unsafe { buf.free() }
	}
	mut pos := 0
	tag := 'RPROF_V1'
	unsafe {
		vmemcpy(&buf[pos], tag.str, 8)
	}
	pos += 8
	plan_bytes := plan_key.bytes()
	unsafe {
		vmemcpy(&buf[pos], &plan_bytes[0], 32)
	}
	pos += 32
	write_u32_le(mut buf, pos, u32(workload.name.len))
	pos += 4
	unsafe {
		vmemcpy(&buf[pos], workload.name.str, workload.name.len)
	}
	pos += workload.name.len
	w_bytes := workload.workload_digest.bytes()
	unsafe {
		vmemcpy(&buf[pos], &w_bytes[0], 32)
	}
	pos += 32
	write_u32_le(mut buf, pos, u32(workload.sample_count))
	pos += 4
	buf[pos] = u8(int(mode))
	pos++
	buf[pos] = u8(int(workload.env.arch()))
	pos++
	write_u64_le(mut buf, pos, workload.env.cpu_feature_bits())
	pos += 8
	write_u64_le(mut buf, pos, math.f64_bits(p50_canon))
	profile_digest := inspect.sha256_bytes(buf)

	return ProfileData{
		plan_key:       plan_key
		workload_name:  clone_str(workload.name)
		profile_digest: profile_digest
		opt_mode:       mode
		p50_val_ns:     p50_canon
		representative: true
		initialized:    true
	}
}

// is_valid reports whether p is initialized.
pub fn (p &ProfileData) is_valid() bool {
	return p.initialized
}

// plan_cache_key returns the BuildPlan cache_key bound to p.
pub fn (p &ProfileData) plan_cache_key() inspect.Digest {
	return p.plan_key
}

// digest returns the canonical profile SHA-256 digest.
pub fn (p &ProfileData) digest() inspect.Digest {
	return p.profile_digest
}

// mode returns the configured OptMode.
pub fn (p &ProfileData) mode() OptMode {
	return p.opt_mode
}

// is_representative reports whether workload representativeness was attested.
pub fn (p &ProfileData) is_representative() bool {
	return p.initialized && p.representative
}

// p50_ns returns the recorded workload median (p50) in nanoseconds.
pub fn (p &ProfileData) p50_ns() f64 {
	return p.p50_val_ns
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut p ProfileData) destroy() {
	if !p.initialized {
		return
	}
	p.initialized = false
	unsafe {
		p.workload_name.free()
	}
	p.plan_key = inspect.Digest{}
	p.workload_name = ''
	p.profile_digest = inspect.Digest{}
	p.opt_mode = .unset
	p.p50_val_ns = 0.0
	p.representative = false
}

// TargetSpec defines one candidate ISA specialization target.
pub struct TargetSpec {
pub:
	name              string
	arch              cpu.Arch
	required_features u64
	priority          int
	opt_mode          OptMode
	cflags            []string
}

// BuildTarget records the selected ISA target, bound plan key, flags, and fallback indicator.
pub struct BuildTarget {
mut:
	plan_key     inspect.Digest
	target_name  string
	target_arch  cpu.Arch
	req_features u64
	mode         OptMode
	cflags       []string
	fallback     bool
	initialized  bool
}

// select_target chooses the highest-priority supported ISA candidate matching host.arch() via kernels.cpu.choose_kernel.
// Rejects non-portable host flags (-march=native/-mcpu=native/-mtune=native) and ISA-requiring flags on scalar fallbacks.
pub fn select_target(plan &builds.BuildPlan, host cpu.Features, candidates []TargetSpec, fallback FallbackPolicy) !BuildTarget {
	if !plan.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized build plan')
	}
	if fallback == .unset || candidates.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid target selection inputs')
	}
	for i := 0; i < candidates.len; i++ {
		c := candidates[i]
		if c.name == '' || c.arch == .unknown || c.opt_mode == .unset
			|| (c.required_features & ~cpu.known_feature_mask) != 0 {
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid target candidate')
		}
		for j := i + 1; j < candidates.len; j++ {
			if candidates[j].name == c.name {
				return errors.new_literal(err_invalid_config, .invalid_input, 'duplicate target candidate name')
			}
		}
		for fl in c.cflags {
			if is_non_portable_flag(fl) {
				return errors.new_literal(err_non_portable_flag, .invalid_input, 'non-portable host-bound compiler flag')
			}
			if c.required_features == 0 && is_isa_requiring_flag(c.arch, fl) {
				return errors.new_literal(err_non_portable_flag, .invalid_input, 'scalar fallback candidate cannot require ISA flags')
			}
		}
	}

	mut k_candidates := []cpu.KernelCandidate{cap: candidates.len}
	defer {
		unsafe { k_candidates.free() }
	}
	mut has_matching_scalar := false
	for i, c in candidates {
		if c.arch == host.arch() {
			if c.required_features == 0 {
				has_matching_scalar = true
			}
			k_candidates << cpu.KernelCandidate{
				id:            i
				name:          c.name
				required_mask: c.required_features
				priority:      c.priority
			}
		}
	}
	if k_candidates.len == 0 || (fallback == .require_scalar_fallback && !has_matching_scalar) {
		return errors.new_literal(err_missing_fallback, .invalid_input, 'no matching-arch scalar fallback candidate')
	}

	choice := cpu.choose_kernel(host, k_candidates, .best_available) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == cpu.err_no_scalar_fallback {
			return errors.new_literal(err_missing_fallback, .invalid_input, 'no scalar fallback candidate')
		}
		return errors.new_literal(err_invalid_config, .invalid_input, 'kernel selection failed')
	}

	chosen := candidates[choice.id]
	mut cloned_cflags := []string{cap: chosen.cflags.len}
	for fl in chosen.cflags {
		cloned_cflags << clone_str(fl)
	}
	return BuildTarget{
		plan_key:     plan.cache_key()
		target_name:  clone_str(chosen.name)
		target_arch:  chosen.arch
		req_features: chosen.required_features
		mode:         chosen.opt_mode
		cflags:       cloned_cflags
		fallback:     chosen.required_features == 0
		initialized:  true
	}
}

// is_valid reports whether t is initialized.
pub fn (t &BuildTarget) is_valid() bool {
	return t.initialized
}

// plan_cache_key returns the BuildPlan cache_key bound to t.
pub fn (t &BuildTarget) plan_cache_key() inspect.Digest {
	return t.plan_key
}

// name returns the selected candidate name.
pub fn (t &BuildTarget) name() string {
	return t.target_name
}

// arch returns the selected target architecture.
pub fn (t &BuildTarget) arch() cpu.Arch {
	return t.target_arch
}

// required_features returns the feature bitmask required by t.
pub fn (t &BuildTarget) required_features() u64 {
	return t.req_features
}

// opt_mode returns the selected optimization mode.
pub fn (t &BuildTarget) opt_mode() OptMode {
	return t.mode
}

// cflag_count returns the number of compiler flags attached to the selected target.
pub fn (t &BuildTarget) cflag_count() int {
	return t.cflags.len
}

// cflag_at returns a non-owning borrowed view of compiler flag at index.
pub fn (t &BuildTarget) cflag_at(index int) !string {
	if !t.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized build target')
	}
	if index < 0 || index >= t.cflags.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'cflag index out of bounds')
	}
	return t.cflags[index]
}

// used_fallback reports whether the scalar baseline fallback was selected.
pub fn (t &BuildTarget) used_fallback() bool {
	return t.fallback
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut t BuildTarget) destroy() {
	if !t.initialized {
		return
	}
	t.initialized = false
	unsafe {
		t.target_name.free()
		t.cflags.free()
	}
	t.plan_key = inspect.Digest{}
	t.target_name = ''
	t.target_arch = .unknown
	t.req_features = 0
	t.mode = .unset
	t.cflags = []string{}
	t.fallback = false
}

// VectorRemark records one parsed compiler vectorization remark line.
pub struct VectorRemark {
pub:
	file          string
	line          int
	function_name string
	status        RemarkStatus
	detail        string
}

// VectorizationReport holds compiler vectorization remarks pinned to a ToolchainPin.
pub struct VectorizationReport {
mut:
	pin         inspect.ToolchainPin
	remarks     []VectorRemark
	vec_count   int
	miss_count  int
	initialized bool
}

// parse_vector_remarks parses structured compiler vectorization remarks fail-closed.
// Invalid ToolchainPin maps to local err_invalid_config (90701).
pub fn parse_vector_remarks(compiler_pin inspect.ToolchainPin, remarks_text string, max_remarks int) !VectorizationReport {
	compiler_pin.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid compiler toolchain pin')
	}
	if max_remarks <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_remarks must be > 0')
	}

	// Pass 1: count matching remark lines with 0 heap allocations.
	mut count := 0
	mut pos := 0
	for pos < remarks_text.len {
		mut nl := pos
		for nl < remarks_text.len && remarks_text[nl] != `\n` {
			nl++
		}
		start, end := trim_line_bounds(remarks_text, pos, nl)
		if start < end && is_remark_line(remarks_text, start, end) {
			count++
			if count > max_remarks {
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'vector remarks exceed max_remarks')
			}
		}
		pos = if nl < remarks_text.len { nl + 1 } else { nl }
	}

	mut remarks := if count > 0 { []VectorRemark{cap: count} } else { []VectorRemark{} }
	mut vec_count := 0
	mut miss_count := 0

	// Pass 2: materialize owned VectorRemark entries into pre-sized slice.
	if count > 0 {
		pos = 0
		for pos < remarks_text.len {
			mut nl := pos
			for nl < remarks_text.len && remarks_text[nl] != `\n` {
				nl++
			}
			start, end := trim_line_bounds(remarks_text, pos, nl)
			if start < end && is_remark_line(remarks_text, start, end) {
				rem := parse_remark_line(remarks_text, start, end)
				if rem.status == .vectorized {
					vec_count++
				} else if rem.status == .missed {
					miss_count++
				}
				remarks << rem
			}
			pos = if nl < remarks_text.len { nl + 1 } else { nl }
		}
	}

	return VectorizationReport{
		pin:         inspect.ToolchainPin{
			v_version:   clone_str(compiler_pin.v_version)
			v_commit:    clone_str(compiler_pin.v_commit)
			c_compiler:  clone_str(compiler_pin.c_compiler)
			target_os:   clone_str(compiler_pin.target_os)
			target_arch: clone_str(compiler_pin.target_arch)
		}
		remarks:     remarks
		vec_count:   vec_count
		miss_count:  miss_count
		initialized: true
	}
}

// is_valid reports whether r is initialized.
pub fn (r &VectorizationReport) is_valid() bool {
	return r.initialized
}

// remark_count returns the total count of parsed remarks.
pub fn (r &VectorizationReport) remark_count() int {
	return r.remarks.len
}

// vectorized_count returns the count of vectorized loops/regions.
pub fn (r &VectorizationReport) vectorized_count() int {
	return r.vec_count
}

// missed_count returns the count of missed vectorization opportunities.
pub fn (r &VectorizationReport) missed_count() int {
	return r.miss_count
}

// vectorization_ratio returns vectorized / (vectorized + missed), or none when denominator is 0.
pub fn (r &VectorizationReport) vectorization_ratio() ?f64 {
	total := i64(r.vec_count) + i64(r.miss_count)
	if !r.initialized || total <= 0 {
		return none
	}
	return f64(r.vec_count) / f64(total)
}

// remark_at returns a non-owning borrowed view of remark at index.
pub fn (r &VectorizationReport) remark_at(index int) !VectorRemark {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized vectorization report')
	}
	if index < 0 || index >= r.remarks.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'remark index out of bounds')
	}
	return r.remarks[index]
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut r VectorizationReport) destroy() {
	if !r.initialized {
		return
	}
	r.initialized = false
	unsafe {
		r.pin.v_version.free()
		r.pin.v_commit.free()
		r.pin.c_compiler.free()
		r.pin.target_os.free()
		r.pin.target_arch.free()
	}
	for i in 0 .. r.remarks.len {
		unsafe {
			r.remarks[i].file.free()
			r.remarks[i].function_name.free()
			r.remarks[i].detail.free()
		}
	}
	unsafe { r.remarks.free() }
	r.pin = inspect.ToolchainPin{}
	r.remarks = []VectorRemark{}
	r.vec_count = 0
	r.miss_count = 0
}

// SectionSize records one binary section's byte footprint.
pub struct SectionSize {
pub:
	name       string
	bytes      u64
	executable bool
}

// CodeSizeReport summarizes binary section footprints and .text I-cache trade-offs.
pub struct CodeSizeReport {
mut:
	bin_digest  inspect.Digest
	sections    []SectionSize
	text_sz     u64
	total_sz    u64
	base_text   u64
	icache_cap  u64
	over_budget bool
	initialized bool
}

// analyze_code_size evaluates binary section sizes against baseline .text and I-cache budget.
pub fn analyze_code_size(binary_digest inspect.Digest, sections []SectionSize, baseline_text_bytes u64, icache_budget_bytes u64) !CodeSizeReport {
	if !binary_digest.is_valid() || sections.len == 0 || icache_budget_bytes == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid code size inputs')
	}
	mut text_sz := u64(0)
	mut total_sz := u64(0)
	for s in sections {
		if s.name == '' {
			return errors.new_literal(err_invalid_config, .invalid_input, 'section name must not be empty')
		}
		total_sz = memory.checked_add_u64(total_sz, s.bytes) or {
			errors.destroy_error(err)
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'total section bytes overflow u64')
		}
		if s.executable || s.name == '.text' {
			text_sz = memory.checked_add_u64(text_sz, s.bytes) or {
				errors.destroy_error(err)
				return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'text section bytes overflow u64')
			}
		}
	}
	mut cloned_sections := []SectionSize{cap: sections.len}
	for s in sections {
		cloned_sections << SectionSize{
			name:       clone_str(s.name)
			bytes:      s.bytes
			executable: s.executable
		}
	}
	return CodeSizeReport{
		bin_digest:  binary_digest
		sections:    cloned_sections
		text_sz:     text_sz
		total_sz:    total_sz
		base_text:   baseline_text_bytes
		icache_cap:  icache_budget_bytes
		over_budget: text_sz > icache_budget_bytes
		initialized: true
	}
}

// is_valid reports whether r is initialized.
pub fn (r &CodeSizeReport) is_valid() bool {
	return r.initialized
}

// text_bytes returns total executable code section bytes.
pub fn (r &CodeSizeReport) text_bytes() u64 {
	return r.text_sz
}

// total_bytes returns total bytes across all sections.
pub fn (r &CodeSizeReport) total_bytes() u64 {
	return r.total_sz
}

// growth_ratio computes ordered u64 difference before float division to preserve precision near 2^53.
// Returns none when baseline_text_bytes is 0 or report is uninitialized.
pub fn (r &CodeSizeReport) growth_ratio() ?f64 {
	if !r.initialized || r.base_text == 0 {
		return none
	}
	if r.text_sz >= r.base_text {
		return f64(r.text_sz - r.base_text) / f64(r.base_text)
	}
	return -f64(r.base_text - r.text_sz) / f64(r.base_text)
}

// exceeds_icache_budget reports whether executable text exceeds icache_budget_bytes.
pub fn (r &CodeSizeReport) exceeds_icache_budget() bool {
	return r.initialized && r.over_budget
}

// section_count returns the number of analyzed sections.
pub fn (r &CodeSizeReport) section_count() int {
	return r.sections.len
}

// section_at returns a borrowed view of section at index.
pub fn (r &CodeSizeReport) section_at(index int) !SectionSize {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized code size report')
	}
	if index < 0 || index >= r.sections.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'section index out of bounds')
	}
	return r.sections[index]
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut r CodeSizeReport) destroy() {
	if !r.initialized {
		return
	}
	r.initialized = false
	for i in 0 .. r.sections.len {
		unsafe { r.sections[i].name.free() }
	}
	unsafe { r.sections.free() }
	r.bin_digest = inspect.Digest{}
	r.sections = []SectionSize{}
	r.text_sz = 0
	r.total_sz = 0
	r.base_text = 0
	r.icache_cap = 0
	r.over_budget = false
}

fn clone_str(s string) string {
	if s == '' {
		return ''
	}
	return s.clone()
}

fn clone_substr(s string, start int, end int) string {
	if end <= start || start < 0 || end > s.len {
		return ''
	}
	n := end - start
	mut buf := []u8{len: n}
	defer {
		unsafe { buf.free() }
	}
	unsafe {
		vmemcpy(buf.data, &u8(s.str) + start, n)
	}
	return buf.bytestr()
}

@[inline]
fn write_u32_le(mut buf []u8, pos int, v u32) {
	buf[pos] = u8(v & u32(0xff))
	buf[pos + 1] = u8((v >> 8) & u32(0xff))
	buf[pos + 2] = u8((v >> 16) & u32(0xff))
	buf[pos + 3] = u8((v >> 24) & u32(0xff))
}

@[inline]
fn write_u64_le(mut buf []u8, pos int, v u64) {
	buf[pos] = u8(v & u64(0xff))
	buf[pos + 1] = u8((v >> 8) & u64(0xff))
	buf[pos + 2] = u8((v >> 16) & u64(0xff))
	buf[pos + 3] = u8((v >> 24) & u64(0xff))
	buf[pos + 4] = u8((v >> 32) & u64(0xff))
	buf[pos + 5] = u8((v >> 40) & u64(0xff))
	buf[pos + 6] = u8((v >> 48) & u64(0xff))
	buf[pos + 7] = u8((v >> 56) & u64(0xff))
}

@[inline]
fn ascii_lower(b u8) u8 {
	if b >= `A` && b <= `Z` {
		return b + 32
	}
	return b
}

fn find_ascii_ci(s string, start int, end int, needle string) int {
	if needle == '' || end - start < needle.len {
		return -1
	}
	limit := end - needle.len
	for i := start; i <= limit; i++ {
		mut matched := true
		for j := 0; j < needle.len; j++ {
			if ascii_lower(s[i + j]) != ascii_lower(needle[j]) {
				matched = false
				break
			}
		}
		if matched {
			return i
		}
	}
	return -1
}

fn contains_ascii_ci(s string, start int, end int, needle string) bool {
	return find_ascii_ci(s, start, end, needle) >= 0
}

fn eq_ascii_ci_range(s string, start int, end int, lit string) bool {
	if end - start != lit.len {
		return false
	}
	for i in 0 .. lit.len {
		if ascii_lower(s[start + i]) != ascii_lower(lit[i]) {
			return false
		}
	}
	return true
}

fn starts_with_ascii_ci_range(s string, start int, end int, prefix string) bool {
	if end - start < prefix.len {
		return false
	}
	for i in 0 .. prefix.len {
		if ascii_lower(s[start + i]) != ascii_lower(prefix[i]) {
			return false
		}
	}
	return true
}

fn is_non_portable_flag(flag string) bool {
	return contains_ascii_ci(flag, 0, flag.len, '-march=native')
		|| contains_ascii_ci(flag, 0, flag.len, '-mcpu=native')
		|| contains_ascii_ci(flag, 0, flag.len, '-mtune=native')
		|| contains_ascii_ci(flag, 0, flag.len, '/arch:native')
		|| contains_ascii_ci(flag, 0, flag.len, '-arch:native')
}

fn is_safe_baseline_m_token(arch cpu.Arch, s string, start int, end int) bool {
	if eq_ascii_ci_range(s, start, end, '-mtune=generic') {
		return true
	}
	return match arch {
		.x86 {
			eq_ascii_ci_range(s, start, end, '-m32')
				|| eq_ascii_ci_range(s, start, end, '-march=i686')
		}
		.amd64 {
			eq_ascii_ci_range(s, start, end, '-m64')
				|| eq_ascii_ci_range(s, start, end, '-march=x86-64')
		}
		.arm64 {
			eq_ascii_ci_range(s, start, end, '-march=armv8-a')
		}
		.riscv64 {
			eq_ascii_ci_range(s, start, end, '-march=rv64gc')
		}
		else {
			false
		}
	}
}

fn is_isa_requiring_token(arch cpu.Arch, flag string, ts int, te int) bool {
	mut inner_ts := ts
	if starts_with_ascii_ci_range(flag, inner_ts, te, '/clang:') {
		inner_ts += '/clang:'.len
	}
	if starts_with_ascii_ci_range(flag, inner_ts, te, '-m')
		|| starts_with_ascii_ci_range(flag, inner_ts, te, '/arch:')
		|| starts_with_ascii_ci_range(flag, inner_ts, te, '-arch:') {
		return !is_safe_baseline_m_token(arch, flag, inner_ts, te)
	}
	if eq_ascii_ci_range(flag, inner_ts, te, '-xclang')
		|| eq_ascii_ci_range(flag, inner_ts, te, '-target-feature')
		|| starts_with_ascii_ci_range(flag, inner_ts, te, '-target-feature=') {
		return true
	}
	if starts_with_ascii_ci_range(flag, inner_ts, te, '-wa,') {
		mut p := inner_ts + 4
		for p < te {
			mut q := p
			for q < te && flag[q] != `,` {
				q++
			}
			if starts_with_ascii_ci_range(flag, p, q, '-m')
				&& !is_safe_baseline_m_token(arch, flag, p, q) {
				return true
			}
			p = q + 1
		}
	}
	return false
}

fn is_isa_requiring_flag(arch cpu.Arch, flag string) bool {
	mut i := 0
	for i < flag.len {
		for i < flag.len && (flag[i] == ` ` || flag[i] == `\t` || flag[i] == `\r`
			|| flag[i] == `\n`) {
			i++
		}
		if i >= flag.len {
			break
		}
		ts := i
		for i < flag.len && flag[i] != ` ` && flag[i] != `\t` && flag[i] != `\r`
			&& flag[i] != `\n` {
			i++
		}
		te := i
		if is_isa_requiring_token(arch, flag, ts, te) {
			return true
		}
	}
	return false
}

fn trim_line_bounds(s string, raw_start int, raw_end int) (int, int) {
	mut a := raw_start
	mut b := raw_end
	for b > a && (s[b - 1] == `\r` || s[b - 1] == ` ` || s[b - 1] == `\t`) {
		b--
	}
	for a < b && (s[a] == ` ` || s[a] == `\t`) {
		a++
	}
	return a, b
}

fn is_remark_line(s string, start int, end int) bool {
	return contains_ascii_ci(s, start, end, 'remark:')
		|| contains_ascii_ci(s, start, end, 'optimized:')
		|| contains_ascii_ci(s, start, end, 'vectorized:')
		|| contains_ascii_ci(s, start, end, 'missed:')
		|| contains_ascii_ci(s, start, end, 'note:')
		|| contains_ascii_ci(s, start, end, 'loop vectorized')
		|| contains_ascii_ci(s, start, end, 'not vectorized')
}

fn classify_remark_status(s string, start int, end int) RemarkStatus {
	if contains_ascii_ci(s, start, end, 'not vectorized')
		|| contains_ascii_ci(s, start, end, 'missed:')
		|| contains_ascii_ci(s, start, end, 'rpass-missed')
		|| contains_ascii_ci(s, start, end, "couldn't vectorize")
		|| contains_ascii_ci(s, start, end, 'could not vectorize') {
		return .missed
	}
	if contains_ascii_ci(s, start, end, 'vectorized')
		|| contains_ascii_ci(s, start, end, 'rpass=loop-vectorize') {
		return .vectorized
	}
	return .analysis_note
}

fn extract_remark_function_name(s string, start int, end int) string {
	// Pattern 1: "in function '<name>'" or 'in function "<name>"'
	in_fn_idx := find_ascii_ci(s, start, end, 'in function ')
	if in_fn_idx >= 0 {
		mut p := in_fn_idx + 'in function '.len
		for p < end && (s[p] == ` ` || s[p] == `\t`) {
			p++
		}
		if p < end && (s[p] == `'` || s[p] == `"`) {
			quote := s[p]
			p++
			mut q := p
			for q < end && s[q] != quote {
				q++
			}
			if q > p && q < end && s[q] == quote {
				return clone_substr(s, p, q)
			}
		}
	}
	// Pattern 2: "function <name>:"
	mut search_from := start
	for search_from < end {
		fn_idx := find_ascii_ci(s, search_from, end, 'function ')
		if fn_idx < 0 {
			break
		}
		if fn_idx == start || s[fn_idx - 1] == ` ` || s[fn_idx - 1] == `\t`
			|| s[fn_idx - 1] == `:` || s[fn_idx - 1] == `,` {
			mut p := fn_idx + 'function '.len
			for p < end && (s[p] == ` ` || s[p] == `\t`) {
				p++
			}
			mut q := p
			for q < end && s[q] != `:` && s[q] != ` ` && s[q] != `\t` {
				q++
			}
			if q > p && q < end && s[q] == `:` {
				return clone_substr(s, p, q)
			}
		}
		search_from = fn_idx + 'function '.len
	}
	return ''
}

fn parse_remark_line(s string, start int, end int) VectorRemark {
	status := classify_remark_status(s, start, end)
	mut file := ''
	mut line_num := 0
	mut detail_start := start

	// Check for <file>:<line>[:<col>]: prefix.
	mut colon1 := start
	if colon1 + 1 < end && s[colon1 + 1] == `:` && ((s[colon1] >= `a` && s[colon1] <= `z`)
		|| (s[colon1] >= `A` && s[colon1] <= `Z`)) {
		colon1 += 2
	}
	for colon1 < end && s[colon1] != `:` {
		colon1++
	}
	if colon1 > start && colon1 + 1 < end && s[colon1] == `:` {
		mut p := colon1 + 1
		mut parsed_line := 0
		mut has_digits := false
		for p < end && s[p] >= `0` && s[p] <= `9` {
			has_digits = true
			if parsed_line <= 100_000_000 {
				parsed_line = parsed_line * 10 + int(s[p] - `0`)
			}
			p++
		}
		if has_digits && p < end && s[p] == `:` {
			file = clone_substr(s, start, colon1)
			line_num = parsed_line
			p++
			// Optional :<col>:
			mut col_end := p
			mut col_digits := false
			for col_end < end && s[col_end] >= `0` && s[col_end] <= `9` {
				col_digits = true
				col_end++
			}
			if col_digits && col_end < end && s[col_end] == `:` {
				p = col_end + 1
			}
			for p < end && (s[p] == ` ` || s[p] == `\t`) {
				p++
			}
			detail_start = p
		}
	}

	fn_name := extract_remark_function_name(s, detail_start, end)
	return VectorRemark{
		file:          file
		line:          line_num
		function_name: fn_name
		status:        status
		detail:        clone_substr(s, detail_start, end)
	}
}
