// Module proof models formal proof obligations and assumptions bound to a
// commit SHA and model digest, exports deterministic SMT-LIB2 / Lean 4 / SPARK
// verification conditions, and evaluates prover verdicts fail-closed where
// unknown, timeout, and unsupported never count as verified.
module proof

import base.errors
import inspect
import inspect.spec

// Stable error codes for module inspect.proof (91000..91099).
pub const err_invalid_config = 91001
pub const err_uninitialized = 91002
pub const err_duplicate_obligation = 91003
pub const err_unknown_obligation = 91004
pub const err_limit_exceeded = 91005
pub const err_out_of_bounds = 91006
pub const err_digest_mismatch = 91007
pub const err_format_mismatch = 91008

// ProverFormat selects deterministic proof-obligation export syntax fail-closed.
pub enum ProverFormat {
	unset
	smtlib2
	lean4
	spark_ada
}

// ObligationKind classifies formal proof obligations fail-closed.
pub enum ObligationKind {
	unset
	precondition
	postcondition
	loop_invariant
	assertion
}

// ProofVerdict distinguishes prover outcomes fail-closed (unknown/timeout/unsupported != proved).
pub enum ProofVerdict {
	unset
	proved
	refuted
	unknown
	timeout
	unsupported
}

// AssumptionPolicy controls whether undischarged assumptions block verification fail-closed.
// audit_allow_undischarged forces evidence_kind == .audit_ev and is_verified() == false.
pub enum AssumptionPolicy {
	unset
	require_all_discharged
	audit_allow_undischarged
}

// CommitPinPolicy controls whether a 40-char ASCII hex commit SHA is mandatory fail-closed.
// audit_allow_unpinned forces evidence_kind == .audit_ev and is_verified() == false.
pub enum CommitPinPolicy {
	unset
	require_hex40_pin
	audit_allow_unpinned
}

// Assumption declares an explicit proof assumption and whether it was discharged.
pub struct Assumption {
pub:
	id         string
	statement  string
	discharged bool
}

// Obligation declares one named formal verification condition in an explicit expr_format.
pub struct Obligation {
pub:
	id          string
	kind        ObligationKind
	expr_format ProverFormat
	symbol      string
	expr        string
	domain_note string
	assumptions []Assumption
}

// ProofLimits configures positive bounds on proof specifications.
pub struct ProofLimits {
pub:
	max_obligations                int
	max_assumptions_per_obligation int
}

// validate rejects non-positive limits fail-closed.
pub fn (l ProofLimits) validate() ! {
	if l.max_obligations <= 0 || l.max_assumptions_per_obligation <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'proof limits must be > 0')
	}
}

// ProofPolicy configures fail-closed evaluation strictness for external prover observations.
pub struct ProofPolicy {
pub:
	assumption_policy AssumptionPolicy
	commit_pin_policy CommitPinPolicy
	max_observations  int
}

// validate rejects unset policies or non-positive max_observations fail-closed.
pub fn (p ProofPolicy) validate() ! {
	if p.assumption_policy == .unset || p.commit_pin_policy == .unset || p.max_observations <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid proof policy')
	}
}

// ProverObservation binds one external prover outcome to an exact ProofSpec.spec_digest().
pub struct ProverObservation {
pub:
	obligation_id       string
	spec_digest         inspect.Digest
	prover_name         string
	prover_version      string
	verdict             ProofVerdict
	elapsed_ms          u64
	counterexample_note string
}

// ProofSpec is a validated, commit- and model-digest-bound set of proof obligations.
pub struct ProofSpec {
mut:
	spec_name   string
	commit      string
	m_digest    inspect.Digest
	obligations []Obligation
	s_digest    inspect.Digest
	initialized bool
}

fn append_str_bytes(mut buf []u8, s string) {
	for i in 0 .. s.len {
		buf << s[i]
	}
}

fn append_u64_be(mut buf []u8, v u64) {
	buf << u8((v >> 56) & 0xff)
	buf << u8((v >> 48) & 0xff)
	buf << u8((v >> 40) & 0xff)
	buf << u8((v >> 32) & 0xff)
	buf << u8((v >> 24) & 0xff)
	buf << u8((v >> 16) & 0xff)
	buf << u8((v >> 8) & 0xff)
	buf << u8(v & 0xff)
}

fn append_len_prefixed_str(mut buf []u8, s string) {
	append_u64_be(mut buf, u64(s.len))
	append_str_bytes(mut buf, s)
}

fn append_digest_raw(mut buf []u8, d inspect.Digest) {
	raw := d.bytes()
	for i in 0 .. 32 {
		buf << raw[i]
	}
}

fn obligation_kind_label(k ObligationKind) string {
	return match k {
		.unset { 'unset' }
		.precondition { 'precondition' }
		.postcondition { 'postcondition' }
		.loop_invariant { 'loop_invariant' }
		.assertion { 'assertion' }
	}
}

fn has_control_newline(s string) bool {
	for i in 0 .. s.len {
		if s[i] == `\n` || s[i] == `\r` {
			return true
		}
	}
	return false
}

fn lean_ident_str(id string) string {
	mut buf := []u8{cap: id.len + 8}
	unsafe { buf.flags.set(.noslices) }
	append_lean_ident(mut buf, id)
	res := buf.bytestr()
	unsafe { buf.free() }
	return res
}

fn append_bounded_str(mut buf []u8, s string, max_bytes u64) ! {
	if u64(s.len) > max_bytes || u64(buf.len) > max_bytes - u64(s.len) {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'exported proof obligations exceed max_output_bytes')
	}
	for i in 0 .. s.len {
		buf << s[i]
	}
}

fn append_bounded_lean_ident(mut buf []u8, id string, max_bytes u64) ! {
	lid := lean_ident_str(id)
	defer {
		unsafe { lid.free() }
	}
	append_bounded_str(mut buf, lid, max_bytes)!
}

fn append_lean_ident(mut buf []u8, id string) {
	if id == '' {
		append_str_bytes(mut buf, 'ob_empty')
		return
	}
	first := id[0]
	if first >= `0` && first <= `9` {
		append_str_bytes(mut buf, 'ob_')
	}
	for i in 0 .. id.len {
		c := id[i]
		is_alnum := (c >= `a` && c <= `z`) || (c >= `A` && c <= `Z`) || (c >= `0` && c <= `9`)
			|| c == `_`
		if is_alnum {
			buf << c
		} else {
			buf << `_`
		}
	}
}

fn free_obligations(mut obs []Obligation) {
	for mut ob in obs {
		for mut a in ob.assumptions {
			unsafe {
				a.id.free()
				a.statement.free()
			}
		}
		unsafe {
			ob.assumptions.free()
			ob.id.free()
			ob.symbol.free()
			ob.expr.free()
			ob.domain_note.free()
		}
	}
	unsafe { obs.free() }
}

fn compute_spec_digest(name string, commit_sha string, model_digest inspect.Digest, obligations []Obligation) inspect.Digest {
	mut cap_est := 128 + name.len + commit_sha.len
	for ob in obligations {
		cap_est += 64 + ob.id.len + ob.symbol.len + ob.expr.len + ob.domain_note.len
		for a in ob.assumptions {
			cap_est += 32 + a.id.len + a.statement.len
		}
	}
	mut buf := []u8{cap: cap_est}
	unsafe { buf.flags.set(.noslices) }
	defer {
		unsafe { buf.free() }
	}
	append_len_prefixed_str(mut buf, 'inspect.proof.spec.v1')
	append_len_prefixed_str(mut buf, name)
	append_len_prefixed_str(mut buf, commit_sha)
	append_digest_raw(mut buf, model_digest)
	append_u64_be(mut buf, u64(obligations.len))
	for ob in obligations {
		append_len_prefixed_str(mut buf, ob.id)
		buf << u8(ob.kind)
		buf << u8(ob.expr_format)
		append_len_prefixed_str(mut buf, ob.symbol)
		append_len_prefixed_str(mut buf, ob.expr)
		append_len_prefixed_str(mut buf, ob.domain_note)
		append_u64_be(mut buf, u64(ob.assumptions.len))
		for a in ob.assumptions {
			append_len_prefixed_str(mut buf, a.id)
			append_len_prefixed_str(mut buf, a.statement)
			buf << u8(if a.discharged { 1 } else { 0 })
		}
	}
	return inspect.sha256_bytes(buf)
}

fn clone_assumption(a Assumption) Assumption {
	return Assumption{
		id:         a.id.clone()
		statement:  a.statement.clone()
		discharged: a.discharged
	}
}

fn clone_obligation(ob Obligation) Obligation {
	mut cloned_assumptions := []Assumption{cap: ob.assumptions.len}
	for a in ob.assumptions {
		cloned_assumptions << clone_assumption(a)
	}
	return Obligation{
		id:          ob.id.clone()
		kind:        ob.kind
		expr_format: ob.expr_format
		symbol:      ob.symbol.clone()
		expr:        ob.expr.clone()
		domain_note: ob.domain_note.clone()
		assumptions: cloned_assumptions
	}
}

// new_proof_spec validates obligations, expr_formats, assumptions, subject commit SHA, and model digest.
pub fn new_proof_spec(name string, commit_sha string, model_digest inspect.Digest, obligations []Obligation, limits ProofLimits) !ProofSpec {
	limits.validate()!
	if name == '' || !model_digest.is_valid() || obligations.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid proof spec inputs')
	}
	if has_control_newline(name) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'proof spec name cannot contain newlines')
	}
	if commit_sha != '' && !inspect.is_ascii_hex(commit_sha, 40) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid commit sha')
	}
	if obligations.len > limits.max_obligations {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'obligations exceed max_obligations')
	}

	mut lean_idents := []string{cap: obligations.len}
	defer {
		for i in 0 .. lean_idents.len {
			unsafe { lean_idents[i].free() }
		}
		unsafe { (&array(&lean_idents)).free() }
	}

	for i, ob in obligations {
		if ob.id == '' || ob.kind == .unset || ob.expr_format == .unset || ob.symbol == ''
			|| ob.expr == '' {
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid obligation fields')
		}
		if has_control_newline(ob.id) || has_control_newline(ob.symbol)
			|| has_control_newline(ob.domain_note) || has_control_newline(ob.expr) {
			return errors.new_literal(err_invalid_config, .invalid_input, 'obligation fields cannot contain newlines')
		}
		for j in 0 .. i {
			if obligations[j].id == ob.id {
				return errors.new_literal(err_duplicate_obligation, .conflict, 'duplicate obligation id')
			}
		}
		lid := lean_ident_str(ob.id)
		mut lid_dup := false
		for prev in lean_idents {
			if prev == lid {
				lid_dup = true
				break
			}
		}
		if lid_dup {
			unsafe { lid.free() }
			return errors.new_literal(err_duplicate_obligation, .conflict, 'duplicate sanitized Lean obligation identifier')
		}
		lean_idents << lid
		if ob.assumptions.len > limits.max_assumptions_per_obligation {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'assumptions exceed max_assumptions_per_obligation')
		}
		for ai, a in ob.assumptions {
			if a.id == '' || a.statement == '' {
				return errors.new_literal(err_invalid_config, .invalid_input, 'invalid assumption fields')
			}
			if has_control_newline(a.id) || has_control_newline(a.statement) {
				return errors.new_literal(err_invalid_config, .invalid_input, 'assumption fields cannot contain newlines')
			}
			for aj in 0 .. ai {
				if ob.assumptions[aj].id == a.id {
					return errors.new_literal(err_duplicate_obligation, .conflict, 'duplicate assumption id')
				}
			}
		}
	}

	mut cloned_obs := []Obligation{cap: obligations.len}
	for ob in obligations {
		cloned_obs << clone_obligation(ob)
	}
	cloned_obs.sort(a.id < b.id)

	s_digest := compute_spec_digest(name, commit_sha, model_digest, cloned_obs)
	return ProofSpec{
		spec_name:   name.clone()
		commit:      commit_sha.clone()
		m_digest:    model_digest
		obligations: cloned_obs
		s_digest:    s_digest
		initialized: true
	}
}

// is_valid reports whether s is initialized.
pub fn (s &ProofSpec) is_valid() bool {
	return s.initialized
}

// name returns the proof specification name.
pub fn (s &ProofSpec) name() string {
	return s.spec_name
}

// commit_sha returns the bound commit SHA.
pub fn (s &ProofSpec) commit_sha() string {
	return s.commit
}

// model_digest returns the bound model digest.
pub fn (s &ProofSpec) model_digest() inspect.Digest {
	return s.m_digest
}

// obligation_count returns the count of declared obligations.
pub fn (s &ProofSpec) obligation_count() int {
	return s.obligations.len
}

// spec_digest returns the canonical SHA-256 digest of s.
pub fn (s &ProofSpec) spec_digest() inspect.Digest {
	return s.s_digest
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut s ProofSpec) destroy() {
	if !s.initialized {
		return
	}
	unsafe {
		s.spec_name.free()
		s.commit.free()
	}
	free_obligations(mut s.obligations)
	s.spec_name = ''
	s.commit = ''
	s.m_digest = inspect.Digest{}
	s.obligations = []
	s.s_digest = inspect.Digest{}
	s.initialized = false
}

// ProofReport summarizes fail-closed prover evaluation against a ProofSpec.
pub struct ProofReport {
mut:
	verdict      ProofVerdict
	ev_kind      spec.EvidenceKind
	verified     bool
	proved       int
	refuted      int
	unknown_cnt  int
	timeout_cnt  int
	unsup_cnt    int
	missing_cnt  int
	undischarged int
	commit       string
	m_digest     inspect.Digest
	initialized  bool
}

fn find_obligation_index(obs []Obligation, id string) int {
	mut lo := 0
	mut hi := obs.len - 1
	for lo <= hi {
		mid := lo + (hi - lo) / 2
		if obs[mid].id == id {
			return mid
		}
		if obs[mid].id < id {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return -1
}

// evaluate scores prover observations against spec_in under strict fail-closed policy.
// Rejects observations whose spec_digest != spec_in.spec_digest() with err_digest_mismatch (91007).
pub fn evaluate(spec_in &ProofSpec, observations []ProverObservation, policy ProofPolicy) !ProofReport {
	if !spec_in.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized proof spec')
	}
	policy.validate()!
	if observations.len > policy.max_observations {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'observations exceed max_observations')
	}

	mut seen := []bool{len: spec_in.obligations.len}
	defer {
		unsafe { seen.free() }
	}

	mut proved := 0
	mut refuted := 0
	mut unknown_cnt := 0
	mut timeout_cnt := 0
	mut unsup_cnt := 0

	for obs in observations {
		if obs.obligation_id == '' || obs.prover_name == '' || obs.prover_version == ''
			|| obs.verdict == .unset {
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid prover observation')
		}
		idx := find_obligation_index(spec_in.obligations, obs.obligation_id)
		if idx < 0 {
			return errors.new_literal(err_unknown_obligation, .not_found, 'unknown obligation id in observation')
		}
		if seen[idx] {
			return errors.new_literal(err_duplicate_obligation, .conflict, 'duplicate observation for obligation')
		}
		if !obs.spec_digest.equal(spec_in.s_digest) {
			return errors.new_literal(err_digest_mismatch, .conflict, 'observation spec_digest mismatch')
		}
		seen[idx] = true
		match obs.verdict {
			.proved { proved++ }
			.refuted { refuted++ }
			.unknown { unknown_cnt++ }
			.timeout { timeout_cnt++ }
			.unsupported { unsup_cnt++ }
			.unset {}
		}
	}

	mut missing_cnt := 0
	for s_flag in seen {
		if !s_flag {
			missing_cnt++
		}
	}

	mut undischarged := 0
	for ob in spec_in.obligations {
		for a in ob.assumptions {
			if !a.discharged {
				undischarged++
			}
		}
	}

	overall := if refuted > 0 {
		ProofVerdict.refuted
	} else if timeout_cnt > 0 {
		ProofVerdict.timeout
	} else if unsup_cnt > 0 {
		ProofVerdict.unsupported
	} else if unknown_cnt > 0 || missing_cnt > 0 {
		ProofVerdict.unknown
	} else {
		ProofVerdict.proved
	}

	commit_ok := inspect.is_ascii_hex(spec_in.commit, 40)
	is_strict_policy := policy.assumption_policy == .require_all_discharged
		&& policy.commit_pin_policy == .require_hex40_pin
	verified := is_strict_policy && overall == .proved && proved == spec_in.obligations.len
		&& refuted == 0 && unknown_cnt == 0 && timeout_cnt == 0 && unsup_cnt == 0 && missing_cnt == 0
		&& undischarged == 0 && commit_ok && spec_in.m_digest.is_valid()
	ev_kind := if verified { spec.EvidenceKind.proof_ev } else { spec.EvidenceKind.audit_ev }

	return ProofReport{
		verdict:      overall
		ev_kind:      ev_kind
		verified:     verified
		proved:       proved
		refuted:      refuted
		unknown_cnt:  unknown_cnt
		timeout_cnt:  timeout_cnt
		unsup_cnt:    unsup_cnt
		missing_cnt:  missing_cnt
		undischarged: undischarged
		commit:       spec_in.commit.clone()
		m_digest:     spec_in.m_digest
		initialized:  true
	}
}

// is_valid reports whether r is initialized.
pub fn (r &ProofReport) is_valid() bool {
	return r.initialized
}

// overall_verdict returns the worst-case aggregated ProofVerdict.
pub fn (r &ProofReport) overall_verdict() ProofVerdict {
	return r.verdict
}

// evidence_kind returns EvidenceKind.proof_ev only when strictly verified, .audit_ev when initialized but unverified, or .unset on zero value.
pub fn (r &ProofReport) evidence_kind() spec.EvidenceKind {
	if !r.initialized {
		return .unset
	}
	return r.ev_kind
}

// is_verified returns true iff all obligations proved, commit bound, and assumptions satisfied.
pub fn (r &ProofReport) is_verified() bool {
	return r.initialized && r.verified
}

// proved_count returns the count of proved obligations.
pub fn (r &ProofReport) proved_count() int {
	return r.proved
}

// refuted_count returns the count of refuted obligations.
pub fn (r &ProofReport) refuted_count() int {
	return r.refuted
}

// unknown_count returns the count of unknown verdicts.
pub fn (r &ProofReport) unknown_count() int {
	return r.unknown_cnt
}

// timeout_count returns the count of timeout verdicts.
pub fn (r &ProofReport) timeout_count() int {
	return r.timeout_cnt
}

// unsupported_count returns the count of unsupported verdicts.
pub fn (r &ProofReport) unsupported_count() int {
	return r.unsup_cnt
}

// missing_count returns the count of obligations lacking any prover observation.
pub fn (r &ProofReport) missing_count() int {
	return r.missing_cnt
}

// undischarged_assumptions returns the count of assumptions with discharged == false.
pub fn (r &ProofReport) undischarged_assumptions() int {
	return r.undischarged
}

// commit_sha returns the bound commit SHA.
pub fn (r &ProofReport) commit_sha() string {
	return r.commit
}

// model_digest returns the bound model digest.
pub fn (r &ProofReport) model_digest() inspect.Digest {
	return r.m_digest
}

// is_drift_release_gate always returns false.
pub fn (r &ProofReport) is_drift_release_gate() bool {
	return false
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut r ProofReport) destroy() {
	if !r.initialized {
		return
	}
	unsafe { r.commit.free() }
	r.commit = ''
	r.m_digest = inspect.Digest{}
	r.verdict = .unset
	r.ev_kind = .unset
	r.verified = false
	r.proved = 0
	r.refuted = 0
	r.unknown_cnt = 0
	r.timeout_cnt = 0
	r.unsup_cnt = 0
	r.missing_cnt = 0
	r.undischarged = 0
	r.initialized = false
}

// export_obligations emits deterministic SMT-LIB2, Lean 4, or SPARK Ada verification conditions.
// Maps ExportLimits failures to local err_invalid_config (91001) and rejects obligation expr_format != format with err_format_mismatch (91008).
pub fn export_obligations(spec_in &ProofSpec, format ProverFormat, limits spec.ExportLimits) !string {
	if !spec_in.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized proof spec')
	}
	if format == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'prover format cannot be unset')
	}
	limits.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid export limits')
	}
	for ob in spec_in.obligations {
		if ob.expr_format != format {
			return errors.new_literal(err_format_mismatch, .invalid_input, 'obligation expr_format does not match export format')
		}
	}

	m_hex := spec_in.m_digest.hex()!
	s_hex := spec_in.s_digest.hex()!
	mut cap_est := 256 + spec_in.spec_name.len + spec_in.commit.len
	for ob in spec_in.obligations {
		cap_est += 256 + (ob.id.len * 2) + ob.symbol.len + ob.expr.len + ob.domain_note.len
		for a in ob.assumptions {
			cap_est += 96 + a.id.len + (a.statement.len * 2)
		}
	}
	init_cap := if u64(cap_est) > limits.max_output_bytes {
		int(limits.max_output_bytes)
	} else {
		cap_est
	}
	mut buf := []u8{cap: init_cap}
	unsafe { buf.flags.set(.noslices) }
	defer {
		unsafe {
			m_hex.free()
			s_hex.free()
			buf.free()
		}
	}

	max_b := limits.max_output_bytes
	comment_prefix := if format == .smtlib2 { '; ' } else { '-- ' }
	append_bounded_str(mut buf, comment_prefix, max_b)!
	append_bounded_str(mut buf, 'spec: ', max_b)!
	append_bounded_str(mut buf, spec_in.spec_name, max_b)!
	append_bounded_str(mut buf, '\n', max_b)!
	append_bounded_str(mut buf, comment_prefix, max_b)!
	append_bounded_str(mut buf, 'commit: ', max_b)!
	append_bounded_str(mut buf, spec_in.commit, max_b)!
	append_bounded_str(mut buf, '\n', max_b)!
	append_bounded_str(mut buf, comment_prefix, max_b)!
	append_bounded_str(mut buf, 'model_digest: ', max_b)!
	append_bounded_str(mut buf, m_hex, max_b)!
	append_bounded_str(mut buf, '\n', max_b)!
	append_bounded_str(mut buf, comment_prefix, max_b)!
	append_bounded_str(mut buf, 'spec_digest: ', max_b)!
	append_bounded_str(mut buf, s_hex, max_b)!
	append_bounded_str(mut buf, '\n', max_b)!
	if format == .smtlib2 {
		append_bounded_str(mut buf, '(set-logic ALL)\n', max_b)!
	}

	for ob in spec_in.obligations {
		if format == .smtlib2 {
			append_bounded_str(mut buf, '(push 1)\n', max_b)!
			append_bounded_str(mut buf, '; obligation: ', max_b)!
			append_bounded_str(mut buf, ob.id, max_b)!
			append_bounded_str(mut buf, ' (', max_b)!
			append_bounded_str(mut buf, ob.symbol, max_b)!
			append_bounded_str(mut buf, ')\n', max_b)!
		} else {
			append_bounded_str(mut buf, comment_prefix, max_b)!
			append_bounded_str(mut buf, 'obligation ', max_b)!
			append_bounded_str(mut buf, ob.id, max_b)!
			append_bounded_str(mut buf, ' (', max_b)!
			append_bounded_str(mut buf, obligation_kind_label(ob.kind), max_b)!
			append_bounded_str(mut buf, ') symbol=', max_b)!
			append_bounded_str(mut buf, ob.symbol, max_b)!
			append_bounded_str(mut buf, '\n', max_b)!
		}
		if ob.domain_note != '' {
			append_bounded_str(mut buf, comment_prefix, max_b)!
			append_bounded_str(mut buf, 'domain: ', max_b)!
			append_bounded_str(mut buf, ob.domain_note, max_b)!
			append_bounded_str(mut buf, '\n', max_b)!
		}
		for a in ob.assumptions {
			append_bounded_str(mut buf, comment_prefix, max_b)!
			append_bounded_str(mut buf, 'assumption ', max_b)!
			append_bounded_str(mut buf, a.id, max_b)!
			append_bounded_str(mut buf, ' [discharged=', max_b)!
			append_bounded_str(mut buf, if a.discharged { 'true' } else { 'false' }, max_b)!
			append_bounded_str(mut buf, ']: ', max_b)!
			append_bounded_str(mut buf, a.statement, max_b)!
			append_bounded_str(mut buf, '\n', max_b)!
			if format == .smtlib2 && a.statement.len > 0 && a.statement[0] == `(` {
				append_bounded_str(mut buf, '(assert ', max_b)!
				append_bounded_str(mut buf, a.statement, max_b)!
				append_bounded_str(mut buf, ')\n', max_b)!
			}
		}
		match format {
			.smtlib2 {
				append_bounded_str(mut buf, '; validity query: unsat proves obligation ', max_b)!
				append_bounded_str(mut buf, ob.id, max_b)!
				append_bounded_str(mut buf, '\n(assert (not ', max_b)!
				append_bounded_str(mut buf, ob.expr, max_b)!
				append_bounded_str(mut buf, '))\n(check-sat)\n(pop 1)\n', max_b)!
			}
			.lean4 {
				append_bounded_str(mut buf, 'theorem ', max_b)!
				append_bounded_lean_ident(mut buf, ob.id, max_b)!
				append_bounded_str(mut buf, ' : ', max_b)!
				append_bounded_str(mut buf, ob.expr, max_b)!
				append_bounded_str(mut buf, ' := by sorry -- prover obligation\n', max_b)!
			}
			.spark_ada {
				append_bounded_str(mut buf, 'pragma Assert (', max_b)!
				append_bounded_str(mut buf, ob.expr, max_b)!
				append_bounded_str(mut buf, '); -- ', max_b)!
				append_bounded_str(mut buf, ob.id, max_b)!
				append_bounded_str(mut buf, ' (', max_b)!
				append_bounded_str(mut buf, ob.symbol, max_b)!
				append_bounded_str(mut buf, ')\n', max_b)!
			}
			.unset {}
		}
	}

	return buf.bytestr()
}
