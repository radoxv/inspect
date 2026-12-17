// Module artifacts constructs content-addressed build Manifests, exports strict
// codec.json-validated SPDX 2.3 and CycloneDX 1.5 SBOMs, and evaluates SLSA
// Provenance with strict separation of reproducibility from cryptographic signatures.
module artifacts

import base.clock
import base.errors
import codec.json as cjson
import inspect
import inspect.builds

// Stable error codes for module inspect.artifacts (90800..90899).
pub const err_invalid_config = 90801
pub const err_uninitialized = 90802
pub const err_limit_exceeded = 90803
pub const err_json_invalid = 90804
pub const err_out_of_bounds = 90805
pub const err_artifact_plan_mismatch = 90806
pub const err_digest_mismatch = 90807

// SbomFormat selects the SBOM serialization format fail-closed.
pub enum SbomFormat {
	unset
	spdx_2_3_json
	cyclonedx_1_5_json
}

// SignatureStatus records external signature verification independently of reproducibility.
pub enum SignatureStatus {
	unset
	unsigned
	verified_by_external_verifier
	invalid_signature
}

// ReproStatus records build reproducibility comparison outcome.
pub enum ReproStatus {
	unset
	unverified
	reproduced_match
	reproduced_mismatch
}

// RequirementMode enforces fail-closed tri-state policy requirements.
pub enum RequirementMode {
	unset
	required
	waived
}

// BuilderPolicy enforces fail-closed builder identity checks.
pub enum BuilderPolicy {
	unset
	allowlist_only
	any_non_empty
}

// ReproReceipt binds a ReproStatus explicitly to the artifact digest it evaluated.
pub struct ReproReceipt {
pub:
	subject_digest inspect.Digest
	status         ReproStatus
}

// SignatureReceipt binds a SignatureStatus explicitly to the artifact digest it verified.
pub struct SignatureReceipt {
pub:
	subject_digest inspect.Digest
	status         SignatureStatus
}

// ArtifactRef identifies one content-addressed output artifact.
pub struct ArtifactRef {
pub:
	name     string
	version  string
	uri      string
	digest   inspect.Digest
	byte_len u64
}

// validate rejects empty fields or invalid digests fail-closed.
pub fn (a ArtifactRef) validate() ! {
	if a.name == '' || a.version == '' || a.uri == '' || !a.digest.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid artifact reference')
	}
}

// ManifestLimits defines positive dependency and input ceilings.
pub struct ManifestLimits {
pub:
	max_deps   int
	max_inputs int
}

// validate rejects non-positive limits fail-closed.
pub fn (l ManifestLimits) validate() ! {
	if l.max_deps <= 0 || l.max_inputs <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'manifest limits must be > 0')
	}
}

// SbomLimits defines the maximum JSON byte budget for SBOM and SLSA exports.
pub struct SbomLimits {
pub:
	max_json_bytes u64
}

// validate rejects zero byte budgets fail-closed.
pub fn (l SbomLimits) validate() ! {
	if l.max_json_bytes == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_json_bytes must be > 0')
	}
}

// ManifestDep summarizes one pinned dependency in a Manifest.
pub struct ManifestDep {
pub:
	name       string
	version    string
	commit_sha string
	digest     inspect.Digest
}

// Manifest binds a reproducible BuildPlan and matching BuildArtifact with a validated timestamp.
// Reproducibility identity excludes created_at; manifest_digest covers the full timestamped record.
pub struct Manifest {
mut:
	art          ArtifactRef
	pin          inspect.ToolchainPin
	key          inspect.Digest
	deps         []ManifestDep
	c_deps       []ManifestDep
	created      clock.Timestamp
	repro_digest inspect.Digest
	digest       inspect.Digest
	initialized  bool
}

fn clone_str(s string) string {
	return s.clone()
}

fn clone_pin(pin inspect.ToolchainPin) inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   pin.v_version.clone()
		v_commit:    pin.v_commit.clone()
		c_compiler:  pin.c_compiler.clone()
		target_os:   pin.target_os.clone()
		target_arch: pin.target_arch.clone()
	}
}

fn free_pin(mut pin inspect.ToolchainPin) {
	unsafe {
		pin.v_version.free()
		pin.v_commit.free()
		pin.c_compiler.free()
		pin.target_os.free()
		pin.target_arch.free()
	}
	pin = inspect.ToolchainPin{}
}

fn append_u64_be(mut buf []u8, v u64) {
	buf << u8((v >> 56) & u64(0xff))
	buf << u8((v >> 48) & u64(0xff))
	buf << u8((v >> 40) & u64(0xff))
	buf << u8((v >> 32) & u64(0xff))
	buf << u8((v >> 24) & u64(0xff))
	buf << u8((v >> 16) & u64(0xff))
	buf << u8((v >> 8) & u64(0xff))
	buf << u8(v & u64(0xff))
}

fn append_str_bytes(mut buf []u8, s string) {
	for i in 0 .. s.len {
		buf << s[i]
	}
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

fn sort_manifest_deps_by_name(mut items []ManifestDep) {
	for i in 1 .. items.len {
		key := items[i]
		mut j := i - 1
		for j >= 0 && items[j].name > key.name {
			items[j + 1] = items[j]
			j--
		}
		items[j + 1] = key
	}
}

fn sort_manifest_dep_indices(mut indices []int, deps []ManifestDep) {
	n := indices.len
	for i := 1; i < n; i++ {
		key_idx := indices[i]
		key_name := deps[key_idx].name
		mut j := i - 1
		for j >= 0 && deps[indices[j]].name > key_name {
			indices[j + 1] = indices[j]
			j--
		}
		indices[j + 1] = key_idx
	}
}

fn compute_repro_digest(plan_key inspect.Digest, art_digest inspect.Digest, byte_len u64, pkg_name string, pkg_version string, pin inspect.ToolchainPin, deps []ManifestDep, c_deps []ManifestDep) inspect.Digest {
	mut dep_idx := []int{len: deps.len, init: index}
	defer {
		unsafe { dep_idx.free() }
	}
	sort_manifest_dep_indices(mut dep_idx, deps)

	mut c_dep_idx := []int{len: c_deps.len, init: index}
	defer {
		unsafe { c_dep_idx.free() }
	}
	sort_manifest_dep_indices(mut c_dep_idx, c_deps)

	mut cap_est := 256 + pkg_name.len + pkg_version.len + pin.v_version.len + pin.v_commit.len +
		pin.c_compiler.len + pin.target_os.len + pin.target_arch.len
	for d in deps {
		cap_est += 128 + d.name.len + d.version.len + d.commit_sha.len
	}
	for cd in c_deps {
		cap_est += 128 + cd.name.len + cd.version.len + cd.commit_sha.len
	}
	mut buf := []u8{cap: cap_est}
	defer {
		unsafe { buf.free() }
	}
	append_str_bytes(mut buf, 'inspect.artifacts.repro.v1')
	append_digest_raw(mut buf, plan_key)
	append_digest_raw(mut buf, art_digest)
	append_u64_be(mut buf, byte_len)
	append_len_prefixed_str(mut buf, pkg_name)
	append_len_prefixed_str(mut buf, pkg_version)
	append_len_prefixed_str(mut buf, pin.v_version)
	append_len_prefixed_str(mut buf, pin.v_commit)
	append_len_prefixed_str(mut buf, pin.c_compiler)
	append_len_prefixed_str(mut buf, pin.target_os)
	append_len_prefixed_str(mut buf, pin.target_arch)
	append_u64_be(mut buf, u64(dep_idx.len))
	for idx in dep_idx {
		d := deps[idx]
		append_len_prefixed_str(mut buf, d.name)
		append_len_prefixed_str(mut buf, d.version)
		append_len_prefixed_str(mut buf, d.commit_sha)
		append_digest_raw(mut buf, d.digest)
	}
	append_u64_be(mut buf, u64(c_dep_idx.len))
	for idx in c_dep_idx {
		cd := c_deps[idx]
		append_len_prefixed_str(mut buf, cd.name)
		append_len_prefixed_str(mut buf, cd.version)
		append_digest_raw(mut buf, cd.digest)
	}
	return inspect.sha256_bytes(buf)
}

fn compute_manifest_digest(repro_digest inspect.Digest, uri string, created clock.Timestamp) inspect.Digest {
	mut buf := []u8{cap: 128 + uri.len}
	defer {
		unsafe { buf.free() }
	}
	append_str_bytes(mut buf, 'inspect.artifacts.manifest.v1')
	append_digest_raw(mut buf, repro_digest)
	append_len_prefixed_str(mut buf, uri)
	append_u64_be(mut buf, u64(created.unix_seconds()))
	append_u64_be(mut buf, u64(created.nanoseconds()))
	append_u64_be(mut buf, u64(created.offset_minutes()))
	return inspect.sha256_bytes(buf)
}

// build_manifest constructs an immutable Manifest from a paired BuildPlan and BuildArtifact.
// Rejects swapped artifacts whose cache_key does not equal plan.cache_key() with err_artifact_plan_mismatch.
pub fn build_manifest(plan &builds.BuildPlan, artifact &builds.BuildArtifact, uri string, created_at clock.Timestamp, limits ManifestLimits) !Manifest {
	if !plan.is_valid() || !artifact.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized build plan or artifact')
	}
	if uri == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'artifact uri cannot be empty')
	}
	limits.validate()!
	if !artifact.cache_key().equal(plan.cache_key()) {
		return errors.new_literal(err_artifact_plan_mismatch, .conflict, 'artifact cache_key does not match build plan')
	}
	if !created_at.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'created_at timestamp must be initialized')
	}
	n_deps := plan.dep_count()
	n_c_deps := plan.c_dep_count()
	n_inputs := plan.input_count()
	if n_deps > limits.max_deps || n_c_deps > limits.max_deps || n_inputs > limits.max_inputs {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'plan dependency or input count exceeds limits')
	}

	mut deps := []ManifestDep{cap: n_deps}
	mut c_deps := []ManifestDep{cap: n_c_deps}
	mut ok := false
	defer {
		if !ok {
			for i in 0 .. deps.len {
				unsafe {
					deps[i].name.free()
					deps[i].version.free()
					deps[i].commit_sha.free()
				}
			}
			unsafe { deps.free() }
			for i in 0 .. c_deps.len {
				unsafe {
					c_deps[i].name.free()
					c_deps[i].version.free()
					c_deps[i].commit_sha.free()
				}
			}
			unsafe { c_deps.free() }
		}
	}

	for i in 0 .. n_deps {
		d := plan.dep_at(i)!
		deps << ManifestDep{
			name:       clone_str(d.name)
			version:    clone_str(d.version)
			commit_sha: clone_str(d.commit_sha)
			digest:     d.content_digest
		}
	}
	for i in 0 .. n_c_deps {
		cd := plan.c_dep_at(i)!
		c_deps << ManifestDep{
			name:       clone_str(cd.name)
			version:    clone_str(cd.version)
			commit_sha: ''
			digest:     cd.pkg_digest
		}
	}
	sort_manifest_deps_by_name(mut deps)
	sort_manifest_deps_by_name(mut c_deps)

	art := ArtifactRef{
		name:     plan.name().clone()
		version:  plan.version().clone()
		uri:      uri.clone()
		digest:   artifact.digest()
		byte_len: artifact.byte_len()
	}
	pin := clone_pin(plan.toolchain())
	key := plan.cache_key()
	repro_digest := compute_repro_digest(key, art.digest, art.byte_len, art.name, art.version,
		pin, deps, c_deps)
	digest := compute_manifest_digest(repro_digest, uri, created_at)
	ok = true
	return Manifest{
		art:          art
		pin:          pin
		key:          key
		deps:         deps
		c_deps:       c_deps
		created:      created_at
		repro_digest: repro_digest
		digest:       digest
		initialized:  true
	}
}

// is_valid reports whether m is initialized.
pub fn (m &Manifest) is_valid() bool {
	return m.initialized
}

// manifest_digest returns the canonical SHA-256 digest of the timestamped manifest record.
pub fn (m &Manifest) manifest_digest() inspect.Digest {
	return m.digest
}

// reproducibility_digest returns the timestamp-independent SHA-256 digest of toolchain, deps, inputs, and artifact.
pub fn (m &Manifest) reproducibility_digest() inspect.Digest {
	return m.repro_digest
}

// artifact_digest returns the output artifact digest.
pub fn (m &Manifest) artifact_digest() inspect.Digest {
	return m.art.digest
}

// cache_key returns the originating BuildPlan cache key.
pub fn (m &Manifest) cache_key() inspect.Digest {
	return m.key
}

// dep_count returns the count of pinned V dependencies recorded in m.
pub fn (m &Manifest) dep_count() int {
	return m.deps.len
}

// c_dep_count returns the count of pinned C dependencies recorded in m.
pub fn (m &Manifest) c_dep_count() int {
	return m.c_deps.len
}

// verify_reproducibility compares two manifests strictly by reproducibility_digest (independent of created_at and signatures).
pub fn (m &Manifest) verify_reproducibility(other &Manifest) !ReproStatus {
	if !m.initialized || !other.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized manifest')
	}
	if m.repro_digest.equal(other.repro_digest) && m.art.digest.equal(other.art.digest) {
		return .reproduced_match
	}
	return .reproduced_mismatch
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut m Manifest) destroy() {
	if !m.initialized {
		return
	}
	m.initialized = false
	unsafe {
		m.art.name.free()
		m.art.version.free()
		m.art.uri.free()
	}
	m.art = ArtifactRef{}
	free_pin(mut m.pin)
	for i in 0 .. m.deps.len {
		unsafe {
			m.deps[i].name.free()
			m.deps[i].version.free()
			m.deps[i].commit_sha.free()
		}
	}
	unsafe { m.deps.free() }
	m.deps = []ManifestDep{}
	for i in 0 .. m.c_deps.len {
		unsafe {
			m.c_deps[i].name.free()
			m.c_deps[i].version.free()
			m.c_deps[i].commit_sha.free()
		}
	}
	unsafe { m.c_deps.free() }
	m.c_deps = []ManifestDep{}
	m.key = inspect.Digest{}
	m.created = clock.Timestamp{}
	m.repro_digest = inspect.Digest{}
	m.digest = inspect.Digest{}
}

// SbomDocument owns a strict-JSON-validated SPDX 2.3 or CycloneDX 1.5 SBOM.
pub struct SbomDocument {
mut:
	fmt         SbomFormat
	json_data   []u8
	doc_digest  inspect.Digest
	initialized bool
}

const json_hex_lower = '0123456789abcdef'

struct JsonBuf {
	max_bytes u64
mut:
	buf []u8
}

fn new_json_buf(cap_est int, max_bytes u64) JsonBuf {
	mut init_cap := if cap_est < 0 { 0 } else { cap_est }
	if max_bytes < u64(init_cap) {
		init_cap = int(max_bytes)
	}
	if init_cap > 4096 {
		init_cap = 4096
	}
	mut buf := []u8{cap: init_cap}
	// JsonBuf owns buf exclusively while growing; .noslices releases superseded
	// backing buffers on reallocation under -gc none.
	unsafe { buf.flags.set(.noslices) }
	return JsonBuf{
		max_bytes: max_bytes
		buf:       buf
	}
}

fn (mut jb JsonBuf) ensure(extra int) ! {
	if extra < 0 || extra > max_int - jb.buf.len || u64(extra) > jb.max_bytes
		|| u64(jb.buf.len) > jb.max_bytes - u64(extra) {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'emitted json exceeds max_json_bytes')
	}
}

fn (mut jb JsonBuf) push_u8(b u8) ! {
	jb.ensure(1)!
	jb.buf << b
}

fn (mut jb JsonBuf) push_str(s string) ! {
	jb.ensure(s.len)!
	for i in 0 .. s.len {
		jb.buf << s[i]
	}
}

fn (mut jb JsonBuf) push_u64_dec(v u64) ! {
	if v == 0 {
		jb.push_u8(`0`)!
		return
	}
	mut tmp := [20]u8{}
	mut n := 0
	mut cur := v
	for cur > 0 {
		tmp[n] = u8(`0` + (cur % 10))
		cur /= 10
		n++
	}
	jb.ensure(n)!
	for i := n - 1; i >= 0; i-- {
		jb.buf << tmp[i]
	}
}

fn (mut jb JsonBuf) push_digest_hex(d inspect.Digest) ! {
	jb.ensure(64)!
	raw := d.bytes()
	for i in 0 .. 32 {
		b := raw[i]
		jb.buf << json_hex_lower[b >> 4]
		jb.buf << json_hex_lower[b & 0x0f]
	}
}

fn (mut jb JsonBuf) push_json_char_escaped(b u8) ! {
	match b {
		`"` {
			jb.ensure(2)!
			jb.buf << `\\`
			jb.buf << `"`
		}
		`\\` {
			jb.ensure(2)!
			jb.buf << `\\`
			jb.buf << `\\`
		}
		0x08 {
			jb.ensure(2)!
			jb.buf << `\\`
			jb.buf << `b`
		}
		0x0c {
			jb.ensure(2)!
			jb.buf << `\\`
			jb.buf << `f`
		}
		`\n` {
			jb.ensure(2)!
			jb.buf << `\\`
			jb.buf << `n`
		}
		`\r` {
			jb.ensure(2)!
			jb.buf << `\\`
			jb.buf << `r`
		}
		`\t` {
			jb.ensure(2)!
			jb.buf << `\\`
			jb.buf << `t`
		}
		else {
			if b < 0x20 {
				jb.ensure(6)!
				jb.buf << `\\`
				jb.buf << `u`
				jb.buf << `0`
				jb.buf << `0`
				jb.buf << json_hex_lower[b >> 4]
				jb.buf << json_hex_lower[b & 0x0f]
			} else {
				jb.push_u8(b)!
			}
		}
	}
}

fn (mut jb JsonBuf) push_json_str_body(s string) ! {
	for i in 0 .. s.len {
		ch := s[i]
		if ch == `"` || ch == `\\` || ch < 0x20 {
			jb.push_json_char_escaped(ch)!
		} else {
			jb.push_u8(ch)!
		}
	}
}

fn (mut jb JsonBuf) push_json_str(s string) ! {
	jb.push_u8(`"`)!
	jb.push_json_str_body(s)!
	jb.push_u8(`"`)!
}

fn (mut jb JsonBuf) push_json_str_triple(prefix string, a string, sep string, b string) ! {
	jb.push_u8(`"`)!
	if prefix != '' {
		jb.push_str(prefix)!
	}
	jb.push_json_str_body(a)!
	if sep != '' {
		jb.push_str(sep)!
	}
	jb.push_json_str_body(b)!
	jb.push_u8(`"`)!
}

fn validate_emitted_json(json_bytes []u8, max_bytes u64) ! {
	max_tok := if max_bytes > 1000000 { 1000000 } else { int(max_bytes) + 128 }
	jlim := cjson.JsonLimits{
		max_bytes:        max_bytes
		max_depth:        32
		max_tokens:       max_tok
		max_string_bytes: max_bytes
		max_members:      max_tok
	}
	mut doc := cjson.parse(json_bytes, jlim, .reject) or {
		errors.destroy_error(err)
		return errors.new_literal(err_json_invalid, .corrupt, 'emitted json failed strict codec.json validation')
	}
	doc.destroy()
}

fn emit_spdx_json(m &Manifest, created_rfc3339 string, max_bytes u64) ![]u8 {
	mut cap_est := 1024 + 18 * m.art.name.len + 12 * m.art.version.len +
		6 * (m.art.uri.len + created_rfc3339.len)
	for d in m.deps {
		cap_est += 384 + 12 * (d.name.len + d.version.len + d.commit_sha.len)
	}
	for cd in m.c_deps {
		cap_est += 384 + 12 * (cd.name.len + cd.version.len)
	}
	mut jb := new_json_buf(cap_est, max_bytes)
	mut ok := false
	defer {
		if !ok {
			unsafe { jb.buf.free() }
		}
	}
	jb.push_str('{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":')!
	jb.push_json_str_triple('', m.art.name, '-', m.art.version)!
	jb.push_str(',"documentNamespace":"https://spdx.org/spdxdocs/')!
	jb.push_json_str_body(m.art.name)!
	jb.push_u8(`-`)!
	jb.push_digest_hex(m.repro_digest)!
	jb.push_str('","creationInfo":{"created":')!
	jb.push_json_str(created_rfc3339)!
	jb.push_str(',"creators":["Tool: inspect.artifacts-')!
	jb.push_str(inspect.version)!
	jb.push_str('"]},"packages":[{"SPDXID":"SPDXRef-Package-root","name":')!
	jb.push_json_str(m.art.name)!
	jb.push_str(',"versionInfo":')!
	jb.push_json_str(m.art.version)!
	jb.push_str(',"downloadLocation":')!
	jb.push_json_str(m.art.uri)!
	jb.push_str(',"filesAnalyzed":false,"checksums":[{"algorithm":"SHA256","checksumValue":"')!
	jb.push_digest_hex(m.art.digest)!
	jb.push_str('"}]}')!

	for i, d in m.deps {
		jb.push_str(',{"SPDXID":"SPDXRef-Package-vdep-')!
		jb.push_u64_dec(u64(i))!
		jb.push_str('","name":')!
		jb.push_json_str(d.name)!
		jb.push_str(',"versionInfo":')!
		jb.push_json_str(d.version)!
		jb.push_str(',"downloadLocation":"NOASSERTION","filesAnalyzed":false,"checksums":[{"algorithm":"SHA256","checksumValue":"')!
		jb.push_digest_hex(d.digest)!
		jb.push_str('"}]}')!
	}
	for i, cd in m.c_deps {
		jb.push_str(',{"SPDXID":"SPDXRef-Package-cdep-')!
		jb.push_u64_dec(u64(i))!
		jb.push_str('","name":')!
		jb.push_json_str(cd.name)!
		jb.push_str(',"versionInfo":')!
		jb.push_json_str(cd.version)!
		jb.push_str(',"downloadLocation":"NOASSERTION","filesAnalyzed":false,"checksums":[{"algorithm":"SHA256","checksumValue":"')!
		jb.push_digest_hex(cd.digest)!
		jb.push_str('"}]}')!
	}

	jb.push_str('],"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-Package-root"}')!
	for i in 0 .. m.deps.len {
		jb.push_str(',{"spdxElementId":"SPDXRef-Package-root","relationshipType":"DEPENDS_ON","relatedSpdxElement":"SPDXRef-Package-vdep-')!
		jb.push_u64_dec(u64(i))!
		jb.push_str('"}')!
	}
	for i in 0 .. m.c_deps.len {
		jb.push_str(',{"spdxElementId":"SPDXRef-Package-root","relationshipType":"DEPENDS_ON","relatedSpdxElement":"SPDXRef-Package-cdep-')!
		jb.push_u64_dec(u64(i))!
		jb.push_str('"}')!
	}
	jb.push_str(']}')!
	ok = true
	unsafe { jb.buf.flags.clear(.noslices) }
	return jb.buf
}

fn emit_cyclonedx_json(m &Manifest, created_rfc3339 string, max_bytes u64) ![]u8 {
	mut cap_est := 1024 + 12 * (m.art.name.len + m.art.version.len + created_rfc3339.len)
	for d in m.deps {
		cap_est += 384 + 12 * (d.name.len + d.version.len)
	}
	for cd in m.c_deps {
		cap_est += 384 + 12 * (cd.name.len + cd.version.len)
	}
	mut jb := new_json_buf(cap_est, max_bytes)
	mut ok := false
	defer {
		if !ok {
			unsafe { jb.buf.free() }
		}
	}
	jb.push_str('{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"serialNumber":"urn:uuid:00000000-0000-4000-8000-')!
	jb.ensure(12)!
	raw_md := m.digest.bytes()
	for i in 0 .. 6 {
		b := raw_md[i]
		jb.buf << json_hex_lower[b >> 4]
		jb.buf << json_hex_lower[b & 0x0f]
	}
	jb.push_str('","metadata":{"timestamp":')!
	jb.push_json_str(created_rfc3339)!
	jb.push_str(',"component":{"type":"application","bom-ref":')!
	jb.push_json_str_triple('', m.art.name, '@', m.art.version)!
	jb.push_str(',"name":')!
	jb.push_json_str(m.art.name)!
	jb.push_str(',"version":')!
	jb.push_json_str(m.art.version)!
	jb.push_str(',"hashes":[{"alg":"SHA-256","content":"')!
	jb.push_digest_hex(m.art.digest)!
	jb.push_str('"}]}},"components":[')!

	mut wrote_comp := false
	for d in m.deps {
		if wrote_comp {
			jb.push_u8(`,`)!
		}
		wrote_comp = true
		jb.push_str('{"type":"library","bom-ref":')!
		jb.push_json_str_triple('v:', d.name, '@', d.version)!
		jb.push_str(',"name":')!
		jb.push_json_str(d.name)!
		jb.push_str(',"version":')!
		jb.push_json_str(d.version)!
		jb.push_str(',"hashes":[{"alg":"SHA-256","content":"')!
		jb.push_digest_hex(d.digest)!
		jb.push_str('"}]}')!
	}
	for cd in m.c_deps {
		if wrote_comp {
			jb.push_u8(`,`)!
		}
		wrote_comp = true
		jb.push_str('{"type":"library","bom-ref":')!
		jb.push_json_str_triple('c:', cd.name, '@', cd.version)!
		jb.push_str(',"name":')!
		jb.push_json_str(cd.name)!
		jb.push_str(',"version":')!
		jb.push_json_str(cd.version)!
		jb.push_str(',"hashes":[{"alg":"SHA-256","content":"')!
		jb.push_digest_hex(cd.digest)!
		jb.push_str('"}]}')!
	}
	jb.push_str(']}')!
	ok = true
	unsafe { jb.buf.flags.clear(.noslices) }
	return jb.buf
}

// export_sbom emits a deterministic SPDX 2.3 or CycloneDX 1.5 JSON SBOM validated via codec.json.
pub fn export_sbom(manifest &Manifest, format SbomFormat, limits SbomLimits) !SbomDocument {
	if !manifest.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized manifest')
	}
	if format == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'sbom format cannot be unset')
	}
	limits.validate()!

	created_rfc3339 := manifest.created.format_rfc3339_utc() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid manifest timestamp')
	}
	defer {
		unsafe { created_rfc3339.free() }
	}

	mut json_bytes := if format == .spdx_2_3_json {
		emit_spdx_json(manifest, created_rfc3339, limits.max_json_bytes)!
	} else {
		emit_cyclonedx_json(manifest, created_rfc3339, limits.max_json_bytes)!
	}
	mut ok := false
	defer {
		if !ok {
			unsafe { json_bytes.free() }
		}
	}
	validate_emitted_json(json_bytes, limits.max_json_bytes)!
	doc_digest := inspect.sha256_bytes(json_bytes)
	ok = true
	return SbomDocument{
		fmt:         format
		json_data:   json_bytes
		doc_digest:  doc_digest
		initialized: true
	}
}

// is_valid reports whether d is initialized.
pub fn (d &SbomDocument) is_valid() bool {
	return d.initialized
}

// format returns the SbomFormat of d.
pub fn (d &SbomDocument) format() SbomFormat {
	return d.fmt
}

// json_bytes returns a non-owning view of the validated JSON bytes.
pub fn (d &SbomDocument) json_bytes() []u8 {
	return d.json_data
}

// digest returns the SHA-256 digest of json_bytes.
pub fn (d &SbomDocument) digest() inspect.Digest {
	return d.doc_digest
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut d SbomDocument) destroy() {
	if !d.initialized {
		return
	}
	d.initialized = false
	unsafe { d.json_data.free() }
	d.fmt = .unset
	d.json_data = []u8{}
	d.doc_digest = inspect.Digest{}
}

// TrustPolicy specifies fail-closed tri-state policies for reproducibility, signature, builder, and toolchain.
pub struct TrustPolicy {
pub:
	builder_policy      BuilderPolicy
	allowed_builder_ids []string
	repro_policy        RequirementMode
	sig_policy          RequirementMode
	toolchain_policy    RequirementMode
}

// validate rejects any unset policy field or empty allowlist under allowlist_only fail-closed.
pub fn (p TrustPolicy) validate() ! {
	if p.builder_policy == .unset || p.repro_policy == .unset || p.sig_policy == .unset
		|| p.toolchain_policy == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'trust policy fields cannot be unset')
	}
	if p.builder_policy == .allowlist_only && p.allowed_builder_ids.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'allowlist_only requires non-empty allowed_builder_ids')
	}
}

// ProvenanceCheck summarizes separate verification outcomes without claiming DRIFT gate authority.
pub struct ProvenanceCheck {
pub:
	passed                bool
	repro_ok              bool
	sig_ok                bool
	builder_ok            bool
	toolchain_ok          bool
	is_drift_release_gate bool
}

// Provenance binds a Manifest to builder metadata and subject-bound ReproReceipt and SignatureReceipt.
pub struct Provenance {
mut:
	builder_id    string
	invocation_id string
	art_name      string
	art_digest    inspect.Digest
	man_digest    inspect.Digest
	pin           inspect.ToolchainPin
	deps          []ManifestDep
	c_deps        []ManifestDep
	sig           SignatureStatus
	repro         ReproStatus
	initialized   bool
}

fn repro_status_str(s ReproStatus) string {
	return match s {
		.unset { 'unset' }
		.unverified { 'unverified' }
		.reproduced_match { 'reproduced_match' }
		.reproduced_mismatch { 'reproduced_mismatch' }
	}
}

fn sig_status_str(s SignatureStatus) string {
	return match s {
		.unset { 'unset' }
		.unsigned { 'unsigned' }
		.verified_by_external_verifier { 'verified_by_external_verifier' }
		.invalid_signature { 'invalid_signature' }
	}
}

// create_provenance constructs a Provenance record after verifying both receipts target manifest.artifact_digest().
pub fn create_provenance(manifest &Manifest, builder_id string, invocation_id string, sig_receipt SignatureReceipt, repro_receipt ReproReceipt) !Provenance {
	if !manifest.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized manifest')
	}
	if builder_id == '' || invocation_id == '' || sig_receipt.status == .unset
		|| repro_receipt.status == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid provenance parameters')
	}
	if !sig_receipt.subject_digest.equal(manifest.artifact_digest())
		|| !repro_receipt.subject_digest.equal(manifest.artifact_digest()) {
		return errors.new_literal(err_digest_mismatch, .conflict, 'receipt subject_digest does not match manifest artifact_digest')
	}
	mut deps := []ManifestDep{cap: manifest.deps.len}
	for d in manifest.deps {
		deps << ManifestDep{
			name:       clone_str(d.name)
			version:    clone_str(d.version)
			commit_sha: clone_str(d.commit_sha)
			digest:     d.digest
		}
	}
	mut c_deps := []ManifestDep{cap: manifest.c_deps.len}
	for cd in manifest.c_deps {
		c_deps << ManifestDep{
			name:       clone_str(cd.name)
			version:    clone_str(cd.version)
			commit_sha: clone_str(cd.commit_sha)
			digest:     cd.digest
		}
	}
	return Provenance{
		builder_id:    builder_id.clone()
		invocation_id: invocation_id.clone()
		art_name:      manifest.art.name.clone()
		art_digest:    manifest.art.digest
		man_digest:    manifest.digest
		pin:           clone_pin(manifest.pin)
		deps:          deps
		c_deps:        c_deps
		sig:           sig_receipt.status
		repro:         repro_receipt.status
		initialized:   true
	}
}

// is_valid reports whether p is initialized.
pub fn (p &Provenance) is_valid() bool {
	return p.initialized
}

// export_slsa_json renders a strict-JSON-validated SLSA v1.0-shaped provenance statement (caller frees string under -gc none).
pub fn (p &Provenance) export_slsa_json(limits SbomLimits) !string {
	if !p.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized provenance')
	}
	limits.validate()!

	mut cap_est := 1024 + 6 * (p.art_name.len + p.builder_id.len + p.invocation_id.len +
		p.pin.v_version.len + p.pin.v_commit.len + p.pin.c_compiler.len +
		p.pin.target_os.len + p.pin.target_arch.len)
	for d in p.deps {
		cap_est += 160 + 6 * d.name.len
	}
	for cd in p.c_deps {
		cap_est += 160 + 6 * cd.name.len
	}
	mut jb := new_json_buf(cap_est, limits.max_json_bytes)
	defer {
		unsafe { jb.buf.free() }
	}
	jb.push_str('{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1","subject":[{"name":')!
	jb.push_json_str(p.art_name)!
	jb.push_str(',"digest":{"sha256":"')!
	jb.push_digest_hex(p.art_digest)!
	jb.push_str('"}}],"predicate":{"buildDefinition":{"buildType":"https://radoxv.dev/inspect/build/v1","externalParameters":{"manifestDigest":"')!
	jb.push_digest_hex(p.man_digest)!
	jb.push_str('"},"resolvedDependencies":[')!
	mut wrote_dep := false
	for d in p.deps {
		if wrote_dep {
			jb.push_u8(`,`)!
		}
		wrote_dep = true
		jb.push_str('{"name":')!
		jb.push_json_str(d.name)!
		jb.push_str(',"digest":{"sha256":"')!
		jb.push_digest_hex(d.digest)!
		jb.push_str('"}}')!
	}
	for cd in p.c_deps {
		if wrote_dep {
			jb.push_u8(`,`)!
		}
		wrote_dep = true
		jb.push_str('{"name":')!
		jb.push_json_str(cd.name)!
		jb.push_str(',"digest":{"sha256":"')!
		jb.push_digest_hex(cd.digest)!
		jb.push_str('"}}')!
	}
	jb.push_str(']},"runDetails":{"builder":{"id":')!
	jb.push_json_str(p.builder_id)!
	jb.push_str('},"metadata":{"invocationId":')!
	jb.push_json_str(p.invocation_id)!
	jb.push_str('}},"toolchain":{"vVersion":')!
	jb.push_json_str(p.pin.v_version)!
	jb.push_str(',"vCommit":')!
	jb.push_json_str(p.pin.v_commit)!
	jb.push_str(',"cCompiler":')!
	jb.push_json_str(p.pin.c_compiler)!
	jb.push_str(',"targetOs":')!
	jb.push_json_str(p.pin.target_os)!
	jb.push_str(',"targetArch":')!
	jb.push_json_str(p.pin.target_arch)!
	jb.push_str('},"reproducibilityStatus":')!
	jb.push_json_str(repro_status_str(p.repro))!
	jb.push_str(',"signatureStatus":')!
	jb.push_json_str(sig_status_str(p.sig))!
	jb.push_str(',"isDriftReleaseGate":false}}')!

	validate_emitted_json(jb.buf, limits.max_json_bytes)!
	return jb.buf.bytestr()
}

// verify evaluates p against policy fail-closed, checking reproducibility and signatures separately.
pub fn (p &Provenance) verify(policy TrustPolicy) !ProvenanceCheck {
	if !p.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized provenance')
	}
	policy.validate()!

	repro_ok := match policy.repro_policy {
		.required { p.repro == .reproduced_match }
		.waived { p.repro != .reproduced_mismatch }
		.unset { false }
	}
	sig_ok := match policy.sig_policy {
		.required { p.sig == .verified_by_external_verifier }
		.waived { p.sig != .invalid_signature }
		.unset { false }
	}
	mut builder_ok := false
	match policy.builder_policy {
		.allowlist_only {
			for allowed in policy.allowed_builder_ids {
				if allowed == p.builder_id {
					builder_ok = true
					break
				}
			}
		}
		.any_non_empty {
			builder_ok = p.builder_id != ''
		}
		.unset {
			builder_ok = false
		}
	}
	mut toolchain_ok := false
	if policy.toolchain_policy == .waived {
		toolchain_ok = true
	} else if policy.toolchain_policy == .required {
		if _ := p.pin.validate() {
			toolchain_ok = true
		} else {
			errors.destroy_error(err)
			toolchain_ok = false
		}
	}

	return ProvenanceCheck{
		passed:                repro_ok && sig_ok && builder_ok && toolchain_ok
		repro_ok:              repro_ok
		sig_ok:                sig_ok
		builder_ok:            builder_ok
		toolchain_ok:          toolchain_ok
		is_drift_release_gate: false
	}
}

// is_drift_release_gate always returns false.
pub fn (p &Provenance) is_drift_release_gate() bool {
	return false
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut p Provenance) destroy() {
	if !p.initialized {
		return
	}
	p.initialized = false
	unsafe {
		p.builder_id.free()
		p.invocation_id.free()
		p.art_name.free()
	}
	p.builder_id = ''
	p.invocation_id = ''
	p.art_name = ''
	p.art_digest = inspect.Digest{}
	p.man_digest = inspect.Digest{}
	free_pin(mut p.pin)
	for i in 0 .. p.deps.len {
		unsafe {
			p.deps[i].name.free()
			p.deps[i].version.free()
			p.deps[i].commit_sha.free()
		}
	}
	unsafe { p.deps.free() }
	for i in 0 .. p.c_deps.len {
		unsafe {
			p.c_deps[i].name.free()
			p.c_deps[i].version.free()
			p.c_deps[i].commit_sha.free()
		}
	}
	unsafe { p.c_deps.free() }
	p.deps = []ManifestDep{}
	p.c_deps = []ManifestDep{}
	p.sig = .unset
	p.repro = .unset
}
