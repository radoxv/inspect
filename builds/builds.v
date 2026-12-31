// Module builds defines pinned reproducible build specifications, dependency-DAG
// validation, toolchain/flag-sensitive canonical cache keys, and bounded
// CRC32C-framed BuildCache storage. Hosted at inspect.builds to avoid shadowing vlib/build.
module builds

import base.errors
import codec
import inspect
import kernels.bits

// Stable error codes for module inspect.builds (90600..90699).
pub const err_invalid_config = 90601
pub const err_uninitialized = 90602
pub const err_unpinned_dependency = 90603
pub const err_cycle_detected = 90604
pub const err_unknown_dependency = 90605
pub const err_limit_exceeded = 90606
pub const err_cache_policy_denied = 90607
pub const err_digest_mismatch = 90608
pub const err_buffer_too_small = 90609
pub const err_out_of_bounds = 90610
pub const max_cache_metadata_bytes = u64(65536)

// IsolationPolicy declares expected build environment isolation fail-closed.
pub enum IsolationPolicy {
	unset
	strict_hermetic
	pinned_env_only
}

// CachePolicy controls BuildCache reads and writes fail-closed.
pub enum CachePolicy {
	unset
	disabled
	read_only
	read_write
}

// BuildMode declares V compilation and memory mode fail-closed.
pub enum BuildMode {
	unset
	debug
	release_prod
	gc_none_debug
	gc_none_prod
}

// DepLock pins one V module dependency to an exact commit SHA and content digest.
pub struct DepLock {
pub:
	name           string
	repo_url       string
	version        string
	commit_sha     string
	content_digest inspect.Digest
	deps           []string
}

// CDepPin pins one C library dependency digest and explicit link flags.
pub struct CDepPin {
pub:
	name       string
	version    string
	pkg_digest inspect.Digest
	link_flags []string
}

// BuildInput records one content-addressed build source input.
pub struct BuildInput {
pub:
	path     string
	digest   inspect.Digest
	byte_len u64
}

// BuildLimits configures explicit positive bounds for build planning and caching.
pub struct BuildLimits {
pub:
	max_deps           int
	max_c_deps         int
	max_inputs         int
	max_flags          int
	max_cache_entries  int
	max_artifact_bytes u64
}

// validate rejects any non-positive limit field fail-closed.
pub fn (l BuildLimits) validate() ! {
	if l.max_deps <= 0 || l.max_c_deps <= 0 || l.max_inputs <= 0 || l.max_flags <= 0
		|| l.max_cache_entries <= 0 || l.max_artifact_bytes == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'build limits must be > 0')
	}
}

// BuildSpec describes a fully pinned reproducible build invocation.
pub struct BuildSpec {
pub:
	name      string
	version   string
	toolchain inspect.ToolchainPin
	mode      BuildMode
	isolation IsolationPolicy
	flags     []string
	deps      []DepLock
	c_deps    []CDepPin
	inputs    []BuildInput
}

// BuildPlan holds a validated, topologically ordered build plan and canonical cache key.
pub struct BuildPlan {
mut:
	pkg_name     string
	pkg_version  string
	pin          inspect.ToolchainPin
	build_mode   BuildMode
	iso_policy   IsolationPolicy
	flags        []string
	deps         []DepLock
	dep_order    []string
	c_deps       []CDepPin
	inputs       []BuildInput
	key          inspect.Digest
	max_art_size u64
	initialized  bool
}

// plan_build validates spec pins (mapping toolchain failures to err_invalid_config 90601),
// verifies the dependency DAG is acyclic, and computes a canonical cache_key.
pub fn plan_build(spec BuildSpec, limits BuildLimits) !BuildPlan {
	limits.validate()!
	spec.toolchain.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid toolchain pin in build spec')
	}
	if spec.name == '' || spec.version == '' || spec.mode == .unset || spec.isolation == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid build spec')
	}
	if spec.deps.len > limits.max_deps {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'deps count exceeds max_deps')
	}
	if spec.c_deps.len > limits.max_c_deps {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'c_deps count exceeds max_c_deps')
	}
	if spec.inputs.len > limits.max_inputs {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'inputs count exceeds max_inputs')
	}
	if spec.flags.len > limits.max_flags {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'flags count exceeds max_flags')
	}

	n_deps := spec.deps.len
	for i in 0 .. n_deps {
		d := spec.deps[i]
		if d.name == '' || d.repo_url == '' || d.version == '' {
			return errors.new_literal(err_invalid_config, .invalid_input, 'dependency lock missing required fields')
		}
		if !inspect.is_ascii_hex(d.commit_sha, 40) || !d.content_digest.is_valid() {
			return errors.new_literal(err_unpinned_dependency, .invalid_input, 'dependency missing 40-char hex commit_sha or valid content_digest')
		}
	}

	mut dep_sorted_idx := []int{len: n_deps, init: index}
	defer {
		unsafe { dep_sorted_idx.free() }
	}
	sort_indices_by_dep_name(mut dep_sorted_idx, spec.deps)
	for i in 1 .. n_deps {
		if spec.deps[dep_sorted_idx[i - 1]].name == spec.deps[dep_sorted_idx[i]].name {
			return errors.new_literal(err_invalid_config, .invalid_input, 'duplicate dependency name in build spec')
		}
	}

	for i in 0 .. n_deps {
		d := spec.deps[i]
		for target in d.deps {
			if target == '' || find_dep_by_name(spec.deps, dep_sorted_idx, target) < 0 {
				return errors.new_literal(err_unknown_dependency, .not_found, 'unknown dependency reference in DepLock')
			}
		}
	}

	for cd in spec.c_deps {
		if cd.name == '' || cd.version == '' {
			return errors.new_literal(err_invalid_config, .invalid_input, 'C dependency pin missing name or version')
		}
		if !cd.pkg_digest.is_valid() {
			return errors.new_literal(err_unpinned_dependency, .invalid_input, 'C dependency missing valid pkg_digest')
		}
	}

	for inp in spec.inputs {
		if inp.path == '' || !inp.digest.is_valid() {
			return errors.new_literal(err_invalid_config, .invalid_input, 'build input missing path or valid digest')
		}
	}

	// Topological sort: if A has B in A.deps, B must appear before A.
	// Uses dep_sorted_idx for deterministic lexicographic tie-breaking.
	mut in_deg := []int{len: n_deps}
	defer {
		unsafe { in_deg.free() }
	}
	for i in 0 .. n_deps {
		in_deg[i] = spec.deps[i].deps.len
	}
	mut visited := []bool{len: n_deps}
	defer {
		unsafe { visited.free() }
	}
	mut topo_idx := []int{cap: n_deps}
	defer {
		unsafe { topo_idx.free() }
	}
	for _ in 0 .. n_deps {
		mut chosen := -1
		for k in 0 .. n_deps {
			cand := dep_sorted_idx[k]
			if !visited[cand] && in_deg[cand] == 0 {
				chosen = cand
				break
			}
		}
		if chosen < 0 {
			return errors.new_literal(err_cycle_detected, .conflict, 'dependency cycle detected')
		}
		visited[chosen] = true
		topo_idx << chosen
		chosen_name := spec.deps[chosen].name
		for j in 0 .. n_deps {
			if !visited[j] {
				for req in spec.deps[j].deps {
					if req == chosen_name {
						in_deg[j]--
					}
				}
			}
		}
	}

	mut c_dep_sorted_idx := []int{len: spec.c_deps.len, init: index}
	defer {
		unsafe { c_dep_sorted_idx.free() }
	}
	sort_indices_by_c_dep_name(mut c_dep_sorted_idx, spec.c_deps)
	for i in 1 .. spec.c_deps.len {
		if spec.c_deps[c_dep_sorted_idx[i - 1]].name == spec.c_deps[c_dep_sorted_idx[i]].name {
			return errors.new_literal(err_invalid_config, .invalid_input, 'duplicate C dependency name in build spec')
		}
	}

	mut input_sorted_idx := []int{len: spec.inputs.len, init: index}
	defer {
		unsafe { input_sorted_idx.free() }
	}
	sort_indices_by_input_path(mut input_sorted_idx, spec.inputs)
	for i in 1 .. spec.inputs.len {
		if spec.inputs[input_sorted_idx[i - 1]].path == spec.inputs[input_sorted_idx[i]].path {
			return errors.new_literal(err_invalid_config, .invalid_input, 'duplicate input path in build spec')
		}
	}

	key := compute_canonical_cache_key(spec, dep_sorted_idx, c_dep_sorted_idx, input_sorted_idx)

	mut cloned_flags := []string{cap: spec.flags.len}
	for fl in spec.flags {
		cloned_flags << clone_str(fl)
	}

	mut cloned_deps := []DepLock{cap: n_deps}
	for d in spec.deps {
		mut cloned_sub := []string{cap: d.deps.len}
		for sub in d.deps {
			cloned_sub << clone_str(sub)
		}
		cloned_deps << DepLock{
			name:           clone_str(d.name)
			repo_url:       clone_str(d.repo_url)
			version:        clone_str(d.version)
			commit_sha:     clone_str(d.commit_sha)
			content_digest: d.content_digest
			deps:           cloned_sub
		}
	}

	mut cloned_order := []string{cap: n_deps}
	for idx in topo_idx {
		cloned_order << clone_str(spec.deps[idx].name)
	}

	mut cloned_c_deps := []CDepPin{cap: spec.c_deps.len}
	for cd in spec.c_deps {
		mut cloned_lf := []string{cap: cd.link_flags.len}
		for lf in cd.link_flags {
			cloned_lf << clone_str(lf)
		}
		cloned_c_deps << CDepPin{
			name:       clone_str(cd.name)
			version:    clone_str(cd.version)
			pkg_digest: cd.pkg_digest
			link_flags: cloned_lf
		}
	}

	mut cloned_inputs := []BuildInput{cap: spec.inputs.len}
	for inp in spec.inputs {
		cloned_inputs << BuildInput{
			path:     clone_str(inp.path)
			digest:   inp.digest
			byte_len: inp.byte_len
		}
	}

	return BuildPlan{
		pkg_name:     spec.name.clone()
		pkg_version:  spec.version.clone()
		pin:          inspect.ToolchainPin{
			v_version:   spec.toolchain.v_version.clone()
			v_commit:    spec.toolchain.v_commit.clone()
			c_compiler:  spec.toolchain.c_compiler.clone()
			target_os:   spec.toolchain.target_os.clone()
			target_arch: spec.toolchain.target_arch.clone()
		}
		build_mode:   spec.mode
		iso_policy:   spec.isolation
		flags:        cloned_flags
		deps:         cloned_deps
		dep_order:    cloned_order
		c_deps:       cloned_c_deps
		inputs:       cloned_inputs
		key:          key
		max_art_size: limits.max_artifact_bytes
		initialized:  true
	}
}

// is_valid reports whether p is initialized.
pub fn (p &BuildPlan) is_valid() bool {
	return p.initialized
}

// name returns the target package name.
pub fn (p &BuildPlan) name() string {
	return p.pkg_name
}

// version returns the target package version.
pub fn (p &BuildPlan) version() string {
	return p.pkg_version
}

// toolchain returns the pinned toolchain metadata.
pub fn (p &BuildPlan) toolchain() inspect.ToolchainPin {
	return p.pin
}

// mode returns the declared BuildMode.
pub fn (p &BuildPlan) mode() BuildMode {
	return p.build_mode
}

// isolation returns the declared IsolationPolicy.
pub fn (p &BuildPlan) isolation() IsolationPolicy {
	return p.iso_policy
}

// cache_key returns the canonical SHA-256 build cache key covering toolchain, flags, deps, and inputs.
pub fn (p &BuildPlan) cache_key() inspect.Digest {
	return p.key
}

// dep_count returns the number of pinned dependencies.
pub fn (p &BuildPlan) dep_count() int {
	return p.deps.len
}

// dep_order_at returns the dependency name at topological build position index.
pub fn (p &BuildPlan) dep_order_at(index int) !string {
	if !p.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized build plan')
	}
	if index < 0 || index >= p.dep_order.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'dep order index out of bounds')
	}
	return p.dep_order[index]
}

// dep_at returns a non-owning borrowed view of dependency lock at index.
pub fn (p &BuildPlan) dep_at(index int) !DepLock {
	if !p.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized build plan')
	}
	if index < 0 || index >= p.deps.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'dep index out of bounds')
	}
	return p.deps[index]
}

// c_dep_count returns the number of pinned C dependencies.
pub fn (p &BuildPlan) c_dep_count() int {
	return p.c_deps.len
}

// c_dep_at returns a non-owning borrowed view of C dependency pin at index.
pub fn (p &BuildPlan) c_dep_at(index int) !CDepPin {
	if !p.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized build plan')
	}
	if index < 0 || index >= p.c_deps.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'c_dep index out of bounds')
	}
	return p.c_deps[index]
}

// input_count returns the number of pinned build inputs.
pub fn (p &BuildPlan) input_count() int {
	return p.inputs.len
}

// input_at returns a borrowed view of build input at index.
pub fn (p &BuildPlan) input_at(index int) !BuildInput {
	if !p.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized build plan')
	}
	if index < 0 || index >= p.inputs.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'input index out of bounds')
	}
	return p.inputs[index]
}

// flag_count returns the number of pinned compiler flags.
pub fn (p &BuildPlan) flag_count() int {
	return p.flags.len
}

// flag_at returns the compiler flag at index.
pub fn (p &BuildPlan) flag_at(index int) !string {
	if !p.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized build plan')
	}
	if index < 0 || index >= p.flags.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'flag index out of bounds')
	}
	return p.flags[index]
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut p BuildPlan) destroy() {
	if !p.initialized {
		return
	}
	p.initialized = false
	unsafe {
		p.pkg_name.free()
		p.pkg_version.free()
		p.pin.v_version.free()
		p.pin.v_commit.free()
		p.pin.c_compiler.free()
		p.pin.target_os.free()
		p.pin.target_arch.free()
		p.flags.free()
		p.dep_order.free()
	}
	for i in 0 .. p.deps.len {
		unsafe {
			p.deps[i].name.free()
			p.deps[i].repo_url.free()
			p.deps[i].version.free()
			p.deps[i].commit_sha.free()
			p.deps[i].deps.free()
		}
	}
	unsafe { p.deps.free() }
	for i in 0 .. p.c_deps.len {
		unsafe {
			p.c_deps[i].name.free()
			p.c_deps[i].version.free()
			p.c_deps[i].link_flags.free()
		}
	}
	unsafe { p.c_deps.free() }
	for i in 0 .. p.inputs.len {
		unsafe { p.inputs[i].path.free() }
	}
	unsafe { p.inputs.free() }
	p.pkg_name = ''
	p.pkg_version = ''
	p.pin = inspect.ToolchainPin{}
	p.build_mode = .unset
	p.iso_policy = .unset
	p.flags = []string{}
	p.deps = []DepLock{}
	p.dep_order = []string{}
	p.c_deps = []CDepPin{}
	p.inputs = []BuildInput{}
	p.key = inspect.Digest{}
	p.max_art_size = 0
}

// BuildArtifact represents one content-addressed build output.
pub struct BuildArtifact {
mut:
	art_name    string
	art_path    string
	art_digest  inspect.Digest
	key         inspect.Digest
	size        u64
	payload     []u8
	cached_hit  bool
	initialized bool
}

// is_valid reports whether a is initialized.
pub fn (a &BuildArtifact) is_valid() bool {
	return a.initialized
}

// name returns the artifact name.
pub fn (a &BuildArtifact) name() string {
	return a.art_name
}

// path returns the artifact logical path.
pub fn (a &BuildArtifact) path() string {
	return a.art_path
}

// digest returns the verified SHA-256 digest of the artifact payload.
pub fn (a &BuildArtifact) digest() inspect.Digest {
	return a.art_digest
}

// cache_key returns the BuildPlan cache key that produced a.
pub fn (a &BuildArtifact) cache_key() inspect.Digest {
	return a.key
}

// byte_len returns the payload size in bytes.
pub fn (a &BuildArtifact) byte_len() u64 {
	return a.size
}

// from_cache reports whether a was served from BuildCache.
pub fn (a &BuildArtifact) from_cache() bool {
	return a.cached_hit
}

// payload_view returns a non-owning view of artifact bytes.
pub fn (a &BuildArtifact) payload_view() []u8 {
	return a.payload
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut a BuildArtifact) destroy() {
	if !a.initialized {
		return
	}
	a.initialized = false
	unsafe {
		a.art_name.free()
		a.art_path.free()
		a.payload.free()
	}
	a.art_name = ''
	a.art_path = ''
	a.art_digest = inspect.Digest{}
	a.key = inspect.Digest{}
	a.size = 0
	a.payload = []u8{}
	a.cached_hit = false
}

// BuildArtifactView is a non-owning view of a cached artifact entry (invalidated by put/destroy).
pub struct BuildArtifactView {
pub:
	name         string
	path         string
	digest       inspect.Digest
	cache_key    inspect.Digest
	byte_len     u64
	payload_view []u8
}

// BuildCache is a bounded, error-atomic content-addressed build cache.
pub struct BuildCache {
mut:
	entries      []BuildArtifact
	max_entries  int
	max_bytes    u64
	cache_policy CachePolicy
	hit_count    u64
	miss_count   u64
	initialized  bool
}

// new_cache constructs a bounded BuildCache with explicit CachePolicy.
pub fn new_cache(max_entries int, max_entry_bytes u64, policy CachePolicy) !BuildCache {
	if max_entries <= 0 || max_entry_bytes == 0 || policy == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid cache config')
	}
	init_cap := if max_entries < 64 { max_entries } else { 64 }
	mut entries := []BuildArtifact{cap: init_cap}
	// BuildCache exclusively owns entries and never exposes slices of it;
	// .noslices frees superseded backing arrays when growing past 64 under -gc none.
	unsafe { entries.flags.set(.noslices) }
	return BuildCache{
		entries:      entries
		max_entries:  max_entries
		max_bytes:    max_entry_bytes
		cache_policy: policy
		hit_count:    0
		miss_count:   0
		initialized:  true
	}
}

// freeze transitions a .read_write BuildCache to .read_only without dropping populated entries.
pub fn (mut c BuildCache) freeze() ! {
	if !c.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized cache')
	}
	if c.cache_policy == .disabled {
		return errors.new_literal(err_cache_policy_denied, .conflict, 'cannot freeze disabled cache')
	}
	c.cache_policy = .read_only
}

// is_valid reports whether c is initialized.
pub fn (c &BuildCache) is_valid() bool {
	return c.initialized
}

// policy returns the configured CachePolicy.
pub fn (c &BuildCache) policy() CachePolicy {
	return c.cache_policy
}

// len returns the current count of cached entries.
pub fn (c &BuildCache) len() int {
	return c.entries.len
}

// cap returns the maximum entry capacity.
pub fn (c &BuildCache) cap() int {
	return c.max_entries
}

// hits returns the count of cache hits.
pub fn (c &BuildCache) hits() u64 {
	return c.hit_count
}

// misses returns the count of cache misses.
pub fn (c &BuildCache) misses() u64 {
	return c.miss_count
}

// get looks up an entry by cache key and updates hit/miss counters when cache is enabled.
// Returns none without mutating counters on uninitialized or disabled caches.
pub fn (mut c BuildCache) get(key inspect.Digest) ?BuildArtifactView {
	if !c.initialized || c.cache_policy == .disabled || !key.is_valid() {
		return none
	}
	for i in 0 .. c.entries.len {
		if c.entries[i].key.equal(key) {
			c.hit_count++
			return BuildArtifactView{
				name:         c.entries[i].art_name
				path:         c.entries[i].art_path
				digest:       c.entries[i].art_digest
				cache_key:    c.entries[i].key
				byte_len:     c.entries[i].size
				payload_view: c.entries[i].payload
			}
		}
	}
	c.miss_count++
	return none
}

// lookup queries cache for plan's canonical cache_key without executing a build.
pub fn lookup(plan &BuildPlan, mut cache BuildCache) ?BuildArtifactView {
	if !plan.is_valid() || !cache.is_valid() {
		return none
	}
	return cache.get(plan.cache_key())
}

// put stores an artifact entry error-atomically according to CachePolicy and bounds.
pub fn (mut c BuildCache) put(art &BuildArtifact) ! {
	if !c.initialized || !art.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized cache or artifact')
	}
	if c.cache_policy == .disabled || c.cache_policy == .read_only {
		return errors.new_literal(err_cache_policy_denied, .conflict, 'cache policy denies writes')
	}
	if art.size > c.max_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'artifact exceeds cache max_entry_bytes')
	}
	if u64(art.payload.len) != art.size || !art.key.is_valid() || !art.art_digest.is_valid() {
		return errors.new_literal(err_digest_mismatch, .corrupt, 'invalid artifact metadata or length')
	}
	computed := inspect.sha256_bytes(art.payload)
	if !computed.equal(art.art_digest) {
		return errors.new_literal(err_digest_mismatch, .corrupt, 'artifact payload digest mismatch')
	}
	mut replace_idx := -1
	for i in 0 .. c.entries.len {
		if c.entries[i].key.equal(art.key) {
			if !c.entries[i].art_digest.equal(art.art_digest) {
				return errors.new_literal(err_digest_mismatch, .corrupt, 'non-reproducible artifact digest for existing cache key')
			}
			replace_idx = i
			break
		}
	}
	if replace_idx < 0 && c.entries.len >= c.max_entries {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'cache entry capacity exceeded')
	}
	cloned := BuildArtifact{
		art_name:    art.art_name.clone()
		art_path:    art.art_path.clone()
		art_digest:  art.art_digest
		key:         art.key
		size:        art.size
		payload:     art.payload.clone()
		cached_hit:  true
		initialized: true
	}
	if replace_idx >= 0 {
		c.entries[replace_idx].destroy()
		c.entries[replace_idx] = cloned
	} else {
		c.entries << cloned
	}
}

fn checked_encoded_frame_len(name_len int, path_len int, payload_len int) !(int, int) {
	if name_len <= 0 || path_len <= 0 || payload_len < 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid artifact metadata or payload length')
	}
	if u64(name_len) > max_cache_metadata_bytes
		|| u64(path_len) > max_cache_metadata_bytes - u64(name_len) {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'artifact metadata exceeds max_cache_metadata_bytes')
	}
	if u64(payload_len) > u64(max_u32) {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'artifact payload exceeds u32 frame length')
	}
	inner_u64 := u64(84) + u64(name_len) + u64(path_len) + u64(payload_len)
	if inner_u64 > u64(max_u32) {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'encoded entry inner length exceeds u32 codec frame header')
	}
	overhead_u64 := u64(codec.frame_header_bytes) + u64(codec.frame_checksum_bytes)
	if inner_u64 > u64(max_int) - overhead_u64 {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'encoded entry length exceeds representable int')
	}
	return int(inner_u64), int(inner_u64 + overhead_u64)
}

// encode_entry_into serializes art into a CRC32C-framed codec wire buffer without reallocating dst.
// Validates dst.len before writing; leaves dst untouched on err_buffer_too_small.
pub fn encode_entry_into(art &BuildArtifact, mut dst []u8) !int {
	if !art.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized artifact')
	}
	if !art.key.is_valid() || !art.art_digest.is_valid() || u64(art.payload.len) != art.size
		|| art.art_name == '' || art.art_path == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'artifact has invalid key, digest, metadata, or size')
	}
	inner_len, total_len := checked_encoded_frame_len(art.art_name.len, art.art_path.len,
		art.payload.len)!
	if dst.len < total_len {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'destination buffer too small for encoded entry')
	}
	if entry_output_overlaps(art.art_name, dst, total_len)
		|| entry_output_overlaps(art.art_path, dst, total_len) {
		write_entry_with_aliased_metadata(art, mut dst, inner_len)
	} else {
		write_entry_frame(art, art.art_name, art.art_path, mut dst, inner_len)
	}
	return total_len
}

fn entry_output_overlaps(s string, dst []u8, written int) bool {
	src := uint(s.str)
	out := uint(dst.data)
	return if src < out { out - src < uint(s.len) } else { src - out < uint(written) }
}

fn write_entry_with_aliased_metadata(art &BuildArtifact, mut dst []u8, inner_len int) {
	mut metadata := [max_cache_metadata_bytes]u8{}
	for i in 0 .. art.art_name.len {
		metadata[i] = art.art_name[i]
	}
	for i in 0 .. art.art_path.len {
		metadata[art.art_name.len + i] = art.art_path[i]
	}
	name := unsafe { tos(&metadata[0], art.art_name.len) }
	path := unsafe { tos(&metadata[art.art_name.len], art.art_path.len) }
	write_entry_frame(art, name, path, mut dst, inner_len)
}

fn write_entry_frame(art &BuildArtifact, name string, path string, mut dst []u8, inner_len int) {
	header := codec.frame_header_bytes
	trailer := header + inner_len
	// Move the payload first: it can overlap the header, metadata or payload destination.
	if art.payload.len > 0 {
		unsafe { vmemmove(&dst[trailer - art.payload.len], art.payload.data, art.payload.len) }
	}
	for i, b in codec.frame_magic {
		dst[i] = b
	}
	dst[4] = 1 // Codec frame version.
	dst[5] = 1 // CRC32C flag.
	dst[6] = 0
	dst[7] = 0
	write_u32_le(mut dst, 8, u32(inner_len))
	magic := 'RBLD0001'
	for i in 0 .. magic.len {
		dst[header + i] = magic[i]
	}
	mut pos := header + magic.len
	key_bytes := art.key.bytes()
	for i in 0 .. 32 {
		dst[pos + i] = key_bytes[i]
	}
	pos += 32
	dig_bytes := art.art_digest.bytes()
	for i in 0 .. 32 {
		dst[pos + i] = dig_bytes[i]
	}
	pos += 32
	pos = write_len_str_into(mut dst, pos, name)
	pos = write_len_str_into(mut dst, pos, path)
	write_u32_le(mut dst, pos, u32(art.payload.len))
	write_u32_le(mut dst, trailer, bits.crc32c(dst[..trailer]))
}

// decode_entry decodes and verifies a CRC32C-framed BuildArtifact payload fail-closed.
pub fn decode_entry(wire []u8, max_bytes u64) !BuildArtifact {
	if max_bytes == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'max_bytes must be > 0')
	}
	max_frame := if max_bytes <= u64(max_int) - u64(65620) {
		u64(84) + max_bytes + u64(65536)
	} else {
		u64(max_int) - u64(codec.frame_header_bytes) - u64(codec.frame_checksum_bytes)
	}
	lim := codec.Limits{
		max_frame_bytes:   max_frame
		max_nesting_depth: 1
		max_elements:      1
		max_string_bytes:  max_frame
	}
	fv, consumed := codec.decode_frame(wire, .crc32c, lim) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == codec.err_limit_exceeded {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'encoded entry exceeds max_bytes')
		}
		return errors.new_literal(err_digest_mismatch, .corrupt, 'corrupt or invalid CRC32C entry frame')
	}
	if consumed != wire.len || !fv.checksum_verified {
		return errors.new_literal(err_digest_mismatch, .corrupt, 'trailing bytes or unverified checksum in entry frame')
	}
	p := fv.payload
	if p.len < 84 {
		return errors.new_literal(err_digest_mismatch, .corrupt, 'truncated entry payload')
	}
	if p[0] != u8(`R`) || p[1] != u8(`B`) || p[2] != u8(`L`) || p[3] != u8(`D`)
		|| p[4] != u8(`0`) || p[5] != u8(`0`) || p[6] != u8(`0`) || p[7] != u8(`1`) {
		return errors.new_literal(err_digest_mismatch, .corrupt, 'invalid entry magic')
	}
	key := digest_from_raw_slice(p[8..40])!
	declared_digest := digest_from_raw_slice(p[40..72])!
	mut pos := 72
	name_len := int(read_u32_le(p, pos))
	pos += 4
	if name_len <= 0 || name_len > p.len - pos - 4 {
		return errors.new_literal(err_digest_mismatch, .corrupt, 'empty or truncated entry name')
	}
	name_slice := p[pos..pos + name_len]
	pos += name_len
	path_len := int(read_u32_le(p, pos))
	pos += 4
	if path_len <= 0 || path_len > p.len - pos - 4 {
		return errors.new_literal(err_digest_mismatch, .corrupt, 'empty or truncated entry path')
	}
	path_slice := p[pos..pos + path_len]
	pos += path_len
	if u64(name_len) + u64(path_len) > max_cache_metadata_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'decoded artifact metadata exceeds max_cache_metadata_bytes')
	}
	payload_len_u32 := read_u32_le(p, pos)
	pos += 4
	if u64(payload_len_u32) > max_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'decoded payload exceeds max_bytes')
	}
	payload_len := int(payload_len_u32)
	if payload_len < 0 || payload_len != p.len - pos {
		return errors.new_literal(err_digest_mismatch, .corrupt, 'invalid payload length or trailing bytes in entry')
	}
	payload_slice := p[pos..pos + payload_len]
	actual_digest := inspect.sha256_bytes(payload_slice)
	if !actual_digest.equal(declared_digest) {
		return errors.new_literal(err_digest_mismatch, .corrupt, 'decoded artifact payload digest mismatch')
	}
	return BuildArtifact{
		art_name:    name_slice.bytestr()
		art_path:    path_slice.bytestr()
		art_digest:  declared_digest
		key:         key
		size:        u64(payload_len)
		payload:     payload_slice.clone()
		cached_hit:  false
		initialized: true
	}
}

// record_artifact verifies output_bytes against plan limits, creates a BuildArtifact,
// and stores it in cache when cache.policy() == .read_write.
pub fn record_artifact(plan &BuildPlan, mut cache BuildCache, output_path string, output_bytes []u8) !BuildArtifact {
	if !plan.is_valid() || !cache.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized plan or cache')
	}
	if output_path == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'output_path cannot be empty')
	}
	if u64(output_bytes.len) > plan.max_art_size {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'artifact exceeds plan max_artifact_bytes')
	}
	dig := inspect.sha256_bytes(output_bytes)
	mut art := BuildArtifact{
		art_name:    plan.pkg_name.clone()
		art_path:    output_path.clone()
		art_digest:  dig
		key:         plan.key
		size:        u64(output_bytes.len)
		payload:     output_bytes.clone()
		cached_hit:  false
		initialized: true
	}
	if cache.cache_policy == .read_write {
		cache.put(&art) or {
			art.destroy()
			return err
		}
	}
	return art
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut c BuildCache) destroy() {
	if !c.initialized {
		return
	}
	c.initialized = false
	for i in 0 .. c.entries.len {
		c.entries[i].destroy()
	}
	unsafe { c.entries.free() }
	c.entries = []BuildArtifact{}
	c.max_entries = 0
	c.max_bytes = 0
	c.cache_policy = .unset
	c.hit_count = 0
	c.miss_count = 0
}

fn sort_indices_by_dep_name(mut idx []int, deps []DepLock) {
	for i in 1 .. idx.len {
		key_idx := idx[i]
		mut j := i - 1
		for j >= 0 && deps[idx[j]].name > deps[key_idx].name {
			idx[j + 1] = idx[j]
			j--
		}
		idx[j + 1] = key_idx
	}
}

fn find_dep_by_name(deps []DepLock, sorted_idx []int, target string) int {
	mut lo := 0
	mut hi := sorted_idx.len - 1
	for lo <= hi {
		mid := lo + (hi - lo) / 2
		cand := deps[sorted_idx[mid]].name
		if cand == target {
			return sorted_idx[mid]
		}
		if cand < target {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return -1
}

fn sort_indices_by_c_dep_name(mut idx []int, c_deps []CDepPin) {
	for i in 1 .. idx.len {
		key_idx := idx[i]
		mut j := i - 1
		for j >= 0 && c_deps[idx[j]].name > c_deps[key_idx].name {
			idx[j + 1] = idx[j]
			j--
		}
		idx[j + 1] = key_idx
	}
}

fn sort_indices_by_input_path(mut idx []int, inputs []BuildInput) {
	for i in 1 .. idx.len {
		key_idx := idx[i]
		mut j := i - 1
		for j >= 0 && inputs[idx[j]].path > inputs[key_idx].path {
			idx[j + 1] = idx[j]
			j--
		}
		idx[j + 1] = key_idx
	}
}

fn sort_indices_by_string(mut idx []int, items []string) {
	for i in 1 .. idx.len {
		key_idx := idx[i]
		mut j := i - 1
		for j >= 0 && items[idx[j]] > items[key_idx] {
			idx[j + 1] = idx[j]
			j--
		}
		idx[j + 1] = key_idx
	}
}

fn write_u32_le(mut buf []u8, pos int, v u32) {
	buf[pos] = u8(v & 0xff)
	buf[pos + 1] = u8((v >> 8) & 0xff)
	buf[pos + 2] = u8((v >> 16) & 0xff)
	buf[pos + 3] = u8((v >> 24) & 0xff)
}

fn write_u64_le(mut buf []u8, pos int, v u64) {
	for i in 0 .. 8 {
		buf[pos + i] = u8((v >> u64(i * 8)) & u64(0xff))
	}
}

fn read_u32_le(buf []u8, pos int) u32 {
	return u32(buf[pos]) | (u32(buf[pos + 1]) << 8) | (u32(buf[pos + 2]) << 16) | (u32(buf[pos + 3]) << 24)
}

fn clone_str(s string) string {
	if s == '' {
		return ''
	}
	return s.clone()
}

fn write_len_str_into(mut buf []u8, pos int, s string) int {
	write_u32_le(mut buf, pos, u32(s.len))
	mut cur := pos + 4
	if s != '' {
		unsafe {
			vmemcpy(&buf[cur], s.str, s.len)
		}
		cur += s.len
	}
	return cur
}

fn compute_canonical_cache_key(spec BuildSpec, dep_sorted_idx []int, c_dep_sorted_idx []int, input_sorted_idx []int) inspect.Digest {
	// Pass 1: compute exact buffer byte size so we allocate once with zero reallocations.
	mut total := 11 // 'RBLD_KEY_V1'
	total += (4 + spec.name.len) + (4 + spec.version.len)
	total += (4 + spec.toolchain.v_version.len) + (4 + spec.toolchain.v_commit.len)
	total += (4 + spec.toolchain.c_compiler.len) + (4 + spec.toolchain.target_os.len)
	total += (4 + spec.toolchain.target_arch.len)
	total += 2 // mode, isolation
	total += 4 // flags.len
	for fl in spec.flags {
		total += 4 + fl.len
	}
	total += 4 // deps.len
	for idx in dep_sorted_idx {
		d := spec.deps[idx]
		total += (4 + d.name.len) + (4 + d.repo_url.len) + (4 + d.version.len) + (4 + d.commit_sha.len)
		total += 32 // content_digest
		total += 4 // d.deps.len
		for sub in d.deps {
			total += 4 + sub.len
		}
	}
	total += 4 // c_deps.len
	for idx in c_dep_sorted_idx {
		cd := spec.c_deps[idx]
		total += (4 + cd.name.len) + (4 + cd.version.len) + 32 + 4
		for lf in cd.link_flags {
			total += 4 + lf.len
		}
	}
	total += 4 // inputs.len
	for idx in input_sorted_idx {
		inp := spec.inputs[idx]
		total += (4 + inp.path.len) + 32 + 8
	}

	// Pass 2: serialize canonical representation.
	mut buf := []u8{len: total}
	defer {
		unsafe { buf.free() }
	}
	tag := 'RBLD_KEY_V1'
	for i in 0 .. tag.len {
		buf[i] = tag[i]
	}
	mut pos := tag.len
	pos = write_len_str_into(mut buf, pos, spec.name)
	pos = write_len_str_into(mut buf, pos, spec.version)
	pos = write_len_str_into(mut buf, pos, spec.toolchain.v_version)
	pos = write_len_str_into(mut buf, pos, spec.toolchain.v_commit)
	pos = write_len_str_into(mut buf, pos, spec.toolchain.c_compiler)
	pos = write_len_str_into(mut buf, pos, spec.toolchain.target_os)
	pos = write_len_str_into(mut buf, pos, spec.toolchain.target_arch)
	buf[pos] = u8(spec.mode)
	buf[pos + 1] = u8(spec.isolation)
	pos += 2

	write_u32_le(mut buf, pos, u32(spec.flags.len))
	pos += 4
	for fl in spec.flags {
		pos = write_len_str_into(mut buf, pos, fl)
	}

	write_u32_le(mut buf, pos, u32(dep_sorted_idx.len))
	pos += 4
	for idx in dep_sorted_idx {
		d := spec.deps[idx]
		pos = write_len_str_into(mut buf, pos, d.name)
		pos = write_len_str_into(mut buf, pos, d.repo_url)
		pos = write_len_str_into(mut buf, pos, d.version)
		pos = write_len_str_into(mut buf, pos, d.commit_sha)
		dig_bytes := d.content_digest.bytes()
		for i in 0 .. 32 {
			buf[pos + i] = dig_bytes[i]
		}
		pos += 32
		write_u32_le(mut buf, pos, u32(d.deps.len))
		pos += 4
		mut sub_idx := []int{len: d.deps.len, init: index}
		sort_indices_by_string(mut sub_idx, d.deps)
		for s_i in sub_idx {
			pos = write_len_str_into(mut buf, pos, d.deps[s_i])
		}
		unsafe { sub_idx.free() }
	}

	write_u32_le(mut buf, pos, u32(c_dep_sorted_idx.len))
	pos += 4
	for idx in c_dep_sorted_idx {
		cd := spec.c_deps[idx]
		pos = write_len_str_into(mut buf, pos, cd.name)
		pos = write_len_str_into(mut buf, pos, cd.version)
		cd_bytes := cd.pkg_digest.bytes()
		for i in 0 .. 32 {
			buf[pos + i] = cd_bytes[i]
		}
		pos += 32
		write_u32_le(mut buf, pos, u32(cd.link_flags.len))
		pos += 4
		for lf in cd.link_flags {
			pos = write_len_str_into(mut buf, pos, lf)
		}
	}

	write_u32_le(mut buf, pos, u32(input_sorted_idx.len))
	pos += 4
	for idx in input_sorted_idx {
		inp := spec.inputs[idx]
		pos = write_len_str_into(mut buf, pos, inp.path)
		in_bytes := inp.digest.bytes()
		for i in 0 .. 32 {
			buf[pos + i] = in_bytes[i]
		}
		pos += 32
		write_u64_le(mut buf, pos, inp.byte_len)
		pos += 8
	}

	return inspect.sha256_bytes(buf)
}

fn digest_from_raw_slice(raw []u8) !inspect.Digest {
	if raw.len != 32 {
		return errors.new_literal(err_digest_mismatch, .corrupt, 'digest slice must be 32 bytes')
	}
	hex_digits := '0123456789abcdef'
	mut hex_buf := []u8{len: 64}
	defer {
		unsafe { hex_buf.free() }
	}
	for i in 0 .. 32 {
		b := raw[i]
		hex_buf[i * 2] = hex_digits[b >> 4]
		hex_buf[i * 2 + 1] = hex_digits[b & 0x0f]
	}
	hex_str := hex_buf.bytestr()
	defer {
		unsafe { hex_str.free() }
	}
	return inspect.digest_from_hex(hex_str)
}
