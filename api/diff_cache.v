// Opt-in bounded structural signature-comparison memoization cache (DiffCache)
// for inspect.api. Preserves diff_surfaces unchanged (0 drift) while reusing
// exact canonical signature comparisons across multi-version and multi-module
// surface diffs under strict policy, ToolchainPin, max_changes, and full
// error-atomicity parity (rejected calls leave cache state untouched).
//
// Collision-soundness note: individual Signature entries and (strictness,
// old_pin, new_pin) policy keys are verified byte-for-byte on every intern/lookup.
// Surface-level symbol-ID reuse keys on ApiSurface.surface_digest() (FIPS 180-4
// SHA-256 over all sorted canonical symbols) plus symbol_count().
module api

import base.errors
import inspect

// Hard fail-closed ceiling bounding DiffCache capacity.
pub const max_diff_cache_entries = 262_144

// DiffCacheEvictionPolicy selects deterministic eviction when DiffCache is full
// (fail-closed on .unset).
pub enum DiffCacheEvictionPolicy {
	unset
	fifo
	lru
}

// DiffCacheConfig bounds memoized pair capacity and deterministic eviction policy.
pub struct DiffCacheConfig {
pub:
	max_entries     int
	eviction_policy DiffCacheEvictionPolicy
}

// validate rejects unset eviction_policy or out-of-range max_entries fail-closed.
pub fn (c DiffCacheConfig) validate() ! {
	if c.eviction_policy == .unset || c.max_entries <= 0 || c.max_entries > max_diff_cache_entries {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid diff cache config')
	}
}

struct PinPolicySlot {
mut:
	occupied   bool
	ref_count  int
	strictness DiffStrictness
	old_pin    inspect.ToolchainPin
	new_pin    inspect.ToolchainPin
}

struct InternedSigSlot {
mut:
	occupied  bool
	ref_count int
	hash      u64
	key       []u8
}

struct SurfaceIdCacheEntry {
mut:
	digest  inspect.Digest
	sym_ids []u32
}

struct DiffPairSlot {
mut:
	occupied   bool
	hash       u64
	policy_id  u32
	old_sig_id u32
	new_sig_id u32
	changes    []ApiChange
	prev_order int
	next_order int
}

// DiffCache is a single-owner bounded memoization cache for matched Signature
// comparisons across multi-revision and multi-module ApiSurface diffs.
pub struct DiffCache {
mut:
	max_entries      int
	eviction         DiffCacheEvictionPolicy
	entry_count      int
	table_mask       int
	table            []int
	entries          []DiffPairSlot
	head_order       int
	tail_order       int
	policies         []PinPolicySlot
	free_policies    []int
	sigs             []InternedSigSlot
	free_sigs        []int
	sig_table_mask   int
	sig_table        []int
	live_sigs        int
	surfaces         []SurfaceIdCacheEntry
	surface_syms     int
	max_surface_syms int
	hit_count        u64
	miss_count       u64
	eviction_count   u64
	initialized      bool
}

fn next_pow2_at_least(min_val int) int {
	mut cap := 8
	for cap < min_val {
		cap <<= 1
	}
	return cap
}

// new_diff_cache validates cfg and constructs an initialized bounded DiffCache.
pub fn new_diff_cache(cfg DiffCacheConfig) !DiffCache {
	cfg.validate()!
	init_cap := if cfg.max_entries < 256 { cfg.max_entries } else { 256 }
	init_table_cap := next_pow2_at_least(init_cap * 2)
	init_sig_buckets := next_pow2_at_least(init_cap * 2)
	mut entries := []DiffPairSlot{cap: init_cap}
	unsafe { entries.flags.set(.noslices) }
	mut policies := []PinPolicySlot{cap: 4}
	unsafe { policies.flags.set(.noslices) }
	mut free_policies := []int{cap: 4}
	unsafe { free_policies.flags.set(.noslices) }
	mut sigs := []InternedSigSlot{cap: 32}
	unsafe { sigs.flags.set(.noslices) }
	mut free_sigs := []int{cap: 32}
	unsafe { free_sigs.flags.set(.noslices) }
	mut surfaces := []SurfaceIdCacheEntry{cap: 16}
	unsafe { surfaces.flags.set(.noslices) }

	max_surf_syms := if cfg.max_entries > max_diff_cache_entries / 4 {
		max_diff_cache_entries
	} else {
		cfg.max_entries * 4
	}

	return DiffCache{
		max_entries:      cfg.max_entries
		eviction:         cfg.eviction_policy
		entry_count:      0
		table_mask:       init_table_cap - 1
		table:            []int{len: init_table_cap, init: -1}
		entries:          entries
		head_order:       -1
		tail_order:       -1
		policies:         policies
		free_policies:    free_policies
		sigs:             sigs
		free_sigs:        free_sigs
		sig_table_mask:   init_sig_buckets - 1
		sig_table:        []int{len: init_sig_buckets, init: -1}
		live_sigs:        0
		surfaces:         surfaces
		surface_syms:     0
		max_surface_syms: max_surf_syms
		hit_count:        0
		miss_count:       0
		eviction_count:   0
		initialized:      true
	}
}

// is_valid reports whether c is initialized.
pub fn (c &DiffCache) is_valid() bool {
	return c.initialized
}

// len returns the current number of cached signature-pair entries.
pub fn (c &DiffCache) len() int {
	if !c.initialized {
		return 0
	}
	return c.entry_count
}

// cap returns the configured max_entries capacity.
pub fn (c &DiffCache) cap() int {
	if !c.initialized {
		return 0
	}
	return c.max_entries
}

// eviction_policy returns the configured eviction policy, or .unset if uninitialized.
pub fn (c &DiffCache) eviction_policy() DiffCacheEvictionPolicy {
	if !c.initialized {
		return .unset
	}
	return c.eviction
}

// hits returns total signature-pair cache hits.
pub fn (c &DiffCache) hits() u64 {
	if !c.initialized {
		return 0
	}
	return c.hit_count
}

// misses returns total signature-pair cache misses.
pub fn (c &DiffCache) misses() u64 {
	if !c.initialized {
		return 0
	}
	return c.miss_count
}

// evictions returns total deterministic evictions performed due to max_entries.
pub fn (c &DiffCache) evictions() u64 {
	if !c.initialized {
		return 0
	}
	return c.eviction_count
}

fn (mut c DiffCache) release_all_payloads() {
	for i in 0 .. c.entries.len {
		if c.entries[i].occupied {
			free_changes(mut c.entries[i].changes)
			c.entries[i].occupied = false
			c.entries[i].prev_order = -1
			c.entries[i].next_order = -1
		}
	}
	c.entries.clear()
	for i in 0 .. c.surfaces.len {
		unsafe { c.surfaces[i].sym_ids.free() }
	}
	c.surfaces.clear()
	c.surface_syms = 0

	for i in 0 .. c.sigs.len {
		if c.sigs[i].occupied {
			unsafe { c.sigs[i].key.free() }
			c.sigs[i].key = []u8{}
			c.sigs[i].occupied = false
			c.sigs[i].ref_count = 0
		}
	}
	c.sigs.clear()
	c.free_sigs.clear()
	c.live_sigs = 0

	for i in 0 .. c.policies.len {
		if c.policies[i].occupied {
			free_pin(c.policies[i].old_pin)
			free_pin(c.policies[i].new_pin)
			c.policies[i].old_pin = inspect.ToolchainPin{}
			c.policies[i].new_pin = inspect.ToolchainPin{}
			c.policies[i].occupied = false
			c.policies[i].ref_count = 0
		}
	}
	c.policies.clear()
	c.free_policies.clear()
}

// clear releases all cached entries and resets hit/miss/eviction counters while
// retaining configured capacity and eviction policy. Fails closed on zero cache.
pub fn (mut c DiffCache) clear() ! {
	if !c.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized diff cache')
	}
	c.release_all_payloads()
	for i in 0 .. c.table.len {
		c.table[i] = -1
	}
	for i in 0 .. c.sig_table.len {
		c.sig_table[i] = -1
	}
	c.entry_count = 0
	c.head_order = -1
	c.tail_order = -1
	c.hit_count = 0
	c.miss_count = 0
	c.eviction_count = 0
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut c DiffCache) destroy() {
	if !c.initialized {
		return
	}
	c.release_all_payloads()
	unsafe {
		c.entries.free()
		c.table.free()
		c.policies.free()
		c.free_policies.free()
		c.sigs.free()
		c.free_sigs.free()
		c.sig_table.free()
		c.surfaces.free()
	}
	c.entries = []DiffPairSlot{}
	c.table = []int{}
	c.policies = []PinPolicySlot{}
	c.free_policies = []int{}
	c.sigs = []InternedSigSlot{}
	c.free_sigs = []int{}
	c.sig_table = []int{}
	c.surfaces = []SurfaceIdCacheEntry{}
	c.max_entries = 0
	c.eviction = .unset
	c.entry_count = 0
	c.table_mask = 0
	c.head_order = -1
	c.tail_order = -1
	c.sig_table_mask = 0
	c.live_sigs = 0
	c.surface_syms = 0
	c.max_surface_syms = 0
	c.hit_count = 0
	c.miss_count = 0
	c.eviction_count = 0
	c.initialized = false
}

fn pins_equal(a inspect.ToolchainPin, b inspect.ToolchainPin) bool {
	return a.v_version == b.v_version && a.v_commit == b.v_commit && a.c_compiler == b.c_compiler
		&& a.target_os == b.target_os && a.target_arch == b.target_arch
}

fn (c &DiffCache) find_policy_readonly(strictness DiffStrictness, old_pin inspect.ToolchainPin, new_pin inspect.ToolchainPin) int {
	for i in 0 .. c.policies.len {
		if c.policies[i].occupied && c.policies[i].strictness == strictness
			&& pins_equal(c.policies[i].old_pin, old_pin)
			&& pins_equal(c.policies[i].new_pin, new_pin) {
			return i
		}
	}
	return -1
}

fn (mut c DiffCache) acquire_policy(strictness DiffStrictness, old_pin inspect.ToolchainPin, new_pin inspect.ToolchainPin) u32 {
	for i in 0 .. c.policies.len {
		if c.policies[i].occupied && c.policies[i].strictness == strictness
			&& pins_equal(c.policies[i].old_pin, old_pin)
			&& pins_equal(c.policies[i].new_pin, new_pin) {
			c.policies[i].ref_count++
			return u32(i)
		}
	}
	slot_entry := PinPolicySlot{
		occupied:   true
		ref_count:  1
		strictness: strictness
		old_pin:    clone_pin(old_pin)
		new_pin:    clone_pin(new_pin)
	}
	if c.free_policies.len > 0 {
		idx := c.free_policies.pop()
		c.policies[idx] = slot_entry
		return u32(idx)
	}
	idx := c.policies.len
	c.policies << slot_entry
	return u32(idx)
}

fn (mut c DiffCache) release_policy(pid u32) {
	idx := int(pid)
	if idx < 0 || idx >= c.policies.len || !c.policies[idx].occupied {
		return
	}
	c.policies[idx].ref_count--
	if c.policies[idx].ref_count <= 0 {
		free_pin(c.policies[idx].old_pin)
		free_pin(c.policies[idx].new_pin)
		c.policies[idx].old_pin = inspect.ToolchainPin{}
		c.policies[idx].new_pin = inspect.ToolchainPin{}
		c.policies[idx].occupied = false
		c.policies[idx].ref_count = 0
		c.free_policies << idx
	}
}

@[inline]
fn hash_mix_u64(h u64, v u64) u64 {
	return (h ^ v) * u64(0x9e3779b97f4a7c15)
}

@[inline]
fn hash_str_bytes(h0 u64, s string) u64 {
	mut h := hash_mix_u64(h0, u64(s.len))
	for i in 0 .. s.len {
		h = (h << 5) + h + u64(s[i])
	}
	return h
}

@[inline]
fn avalanche64(h0 u64) u64 {
	mut h := h0
	h ^= h >> 30
	h *= u64(0xbf58476d1ce4e5b9)
	h ^= h >> 27
	h *= u64(0x94d049bb133111eb)
	return h ^ (h >> 31)
}

fn hash_signature_diff_key(sym &Signature) u64 {
	mut h := u64(14695981039346656037)
	h = hash_str_bytes(h, sym.module_name)
	h = hash_mix_u64(h, u64(int(sym.kind)))
	h = hash_str_bytes(h, sym.name)
	if sym.receiver_type.len > 0 {
		h = hash_str_bytes(h, sym.receiver_type)
	}
	flags := (if sym.receiver_mut { u64(1) } else { u64(0) }) | (if sym.returns_result {
		u64(2)
	} else {
		u64(0)
	}) | (if sym.returns_option { u64(4) } else { u64(0) }) | (if sym.cost.error_atomic {
		u64(8)
	} else {
		u64(0)
	}) | (u64(int(sym.cost.alloc)) << 8) | (u64(int(sym.cost.concurrency)) << 16)
	h = hash_mix_u64(h, flags)
	if sym.return_type.len > 0 {
		h = hash_str_bytes(h, sym.return_type)
	}
	h = hash_mix_u64(h, u64(sym.params.len))
	for p in sym.params {
		h = hash_str_bytes(h, p.type_expr)
		pf := (if p.is_mut { u64(1) } else { u64(0) }) | (if p.is_ref { u64(2) } else { u64(0) })
		h = hash_mix_u64(h, pf)
	}
	h = hash_mix_u64(h, u64(sym.fields.len))
	for f in sym.fields {
		h = hash_str_bytes(h, f.name)
		h = hash_str_bytes(h, f.type_expr)
		ff := (if f.is_pub { u64(1) } else { u64(0) }) | (if f.is_mut { u64(2) } else { u64(0) })
		h = hash_mix_u64(h, ff)
	}
	h = hash_mix_u64(h, u64(sym.enum_variants.len))
	for v in sym.enum_variants {
		h = hash_str_bytes(h, v)
	}
	return avalanche64(h)
}

fn sig_canonical_byte_len(sym &Signature) int {
	mut n := 4 + sym.module_name.len + 4 + 4 + sym.name.len + 4 + sym.receiver_type.len + 1
	n += 4
	for p in sym.params {
		n += 4 + p.type_expr.len + 2
	}
	n += 4 + sym.return_type.len + 2
	n += 4
	for f in sym.fields {
		n += 4 + f.name.len + 4 + f.type_expr.len + 2
	}
	n += 4
	for v in sym.enum_variants {
		n += 4 + v.len
	}
	n += 9
	return n
}

@[inline]
fn write_u32_le_at(mut buf []u8, pos int, v u32) int {
	buf[pos] = u8(v & u32(0xff))
	buf[pos + 1] = u8((v >> 8) & u32(0xff))
	buf[pos + 2] = u8((v >> 16) & u32(0xff))
	buf[pos + 3] = u8((v >> 24) & u32(0xff))
	return pos + 4
}

@[inline]
fn write_str_le_at(mut buf []u8, pos int, s string) int {
	mut p := write_u32_le_at(mut buf, pos, u32(s.len))
	for i in 0 .. s.len {
		buf[p + i] = s[i]
	}
	return p + s.len
}

fn encode_sig_canonical(sym &Signature) []u8 {
	total := sig_canonical_byte_len(sym)
	mut buf := []u8{len: total, init: u8(0)}
	mut p := 0
	p = write_str_le_at(mut buf, p, sym.module_name)
	p = write_u32_le_at(mut buf, p, u32(int(sym.kind)))
	p = write_str_le_at(mut buf, p, sym.name)
	p = write_str_le_at(mut buf, p, sym.receiver_type)
	buf[p] = if sym.receiver_mut { u8(1) } else { u8(0) }
	p++
	p = write_u32_le_at(mut buf, p, u32(sym.params.len))
	for prm in sym.params {
		p = write_str_le_at(mut buf, p, prm.type_expr)
		buf[p] = if prm.is_mut { u8(1) } else { u8(0) }
		buf[p + 1] = if prm.is_ref { u8(1) } else { u8(0) }
		p += 2
	}
	p = write_str_le_at(mut buf, p, sym.return_type)
	buf[p] = if sym.returns_result { u8(1) } else { u8(0) }
	buf[p + 1] = if sym.returns_option { u8(1) } else { u8(0) }
	p += 2
	p = write_u32_le_at(mut buf, p, u32(sym.fields.len))
	for f in sym.fields {
		p = write_str_le_at(mut buf, p, f.name)
		p = write_str_le_at(mut buf, p, f.type_expr)
		buf[p] = if f.is_pub { u8(1) } else { u8(0) }
		buf[p + 1] = if f.is_mut { u8(1) } else { u8(0) }
		p += 2
	}
	p = write_u32_le_at(mut buf, p, u32(sym.enum_variants.len))
	for v in sym.enum_variants {
		p = write_str_le_at(mut buf, p, v)
	}
	p = write_u32_le_at(mut buf, p, u32(int(sym.cost.alloc)))
	p = write_u32_le_at(mut buf, p, u32(int(sym.cost.concurrency)))
	buf[p] = if sym.cost.error_atomic { u8(1) } else { u8(0) }
	return buf
}

@[inline]
fn check_u32_le_at(key []u8, pos int, expected u32) int {
	if pos < 0 || key.len - pos < 4 {
		return -1
	}
	got := u32(key[pos]) | (u32(key[pos + 1]) << 8) | (u32(key[pos + 2]) << 16) | (u32(key[pos + 3]) << 24)
	if got != expected {
		return -1
	}
	return pos + 4
}

@[inline]
fn check_str_le_at(key []u8, pos0 int, s string) int {
	p := check_u32_le_at(key, pos0, u32(s.len))
	if p < 0 || key.len - p < s.len {
		return -1
	}
	for i in 0 .. s.len {
		if key[p + i] != s[i] {
			return -1
		}
	}
	return p + s.len
}

fn sig_key_matches(key []u8, sym &Signature) bool {
	mut p := check_str_le_at(key, 0, sym.module_name)
	if p < 0 {
		return false
	}
	p = check_u32_le_at(key, p, u32(int(sym.kind)))
	if p < 0 {
		return false
	}
	p = check_str_le_at(key, p, sym.name)
	if p < 0 {
		return false
	}
	p = check_str_le_at(key, p, sym.receiver_type)
	if p < 0 || p >= key.len {
		return false
	}
	if key[p] != (if sym.receiver_mut { u8(1) } else { u8(0) }) {
		return false
	}
	p++
	p = check_u32_le_at(key, p, u32(sym.params.len))
	if p < 0 {
		return false
	}
	for prm in sym.params {
		p = check_str_le_at(key, p, prm.type_expr)
		if p < 0 || key.len - p < 2 {
			return false
		}
		if key[p] != (if prm.is_mut { u8(1) } else { u8(0) })
			|| key[p + 1] != (if prm.is_ref { u8(1) } else { u8(0) }) {
			return false
		}
		p += 2
	}
	p = check_str_le_at(key, p, sym.return_type)
	if p < 0 || key.len - p < 2 {
		return false
	}
	if key[p] != (if sym.returns_result { u8(1) } else { u8(0) })
		|| key[p + 1] != (if sym.returns_option { u8(1) } else { u8(0) }) {
		return false
	}
	p += 2
	p = check_u32_le_at(key, p, u32(sym.fields.len))
	if p < 0 {
		return false
	}
	for f in sym.fields {
		p = check_str_le_at(key, p, f.name)
		if p < 0 {
			return false
		}
		p = check_str_le_at(key, p, f.type_expr)
		if p < 0 || key.len - p < 2 {
			return false
		}
		if key[p] != (if f.is_pub { u8(1) } else { u8(0) })
			|| key[p + 1] != (if f.is_mut { u8(1) } else { u8(0) }) {
			return false
		}
		p += 2
	}
	p = check_u32_le_at(key, p, u32(sym.enum_variants.len))
	if p < 0 {
		return false
	}
	for v in sym.enum_variants {
		p = check_str_le_at(key, p, v)
		if p < 0 {
			return false
		}
	}
	p = check_u32_le_at(key, p, u32(int(sym.cost.alloc)))
	if p < 0 {
		return false
	}
	p = check_u32_le_at(key, p, u32(int(sym.cost.concurrency)))
	if p < 0 || p >= key.len {
		return false
	}
	if key[p] != (if sym.cost.error_atomic { u8(1) } else { u8(0) }) {
		return false
	}
	return p + 1 == key.len
}

fn (mut c DiffCache) rehash_sig_table(new_cap int) {
	mut next_tbl := []int{len: new_cap, init: -1}
	next_mask := new_cap - 1
	for i in 0 .. c.sigs.len {
		if !c.sigs[i].occupied {
			continue
		}
		mut pos := int(c.sigs[i].hash & u64(next_mask))
		for next_tbl[pos] >= 0 {
			pos = (pos + 1) & next_mask
		}
		next_tbl[pos] = i
	}
	unsafe { c.sig_table.free() }
	c.sig_table = next_tbl
	c.sig_table_mask = next_mask
}

fn (mut c DiffCache) remove_sig_from_table(target_sid int, h u64) {
	mask := c.sig_table_mask
	mut pos := int(h & u64(mask))
	for {
		slot := c.sig_table[pos]
		if slot < 0 {
			return
		}
		if slot == target_sid {
			break
		}
		pos = (pos + 1) & mask
	}
	mut gap := pos
	mut probe := (pos + 1) & mask
	for {
		sid := c.sig_table[probe]
		if sid < 0 {
			c.sig_table[gap] = -1
			break
		}
		ideal := int(c.sigs[sid].hash & u64(mask))
		if ((gap - ideal) & mask) < ((probe - ideal) & mask) {
			c.sig_table[gap] = sid
			gap = probe
		}
		probe = (probe + 1) & mask
	}
}

fn (c &DiffCache) find_sig_readonly(sym &Signature) int {
	if c.live_sigs == 0 {
		return -1
	}
	h := hash_signature_diff_key(sym)
	mut pos := int(h & u64(c.sig_table_mask))
	for {
		sid := c.sig_table[pos]
		if sid < 0 {
			return -1
		}
		if c.sigs[sid].hash == h && sig_key_matches(c.sigs[sid].key, sym) {
			return sid
		}
		pos = (pos + 1) & c.sig_table_mask
	}
	return -1
}

fn (mut c DiffCache) acquire_sig(sym &Signature) u32 {
	h := hash_signature_diff_key(sym)
	mut pos := int(h & u64(c.sig_table_mask))
	for {
		sid := c.sig_table[pos]
		if sid < 0 {
			break
		}
		if c.sigs[sid].hash == h && sig_key_matches(c.sigs[sid].key, sym) {
			c.sigs[sid].ref_count++
			return u32(sid)
		}
		pos = (pos + 1) & c.sig_table_mask
	}

	if (c.live_sigs + 1) * 2 > c.sig_table.len {
		c.rehash_sig_table(c.sig_table.len * 2)
		pos = int(h & u64(c.sig_table_mask))
		for c.sig_table[pos] >= 0 {
			pos = (pos + 1) & c.sig_table_mask
		}
	}

	key := encode_sig_canonical(sym)
	slot_entry := InternedSigSlot{
		occupied:  true
		ref_count: 1
		hash:      h
		key:       key
	}
	mut sid := 0
	if c.free_sigs.len > 0 {
		sid = c.free_sigs.pop()
		c.sigs[sid] = slot_entry
	} else {
		sid = c.sigs.len
		c.sigs << slot_entry
	}
	c.sig_table[pos] = sid
	c.live_sigs++
	return u32(sid)
}

fn (mut c DiffCache) release_sig(sig_id u32) {
	sid := int(sig_id)
	if sid < 0 || sid >= c.sigs.len || !c.sigs[sid].occupied {
		return
	}
	c.sigs[sid].ref_count--
	if c.sigs[sid].ref_count <= 0 {
		h := c.sigs[sid].hash
		c.remove_sig_from_table(sid, h)
		unsafe { c.sigs[sid].key.free() }
		c.sigs[sid].key = []u8{}
		c.sigs[sid].occupied = false
		c.sigs[sid].ref_count = 0
		c.live_sigs--
		c.free_sigs << sid
	}
}

fn (mut c DiffCache) evict_surface_at(idx int) {
	if idx < 0 || idx >= c.surfaces.len {
		return
	}
	n := c.surfaces[idx].sym_ids.len
	for sid in c.surfaces[idx].sym_ids {
		c.release_sig(sid)
	}
	unsafe { c.surfaces[idx].sym_ids.free() }
	c.surface_syms -= n
	// Compact preserving FIFO order.
	for i := idx; i + 1 < c.surfaces.len; i++ {
		c.surfaces[i] = c.surfaces[i + 1]
	}
	c.surfaces.pop()
}

fn (c &DiffCache) find_surface_readonly(s &ApiSurface) int {
	n := s.symbols.len
	if n == 0 || c.surfaces.len == 0 {
		return -1
	}
	d := s.digest
	for i in 0 .. c.surfaces.len {
		if c.surfaces[i].digest.equal(d) && c.surfaces[i].sym_ids.len == n {
			return i
		}
	}
	return -1
}

fn (mut c DiffCache) get_or_cache_surface(s &ApiSurface, protected_digest inspect.Digest, has_protected bool) int {
	n := s.symbols.len
	if n == 0 || c.max_entries < 4 || n * 2 > c.max_surface_syms {
		return -1
	}
	d := s.digest
	for i in 0 .. c.surfaces.len {
		if c.surfaces[i].digest.equal(d) && c.surfaces[i].sym_ids.len == n {
			return i
		}
	}
	// Evict oldest non-protected cached surfaces until within budget.
	for c.surfaces.len > 0 && (c.surfaces.len >= 32 || c.surface_syms + n > c.max_surface_syms) {
		mut evict_idx := -1
		for i in 0 .. c.surfaces.len {
			if has_protected && c.surfaces[i].digest.equal(protected_digest) {
				continue
			}
			evict_idx = i
			break
		}
		if evict_idx < 0 {
			return -1
		}
		c.evict_surface_at(evict_idx)
	}

	mut ids := []u32{len: n, init: u32(0)}
	for i in 0 .. n {
		ids[i] = c.acquire_sig(&s.symbols[i])
	}
	idx := c.surfaces.len
	c.surfaces << SurfaceIdCacheEntry{
		digest:  d
		sym_ids: ids
	}
	c.surface_syms += n
	return idx
}

@[inline]
fn hash_pair_triple(pid u32, oid u32, nid u32) u64 {
	mut h := (u64(oid) << 32) | u64(nid)
	h ^= u64(pid) * u64(0x9e3779b97f4a7c15)
	return avalanche64(h)
}

fn (c &DiffCache) find_pair_slot(pid u32, oid u32, nid u32, h u64) int {
	mut pos := int(h & u64(c.table_mask))
	for {
		slot := c.table[pos]
		if slot < 0 {
			return -1
		}
		e := &c.entries[slot]
		if e.hash == h && e.policy_id == pid && e.old_sig_id == oid && e.new_sig_id == nid {
			return slot
		}
		pos = (pos + 1) & c.table_mask
	}
	return -1
}

fn (mut c DiffCache) remove_pair_from_table(target_slot int, h u64) {
	mask := c.table_mask
	mut pos := int(h & u64(mask))
	for {
		slot := c.table[pos]
		if slot < 0 {
			return
		}
		if slot == target_slot {
			break
		}
		pos = (pos + 1) & mask
	}
	mut gap := pos
	mut probe := (pos + 1) & mask
	for {
		slot := c.table[probe]
		if slot < 0 {
			c.table[gap] = -1
			break
		}
		ideal := int(c.entries[slot].hash & u64(mask))
		if ((gap - ideal) & mask) < ((probe - ideal) & mask) {
			c.table[gap] = slot
			gap = probe
		}
		probe = (probe + 1) & mask
	}
}

fn (mut c DiffCache) move_entry_to_tail(slot int) {
	if slot == c.tail_order {
		return
	}
	prev := c.entries[slot].prev_order
	next := c.entries[slot].next_order
	if prev >= 0 {
		c.entries[prev].next_order = next
	} else {
		c.head_order = next
	}
	if next >= 0 {
		c.entries[next].prev_order = prev
	}
	c.entries[slot].prev_order = c.tail_order
	c.entries[slot].next_order = -1
	if c.tail_order >= 0 {
		c.entries[c.tail_order].next_order = slot
	} else {
		c.head_order = slot
	}
	c.tail_order = slot
}

fn (mut c DiffCache) rehash_pair_table(new_cap int) {
	mut next_tbl := []int{len: new_cap, init: -1}
	next_mask := new_cap - 1
	for i in 0 .. c.entries.len {
		if !c.entries[i].occupied {
			continue
		}
		mut pos := int(c.entries[i].hash & u64(next_mask))
		for next_tbl[pos] >= 0 {
			pos = (pos + 1) & next_mask
		}
		next_tbl[pos] = i
	}
	unsafe { c.table.free() }
	c.table = next_tbl
	c.table_mask = next_mask
}

fn (mut c DiffCache) insert_pair(pid u32, oid u32, nid u32, h u64, owned_changes []ApiChange) {
	mut slot := -1
	mut append_new := false
	if c.entry_count < c.max_entries {
		if (c.entry_count + 1) * 2 > c.table.len {
			c.rehash_pair_table(c.table.len * 2)
		}
		slot = c.entries.len
		append_new = true
		c.entry_count++
	} else {
		slot = c.head_order
		next := c.entries[slot].next_order
		c.head_order = next
		if next >= 0 {
			c.entries[next].prev_order = -1
		} else {
			c.tail_order = -1
		}
		old_h := c.entries[slot].hash
		old_pid := c.entries[slot].policy_id
		old_oid := c.entries[slot].old_sig_id
		old_nid := c.entries[slot].new_sig_id
		c.remove_pair_from_table(slot, old_h)
		free_changes(mut c.entries[slot].changes)
		c.entries[slot].occupied = false
		c.release_policy(old_pid)
		c.release_sig(old_oid)
		c.release_sig(old_nid)
		c.eviction_count++
	}

	// Retain references owned by the cached pair entry.
	c.policies[int(pid)].ref_count++
	c.sigs[int(oid)].ref_count++
	c.sigs[int(nid)].ref_count++

	entry := DiffPairSlot{
		occupied:   true
		hash:       h
		policy_id:  pid
		old_sig_id: oid
		new_sig_id: nid
		changes:    owned_changes
		prev_order: c.tail_order
		next_order: -1
	}
	if append_new {
		c.entries << entry
	} else {
		c.entries[slot] = entry
	}
	if c.tail_order >= 0 {
		c.entries[c.tail_order].next_order = slot
	} else {
		c.head_order = slot
	}
	c.tail_order = slot

	mut pos := int(h & u64(c.table_mask))
	for c.table[pos] >= 0 {
		pos = (pos + 1) & c.table_mask
	}
	c.table[pos] = slot
}

@[inline]
fn compare_sym_key_ref(a &Signature, b &Signature) int {
	if a.module_name != b.module_name {
		return if a.module_name < b.module_name { -1 } else { 1 }
	}
	if a.receiver_type != b.receiver_type {
		return if a.receiver_type < b.receiver_type { -1 } else { 1 }
	}
	if a.name != b.name {
		return if a.name < b.name { -1 } else { 1 }
	}
	if int(a.kind) != int(b.kind) {
		return if int(a.kind) < int(b.kind) { -1 } else { 1 }
	}
	return 0
}

fn compare_matched_symbol_pair(old_sym &Signature, new_sym &Signature, checked_abi bool, remaining int) ![]ApiChange {
	mut pair_changes := []ApiChange{cap: 4}
	unsafe { pair_changes.flags.set(.noslices) }
	sym_label := format_sym_name(old_sym)
	mut ok := false
	defer {
		unsafe { sym_label.free() }
		if !ok {
			for ch in pair_changes {
				unsafe {
					ch.symbol_name.free()
					ch.detail.free()
				}
			}
			unsafe { pair_changes.free() }
		}
	}

	match old_sym.kind {
		.fn_decl, .method_decl, .c_fn_decl {
			compare_matched_fn(mut pair_changes, remaining, sym_label, old_sym, new_sym)!
		}
		.struct_decl {
			compare_matched_struct(mut pair_changes, remaining, sym_label, old_sym, new_sym,
				checked_abi)!
		}
		.enum_decl {
			compare_matched_enum(mut pair_changes, remaining, sym_label, old_sym, new_sym,
				checked_abi)!
		}
		else {}
	}
	if is_cost_weakened(old_sym.cost, new_sym.cost) {
		append_change(mut pair_changes, remaining, .cost_contract_weakened, .behavioral_risk,
			sym_label, 'cost contract weakened')!
	}

	if pair_changes.len == 0 {
		unsafe { pair_changes.free() }
		ok = true
		return []ApiChange{}
	}
	ok = true
	return pair_changes
}

fn clone_changes_into(mut dst []ApiChange, src []ApiChange, max_changes int) ! {
	if max_changes - dst.len < src.len {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'change count exceeds max_changes')
	}
	for ch in src {
		dst << ApiChange{
			kind:        ch.kind
			compat:      ch.compat
			symbol_name: clone_str(ch.symbol_name)
			detail:      clone_str(ch.detail)
		}
	}
}

struct PendingDiffOp {
mut:
	is_hit  bool
	old_idx int
	new_idx int
	changes []ApiChange
}

// diff_surfaces_cached computes a deterministic ApiDiff between old_s and new_s
// using bounded memoization in cache. Produces bit-exact parity with diff_surfaces
// across compat verdicts, change ordering, strictness, ToolchainPin, and max_changes.
// Strictly error-atomic: any failure (including err_limit_exceeded on max_changes)
// leaves cache entries, surface index, eviction order, and counters untouched.
pub fn diff_surfaces_cached(old_s &ApiSurface, new_s &ApiSurface, policy DiffPolicy, mut cache DiffCache) !ApiDiff {
	if !old_s.is_valid() || !new_s.is_valid() || !cache.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized api surface or diff cache')
	}
	policy.validate()!

	checked_abi := policy.strictness == .source_and_abi
	mut changes := []ApiChange{cap: 16}
	unsafe { changes.flags.set(.noslices) }
	mut pending_ops := []PendingDiffOp{cap: 16}
	unsafe { pending_ops.flags.set(.noslices) }
	mut ok := false
	mut committed := false
	defer {
		if !committed {
			for i in 0 .. pending_ops.len {
				if !pending_ops[i].is_hit {
					for ch in pending_ops[i].changes {
						unsafe {
							ch.symbol_name.free()
							ch.detail.free()
						}
					}
					unsafe { pending_ops[i].changes.free() }
				}
			}
		}
		unsafe { pending_ops.free() }
		if !ok {
			for ch in changes {
				unsafe {
					ch.symbol_name.free()
					ch.detail.free()
				}
			}
			unsafe { changes.free() }
		}
	}

	// Phase 1: Pure read-only evaluation against cache; zero cache mutations before
	// every symbol and surface-digest check succeeds within policy.max_changes.
	ro_pid := cache.find_policy_readonly(policy.strictness, old_s.pin, new_s.pin)
	ro_old_surf := cache.find_surface_readonly(old_s)
	ro_new_surf := if ro_old_surf >= 0 && old_s.digest.equal(new_s.digest)
		&& old_s.symbols.len == new_s.symbols.len {
		ro_old_surf
	} else {
		cache.find_surface_readonly(new_s)
	}

	mut local_hits := u64(0)
	mut local_misses := u64(0)
	mut has_matched := false
	mut i := 0
	mut j := 0
	for i < old_s.symbols.len && j < new_s.symbols.len {
		cmp := compare_sym_key_ref(&old_s.symbols[i], &new_s.symbols[j])
		if cmp < 0 {
			sym_label := format_sym_name(&old_s.symbols[i])
			append_change(mut changes, policy.max_changes, .symbol_removed, .source_breaking,
				sym_label, 'public symbol removed') or {
				unsafe { sym_label.free() }
				return err
			}
			unsafe { sym_label.free() }
			i++
		} else if cmp > 0 {
			sym_label := format_sym_name(&new_s.symbols[j])
			append_change(mut changes, policy.max_changes, .symbol_added, .compatible_addition,
				sym_label, 'public symbol added') or {
				unsafe { sym_label.free() }
				return err
			}
			unsafe { sym_label.free() }
			j++
		} else {
			has_matched = true
			old_sym := &old_s.symbols[i]
			new_sym := &new_s.symbols[j]
			mut slot := -1
			mut hit_oid := u32(0)
			mut hit_nid := u32(0)
			mut hit_h := u64(0)
			if ro_pid >= 0 {
				ro_oid := if ro_old_surf >= 0 {
					int(cache.surfaces[ro_old_surf].sym_ids[i])
				} else {
					cache.find_sig_readonly(old_sym)
				}
				if ro_oid >= 0 {
					ro_nid := if ro_new_surf >= 0 {
						int(cache.surfaces[ro_new_surf].sym_ids[j])
					} else {
						cache.find_sig_readonly(new_sym)
					}
					if ro_nid >= 0 {
						hit_oid = u32(ro_oid)
						hit_nid = u32(ro_nid)
						hit_h = hash_pair_triple(u32(ro_pid), hit_oid, hit_nid)
						slot = cache.find_pair_slot(u32(ro_pid), hit_oid, hit_nid, hit_h)
					}
				}
			}

			if slot >= 0 {
				if cache.entries[slot].changes.len > 0 {
					clone_changes_into(mut changes, cache.entries[slot].changes, policy.max_changes)!
				}
				local_hits++
				if cache.eviction == .lru {
					pending_ops << PendingDiffOp{
						is_hit:  true
						old_idx: i
						new_idx: j
					}
				}
			} else {
				remaining := policy.max_changes - changes.len
				mut pair_changes := compare_matched_symbol_pair(old_sym, new_sym, checked_abi,
					remaining)!
				if pair_changes.len > 0 {
					clone_changes_into(mut changes, pair_changes, policy.max_changes) or {
						free_changes(mut pair_changes)
						return err
					}
				}
				local_misses++
				pending_ops << PendingDiffOp{
					is_hit:  false
					old_idx: i
					new_idx: j
					changes: pair_changes
				}
			}
			i++
			j++
		}
	}

	for i < old_s.symbols.len {
		sym_label := format_sym_name(&old_s.symbols[i])
		append_change(mut changes, policy.max_changes, .symbol_removed, .source_breaking,
			sym_label, 'public symbol removed') or {
			unsafe { sym_label.free() }
			return err
		}
		unsafe { sym_label.free() }
		i++
	}
	for j < new_s.symbols.len {
		sym_label := format_sym_name(&new_s.symbols[j])
		append_change(mut changes, policy.max_changes, .symbol_added, .compatible_addition,
			sym_label, 'public symbol added') or {
			unsafe { sym_label.free() }
			return err
		}
		unsafe { sym_label.free() }
		j++
	}

	if changes.len == 0 && !old_s.surface_digest().equal(new_s.surface_digest()) {
		append_change(mut changes, policy.max_changes, .cost_contract_weakened, .behavioral_risk,
			'', 'canonical public surface digest changed')!
	}

	overall := compute_overall_compat(changes)
	mut source_ok := true
	mut abi_ok := checked_abi
	for ch in changes {
		if ch.compat == .source_breaking {
			source_ok = false
			abi_ok = false
		} else if ch.compat == .abi_breaking {
			abi_ok = false
		}
	}

	// Phase 2: Infallible commit of counters, surface index, LRU touches, and new pair entries.
	cache.hit_count += local_hits
	cache.miss_count += local_misses
	if has_matched && (pending_ops.len > 0 || ro_old_surf < 0 || ro_new_surf < 0) {
		pid := cache.acquire_policy(policy.strictness, old_s.pin, new_s.pin)
		old_surf_idx := cache.get_or_cache_surface(old_s, inspect.Digest{}, false)
		new_surf_idx := if old_surf_idx >= 0 && old_s.digest.equal(new_s.digest)
			&& old_s.symbols.len == new_s.symbols.len {
			old_surf_idx
		} else {
			cache.get_or_cache_surface(new_s, old_s.digest, old_surf_idx >= 0)
		}
		mut resolved_old_idx := -1
		if old_surf_idx >= 0 {
			for k in 0 .. cache.surfaces.len {
				if cache.surfaces[k].digest.equal(old_s.digest)
					&& cache.surfaces[k].sym_ids.len == old_s.symbols.len {
					resolved_old_idx = k
					break
				}
			}
		}

		for op_idx in 0 .. pending_ops.len {
			oi := pending_ops[op_idx].old_idx
			ni := pending_ops[op_idx].new_idx
			if pending_ops[op_idx].is_hit {
				cur_oid := if resolved_old_idx >= 0 {
					int(cache.surfaces[resolved_old_idx].sym_ids[oi])
				} else {
					cache.find_sig_readonly(&old_s.symbols[oi])
				}
				if cur_oid < 0 {
					continue
				}
				cur_nid := if new_surf_idx >= 0 {
					int(cache.surfaces[new_surf_idx].sym_ids[ni])
				} else {
					cache.find_sig_readonly(&new_s.symbols[ni])
				}
				if cur_nid < 0 {
					continue
				}
				cur_h := hash_pair_triple(pid, u32(cur_oid), u32(cur_nid))
				cur_slot := cache.find_pair_slot(pid, u32(cur_oid), u32(cur_nid), cur_h)
				if cur_slot >= 0 {
					cache.move_entry_to_tail(cur_slot)
				}
				continue
			}
			mut oid := u32(0)
			mut nid := u32(0)
			mut temp_oid := false
			mut temp_nid := false
			if resolved_old_idx >= 0 {
				oid = cache.surfaces[resolved_old_idx].sym_ids[oi]
			} else {
				oid = cache.acquire_sig(&old_s.symbols[oi])
				temp_oid = true
			}
			if new_surf_idx >= 0 {
				nid = cache.surfaces[new_surf_idx].sym_ids[ni]
			} else {
				nid = cache.acquire_sig(&new_s.symbols[ni])
				temp_nid = true
			}
			pair_h := hash_pair_triple(pid, oid, nid)
			existing := cache.find_pair_slot(pid, oid, nid, pair_h)
			if existing >= 0 {
				free_changes(mut pending_ops[op_idx].changes)
				if cache.eviction == .lru {
					cache.move_entry_to_tail(existing)
				}
			} else {
				cache.insert_pair(pid, oid, nid, pair_h, pending_ops[op_idx].changes)
			}
			if temp_oid {
				cache.release_sig(oid)
			}
			if temp_nid {
				cache.release_sig(nid)
			}
		}
		cache.release_policy(pid)
	}
	committed = true
	ok = true
	return ApiDiff{
		overall:     overall
		source_ok:   source_ok
		checked_abi: checked_abi
		abi_ok:      abi_ok
		changes:     changes
		initialized: true
	}
}
