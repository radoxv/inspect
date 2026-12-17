// Module architecture builds module dependency graphs, detects cycles via
// Kahn topological sort and Tarjan SCCs, enforces boundary rules, and audits
// confined unsafe/FFI sites over inspect.Project.
module architecture

import base.errors
import inspect

// Stable error codes for module inspect.architecture (90100..90199).
pub const err_invalid_config = 90101
pub const err_uninitialized = 90102
pub const err_limit_exceeded = 90103
pub const err_cycle_detected = 90104
pub const err_unknown_module = 90105
pub const err_out_of_bounds = 90106

// RuleAction classifies allow/deny boundary rules fail-closed.
pub enum RuleAction {
	unset
	allow
	deny
}

// BoundaryScope selects direct-only vs transitive boundary enforcement.
pub enum BoundaryScope {
	unset
	direct_only
	transitive
}

// ConfinementPolicy controls how allowed_modules is interpreted for unsafe audits.
pub enum ConfinementPolicy {
	unset
	deny_all
	allowlist_only
}

// CFfiPolicy controls whether C FFI declarations are permitted in unsafe audits.
pub enum CFfiPolicy {
	unset
	forbid_c_ffi
	allow_c_ffi
}

// GraphLimits defines explicit positive bounds for DependencyGraph operations.
pub struct GraphLimits {
pub:
	max_nodes      int
	max_edges      int
	max_cycles     int
	max_violations int
}

// validate rejects any non-positive limit field fail-closed.
pub fn (l GraphLimits) validate() ! {
	if l.max_nodes <= 0 || l.max_edges <= 0 || l.max_cycles <= 0 || l.max_violations <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'graph limits must be > 0')
	}
}

// DependencyEdge represents one directed module import edge.
pub struct DependencyEdge {
pub:
	from_module string
	to_module   string
	file_path   string
	line        int
}

// CyclePath records one explicit dependency cycle.
pub struct CyclePath {
pub:
	modules []string
}

// ArchitectureRule defines one module boundary rule.
pub struct ArchitectureRule {
pub:
	id          string
	from_prefix string
	to_prefix   string
	action      RuleAction
	scope       BoundaryScope
	reason      string
}

// DependencyGraph is a single-owner module dependency graph.
pub struct DependencyGraph {
mut:
	nodes       []string
	edges       []DependencyEdge
	cycles      []CyclePath
	acyclic     bool
	initialized bool
}

// ModuleList is a single-owner ordered list of module names returned by graph queries.
pub struct ModuleList {
mut:
	modules     []string
	initialized bool
}

// is_valid reports whether l is initialized.
pub fn (l &ModuleList) is_valid() bool {
	return l.initialized
}

// len returns the count of module names in l.
pub fn (l &ModuleList) len() int {
	return l.modules.len
}

// at returns a non-owning borrowed view of module name at index.
pub fn (l &ModuleList) at(index int) !string {
	if !l.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized module list')
	}
	if index < 0 || index >= l.modules.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'module list index out of bounds')
	}
	return l.modules[index]
}

fn clone_str(s string) string {
	if s == '' {
		return ''
	}
	return s.clone()
}

fn free_string_slice(mut ss []string) {
	for s in ss {
		unsafe { s.free() }
	}
	unsafe { (&array(&ss)).free() }
	ss = []string{}
}

fn contains_str(arr []string, target string) bool {
	for s in arr {
		if s == target {
			return true
		}
	}
	return false
}

fn free_edges(mut edges []DependencyEdge) {
	for e in edges {
		unsafe {
			e.from_module.free()
			e.to_module.free()
			e.file_path.free()
		}
	}
	unsafe { edges.free() }
	edges = []DependencyEdge{}
}

fn free_cycles(mut cycles []CyclePath) {
	for mut c in cycles {
		free_string_slice(mut c.modules)
	}
	unsafe { cycles.free() }
	cycles = []CyclePath{}
}

fn free_violations(mut vs []RuleViolation) {
	for v in vs {
		unsafe {
			v.rule_id.free()
			v.from_module.free()
			v.to_module.free()
			v.via_module.free()
			v.reason.free()
		}
	}
	unsafe { vs.free() }
	vs = []RuleViolation{}
}

fn free_unsafe_sites(mut sites []inspect.UnsafeSite) {
	for s in sites {
		unsafe { s.symbol.free() }
	}
	unsafe { sites.free() }
	sites = []inspect.UnsafeSite{}
}

fn free_adj(mut adj [][]int) {
	for mut row in adj {
		unsafe { row.free() }
	}
	unsafe { adj.free() }
	adj = [][]int{}
}

fn sift_down_strings(mut arr []string, start int, end int) {
	if end < 1 {
		return
	}
	max_parent := (end - 1) / 2
	mut root := start
	for root <= max_parent {
		child := root * 2 + 1
		mut swap_i := root
		if arr[swap_i] < arr[child] {
			swap_i = child
		}
		if child < end && arr[swap_i] < arr[child + 1] {
			swap_i = child + 1
		}
		if swap_i == root {
			return
		}
		tmp := arr[root]
		arr[root] = arr[swap_i]
		arr[swap_i] = tmp
		root = swap_i
	}
}

fn sort_strings_lex(mut arr []string) {
	if arr.len < 2 {
		return
	}
	mut start := (arr.len - 2) / 2
	for start >= 0 {
		sift_down_strings(mut arr, start, arr.len - 1)
		start--
	}
	mut end := arr.len - 1
	for end > 0 {
		tmp := arr[end]
		arr[end] = arr[0]
		arr[0] = tmp
		end--
		sift_down_strings(mut arr, 0, end)
	}
}

fn sift_down_ints(mut arr []int, start int, end int) {
	if end < 1 {
		return
	}
	max_parent := (end - 1) / 2
	mut root := start
	for root <= max_parent {
		child := root * 2 + 1
		mut swap_i := root
		if arr[swap_i] < arr[child] {
			swap_i = child
		}
		if child < end && arr[swap_i] < arr[child + 1] {
			swap_i = child + 1
		}
		if swap_i == root {
			return
		}
		tmp := arr[root]
		arr[root] = arr[swap_i]
		arr[swap_i] = tmp
		root = swap_i
	}
}

fn sort_ints_asc(mut arr []int) {
	if arr.len < 2 {
		return
	}
	mut start := (arr.len - 2) / 2
	for start >= 0 {
		sift_down_ints(mut arr, start, arr.len - 1)
		start--
	}
	mut end := arr.len - 1
	for end > 0 {
		tmp := arr[end]
		arr[end] = arr[0]
		arr[0] = tmp
		end--
		sift_down_ints(mut arr, 0, end)
	}
}

fn find_node_index(nodes []string, name string) int {
	mut lo := 0
	mut hi := nodes.len - 1
	for lo <= hi {
		mid := lo + (hi - lo) / 2
		if nodes[mid] == name {
			return mid
		}
		if nodes[mid] < name {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return -1
}

fn matches_prefix(mod_name string, prefix string) bool {
	if mod_name == prefix {
		return true
	}
	if mod_name.len > prefix.len && mod_name.starts_with(prefix) && mod_name[prefix.len] == `.` {
		return true
	}
	return false
}

fn edge_less(a DependencyEdge, b DependencyEdge) bool {
	if a.from_module != b.from_module {
		return a.from_module < b.from_module
	}
	if a.to_module != b.to_module {
		return a.to_module < b.to_module
	}
	if a.file_path != b.file_path {
		return a.file_path < b.file_path
	}
	return a.line < b.line
}

fn sift_down_edges(mut edges []DependencyEdge, start int, end int) {
	if end < 1 {
		return
	}
	max_parent := (end - 1) / 2
	mut root := start
	for root <= max_parent {
		child := root * 2 + 1
		mut swap_i := root
		if edge_less(edges[swap_i], edges[child]) {
			swap_i = child
		}
		if child < end && edge_less(edges[swap_i], edges[child + 1]) {
			swap_i = child + 1
		}
		if swap_i == root {
			return
		}
		tmp := edges[root]
		edges[root] = edges[swap_i]
		edges[swap_i] = tmp
		root = swap_i
	}
}

fn sort_edges_canon(mut edges []DependencyEdge) {
	if edges.len < 2 {
		return
	}
	mut start := (edges.len - 2) / 2
	for start >= 0 {
		sift_down_edges(mut edges, start, edges.len - 1)
		start--
	}
	mut end := edges.len - 1
	for end > 0 {
		tmp := edges[end]
		edges[end] = edges[0]
		edges[0] = tmp
		end--
		sift_down_edges(mut edges, 0, end)
	}
}

fn contains_int(arr []int, target int) bool {
	for v in arr {
		if v == target {
			return true
		}
	}
	return false
}

fn build_adj(n int, nodes []string, edges []DependencyEdge) ([][]int, []int) {
	mut degs := []int{len: n, init: 0}
	mut raw_counts := []int{len: n, init: 0}
	for e in edges {
		u := find_node_index(nodes, e.from_module)
		if u >= 0 {
			raw_counts[u]++
		}
	}
	mut adj := [][]int{len: n, init: []int{}}
	for i in 0 .. n {
		if raw_counts[i] > 0 {
			adj[i] = []int{cap: raw_counts[i]}
		}
	}
	unsafe { raw_counts.free() }
	for e in edges {
		u := find_node_index(nodes, e.from_module)
		v := find_node_index(nodes, e.to_module)
		if u >= 0 && v >= 0 && !contains_int(adj[u], v) {
			adj[u] << v
			degs[v]++
		}
	}
	for i in 0 .. n {
		if adj[i].len > 1 {
			sort_ints_asc(mut adj[i])
		}
	}
	return adj, degs
}

fn kahn_order(n int, adj [][]int, in_deg []int) []int {
	mut deg := []int{len: n, init: 0}
	for i in 0 .. n {
		deg[i] = in_deg[i]
	}
	mut done := []bool{len: n, init: false}
	mut order := []int{cap: n}
	defer {
		unsafe {
			deg.free()
			done.free()
		}
	}
	for _ in 0 .. n {
		mut picked := -1
		for i in 0 .. n {
			if !done[i] && deg[i] == 0 {
				picked = i
				break
			}
		}
		if picked < 0 {
			break
		}
		done[picked] = true
		order << picked
		for v in adj[picked] {
			deg[v]--
		}
	}
	return order
}

struct TarjanState {
mut:
	index    int
	indices  []int
	lowlink  []int
	on_stack []bool
	stack    []int
	sccs     [][]int
}

fn tarjan_strongconnect_iterative(root int, adj [][]int, mut st TarjanState, mut dfs_u []int, mut dfs_e []int) {
	st.indices[root] = st.index
	st.lowlink[root] = st.index
	st.index++
	st.stack << root
	st.on_stack[root] = true
	dfs_u << root
	dfs_e << 0

	for dfs_u.len > 0 {
		top := dfs_u.len - 1
		u := dfs_u[top]
		ei := dfs_e[top]
		if ei < adj[u].len {
			dfs_e[top] = ei + 1
			v := adj[u][ei]
			if st.indices[v] < 0 {
				st.indices[v] = st.index
				st.lowlink[v] = st.index
				st.index++
				st.stack << v
				st.on_stack[v] = true
				dfs_u << v
				dfs_e << 0
			} else if st.on_stack[v] {
				if st.indices[v] < st.lowlink[u] {
					st.lowlink[u] = st.indices[v]
				}
			}
		} else {
			dfs_u.pop()
			dfs_e.pop()
			if st.lowlink[u] == st.indices[u] {
				mut count := 0
				for k := st.stack.len - 1; k >= 0; k-- {
					count++
					if st.stack[k] == u {
						break
					}
				}
				mut scc := []int{cap: count}
				for {
					w := st.stack.pop()
					st.on_stack[w] = false
					scc << w
					if w == u {
						break
					}
				}
				if scc.len > 1 {
					sort_ints_asc(mut scc)
				}
				st.sccs << scc
			}
			if dfs_u.len > 0 {
				parent := dfs_u[dfs_u.len - 1]
				if st.lowlink[u] < st.lowlink[parent] {
					st.lowlink[parent] = st.lowlink[u]
				}
			}
		}
	}
}

fn shortest_cycle_in_scc(scc []int, n int, adj [][]int, nodes []string) CyclePath {
	start := scc[0]
	if contains_int(adj[start], start) {
		return CyclePath{
			modules: [clone_str(nodes[start]), clone_str(nodes[start])]
		}
	}
	mut in_scc := []bool{len: n, init: false}
	for u in scc {
		in_scc[u] = true
	}
	mut parent := []int{len: n, init: -1}
	mut visited := []bool{len: n, init: false}
	mut queue := []int{cap: scc.len}
	defer {
		unsafe {
			in_scc.free()
			parent.free()
			visited.free()
			queue.free()
		}
	}
	visited[start] = true
	queue << start
	mut head := 0
	mut closing := -1
	for head < queue.len && closing < 0 {
		u := queue[head]
		head++
		for v in adj[u] {
			if !in_scc[v] {
				continue
			}
			if v == start {
				closing = u
				break
			}
			if !visited[v] {
				visited[v] = true
				parent[v] = u
				queue << v
			}
		}
	}
	mut rev := []int{cap: scc.len + 1}
	defer {
		unsafe { rev.free() }
	}
	rev << start
	mut cur := closing
	for cur >= 0 && cur != start {
		rev << cur
		cur = parent[cur]
	}
	rev << start
	mut mods := []string{cap: rev.len}
	for i := rev.len - 1; i >= 0; i-- {
		mods << clone_str(nodes[rev[i]])
	}
	return CyclePath{
		modules: mods
	}
}

fn extract_cycles(n int, adj [][]int, nodes []string, max_cycles int) ![]CyclePath {
	mut st := TarjanState{
		index:    0
		indices:  []int{len: n, init: -1}
		lowlink:  []int{len: n, init: 0}
		on_stack: []bool{len: n, init: false}
		stack:    []int{cap: n}
		sccs:     [][]int{cap: n}
	}
	defer {
		unsafe {
			st.indices.free()
			st.lowlink.free()
			st.on_stack.free()
			st.stack.free()
		}
		for mut scc in st.sccs {
			unsafe { scc.free() }
		}
		unsafe { st.sccs.free() }
	}
	mut dfs_u := []int{cap: n}
	mut dfs_e := []int{cap: n}
	unsafe {
		dfs_u.flags.set(.noslices)
		dfs_e.flags.set(.noslices)
	}
	defer {
		unsafe {
			dfs_u.free()
			dfs_e.free()
		}
	}
	for i in 0 .. n {
		if st.indices[i] < 0 {
			tarjan_strongconnect_iterative(i, adj, mut st, mut dfs_u, mut dfs_e)
		}
	}
	// Sort cyclic SCCs deterministically by their smallest node index.
	mut cyclic_indices := []int{cap: st.sccs.len}
	defer {
		unsafe { cyclic_indices.free() }
	}
	for i, scc in st.sccs {
		if scc.len > 1 || (scc.len == 1 && contains_int(adj[scc[0]], scc[0])) {
			cyclic_indices << i
		}
	}
	for i in 1 .. cyclic_indices.len {
		key := cyclic_indices[i]
		mut j := i - 1
		for j >= 0 && st.sccs[cyclic_indices[j]][0] > st.sccs[key][0] {
			cyclic_indices[j + 1] = cyclic_indices[j]
			j--
		}
		cyclic_indices[j + 1] = key
	}
	if cyclic_indices.len > max_cycles {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'cycle count exceeds max_cycles')
	}
	mut cycles := []CyclePath{cap: cyclic_indices.len}
	for idx in cyclic_indices {
		cycles << shortest_cycle_in_scc(st.sccs[idx], n, adj, nodes)
	}
	return cycles
}

fn build_graph_owned(mut nodes []string, mut edges []DependencyEdge, limits GraphLimits) !DependencyGraph {
	mut ok := false
	defer {
		if !ok {
			free_string_slice(mut nodes)
			free_edges(mut edges)
		}
	}
	sort_strings_lex(mut nodes)
	sort_edges_canon(mut edges)
	n := nodes.len
	mut adj, mut in_deg := build_adj(n, nodes, edges)
	defer {
		free_adj(mut adj)
		unsafe { in_deg.free() }
	}
	mut order := kahn_order(n, adj, in_deg)
	is_acyclic := order.len == n
	unsafe { order.free() }

	mut cycles := []CyclePath{}
	if !is_acyclic {
		cycles = extract_cycles(n, adj, nodes, limits.max_cycles)!
	}
	ok = true
	return DependencyGraph{
		nodes:       nodes
		edges:       edges
		cycles:      cycles
		acyclic:     is_acyclic
		initialized: true
	}
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut l ModuleList) destroy() {
	if !l.initialized {
		return
	}
	free_string_slice(mut l.modules)
	l.initialized = false
}

fn is_path_sep(b u8) bool {
	return b == `/` || b == `\\`
}

fn seg_equals(s string, start int, end int, target string) bool {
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

fn is_ascii_alpha_arch(b u8) bool {
	return (b >= `a` && b <= `z`) || (b >= `A` && b <= `Z`)
}

fn ascii_upper_arch(b u8) u8 {
	if b >= `a` && b <= `z` {
		return b - 32
	}
	return b
}

enum PathRootKindArch {
	relative
	posix_abs
	win_drive_abs
	win_drive_rel
	unc_abs
}

struct ArchPathSeg {
	start int
	end   int
}

struct NormPathInfoArch {
	root_kind       PathRootKindArch
	drive_letter    u8
	unc_end         int
	leading_parents int
mut:
	segs []ArchPathSeg
}

fn is_dotdot_arch(s string, start int, end int) bool {
	return end - start == 2 && s[start] == `.` && s[start + 1] == `.`
}

fn find_unc_root_end_arch(path string, dir_end int) int {
	if dir_end < 5 || !is_path_sep(path[0]) || !is_path_sep(path[1]) || is_path_sep(path[2]) {
		return -1
	}
	mut p := 2
	for p < dir_end && !is_path_sep(path[p]) {
		p++
	}
	if p == 2 || p >= dir_end {
		return -1
	}
	for p < dir_end && is_path_sep(path[p]) {
		p++
	}
	share_start := p
	for p < dir_end && !is_path_sep(path[p]) {
		p++
	}
	if p == share_start {
		return -1
	}
	return p
}

fn parse_norm_dir_arch(path string, dir_end int) NormPathInfoArch {
	mut root_kind := PathRootKindArch.relative
	mut drive_letter := u8(0)
	mut unc_end := 0
	mut idx := 0

	if dir_end >= 2 && is_ascii_alpha_arch(path[0]) && path[1] == `:` {
		drive_letter = ascii_upper_arch(path[0])
		if path.len >= 3 && is_path_sep(path[2]) {
			root_kind = .win_drive_abs
			idx = if dir_end >= 3 { 3 } else { dir_end }
			for idx < dir_end && is_path_sep(path[idx]) {
				idx++
			}
		} else {
			root_kind = .win_drive_rel
			idx = 2
		}
	} else {
		unc_end = find_unc_root_end_arch(path, dir_end)
		if unc_end > 0 {
			root_kind = .unc_abs
			idx = unc_end
			for idx < dir_end && is_path_sep(path[idx]) {
				idx++
			}
		} else if dir_end >= 1 && is_path_sep(path[0]) {
			root_kind = .posix_abs
			idx = 1
			for idx < dir_end && is_path_sep(path[idx]) {
				idx++
			}
		}
	}

	is_abs := root_kind in [.posix_abs, .win_drive_abs, .unc_abs]
	mut segs := []ArchPathSeg{cap: 8}
	unsafe { segs.flags.set(.noslices) }
	mut leading_parents := 0

	for idx < dir_end {
		for idx < dir_end && is_path_sep(path[idx]) {
			idx++
		}
		if idx >= dir_end {
			break
		}
		seg_start := idx
		for idx < dir_end && !is_path_sep(path[idx]) {
			idx++
		}
		seg_end := idx
		if seg_end - seg_start == 1 && path[seg_start] == `.` {
			continue
		}
		if is_dotdot_arch(path, seg_start, seg_end) {
			if segs.len > 0 {
				segs.pop()
			} else if !is_abs {
				leading_parents++
			}
			continue
		}
		segs << ArchPathSeg{
			start: seg_start
			end:   seg_end
		}
	}
	return NormPathInfoArch{
		root_kind:       root_kind
		drive_letter:    drive_letter
		unc_end:         unc_end
		leading_parents: leading_parents
		segs:            segs
	}
}

fn path_dir_norm_arch(path string) string {
	mut dir_end := -1
	for i := path.len - 1; i >= 0; i-- {
		if is_path_sep(path[i]) {
			dir_end = i
			break
		}
	}
	if dir_end < 0 {
		if path.len >= 2 && is_ascii_alpha_arch(path[0]) && path[1] == `:` {
			mut dbuf := []u8{len: 2, cap: 2}
			dbuf[0] = ascii_upper_arch(path[0])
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
	mut info := parse_norm_dir_arch(path, dir_end)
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
			for p < info.unc_end && is_path_sep(path[p]) {
				p++
			}
			mut prev_sep := false
			for p < info.unc_end {
				if is_path_sep(path[p]) {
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

fn qual_module_name(path string, mod_name string) string {
	mut dir_end := -1
	for i := path.len - 1; i >= 0; i-- {
		if is_path_sep(path[i]) {
			dir_end = i
			break
		}
	}
	if dir_end <= 0 {
		return clone_str(mod_name)
	}
	mut info := parse_norm_dir_arch(path, dir_end)
	defer {
		unsafe { info.segs.free() }
	}
	if info.segs.len < 2 {
		return clone_str(mod_name)
	}
	last := info.segs[info.segs.len - 1]
	if !seg_equals(path, last.start, last.end, mod_name) {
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

fn str_has_dot(s string) bool {
	for i in 0 .. s.len {
		if s[i] == `.` {
			return true
		}
	}
	return false
}

fn is_dot_suffix(full string, suffix string) bool {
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

fn resolve_import_target(imp_path string, file_short []string, orig_canon []string, resolved_canon []string) string {
	// 1. Prefer exact match against original canonical module identity so mixed
	//    spellings (e.g. `src.x.util` and shortened `x.util`) converge to one node.
	for i, c in orig_canon {
		if c == imp_path {
			return resolved_canon[i]
		}
	}
	// 2. Match against shortened/resolved canonical identities.
	for c in resolved_canon {
		if c == imp_path {
			return c
		}
	}
	// 3. Unique dot-suffix match against original canonical identities (handles
	//    intermediate suffix spellings such as `b.c.util` alongside `c.util`).
	if str_has_dot(imp_path) {
		mut unique := ''
		mut ambiguous := false
		for i, c in orig_canon {
			if (imp_path == file_short[i] || is_dot_suffix(imp_path, file_short[i]))
				&& is_dot_suffix(c, imp_path) {
				if unique == '' {
					unique = resolved_canon[i]
				} else if resolved_canon[i] != unique {
					ambiguous = true
					break
				}
			}
		}
		if unique != '' && !ambiguous {
			return unique
		}
	}
	// 4. Bare short-name import uniquely matching a single module.
	if !str_has_dot(imp_path) {
		mut unique := ''
		mut ambiguous := false
		for i, sh in file_short {
			if sh == imp_path {
				if unique == '' {
					unique = resolved_canon[i]
				} else if resolved_canon[i] != unique {
					ambiguous = true
					break
				}
			}
		}
		if unique != '' && !ambiguous {
			return unique
		}
	}
	return imp_path
}

// from_project derives a DependencyGraph from an initialized inspect.Project.
pub fn from_project(proj &inspect.Project, limits GraphLimits) !DependencyGraph {
	if !proj.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized project')
	}
	limits.validate()!
	f_cnt := proj.file_count()
	if f_cnt == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'project has no files')
	}
	// First pass: count upper bounds for nodes and edges to avoid uncapped appends,
	// and compute canonical module names per file.
	mut max_node_cap := f_cnt
	mut max_edge_cap := 0
	mut file_short := []string{cap: f_cnt}
	defer {
		unsafe { (&array(&file_short)).free() }
	}
	mut file_dir := []string{cap: f_cnt}
	defer {
		for s in file_dir {
			unsafe { s.free() }
		}
		unsafe { (&array(&file_dir)).free() }
	}
	mut file_canon := []string{cap: f_cnt}
	defer {
		for s in file_canon {
			unsafe { s.free() }
		}
		unsafe { (&array(&file_canon)).free() }
	}
	for i in 0 .. f_cnt {
		f := proj.file_at(i)!
		if f.module_name == '' {
			return errors.new_literal(err_invalid_config, .invalid_input, 'empty module name in project')
		}
		file_short << f.module_name
		file_dir << path_dir_norm_arch(f.path)
		file_canon << qual_module_name(f.path, f.module_name)
		max_node_cap += f.imports.len
		max_edge_cap += f.imports.len
	}
	// Collect distinct dotted import paths once so suffix shortening runs in O(D * F)
	// rather than rescanning all files per (file, importer, import) triple.
	mut dotted_imps := []string{cap: max_edge_cap}
	defer {
		unsafe { (&array(&dotted_imps)).free() }
	}
	for i in 0 .. f_cnt {
		fi := proj.file_at(i)!
		for imp in fi.imports {
			if imp.module_path != '' && str_has_dot(imp.module_path) {
				dotted_imps << imp.module_path
			}
		}
	}
	sort_strings_lex(mut dotted_imps)

	mut best_short := []string{len: f_cnt, init: ''}
	defer {
		unsafe { (&array(&best_short)).free() }
	}
	for di in 0 .. dotted_imps.len {
		imp_path := dotted_imps[di]
		if di > 0 && dotted_imps[di - 1] == imp_path {
			continue
		}
		mut has_exact := false
		mut suf_dir := ''
		mut suf_dirs := 0
		for k in 0 .. f_cnt {
			if file_canon[k] == imp_path {
				has_exact = true
				break
			}
			if (imp_path == file_short[k] || is_dot_suffix(imp_path, file_short[k]))
				&& is_dot_suffix(file_canon[k], imp_path) {
				if suf_dirs == 0 {
					suf_dir = file_dir[k]
					suf_dirs = 1
				} else if file_dir[k] != suf_dir {
					suf_dirs++
					break
				}
			}
		}
		if has_exact || suf_dirs != 1 {
			continue
		}
		for k in 0 .. f_cnt {
			if file_dir[k] == suf_dir && is_dot_suffix(file_canon[k], imp_path) {
				if best_short[k] == '' || imp_path.len < best_short[k].len {
					best_short[k] = imp_path
				}
			}
		}
	}

	mut resolved_canon := []string{cap: f_cnt}
	defer {
		for s in resolved_canon {
			unsafe { s.free() }
		}
		unsafe { (&array(&resolved_canon)).free() }
	}
	for i in 0 .. f_cnt {
		resolved_canon << if best_short[i] != '' {
			clone_str(best_short[i])
		} else {
			clone_str(file_canon[i])
		}
	}
	// Fail closed if two physically distinct normalized directories claim the same dotted canonical
	// module name. Bare short module names (e.g. multiple `module main` entrypoints) merge as before.
	for i in 0 .. f_cnt {
		if !str_has_dot(resolved_canon[i]) {
			continue
		}
		for j in i + 1 .. f_cnt {
			if resolved_canon[i] == resolved_canon[j] && file_dir[i] != file_dir[j] {
				return errors.new_literal(err_invalid_config, .invalid_input, 'ambiguous canonical module name across distinct directories')
			}
		}
	}

	mut ok := false
	mut nodes := []string{cap: max_node_cap}
	defer {
		if !ok {
			for s in nodes {
				unsafe { s.free() }
			}
			unsafe { (&array(&nodes)).free() }
		}
	}
	mut edges := []DependencyEdge{cap: max_edge_cap}
	defer {
		if !ok {
			for e in edges {
				unsafe {
					e.from_module.free()
					e.to_module.free()
					e.file_path.free()
				}
			}
			unsafe { edges.free() }
		}
	}
	for i in 0 .. f_cnt {
		f := proj.file_at(i)!
		from_mod := resolved_canon[i]
		if !contains_str(nodes, from_mod) {
			nodes << clone_str(from_mod)
		}
		for imp in f.imports {
			if imp.module_path == '' {
				continue
			}
			to_mod := resolve_import_target(imp.module_path, file_short, file_canon, resolved_canon)
			if !contains_str(nodes, to_mod) {
				nodes << clone_str(to_mod)
			}
			edges << DependencyEdge{
				from_module: clone_str(from_mod)
				to_module:   clone_str(to_mod)
				file_path:   clone_str(f.path)
				line:        imp.span.line
			}
		}
	}
	if nodes.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'modules cannot be empty')
	}
	if nodes.len > limits.max_nodes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'node count exceeds max_nodes')
	}
	if edges.len > limits.max_edges {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'edge count exceeds max_edges')
	}
	ok = true
	return build_graph_owned(mut nodes, mut edges, limits)
}

// from_edges constructs a DependencyGraph directly from borrowed module names and directed edges.
pub fn from_edges(modules []string, edges []DependencyEdge, limits GraphLimits) !DependencyGraph {
	limits.validate()!
	if modules.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'modules cannot be empty')
	}
	if modules.len > limits.max_nodes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'node count exceeds max_nodes')
	}
	if edges.len > limits.max_edges {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'edge count exceeds max_edges')
	}
	mut ok := false
	mut owned_nodes := []string{cap: modules.len}
	defer {
		if !ok {
			free_string_slice(mut owned_nodes)
		}
	}
	mut owned_edges := []DependencyEdge{cap: edges.len}
	defer {
		if !ok {
			free_edges(mut owned_edges)
		}
	}
	for m in modules {
		if m == '' {
			return errors.new_literal(err_invalid_config, .invalid_input, 'module name cannot be empty')
		}
		owned_nodes << clone_str(m)
	}
	sort_strings_lex(mut owned_nodes)
	for i in 1 .. owned_nodes.len {
		if owned_nodes[i - 1] == owned_nodes[i] {
			return errors.new_literal(err_invalid_config, .invalid_input, 'duplicate module name')
		}
	}
	for e in edges {
		if e.from_module == '' || e.to_module == '' {
			return errors.new_literal(err_invalid_config, .invalid_input, 'edge endpoints cannot be empty')
		}
		if find_node_index(owned_nodes, e.from_module) < 0
			|| find_node_index(owned_nodes, e.to_module) < 0 {
			return errors.new_literal(err_unknown_module, .not_found, 'edge references unknown module')
		}
		owned_edges << DependencyEdge{
			from_module: clone_str(e.from_module)
			to_module:   clone_str(e.to_module)
			file_path:   clone_str(e.file_path)
			line:        e.line
		}
	}
	ok = true
	return build_graph_owned(mut owned_nodes, mut owned_edges, limits)
}

// is_valid reports whether g is initialized.
pub fn (g &DependencyGraph) is_valid() bool {
	return g.initialized
}

// node_count returns the number of modules in g.
pub fn (g &DependencyGraph) node_count() int {
	return g.nodes.len
}

// edge_count returns the number of directed import edges in g.
pub fn (g &DependencyGraph) edge_count() int {
	return g.edges.len
}

// is_acyclic reports whether g contains zero directed cycles.
pub fn (g &DependencyGraph) is_acyclic() bool {
	return g.initialized && g.acyclic
}

// cycle_count returns the number of extracted cycle paths.
pub fn (g &DependencyGraph) cycle_count() int {
	return g.cycles.len
}

// cycle_at returns a non-owning borrowed view of cycle at index.
pub fn (g &DependencyGraph) cycle_at(index int) !CyclePath {
	if !g.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized dependency graph')
	}
	if index < 0 || index >= g.cycles.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'cycle index out of bounds')
	}
	return g.cycles[index]
}

// topological_order returns an owned deterministic topological ordering (dependents before dependencies or documented order) or err_cycle_detected.
pub fn (g &DependencyGraph) topological_order() !ModuleList {
	if !g.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized dependency graph')
	}
	if !g.acyclic {
		return errors.new_literal(err_cycle_detected, .conflict, 'dependency cycle detected')
	}
	n := g.nodes.len
	mut adj, mut in_deg := build_adj(n, g.nodes, g.edges)
	mut order := kahn_order(n, adj, in_deg)
	free_adj(mut adj)
	unsafe { in_deg.free() }
	mut out := []string{cap: order.len}
	for idx in order {
		out << clone_str(g.nodes[idx])
	}
	unsafe { order.free() }
	return ModuleList{
		modules:     out
		initialized: true
	}
}

// transitive_deps returns an owned sorted ModuleList of modules transitively reachable from mod_name.
pub fn (g &DependencyGraph) transitive_deps(mod_name string) !ModuleList {
	if !g.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized dependency graph')
	}
	if mod_name == '' {
		return errors.new_literal(err_unknown_module, .not_found, 'empty module name')
	}
	start := find_node_index(g.nodes, mod_name)
	if start < 0 {
		return errors.new_literal(err_unknown_module, .not_found, 'unknown module')
	}
	n := g.nodes.len
	mut adj, mut in_deg := build_adj(n, g.nodes, g.edges)
	unsafe { in_deg.free() }
	mut visited := []bool{len: n, init: false}
	mut queue := []int{cap: n}
	defer {
		free_adj(mut adj)
		unsafe {
			visited.free()
			queue.free()
		}
	}
	for v in adj[start] {
		if !visited[v] {
			visited[v] = true
			queue << v
		}
	}
	mut head := 0
	for head < queue.len {
		u := queue[head]
		head++
		for v in adj[u] {
			if !visited[v] {
				visited[v] = true
				queue << v
			}
		}
	}
	mut out := []string{cap: queue.len}
	for i in 0 .. n {
		if visited[i] {
			out << clone_str(g.nodes[i])
		}
	}
	return ModuleList{
		modules:     out
		initialized: true
	}
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut g DependencyGraph) destroy() {
	if !g.initialized {
		return
	}
	free_string_slice(mut g.nodes)
	free_edges(mut g.edges)
	free_cycles(mut g.cycles)
	g.acyclic = false
	g.initialized = false
}

// RuleViolation records one architecture boundary violation.
pub struct RuleViolation {
pub:
	rule_id     string
	from_module string
	to_module   string
	via_module  string
	reason      string
}

// ArchReport holds the result of check_rules.
pub struct ArchReport {
mut:
	violations  []RuleViolation
	initialized bool
}

fn append_violation(mut vs []RuleViolation, max_violations int, rule ArchitectureRule, from_mod string, to_mod string, via_mod string) ! {
	if vs.len >= max_violations {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'violation count exceeds max_violations')
	}
	vs << RuleViolation{
		rule_id:     clone_str(rule.id)
		from_module: clone_str(from_mod)
		to_module:   clone_str(to_mod)
		via_module:  clone_str(via_mod)
		reason:      clone_str(rule.reason)
	}
}

fn is_allowed_target(rules []ArchitectureRule, from_mod string, to_mod string) bool {
	for r in rules {
		if r.action == .allow && matches_prefix(from_mod, r.from_prefix)
			&& matches_prefix(to_mod, r.to_prefix) {
			return true
		}
	}
	return false
}

// check_rules evaluates explicit ArchitectureRules against graph.
pub fn check_rules(graph &DependencyGraph, rules []ArchitectureRule, max_violations int) !ArchReport {
	if !graph.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized dependency graph')
	}
	if max_violations <= 0 || rules.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid check_rules config')
	}
	for rule in rules {
		if rule.id == '' || rule.from_prefix == '' || rule.to_prefix == '' || rule.action == .unset
			|| rule.scope == .unset {
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid architecture rule')
		}
	}
	n := graph.nodes.len
	mut adj, mut in_deg := build_adj(n, graph.nodes, graph.edges)
	unsafe { in_deg.free() }
	defer {
		free_adj(mut adj)
	}
	mut ok := false
	init_cap := if max_violations < 64 { max_violations } else { 64 }
	mut violations := []RuleViolation{cap: init_cap}
	// violations is exclusively owned while growing; .noslices frees superseded
	// backing buffers past 64 under -gc none and is cleared before returning ArchReport.
	unsafe { violations.flags.set(.noslices) }
	defer {
		if !ok {
			for v in violations {
				unsafe {
					v.rule_id.free()
					v.from_module.free()
					v.to_module.free()
					v.via_module.free()
					v.reason.free()
				}
			}
			unsafe { violations.free() }
		}
	}
	mut visited := []bool{len: n, init: false}
	defer {
		unsafe { visited.free() }
	}
	mut first_hop := []int{len: n, init: -1}
	defer {
		unsafe { first_hop.free() }
	}
	mut queue := []int{cap: n}
	defer {
		unsafe { queue.free() }
	}

	for rule in rules {
		if rule.action == .deny {
			for u in 0 .. n {
				if !matches_prefix(graph.nodes[u], rule.from_prefix) {
					continue
				}
				if rule.scope == .direct_only {
					for v in adj[u] {
						if matches_prefix(graph.nodes[v], rule.to_prefix) {
							append_violation(mut violations, max_violations, rule, graph.nodes[u],
								graph.nodes[v], '')!
						}
					}
				} else {
					for i in 0 .. n {
						visited[i] = false
						first_hop[i] = -1
					}
					queue.clear()
					for v in adj[u] {
						if !visited[v] {
							visited[v] = true
							first_hop[v] = v
							queue << v
						}
					}
					mut head := 0
					for head < queue.len {
						cur := queue[head]
						head++
						for nxt in adj[cur] {
							if !visited[nxt] {
								visited[nxt] = true
								first_hop[nxt] = first_hop[cur]
								queue << nxt
							}
						}
					}
					for v in 0 .. n {
						if visited[v] && matches_prefix(graph.nodes[v], rule.to_prefix) {
							via := if first_hop[v] >= 0 && first_hop[v] != v {
								graph.nodes[first_hop[v]]
							} else {
								''
							}
							append_violation(mut violations, max_violations, rule, graph.nodes[u],
								graph.nodes[v], via)!
						}
					}
				}
			}
		} else if rule.action == .allow {
			for u in 0 .. n {
				if !matches_prefix(graph.nodes[u], rule.from_prefix) {
					continue
				}
				if rule.scope == .direct_only {
					for v in adj[u] {
						if !is_allowed_target(rules, graph.nodes[u], graph.nodes[v]) {
							append_violation(mut violations, max_violations, rule, graph.nodes[u],
								graph.nodes[v], '')!
						}
					}
				} else {
					for i in 0 .. n {
						visited[i] = false
						first_hop[i] = -1
					}
					queue.clear()
					for v in adj[u] {
						if !visited[v] {
							visited[v] = true
							first_hop[v] = v
							queue << v
						}
					}
					mut head := 0
					for head < queue.len {
						cur := queue[head]
						head++
						for nxt in adj[cur] {
							if !visited[nxt] {
								visited[nxt] = true
								first_hop[nxt] = first_hop[cur]
								queue << nxt
							}
						}
					}
					for v in 0 .. n {
						if visited[v] && !is_allowed_target(rules, graph.nodes[u], graph.nodes[v]) {
							via := if first_hop[v] >= 0 && first_hop[v] != v {
								graph.nodes[first_hop[v]]
							} else {
								''
							}
							append_violation(mut violations, max_violations, rule, graph.nodes[u],
								graph.nodes[v], via)!
						}
					}
				}
			}
		}
	}

	unsafe { violations.flags.clear(.noslices) }
	ok = true
	return ArchReport{
		violations:  violations
		initialized: true
	}
}

// is_valid reports whether r is initialized.
pub fn (r &ArchReport) is_valid() bool {
	return r.initialized
}

// passed reports whether zero rule violations occurred.
pub fn (r &ArchReport) passed() bool {
	return r.initialized && r.violations.len == 0
}

// violation_count returns the number of recorded violations.
pub fn (r &ArchReport) violation_count() int {
	return r.violations.len
}

// violation_at returns a non-owning borrowed view of violation at index.
pub fn (r &ArchReport) violation_at(index int) !RuleViolation {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized arch report')
	}
	if index < 0 || index >= r.violations.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'violation index out of bounds')
	}
	return r.violations[index]
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut r ArchReport) destroy() {
	if !r.initialized {
		return
	}
	free_violations(mut r.violations)
	r.initialized = false
}

// UnsafeAuditConfig configures confinement rules for lexical unsafe/FFI auditing.
pub struct UnsafeAuditConfig {
pub:
	confinement     ConfinementPolicy
	c_ffi_policy    CFfiPolicy
	allowed_modules []string
	max_sites       int
}

// validate rejects unset confinement/FFI policies, non-positive max_sites, or empty allowlist under allowlist_only.
pub fn (c UnsafeAuditConfig) validate() ! {
	if c.confinement == .unset || c.c_ffi_policy == .unset || c.max_sites <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid unsafe audit config')
	}
	if c.confinement == .allowlist_only && c.allowed_modules.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'allowlist_only requires non-empty allowed_modules')
	}
}

// UnsafeAuditReport holds lexical unsafe/FFI audit findings.
pub struct UnsafeAuditReport {
mut:
	sites       []inspect.UnsafeSite
	unconfined  int
	initialized bool
}

fn is_module_allowed(mod_name string, allowed []string) bool {
	for a in allowed {
		if a != '' && matches_prefix(mod_name, a) {
			return true
		}
	}
	return false
}

// audit_unsafe inspects all unsafe/FFI sites in proj against confinement policy.
pub fn audit_unsafe(proj &inspect.Project, cfg UnsafeAuditConfig) !UnsafeAuditReport {
	if !proj.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized project')
	}
	cfg.validate()!

	raw_site_cnt := proj.unsafe_site_count()
	decl_cnt := proj.decl_count()
	mut c_decl_cnt := 0
	for i in 0 .. decl_cnt {
		d := proj.decl_at(i)!
		if d.kind == .c_fn_decl {
			c_decl_cnt++
		}
	}
	total_cnt := raw_site_cnt + c_decl_cnt
	if total_cnt > cfg.max_sites {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'unsafe site count exceeds max_sites')
	}

	mut ok := false
	mut sites := []inspect.UnsafeSite{cap: total_cnt}
	defer {
		if !ok {
			for s in sites {
				unsafe { s.symbol.free() }
			}
			unsafe { sites.free() }
		}
	}
	mut unconfined := 0

	for i in 0 .. raw_site_cnt {
		s := proj.unsafe_site_at(i)!
		f := proj.file_at(s.file_index)!
		mut confined := match cfg.confinement {
			.deny_all { false }
			.allowlist_only { is_module_allowed(f.module_name, cfg.allowed_modules) }
			.unset { false }
		}
		if cfg.c_ffi_policy == .forbid_c_ffi && s.kind == .c_call {
			confined = false
		}
		if !confined {
			unconfined++
		}
		sites << inspect.UnsafeSite{
			id:                s.id
			file_index:        s.file_index
			enclosing_decl_id: s.enclosing_decl_id
			kind:              s.kind
			symbol:            clone_str(s.symbol)
			span:              s.span
		}
	}

	for i in 0 .. decl_cnt {
		d := proj.decl_at(i)!
		if d.kind != .c_fn_decl {
			continue
		}
		f := proj.file_at(d.file_index)!
		mut confined := match cfg.confinement {
			.deny_all { false }
			.allowlist_only { is_module_allowed(f.module_name, cfg.allowed_modules) }
			.unset { false }
		}
		if cfg.c_ffi_policy == .forbid_c_ffi {
			confined = false
		}
		if !confined {
			unconfined++
		}
		sites << inspect.UnsafeSite{
			id:                d.id
			file_index:        d.file_index
			enclosing_decl_id: d.id
			kind:              .c_call
			symbol:            clone_str(d.name)
			span:              d.span
		}
	}

	ok = true
	return UnsafeAuditReport{
		sites:       sites
		unconfined:  unconfined
		initialized: true
	}
}

// is_valid reports whether r is initialized.
pub fn (r &UnsafeAuditReport) is_valid() bool {
	return r.initialized
}

// total_sites returns total observed unsafe/FFI sites.
pub fn (r &UnsafeAuditReport) total_sites() int {
	return r.sites.len
}

// unconfined_count returns the count of sites outside allowed_modules or disallowed C FFI.
pub fn (r &UnsafeAuditReport) unconfined_count() int {
	return r.unconfined
}

// passed reports whether unconfined_count() == 0.
pub fn (r &UnsafeAuditReport) passed() bool {
	return r.initialized && r.unconfined == 0
}

// site_at returns a borrowed view of unsafe site at index.
pub fn (r &UnsafeAuditReport) site_at(index int) !inspect.UnsafeSite {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized unsafe audit report')
	}
	if index < 0 || index >= r.sites.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'site index out of bounds')
	}
	return r.sites[index]
}

// claims_complete_safety always returns false.
pub fn (r &UnsafeAuditReport) claims_complete_safety() bool {
	return false
}

// destroy releases all owned memory idempotently under -gc none.
pub fn (mut r UnsafeAuditReport) destroy() {
	if !r.initialized {
		return
	}
	free_unsafe_sites(mut r.sites)
	r.unconfined = 0
	r.initialized = false
}
