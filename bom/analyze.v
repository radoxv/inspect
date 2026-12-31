module bom

import base.errors

// GraphMetrics summarizes BOM dependency graph structure and acyclicity.
// When has_dag_metrics is false (missing deps or cycle), transitive_pairs_count
// and max_dag_depth are unavailable (0) and serialize as JSON null.
pub struct GraphMetrics {
pub:
	acyclic                bool
	complete               bool
	nodes_count            int
	direct_edges_count     int
	has_dag_metrics        bool
	transitive_pairs_count int
	max_dag_depth          int
}

// MissingDependencyView is a non-owning view of one unresolved BOM dependency edge.
pub struct MissingDependencyView {
pub:
	module_name        string
	missing_dependency string
	path_text          string
}

// UnattestedPathView is a non-owning view of the shortest path from a module
// to a reachable slsa_attested=false module (including self at hops=0).
pub struct UnattestedPathView {
pub:
	target_module string
	path          []string
	path_text     string
	hops          int
}

// ModuleAttestationChainView is a non-owning view of one module's declarative
// transitive attestation chain. signature_check is always .not_run.
pub struct ModuleAttestationChainView {
pub:
	module_name          string
	transitive_dep_count int
	self_attested        bool
	all_flags            bool
	signature_check      SignatureCheckStatus
	unattested_paths     []UnattestedPathView
}

// AcceptedExceptionView is a non-owning view of an unattested module matched by policy.
pub struct AcceptedExceptionView {
pub:
	module_name string
	tag         string
	provenance  string
	reason      string
}

// UnexpectedUnattestedView is a non-owning view of an unattested module rejected by policy.
pub struct UnexpectedUnattestedView {
pub:
	module_name string
	tag         string
	provenance  string
	detail      string
}

// StaleExceptionView is a non-owning view of a policy exception no longer matching an unattested BOM entry.
pub struct StaleExceptionView {
pub:
	module_name string
	tag         string
	provenance  string
	status      StaleExceptionStatus
	current_tag string
}

// AttestationSummary summarizes declarative BOM attestation flags and policy checks.
// signature_check is always .not_run when initialized.
pub struct AttestationSummary {
pub:
	mode                          AttestationMode
	signature_check               SignatureCheckStatus
	policy_loaded                 bool
	declared_attested_count       int
	declared_unattested_count     int
	has_chain_metrics             bool
	all_positive_chains_count     int
	chains_with_unattested_count  int
	accepted_historical_count     int
	unexpected_unattested_count   int
	stale_policy_exceptions_count int
}

// ScenarioCoverageView is a non-owning view of one clean-room smoke scenario's coverage.
pub struct ScenarioCoverageView {
pub:
	name                   string
	root_modules           []string
	has_installed          bool
	installed_modules      []string
	exercised_modules      []string
	installed_only_modules []string
}

// SmokeSummary summarizes aggregate installed vs exercised clean-room smoke coverage.
pub struct SmokeSummary {
pub:
	scenario_count             int
	require_full_installed     bool
	require_full_exercised     bool
	total_modules              int
	has_installed_union        bool
	installed_union_count      int
	missing_installed_count    int
	installed_only_union_count int
	exercised_union_count      int
	missing_exercised_count    int
}

// BomDiagnosticView is a non-owning view of one fail-closed gate diagnostic.
pub struct BomDiagnosticView {
pub:
	kind    DiagnosticKind
	subject string
	detail  string
}

struct MissingDepOwned {
mut:
	module_name        string
	missing_dependency string
	path_text          string
}

struct UnattestedPathOwned {
mut:
	target_module string
	path          []string
	path_text     string
	hops          int
}

struct ModuleChainOwned {
mut:
	module_name          string
	transitive_dep_count int
	self_attested        bool
	all_flags            bool
	paths                []UnattestedPathView
}

struct AcceptedExceptionOwned {
mut:
	module_name string
	tag         string
	provenance  string
	reason      string
}

struct UnexpectedUnattestedOwned {
mut:
	module_name string
	tag         string
	provenance  string
	detail      string
}

struct StaleExceptionOwned {
mut:
	module_name string
	tag         string
	provenance  string
	status      StaleExceptionStatus
	current_tag string
}

struct ScenarioCoverageOwned {
mut:
	name                   string
	root_modules           []string
	has_installed          bool
	installed_modules      []string
	exercised_modules      []string
	installed_only_modules []string
}

struct DiagnosticOwned {
mut:
	kind    DiagnosticKind
	subject string
	detail  string
}

// BomReport is a single-owner result of analyze(), holding graph metrics,
// declarative attestation chains, clean-room smoke coverage, and diagnostics.
// Call destroy() idempotently under -gc none.
pub struct BomReport {
mut:
	input_bom            string
	input_workflow       string
	input_policy         string
	input_smoke_job      string
	graph                GraphMetrics
	missing_deps         []MissingDepOwned
	shortest_cycle_nodes []string
	shortest_cycle_str   string
	att_mode             AttestationMode
	policy_loaded        bool
	declared_attested    []string
	declared_unattested  []string
	has_chain_metrics    bool
	all_positive         []string
	chains_unattested    int
	module_chains        []ModuleChainOwned
	accepted_excs        []AcceptedExceptionOwned
	unexpected_unatt     []UnexpectedUnattestedOwned
	stale_excs           []StaleExceptionOwned
	smoke_summary_val    SmokeSummary
	installed_union_mod  []string
	missing_inst_mod     []string
	installed_only_mod   []string
	exercised_union_mod  []string
	missing_ex_mod       []string
	scenario_reports     []ScenarioCoverageOwned
	diagnostics          []DiagnosticOwned
	initialized          bool
}

fn free_missing_deps(mut xs []MissingDepOwned) {
	for x in xs {
		free_str(x.module_name)
		free_str(x.missing_dependency)
		free_str(x.path_text)
	}
	unsafe { xs.free() }
	xs = []MissingDepOwned{}
}

fn free_unattested_paths(mut ps []UnattestedPathView) {
	for p in ps {
		free_str(p.target_module)
		free_str(p.path_text)
		for s in p.path {
			free_str(s)
		}
		unsafe { (&array(&p.path)).free() }
	}
	unsafe { ps.free() }
	ps = []UnattestedPathView{}
}

fn free_module_chains(mut cs []ModuleChainOwned) {
	for mut c in cs {
		free_str(c.module_name)
		free_unattested_paths(mut c.paths)
	}
	unsafe { cs.free() }
	cs = []ModuleChainOwned{}
}

fn free_accepted_excs(mut xs []AcceptedExceptionOwned) {
	for x in xs {
		free_str(x.module_name)
		free_str(x.tag)
		free_str(x.provenance)
		free_str(x.reason)
	}
	unsafe { xs.free() }
	xs = []AcceptedExceptionOwned{}
}

fn free_unexpected_unatt(mut xs []UnexpectedUnattestedOwned) {
	for x in xs {
		free_str(x.module_name)
		free_str(x.tag)
		free_str(x.provenance)
		free_str(x.detail)
	}
	unsafe { xs.free() }
	xs = []UnexpectedUnattestedOwned{}
}

fn free_stale_excs(mut xs []StaleExceptionOwned) {
	for x in xs {
		free_str(x.module_name)
		free_str(x.tag)
		free_str(x.provenance)
		free_str(x.current_tag)
	}
	unsafe { xs.free() }
	xs = []StaleExceptionOwned{}
}

fn free_scenario_reports(mut xs []ScenarioCoverageOwned) {
	for mut x in xs {
		free_str(x.name)
		free_string_slice(mut x.root_modules)
		free_string_slice(mut x.installed_modules)
		free_string_slice(mut x.exercised_modules)
		free_string_slice(mut x.installed_only_modules)
	}
	unsafe { xs.free() }
	xs = []ScenarioCoverageOwned{}
}

fn free_diagnostics(mut xs []DiagnosticOwned) {
	for x in xs {
		free_str(x.subject)
		free_str(x.detail)
	}
	unsafe { xs.free() }
	xs = []DiagnosticOwned{}
}

fn popcount_u64(x u64) int {
	mut v := x
	v = v - ((v >> 1) & u64(0x5555555555555555))
	v = (v & u64(0x3333333333333333)) + ((v >> 2) & u64(0x3333333333333333))
	v = (v + (v >> 4)) & u64(0x0f0f0f0f0f0f0f0f)
	return int((v * u64(0x0101010101010101)) >> 56)
}

@[inline]
fn bit_set(mut bits []u64, row_off int, idx int) {
	bits[row_off + (idx >> 6)] |= (u64(1) << u64(idx & 63))
}

@[inline]
fn bit_get(bits []u64, row_off int, idx int) bool {
	return (bits[row_off + (idx >> 6)] & (u64(1) << u64(idx & 63))) != 0
}

fn count_bitset_row(bits []u64, row_off int, words int) int {
	mut total := 0
	for w in 0 .. words {
		total += popcount_u64(bits[row_off + w])
	}
	return total
}

fn int_slice_lex_less(a []int, b []int, len int) bool {
	for i in 0 .. len {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

fn contains_int_sorted(arr []int, target int) bool {
	mut lo := 0
	mut hi := arr.len - 1
	for lo <= hi {
		mid := lo + (hi - lo) / 2
		if arr[mid] == target {
			return true
		}
		if arr[mid] < target {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return false
}

struct ReportBudget {
	max u64
mut:
	used u64
}

fn (mut b ReportBudget) charge(extra u64) ! {
	if extra > b.max || b.used > b.max - extra {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'materialized bom report exceeds max_json_bytes budget')
	}
	b.used += extra
}

fn (mut b ReportBudget) charge_array(count int, elem_size u64) ! {
	if count <= 0 || elem_size == 0 {
		return
	}
	c := u64(count)
	max_alloc_elems := (u64(max_int) - 31) / elem_size
	if c > max_alloc_elems || c > b.max / elem_size {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'materialized bom report exceeds max_json_bytes budget')
	}
	b.charge(c * elem_size)!
}

fn (mut b ReportBudget) charge_str(s string) ! {
	if s == '' {
		return
	}
	b.charge(u64(s.len) + 1)!
}

fn (mut b ReportBudget) charge_str_len(n int) ! {
	if n <= 0 {
		return
	}
	b.charge(u64(n) + 1)!
}

fn (mut b ReportBudget) charge_str_slice(ss []string) ! {
	b.charge_array(ss.len, u64(sizeof(string)))!
	for s in ss {
		b.charge_str(s)!
	}
}

// reserve_diag_budget validates diagnostic count limits, charges exact backing-capacity
// growth delta plus subject/detail string bytes BEFORE any diagnostic string is allocated,
// and grows diags explicitly without leaking superseded buffers under -gc none.
fn reserve_diag_budget(mut diags []DiagnosticOwned, max_diags int, mut budget ReportBudget, subject_len int, detail_len int) ! {
	if diags.len >= max_diags {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'diagnostic count exceeds max_diagnostics')
	}
	mut need_grow := false
	mut new_cap := diags.cap
	if diags.len == diags.cap {
		need_grow = true
		new_cap = if diags.cap == 0 {
			1
		} else if diags.cap > max_diags / 2 {
			max_diags
		} else {
			diags.cap * 2
		}
		if new_cap <= diags.len {
			new_cap = diags.len + 1
		}
		delta := new_cap - diags.cap
		budget.charge_array(delta, u64(sizeof(DiagnosticOwned)))!
	}
	budget.charge_str_len(subject_len)!
	budget.charge_str_len(detail_len)!
	if need_grow {
		mut next := []DiagnosticOwned{cap: new_cap}
		if diags.len > 0 {
			unsafe {
				C.memcpy(next.data, diags.data, u64(diags.len) * u64(sizeof(DiagnosticOwned)))
				next.len = diags.len
			}
		}
		unsafe {
			old := diags
			diags = next
			if old.cap > 0 {
				(&array(&old)).free()
			}
		}
	}
}

fn push_reserved_diag(mut diags []DiagnosticOwned, kind DiagnosticKind, subject string, detail string) {
	diags << DiagnosticOwned{
		kind:    kind
		subject: subject
		detail:  detail
	}
}

// find_shortest_cycle_indices returns the lexicographically smallest shortest
// directed cycle [v0, ..., vk-1, v0] iteratively, or an empty slice if acyclic.
fn find_shortest_cycle_indices(n int, adj [][]int) []int {
	// Length-1 self-loops are strictly shortest.
	for u in 0 .. n {
		if contains_int_sorted(adj[u], u) {
			mut self_cyc := []int{cap: 2}
			self_cyc << u
			self_cyc << u
			return self_cyc
		}
	}

	mut dist := []int{len: n, init: -1}
	mut parent := []int{len: n, init: -1}
	mut queue := []int{len: n, init: 0}
	mut cand := []int{len: n + 1, init: 0}
	mut best := []int{len: n + 1, init: 0}
	defer {
		unsafe {
			dist.free()
			parent.free()
			queue.free()
			cand.free()
			best.free()
		}
	}

	mut best_edges := n + 1
	mut best_len := 0

	for start in 0 .. n {
		for i := start; i < n; i++ {
			dist[i] = -1
			parent[i] = -1
		}
		dist[start] = 0
		mut q_head := 0
		mut q_tail := 0
		queue[q_tail] = start
		q_tail++

		for q_head < q_tail {
			curr := queue[q_head]
			q_head++
			d := dist[curr]
			if d + 1 > best_edges {
				break
			}
			for nxt in adj[curr] {
				if nxt < start {
					continue
				}
				if nxt == start {
					edges := d + 1
					clen := edges + 1
					cand[edges] = start
					mut node := curr
					mut pos := d
					for pos > 0 {
						cand[pos] = node
						node = parent[node]
						pos--
					}
					cand[0] = start
					if best_len == 0 || edges < best_edges
						|| (edges == best_edges && int_slice_lex_less(cand, best, clen)) {
						for k in 0 .. clen {
							best[k] = cand[k]
						}
						best_edges = edges
						best_len = clen
					}
					continue
				}
				if dist[nxt] < 0 && d + 1 < best_edges {
					dist[nxt] = d + 1
					parent[nxt] = curr
					queue[q_tail] = nxt
					q_tail++
				}
			}
		}
	}

	if best_len == 0 {
		return []int{}
	}
	mut out := []int{cap: best_len}
	for i in 0 .. best_len {
		out << best[i]
	}
	return out
}

// compute_closures_iterative runs iterative Kahn topological order on the reversed
// dependency graph to compute bitset transitive closures and max DAG depth.
fn compute_closures_iterative(n int, adj [][]int, words int) !([]u64, int, int) {
	mut rev_counts := []int{len: n, init: 0}
	mut out_deg := []int{len: n, init: 0}
	for u in 0 .. n {
		out_deg[u] = adj[u].len
		for v in adj[u] {
			rev_counts[v]++
		}
	}
	mut rev_adj := [][]int{len: n, init: []int{}}
	for i in 0 .. n {
		if rev_counts[i] > 0 {
			rev_adj[i] = []int{cap: rev_counts[i]}
		}
	}
	for u in 0 .. n {
		for v in adj[u] {
			rev_adj[v] << u
		}
	}

	mut queue := []int{len: n, init: 0}
	mut depths := []int{len: n, init: 0}
	mut closures := []u64{len: n * words, init: u64(0)}
	mut ok := false
	defer {
		for mut row in rev_adj {
			unsafe { row.free() }
		}
		unsafe {
			(&array(&rev_adj)).free()
			rev_counts.free()
			out_deg.free()
			queue.free()
			depths.free()
		}
		if !ok {
			unsafe { closures.free() }
		}
	}

	mut q_head := 0
	mut q_tail := 0
	for u in 0 .. n {
		if out_deg[u] == 0 {
			queue[q_tail] = u
			q_tail++
		}
	}

	mut max_depth := 0
	mut transitive_pairs := 0
	for q_head < q_tail {
		u := queue[q_head]
		q_head++
		u_off := u * words
		mut max_child := -1
		for dep in adj[u] {
			bit_set(mut closures, u_off, dep)
			dep_off := dep * words
			for w in 0 .. words {
				closures[u_off + w] |= closures[dep_off + w]
			}
			if depths[dep] > max_child {
				max_child = depths[dep]
			}
		}
		d := max_child + 1
		depths[u] = d
		if d > max_depth {
			max_depth = d
		}
		row_cnt := count_bitset_row(closures, u_off, words)
		if row_cnt > max_int - transitive_pairs {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'transitive pair count overflow')
		}
		transitive_pairs += row_cnt
		for parent in rev_adj[u] {
			out_deg[parent]--
			if out_deg[parent] == 0 {
				queue[q_tail] = parent
				q_tail++
			}
		}
	}

	ok = true
	return closures, max_depth, transitive_pairs
}

fn build_unattested_path_view(libs []LibraryEntry, start int, target int, dist_val int, parent []int, mut budget ReportBudget) !UnattestedPathView {
	if target == start {
		name := libs[start].module_name
		// Exact retained storage: path array (1 string) + 3 cloned NUL-terminated strings
		// (UnattestedPathView record itself was pre-charged by caller before allocating paths[]).
		budget.charge_array(1, u64(sizeof(string)))!
		budget.charge_str(name)!
		budget.charge_str(name)!
		budget.charge_str(name)!
		mut p := []string{cap: 1}
		p << clone_str(name)
		return UnattestedPathView{
			target_module: clone_str(name)
			path:          p
			path_text:     clone_str(name)
			hops:          0
		}
	}
	plen := dist_val + 1
	max_int_elems := int((u64(max_int) - 31) / u64(sizeof(int)))
	if plen > max_int_elems {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'attestation path length exceeds allocator limit')
	}
	// Pre-walk parent chain without allocating to compute exact retained byte cost first.
	mut cur_chk := target
	mut step_chk := plen - 1
	mut name_bytes := u64(0)
	for step_chk >= 0 {
		cur_len := u64(libs[cur_chk].module_name.len)
		if cur_len > budget.max || name_bytes > budget.max - cur_len {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'materialized bom report exceeds max_json_bytes budget')
		}
		name_bytes += cur_len
		cur_chk = parent[cur_chk]
		step_chk--
	}
	// Exact retained storage for non-singleton path:
	// - path []string descriptors: plen * sizeof(string)
	// - cloned path strings with NUL terminators: name_bytes + plen
	// - path_text with ' -> ' separators + NUL terminator: name_bytes + dist_val*4 + 1
	// - target_module clone + NUL terminator: libs[target].len + 1
	budget.charge_array(plen, u64(sizeof(string)))!
	budget.charge(name_bytes)!
	budget.charge(u64(plen))!
	budget.charge(name_bytes)!
	budget.charge_array(dist_val, u64(4))!
	budget.charge(u64(1))!
	budget.charge_str(libs[target].module_name)!

	mut idx_chain := []int{len: plen, init: 0}
	defer {
		unsafe { idx_chain.free() }
	}
	mut cur := target
	mut pos := plen - 1
	for pos >= 0 {
		idx_chain[pos] = cur
		cur = parent[cur]
		pos--
	}

	mut p := []string{cap: plen}
	mut ok := false
	defer {
		if !ok {
			for s in p {
				free_str(s)
			}
			unsafe { (&array(&p)).free() }
		}
	}
	for id in idx_chain {
		p << clone_str(libs[id].module_name)
	}
	pt := join_strings_with_sep(p, ' -> ')!
	ok = true
	return UnattestedPathView{
		target_module: clone_str(libs[target].module_name)
		path:          p
		path_text:     pt
		hops:          dist_val
	}
}

fn build_module_chain_for_node(libs []LibraryEntry, m int, adj [][]int, closures []u64, words int, mut bfs_dist []int, mut bfs_parent []int, mut bfs_queue []int, mut budget ReportBudget) !ModuleChainOwned {
	n := libs.len
	m_off := m * words
	dep_count := count_bitset_row(closures, m_off, words)

	budget.charge_str(libs[m].module_name)!

	// Count reachable unattested targets first to pre-check record budget before allocating.
	mut unatt_count := if !libs[m].slsa_attested { 1 } else { 0 }
	for t in 0 .. n {
		if !libs[t].slsa_attested && bit_get(closures, m_off, t) {
			unatt_count++
		}
	}

	if unatt_count == 0 {
		return ModuleChainOwned{
			module_name:          clone_str(libs[m].module_name)
			transitive_dep_count: dep_count
			self_attested:        libs[m].slsa_attested
			all_flags:            true
			paths:                []UnattestedPathView{}
		}
	}

	// Reserve backing-array storage for all UnattestedPathView records BEFORE allocating paths[].
	budget.charge_array(unatt_count, u64(sizeof(UnattestedPathView)))!

	for i in 0 .. n {
		bfs_dist[i] = -1
		bfs_parent[i] = -1
	}
	bfs_dist[m] = 0
	mut q_head := 0
	mut q_tail := 0
	bfs_queue[q_tail] = m
	q_tail++
	for q_head < q_tail {
		u := bfs_queue[q_head]
		q_head++
		du := bfs_dist[u]
		for v in adj[u] {
			if bfs_dist[v] < 0 {
				bfs_dist[v] = du + 1
				bfs_parent[v] = u
				bfs_queue[q_tail] = v
				q_tail++
			}
		}
	}

	mut paths := []UnattestedPathView{cap: unatt_count}
	mut ok := false
	defer {
		if !ok {
			for p in paths {
				free_str(p.target_module)
				free_str(p.path_text)
				for s in p.path {
					free_str(s)
				}
				unsafe { (&array(&p.path)).free() }
			}
			unsafe { paths.free() }
		}
	}
	for t in 0 .. n {
		if !libs[t].slsa_attested && (t == m || bit_get(closures, m_off, t)) {
			paths << build_unattested_path_view(libs, m, t, bfs_dist[t], bfs_parent, mut
				budget)!
		}
	}

	ok = true
	return ModuleChainOwned{
		module_name:          clone_str(libs[m].module_name)
		transitive_dep_count: dep_count
		self_attested:        libs[m].slsa_attested
		all_flags:            false
		paths:                paths
	}
}

fn charge_bitset_module_names(libs []LibraryEntry, bits []u64, row_off int, words int, mut budget ReportBudget) ! {
	cnt := count_bitset_row(bits, row_off, words)
	budget.charge_array(cnt, u64(sizeof(string)))!
	for i in 0 .. libs.len {
		if bit_get(bits, row_off, i) {
			budget.charge_str(libs[i].module_name)!
		}
	}
}

fn charge_bitset_diff_names(libs []LibraryEntry, lhs []u64, rhs []u64, words int, mut budget ReportBudget) ! {
	mut cnt := 0
	for w in 0 .. words {
		cnt += popcount_u64(lhs[w] & ~rhs[w])
	}
	budget.charge_array(cnt, u64(sizeof(string)))!
	for i in 0 .. libs.len {
		if bit_get(lhs, 0, i) && !bit_get(rhs, 0, i) {
			budget.charge_str(libs[i].module_name)!
		}
	}
}

fn charge_bitset_complement_names(libs []LibraryEntry, bits []u64, mut budget ReportBudget) ! {
	mut cnt := 0
	for i in 0 .. libs.len {
		if !bit_get(bits, 0, i) {
			cnt++
		}
	}
	budget.charge_array(cnt, u64(sizeof(string)))!
	for i in 0 .. libs.len {
		if !bit_get(bits, 0, i) {
			budget.charge_str(libs[i].module_name)!
		}
	}
}

fn bitset_to_module_names(libs []LibraryEntry, bits []u64, row_off int, words int) []string {
	cnt := count_bitset_row(bits, row_off, words)
	if cnt == 0 {
		return []string{}
	}
	mut out := []string{cap: cnt}
	for i in 0 .. libs.len {
		if bit_get(bits, row_off, i) {
			out << clone_str(libs[i].module_name)
		}
	}
	return out
}

fn bitset_diff_to_module_names(libs []LibraryEntry, lhs []u64, rhs []u64, words int) []string {
	mut cnt := 0
	for w in 0 .. words {
		cnt += popcount_u64(lhs[w] & ~rhs[w])
	}
	if cnt == 0 {
		return []string{}
	}
	mut out := []string{cap: cnt}
	for i in 0 .. libs.len {
		if bit_get(lhs, 0, i) && !bit_get(rhs, 0, i) {
			out << clone_str(libs[i].module_name)
		}
	}
	return out
}

fn bitset_complement_to_module_names(libs []LibraryEntry, bits []u64) []string {
	n := libs.len
	mut cnt := 0
	for i in 0 .. n {
		if !bit_get(bits, 0, i) {
			cnt++
		}
	}
	if cnt == 0 {
		return []string{}
	}
	mut out := []string{cap: cnt}
	for i in 0 .. n {
		if !bit_get(bits, 0, i) {
			out << clone_str(libs[i].module_name)
		}
	}
	return out
}

fn unexpected_detail_len(has_exc bool, exc HistoricalExceptionOwned, entry LibraryEntry) !int {
	if !has_exc {
		return 'not listed in policy historical_attestation_exceptions'.len
	}
	mut n := 'policy pins '.len
	n = checked_add_len(n, exc.tag.len)!
	n = checked_add_len(n, ' ('.len)!
	n = checked_add_len(n, exc.provenance.len)!
	n = checked_add_len(n, '), BOM has '.len)!
	n = checked_add_len(n, entry.tag.len)!
	n = checked_add_len(n, ' ('.len)!
	n = checked_add_len(n, entry.provenance.len)!
	n = checked_add_len(n, ')'.len)!
	return n
}

fn unexpected_diag_len(entry LibraryEntry, detail_len int) !int {
	mut n := 'Unexpected unattested BOM module '.len
	n = checked_add_len(n, entry.module_name.len)!
	n = checked_add_len(n, 1)! // '@'
	n = checked_add_len(n, entry.tag.len)!
	n = checked_add_len(n, ' ('.len)!
	n = checked_add_len(n, entry.provenance.len)!
	n = checked_add_len(n, '): '.len)!
	n = checked_add_len(n, detail_len)!
	return n
}

fn scenario_list_diag_len(prefix string, sc_name string, mid string, items []string) !int {
	qlen := py_repr_len(sc_name)!
	llen := py_str_list_len(items)!
	mut n := checked_add_len(prefix.len, qlen)!
	n = checked_add_len(n, mid.len)!
	n = checked_add_len(n, llen)!
	return n
}

fn coverage_incomplete_diag_len(label string, covered int, total int, missing []string) !int {
	jlen := joined_str_len(missing, 2)!
	mut n := checked_add_len(label.len, ' ('.len)!
	n = checked_add_len(n, int_dec_len(covered))!
	n = checked_add_len(n, 1)! // '/'
	n = checked_add_len(n, int_dec_len(total))!
	n = checked_add_len(n, '): missing '.len)!
	n = checked_add_len(n, jlen)!
	return n
}

fn build_unexpected_detail(has_exc bool, exc HistoricalExceptionOwned, entry LibraryEntry) !string {
	if !has_exc {
		return 'not listed in policy historical_attestation_exceptions'.clone()
	}
	parts := [
		'policy pins ',
		exc.tag,
		' (',
		exc.provenance,
		'), BOM has ',
		entry.tag,
		' (',
		entry.provenance,
		')',
	]
	defer {
		unsafe { (&array(&parts)).free() }
	}
	return concat_str_parts(parts)
}

fn format_unexpected_diag(entry LibraryEntry, detail string) !string {
	parts := [
		'Unexpected unattested BOM module ',
		entry.module_name,
		'@',
		entry.tag,
		' (',
		entry.provenance,
		'): ',
		detail,
	]
	defer {
		unsafe { (&array(&parts)).free() }
	}
	return concat_str_parts(parts)
}

fn format_missing_dep_diag(path_text string) !string {
	parts := ['Missing BOM dependency: ', path_text]
	defer {
		unsafe { (&array(&parts)).free() }
	}
	return concat_str_parts(parts)
}

fn format_cycle_diag(cycle_text string) !string {
	parts := ['Dependency cycle detected (minimal path): ', cycle_text]
	defer {
		unsafe { (&array(&parts)).free() }
	}
	return concat_str_parts(parts)
}

fn format_removed_exc_diag(mod_name string) !string {
	qmod := format_py_repr(mod_name)!
	defer {
		free_str(qmod)
	}
	parts := ['Policy historical_attestation_exceptions references module ', qmod, ' not present in BOM']
	defer {
		unsafe { (&array(&parts)).free() }
	}
	return concat_str_parts(parts)
}

fn format_strict_stale_diag(mod_name string, cur_tag string) !string {
	qmod := format_py_repr(mod_name)!
	defer {
		free_str(qmod)
	}
	parts := ['Strict attestation gate: stale policy exception for ', qmod, ' (now attested at ',
		cur_tag, ')']
	defer {
		unsafe { (&array(&parts)).free() }
	}
	return concat_str_parts(parts)
}

fn format_strict_unatt_diag(unatt []string) !string {
	cnt_s := format_int_to_owned(unatt.len)
	defer {
		free_str(cnt_s)
	}
	joined := join_strings_with_sep(unatt, ', ')!
	defer {
		free_str(joined)
	}
	parts := [
		'Strict attestation gate failed: ',
		cnt_s,
		' BOM module(s) have slsa_attested=false: ',
		joined,
	]
	defer {
		unsafe { (&array(&parts)).free() }
	}
	return concat_str_parts(parts)
}

fn format_scenario_list_diag(prefix string, sc_name string, mid string, items []string) !string {
	qname := format_py_repr(sc_name)!
	defer {
		free_str(qname)
	}
	joined := format_py_str_list(items)!
	defer {
		free_str(joined)
	}
	parts := [prefix, qname, mid, joined]
	defer {
		unsafe { (&array(&parts)).free() }
	}
	return concat_str_parts(parts)
}

fn format_coverage_incomplete_diag(label string, covered int, total int, missing []string) !string {
	cov_s := format_int_to_owned(covered)
	tot_s := format_int_to_owned(total)
	defer {
		free_str(cov_s)
		free_str(tot_s)
	}
	joined := join_strings_with_sep(missing, ', ')!
	defer {
		free_str(joined)
	}
	parts := [label, ' (', cov_s, '/', tot_s, '): missing ', joined]
	defer {
		unsafe { (&array(&parts)).free() }
	}
	return concat_str_parts(parts)
}

fn evaluate_one_scenario(libs []LibraryEntry, sc SmokeScenarioOwned, graph_valid bool, closures []u64, words int, mut inst_union []u64, mut ex_union []u64, mut diags []DiagnosticOwned, max_diags int, mut budget ReportBudget) !ScenarioCoverageOwned {
	budget.charge_str(sc.name)!
	budget.charge_str_slice(sc.root_modules)!
	budget.charge_str_slice(sc.exercised_modules)!

	mut unknown_roots := []string{cap: sc.root_modules.len}
	mut unknown_ex := []string{cap: sc.exercised_modules.len}
	mut sc_inst_bits := []u64{len: words, init: u64(0)}
	mut sc_ex_bits := []u64{len: words, init: u64(0)}
	defer {
		unsafe {
			(&array(&unknown_roots)).free()
			(&array(&unknown_ex)).free()
			sc_inst_bits.free()
			sc_ex_bits.free()
		}
	}

	for r in sc.root_modules {
		idx := find_lib_index(libs, r)
		if idx < 0 {
			unknown_roots << r
		}
	}
	sort_strings_lex(mut unknown_roots)
	if unknown_roots.len > 0 {
		dlen := scenario_list_diag_len('Smoke scenario ', sc.name, ' references unknown BOM root module(s): ',
			unknown_roots)!
		reserve_diag_budget(mut diags, max_diags, mut budget, sc.name.len, dlen)!
		detail := format_scenario_list_diag('Smoke scenario ', sc.name, ' references unknown BOM root module(s): ',
			unknown_roots)!
		push_reserved_diag(mut diags, .unknown_smoke_root, clone_str(sc.name), detail)
	}

	for ex in sc.exercised_modules {
		idx := find_lib_index(libs, ex)
		if idx < 0 {
			unknown_ex << ex
		} else {
			bit_set(mut sc_ex_bits, 0, idx)
			bit_set(mut ex_union, 0, idx)
		}
	}
	sort_strings_lex(mut unknown_ex)
	if unknown_ex.len > 0 {
		dlen := scenario_list_diag_len('Smoke scenario ', sc.name, ' references unknown BOM exercised module(s): ',
			unknown_ex)!
		reserve_diag_budget(mut diags, max_diags, mut budget, sc.name.len, dlen)!
		detail := format_scenario_list_diag('Smoke scenario ', sc.name, ' references unknown BOM exercised module(s): ',
			unknown_ex)!
		push_reserved_diag(mut diags, .unknown_smoke_exercised, clone_str(sc.name), detail)
	}

	mut has_installed := false
	mut installed := []string{}
	mut installed_only := []string{}
	mut ok := false
	defer {
		if !ok {
			free_string_slice(mut installed)
			free_string_slice(mut installed_only)
		}
	}

	if graph_valid && unknown_roots.len == 0 {
		has_installed = true
		for r in sc.root_modules {
			r_idx := find_lib_index(libs, r)
			bit_set(mut sc_inst_bits, 0, r_idx)
			r_off := r_idx * words
			for w in 0 .. words {
				sc_inst_bits[w] |= closures[r_off + w]
			}
		}
		for w in 0 .. words {
			inst_union[w] |= sc_inst_bits[w]
		}
		charge_bitset_module_names(libs, sc_inst_bits, 0, words, mut budget)!
		installed = bitset_to_module_names(libs, sc_inst_bits, 0, words)
		charge_bitset_diff_names(libs, sc_inst_bits, sc_ex_bits, words, mut budget)!
		installed_only = bitset_diff_to_module_names(libs, sc_inst_bits, sc_ex_bits, words)

		mut not_inst_ex := bitset_diff_to_module_names(libs, sc_ex_bits, sc_inst_bits,
			words)
		defer {
			free_string_slice(mut not_inst_ex)
		}
		if not_inst_ex.len > 0 {
			dlen := scenario_list_diag_len('Smoke scenario ', sc.name, ' declares exercised module(s) outside its installed BOM closure: ',
				not_inst_ex)!
			reserve_diag_budget(mut diags, max_diags, mut budget, sc.name.len, dlen)!
			detail := format_scenario_list_diag('Smoke scenario ', sc.name, ' declares exercised module(s) outside its installed BOM closure: ',
				not_inst_ex)!
			push_reserved_diag(mut diags, .exercised_outside_installed, clone_str(sc.name),
				detail)
		}
	}

	ok = true
	return ScenarioCoverageOwned{
		name:                   clone_str(sc.name)
		root_modules:           clone_string_slice(sc.root_modules)
		has_installed:          has_installed
		installed_modules:      installed
		exercised_modules:      clone_string_slice(sc.exercised_modules)
		installed_only_modules: installed_only
	}
}

fn validate_analysis_input(manifest &BomManifest, policy &CoveragePolicy, smoke &SmokeMatrix, opts AnalysisOptions, limits BomLimits) !int {
	if !manifest.initialized || !policy.initialized || !smoke.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized bom analysis input')
	}
	opts.validate()!
	limits.validate()!
	n := manifest.libraries.len
	if n > limits.max_nodes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'manifest nodes exceed max_nodes')
	}
	if manifest.direct_edges > limits.max_edges {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'manifest edges exceed max_edges')
	}
	if smoke.scenarios.len > limits.max_scenarios {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'smoke scenarios exceed max_scenarios')
	}
	for sc in smoke.scenarios {
		if sc.root_modules.len > limits.max_nodes || sc.exercised_modules.len > limits.max_nodes {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'smoke scenario modules exceed max_nodes')
		}
	}
	if policy.exceptions.len > limits.max_exceptions {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'policy exceptions exceed max_exceptions')
	}
	// Allocator-safe byte-size guards for closure []u64 matrix and graph []int scratch buffers.
	max_int_elems := int((u64(max_int) - 31) / u64(sizeof(int)))
	if n >= max_int_elems {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'node count exceeds allocator limit')
	}
	words := (n / 64) + (if (n % 64) != 0 { 1 } else { 0 })
	max_u64_elems := int((u64(max_int) - 31) / u64(sizeof(u64)))
	if words > 0 && n > max_u64_elems / words {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'transitive closure matrix byte size overflow')
	}
	return words
}

fn reserve_adjacency_rows(libs []LibraryEntry, mut adj [][]int) int {
	mut missing_count := 0
	for u in 0 .. libs.len {
		mut valid_deg := 0
		for dep in libs[u].dependencies {
			if find_lib_index(libs, dep) >= 0 {
				valid_deg++
			} else {
				missing_count++
			}
		}
		if valid_deg > 0 {
			adj[u] = []int{cap: valid_deg}
		}
	}
	return missing_count
}

fn free_analysis_adjacency(mut adj [][]int) {
	for mut row in adj {
		unsafe { row.free() }
	}
	unsafe { (&array(&adj)).free() }
}

fn reserve_report_storage(missing_count int, scenario_count int) BomReport {
	missing_deps := []MissingDepOwned{cap: missing_count}
	shortest_cycle_nodes := []string{}
	shortest_cycle_str := ''
	declared_attested := []string{}
	declared_unattested := []string{}
	all_positive := []string{}
	module_chains := []ModuleChainOwned{}
	accepted_excs := []AcceptedExceptionOwned{}
	unexpected_unatt := []UnexpectedUnattestedOwned{}
	stale_excs := []StaleExceptionOwned{}
	installed_union_mod := []string{}
	missing_inst_mod := []string{}
	installed_only_mod := []string{}
	exercised_union_mod := []string{}
	missing_ex_mod := []string{}
	scenario_reports := []ScenarioCoverageOwned{cap: scenario_count}
	diagnostics := []DiagnosticOwned{}
	return BomReport{
		missing_deps:         missing_deps
		shortest_cycle_nodes: shortest_cycle_nodes
		shortest_cycle_str:   shortest_cycle_str
		declared_attested:    declared_attested
		declared_unattested:  declared_unattested
		all_positive:         all_positive
		module_chains:        module_chains
		accepted_excs:        accepted_excs
		unexpected_unatt:     unexpected_unatt
		stale_excs:           stale_excs
		installed_union_mod:  installed_union_mod
		missing_inst_mod:     missing_inst_mod
		installed_only_mod:   installed_only_mod
		exercised_union_mod:  exercised_union_mod
		missing_ex_mod:       missing_ex_mod
		scenario_reports:     scenario_reports
		diagnostics:          diagnostics
	}
}

fn discard_partial_report(mut report BomReport) {
	for x in report.missing_deps {
		free_str(x.module_name)
		free_str(x.missing_dependency)
		free_str(x.path_text)
	}
	unsafe { report.missing_deps.free() }
	free_string_slice(mut report.shortest_cycle_nodes)
	free_str(report.shortest_cycle_str)
	free_string_slice(mut report.declared_attested)
	free_string_slice(mut report.declared_unattested)
	free_string_slice(mut report.all_positive)
	free_module_chains(mut report.module_chains)
	free_accepted_excs(mut report.accepted_excs)
	free_unexpected_unatt(mut report.unexpected_unatt)
	free_stale_excs(mut report.stale_excs)
	free_string_slice(mut report.installed_union_mod)
	free_string_slice(mut report.missing_inst_mod)
	free_string_slice(mut report.installed_only_mod)
	free_string_slice(mut report.exercised_union_mod)
	free_string_slice(mut report.missing_ex_mod)
	for mut x in report.scenario_reports {
		free_str(x.name)
		free_string_slice(mut x.root_modules)
		free_string_slice(mut x.installed_modules)
		free_string_slice(mut x.exercised_modules)
		free_string_slice(mut x.installed_only_modules)
	}
	unsafe { report.scenario_reports.free() }
	for x in report.diagnostics {
		free_str(x.subject)
		free_str(x.detail)
	}
	unsafe { report.diagnostics.free() }
}

fn populate_adjacency(libs []LibraryEntry, max_diags int, mut adj [][]int, mut report BomReport, mut budget ReportBudget) ! {
	for u in 0 .. libs.len {
		for dep in libs[u].dependencies {
			v := find_lib_index(libs, dep)
			if v >= 0 {
				adj[u] << v
			} else {
				// Pre-measure & charge BOTH missing-dep record strings and diagnostic strings BEFORE allocating.
				pt_len := checked_add_len(checked_add_len(libs[u].module_name.len, 4)!,
					dep.len)!
				dlen := checked_add_len('Missing BOM dependency: '.len, pt_len)!
				budget.charge_str(libs[u].module_name)!
				budget.charge_str(dep)!
				budget.charge_str_len(pt_len)!
				reserve_diag_budget(mut report.diagnostics, max_diags, mut budget,
					libs[u].module_name.len, dlen)!
				pt := join_pair_arrow(libs[u].module_name, dep)!
				diag_detail := format_missing_dep_diag(pt) or {
					free_str(pt)
					return err
				}
				report.missing_deps << MissingDepOwned{
					module_name:        clone_str(libs[u].module_name)
					missing_dependency: clone_str(dep)
					path_text:          pt
				}
				push_reserved_diag(mut report.diagnostics, .missing_dependency, clone_str(libs[u].module_name),
					diag_detail)
			}
		}
	}
}

fn record_dependency_cycle(libs []LibraryEntry, cyc_idx []int, max_diags int, mut report BomReport, mut budget ReportBudget) ! {
	if cyc_idx.len > 0 {
		budget.charge_array(cyc_idx.len, u64(sizeof(string)))!
		mut cyc_str_len := 0
		for i, cid in cyc_idx {
			budget.charge_str(libs[cid].module_name)!
			if i > 0 {
				cyc_str_len = checked_add_len(cyc_str_len, 4)!
			}
			cyc_str_len = checked_add_len(cyc_str_len, libs[cid].module_name.len)!
		}
		budget.charge_str_len(cyc_str_len)!
		cyc_dlen := checked_add_len('Dependency cycle detected (minimal path): '.len,
			cyc_str_len)!
		reserve_diag_budget(mut report.diagnostics, max_diags, mut budget, libs[cyc_idx[0]].module_name.len,
			cyc_dlen)!
		report.shortest_cycle_nodes = []string{cap: cyc_idx.len}
		for cid in cyc_idx {
			report.shortest_cycle_nodes << clone_str(libs[cid].module_name)
		}
		report.shortest_cycle_str = join_strings_with_sep(report.shortest_cycle_nodes, ' -> ')!
		cyc_detail := format_cycle_diag(report.shortest_cycle_str)!
		push_reserved_diag(mut report.diagnostics, .dependency_cycle, clone_str(report.shortest_cycle_nodes[0]),
			cyc_detail)
	}
}

fn collect_declared_attestations(libs []LibraryEntry, mut report BomReport, mut budget ReportBudget) ! {
	mut att_cnt := 0
	for l in libs {
		if l.slsa_attested {
			att_cnt++
		}
	}
	unatt_cnt := libs.len - att_cnt
	budget.charge_array(att_cnt, u64(sizeof(string)))!
	budget.charge_array(unatt_cnt, u64(sizeof(string)))!
	for l in libs {
		budget.charge_str(l.module_name)!
	}
	report.declared_attested = []string{cap: att_cnt}
	report.declared_unattested = []string{cap: unatt_cnt}
	for l in libs {
		if l.slsa_attested {
			report.declared_attested << clone_str(l.module_name)
		} else {
			report.declared_unattested << clone_str(l.module_name)
		}
	}
}

fn collect_attestation_chains(libs []LibraryEntry, adj [][]int, closures []u64, words int, mut report BomReport, mut budget ReportBudget) ! {
	n := libs.len
	budget.charge_array(n, u64(sizeof(ModuleChainOwned)))!
	report.module_chains = []ModuleChainOwned{cap: n}
	mut bfs_dist := []int{len: n, init: -1}
	mut bfs_parent := []int{len: n, init: -1}
	mut bfs_queue := []int{len: n, init: 0}
	defer {
		unsafe {
			bfs_dist.free()
			bfs_parent.free()
			bfs_queue.free()
		}
	}
	mut pos_cnt := 0
	for m in 0 .. n {
		chain := build_module_chain_for_node(libs, m, adj, closures, words, mut bfs_dist,
			mut bfs_parent, mut bfs_queue, mut budget)!
		if chain.all_flags {
			pos_cnt++
		}
		report.module_chains << chain
	}
	budget.charge_array(pos_cnt, u64(sizeof(string)))!
	for ch in report.module_chains {
		if ch.all_flags {
			budget.charge_str(ch.module_name)!
		}
	}
	report.all_positive = []string{cap: pos_cnt}
	for ch in report.module_chains {
		if ch.all_flags {
			report.all_positive << clone_str(ch.module_name)
		}
	}
	report.chains_unattested = n - pos_cnt
}

fn collect_historical_exceptions(libs []LibraryEntry, policy &CoveragePolicy, max_diags int, mut report BomReport, mut budget ReportBudget) ! {
	mut acc_cap := 0
	mut unexp_cap := 0
	for i in 0 .. libs.len {
		if !libs[i].slsa_attested {
			eidx := find_exc_index(policy.exceptions, libs[i].module_name)
			if eidx >= 0 && policy.exceptions[eidx].tag == libs[i].tag
				&& policy.exceptions[eidx].provenance == libs[i].provenance {
				acc_cap++
			} else {
				unexp_cap++
			}
		}
	}
	budget.charge_array(acc_cap, u64(sizeof(AcceptedExceptionOwned)))!
	budget.charge_array(unexp_cap, u64(sizeof(UnexpectedUnattestedOwned)))!
	report.accepted_excs = []AcceptedExceptionOwned{cap: acc_cap}
	report.unexpected_unatt = []UnexpectedUnattestedOwned{cap: unexp_cap}

	for i in 0 .. libs.len {
		if libs[i].slsa_attested {
			continue
		}
		entry := libs[i]
		eidx := find_exc_index(policy.exceptions, entry.module_name)
		if eidx >= 0 && policy.exceptions[eidx].tag == entry.tag
			&& policy.exceptions[eidx].provenance == entry.provenance {
			budget.charge_str(entry.module_name)!
			budget.charge_str(entry.tag)!
			budget.charge_str(entry.provenance)!
			budget.charge_str(policy.exceptions[eidx].reason)!
			report.accepted_excs << AcceptedExceptionOwned{
				module_name: clone_str(entry.module_name)
				tag:         clone_str(entry.tag)
				provenance:  clone_str(entry.provenance)
				reason:      clone_str(policy.exceptions[eidx].reason)
			}
		} else {
			exc_val := if eidx >= 0 {
				policy.exceptions[eidx]
			} else {
				HistoricalExceptionOwned{}
			}
			det_len := unexpected_detail_len(eidx >= 0, exc_val, entry)!
			diag_len := unexpected_diag_len(entry, det_len)!
			budget.charge_str(entry.module_name)!
			budget.charge_str(entry.tag)!
			budget.charge_str(entry.provenance)!
			budget.charge_str_len(det_len)!
			reserve_diag_budget(mut report.diagnostics, max_diags, mut budget,
				entry.module_name.len, diag_len)!
			detail := build_unexpected_detail(eidx >= 0, exc_val, entry)!
			diag_detail := format_unexpected_diag(entry, detail) or {
				free_str(detail)
				return err
			}
			report.unexpected_unatt << UnexpectedUnattestedOwned{
				module_name: clone_str(entry.module_name)
				tag:         clone_str(entry.tag)
				provenance:  clone_str(entry.provenance)
				detail:      detail
			}
			push_reserved_diag(mut report.diagnostics, .unexpected_unattested, clone_str(entry.module_name),
				diag_detail)
		}
	}
}

fn collect_stale_exceptions(libs []LibraryEntry, policy &CoveragePolicy, mode AttestationMode, max_diags int, mut report BomReport, mut budget ReportBudget) ! {
	mut stale_cap := 0
	for exc in policy.exceptions {
		lidx := find_lib_index(libs, exc.module_name)
		if lidx < 0 || libs[lidx].slsa_attested {
			stale_cap++
		}
	}
	budget.charge_array(stale_cap, u64(sizeof(StaleExceptionOwned)))!
	report.stale_excs = []StaleExceptionOwned{cap: stale_cap}
	for exc in policy.exceptions {
		lidx := find_lib_index(libs, exc.module_name)
		if lidx < 0 {
			qlen := py_repr_len(exc.module_name)!
			dlen := checked_add_len(checked_add_len('Policy historical_attestation_exceptions references module '.len,
				qlen)!, ' not present in BOM'.len)!
			budget.charge_str(exc.module_name)!
			budget.charge_str(exc.tag)!
			budget.charge_str(exc.provenance)!
			reserve_diag_budget(mut report.diagnostics, max_diags, mut budget,
				exc.module_name.len, dlen)!
			report.stale_excs << StaleExceptionOwned{
				module_name: clone_str(exc.module_name)
				tag:         clone_str(exc.tag)
				provenance:  clone_str(exc.provenance)
				status:      .removed_from_bom
				current_tag: ''
			}
			diag_detail := format_removed_exc_diag(exc.module_name)!
			push_reserved_diag(mut report.diagnostics, .stale_policy_exception, clone_str(exc.module_name),
				diag_detail)
		} else if libs[lidx].slsa_attested {
			budget.charge_str(exc.module_name)!
			budget.charge_str(exc.tag)!
			budget.charge_str(exc.provenance)!
			budget.charge_str(libs[lidx].tag)!
			if mode == .strict {
				qlen := py_repr_len(exc.module_name)!
				mut dlen := checked_add_len('Strict attestation gate: stale policy exception for '.len,
					qlen)!
				dlen = checked_add_len(dlen, ' (now attested at '.len)!
				dlen = checked_add_len(dlen, libs[lidx].tag.len)!
				dlen = checked_add_len(dlen, 1)! // ')'
				reserve_diag_budget(mut report.diagnostics, max_diags, mut budget,
					exc.module_name.len, dlen)!
			}
			report.stale_excs << StaleExceptionOwned{
				module_name: clone_str(exc.module_name)
				tag:         clone_str(exc.tag)
				provenance:  clone_str(exc.provenance)
				status:      .now_attested
				current_tag: clone_str(libs[lidx].tag)
			}
			if mode == .strict {
				diag_detail := format_strict_stale_diag(exc.module_name, libs[lidx].tag)!
				push_reserved_diag(mut report.diagnostics, .stale_policy_exception, clone_str(exc.module_name),
					diag_detail)
			}
		}
	}
}

fn record_strict_attestation_diagnostic(mode AttestationMode, max_diags int, mut report BomReport, mut budget ReportBudget) ! {
	if mode == .strict && report.declared_unattested.len > 0 {
		jlen := joined_str_len(report.declared_unattested, 2)!
		mut dlen := checked_add_len('Strict attestation gate failed: '.len, int_dec_len(report.declared_unattested.len))!
		dlen = checked_add_len(dlen, ' BOM module(s) have slsa_attested=false: '.len)!
		dlen = checked_add_len(dlen, jlen)!
		reserve_diag_budget(mut report.diagnostics, max_diags, mut budget, 'attestations'.len,
			dlen)!
		strict_detail := format_strict_unatt_diag(report.declared_unattested)!
		push_reserved_diag(mut report.diagnostics, .strict_attestation_failed, 'attestations'.clone(),
			strict_detail)
	}
}

fn collect_smoke_coverage(libs []LibraryEntry, smoke &SmokeMatrix, policy &CoveragePolicy, opts AnalysisOptions, graph_valid bool, closures []u64, words int, max_diags int, mut inst_union_bits []u64, mut ex_union_bits []u64, mut report BomReport, mut budget ReportBudget) ! {
	n := libs.len
	for sc in smoke.scenarios {
		sc_rep := evaluate_one_scenario(libs, sc, graph_valid, closures, words, mut inst_union_bits,
			mut ex_union_bits, mut report.diagnostics, max_diags, mut budget)!
		report.scenario_reports << sc_rep
	}

	eff_req_installed := opts.installed_coverage_gate == .enforce_required
		|| (policy.policy_loaded && policy.require_full_installed)
	eff_req_exercised := opts.exercised_coverage_gate == .enforce_required
		|| (policy.policy_loaded && policy.require_full_exercised)

	if graph_valid {
		charge_bitset_module_names(libs, inst_union_bits, 0, words, mut budget)!
		report.installed_union_mod = bitset_to_module_names(libs, inst_union_bits, 0, words)
		charge_bitset_complement_names(libs, inst_union_bits, mut budget)!
		report.missing_inst_mod = bitset_complement_to_module_names(libs, inst_union_bits)
		charge_bitset_diff_names(libs, inst_union_bits, ex_union_bits, words, mut budget)!
		report.installed_only_mod = bitset_diff_to_module_names(libs, inst_union_bits, ex_union_bits,
			words)
		if eff_req_installed && report.missing_inst_mod.len > 0 {
			dlen := coverage_incomplete_diag_len('Smoke installed coverage incomplete',
				report.installed_union_mod.len, n, report.missing_inst_mod)!
			reserve_diag_budget(mut report.diagnostics, max_diags, mut budget, 'smoke_installed'.len,
				dlen)!
			diag_detail := format_coverage_incomplete_diag('Smoke installed coverage incomplete',
				report.installed_union_mod.len, n, report.missing_inst_mod)!
			push_reserved_diag(mut report.diagnostics, .incomplete_installed_coverage, 'smoke_installed'.clone(),
				diag_detail)
		}
	}

	charge_bitset_module_names(libs, ex_union_bits, 0, words, mut budget)!
	report.exercised_union_mod = bitset_to_module_names(libs, ex_union_bits, 0, words)
	charge_bitset_complement_names(libs, ex_union_bits, mut budget)!
	report.missing_ex_mod = bitset_complement_to_module_names(libs, ex_union_bits)
	if eff_req_exercised && report.missing_ex_mod.len > 0 {
		dlen := coverage_incomplete_diag_len('Smoke exercised coverage incomplete', report.exercised_union_mod.len,
			n, report.missing_ex_mod)!
		reserve_diag_budget(mut report.diagnostics, max_diags, mut budget, 'smoke_exercised'.len,
			dlen)!
		diag_detail := format_coverage_incomplete_diag('Smoke exercised coverage incomplete',
			report.exercised_union_mod.len, n, report.missing_ex_mod)!
		push_reserved_diag(mut report.diagnostics, .incomplete_exercised_coverage, 'smoke_exercised'.clone(),
			diag_detail)
	}
	report.smoke_summary_val = SmokeSummary{
		scenario_count:             report.scenario_reports.len
		require_full_installed:     eff_req_installed
		require_full_exercised:     eff_req_exercised
		total_modules:              n
		has_installed_union:        graph_valid
		installed_union_count:      report.installed_union_mod.len
		missing_installed_count:    report.missing_inst_mod.len
		installed_only_union_count: report.installed_only_mod.len
		exercised_union_count:      report.exercised_union_mod.len
		missing_exercised_count:    report.missing_ex_mod.len
	}
}

// analyze evaluates the BOM dependency graph, declarative transitive attestation chains,
// policy exceptions, and clean-room smoke coverage, returning a complete BomReport.
// Graph/policy/smoke gate failures populate diagnostics and set passed() == false;
// call report.verify_gate() for a fail-closed ! gate check.
pub fn analyze(manifest &BomManifest, policy &CoveragePolicy, smoke &SmokeMatrix, opts AnalysisOptions, limits BomLimits) !BomReport {
	words := validate_analysis_input(manifest, policy, smoke, opts, limits)!

	mut budget := ReportBudget{
		max: limits.max_json_bytes
	}
	budget.charge_str(opts.inputs.bom_source)!
	budget.charge_str(opts.inputs.workflow_source)!
	budget.charge_str(opts.inputs.policy_source)!
	budget.charge_str(smoke.job_name)!

	libs := manifest.libraries
	mut adj := [][]int{len: libs.len, init: []int{}}
	missing_count := reserve_adjacency_rows(libs, mut adj)
	budget.charge_array(missing_count, u64(sizeof(MissingDepOwned))) or {
		free_analysis_adjacency(mut adj)
		return err
	}
	budget.charge_array(smoke.scenarios.len, u64(sizeof(ScenarioCoverageOwned))) or {
		free_analysis_adjacency(mut adj)
		return err
	}
	mut report := reserve_report_storage(missing_count, smoke.scenarios.len)
	mut closures := []u64{}
	mut inst_union_bits := []u64{len: words, init: u64(0)}
	mut ex_union_bits := []u64{len: words, init: u64(0)}

	mut ok := false
	defer {
		free_analysis_adjacency(mut adj)
		unsafe {
			closures.free()
			inst_union_bits.free()
			ex_union_bits.free()
		}
		if !ok {
			discard_partial_report(mut report)
		}
	}

	populate_adjacency(libs, limits.max_diagnostics, mut adj, mut report, mut budget)!
	n := libs.len
	cyc_idx := find_shortest_cycle_indices(n, adj)
	defer {
		unsafe { cyc_idx.free() }
	}
	record_dependency_cycle(libs, cyc_idx, limits.max_diagnostics, mut report, mut budget)!

	complete := report.missing_deps.len == 0
	acyclic := cyc_idx.len == 0
	graph_valid := complete && acyclic

	mut max_depth := 0
	mut transitive_pairs := 0
	if graph_valid {
		closures, max_depth, transitive_pairs = compute_closures_iterative(n, adj, words)!
	}
	collect_declared_attestations(libs, mut report, mut budget)!
	if graph_valid {
		collect_attestation_chains(libs, adj, closures, words, mut report, mut budget)!
	}
	if policy.policy_loaded {
		collect_historical_exceptions(libs, policy, limits.max_diagnostics, mut report, mut budget)!
		collect_stale_exceptions(libs, policy, opts.attestation_mode, limits.max_diagnostics, mut report, mut budget)!
	}
	record_strict_attestation_diagnostic(opts.attestation_mode, limits.max_diagnostics, mut report, mut budget)!
	collect_smoke_coverage(libs, smoke, policy, opts, graph_valid, closures, words, limits.max_diagnostics,
		mut inst_union_bits, mut ex_union_bits, mut report, mut budget)!

	ok = true
	report.input_bom = clone_str(opts.inputs.bom_source)
	report.input_workflow = clone_str(opts.inputs.workflow_source)
	report.input_policy = clone_str(opts.inputs.policy_source)
	report.input_smoke_job = clone_str(smoke.job_name)
	report.graph = GraphMetrics{
		acyclic:                acyclic
		complete:               complete
		nodes_count:            n
		direct_edges_count:     manifest.direct_edges
		has_dag_metrics:        graph_valid
		transitive_pairs_count: transitive_pairs
		max_dag_depth:          max_depth
	}
	report.att_mode = opts.attestation_mode
	report.policy_loaded = policy.policy_loaded
	report.has_chain_metrics = graph_valid
	report.initialized = true
	return report
}

// is_valid reports whether r is initialized.
pub fn (r &BomReport) is_valid() bool {
	return r.initialized
}

// passed reports whether all fail-closed graph, attestation, and smoke gates succeeded.
pub fn (r &BomReport) passed() bool {
	return r.initialized && r.diagnostics.len == 0
}

// verify_gate fails closed with a specific error code whenever r is uninitialized or has gate diagnostics.
pub fn (r &BomReport) verify_gate() ! {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized bom report')
	}
	if r.missing_deps.len > 0 {
		return errors.new_literal(err_missing_dependency, .conflict, 'bom graph has missing dependencies')
	}
	if !r.graph.acyclic {
		return errors.new_literal(err_cycle_detected, .conflict, 'bom dependency graph contains a cycle')
	}
	if r.diagnostics.len > 0 {
		return errors.new_literal(err_gate_failed, .conflict, 'bom analysis gate failed')
	}
}

// signature_check always returns .not_run for initialized reports (declarative flags != crypto verification).
pub fn (r &BomReport) signature_check() SignatureCheckStatus {
	if !r.initialized {
		return .unset
	}
	return .not_run
}

// verifies_cryptographic_signatures is always false: BOM metadata flags never verify signatures.
pub fn (r &BomReport) verifies_cryptographic_signatures() bool {
	return false
}

// is_drift_release_gate is always false: BOM reports never replace DRIFT release governance.
pub fn (r &BomReport) is_drift_release_gate() bool {
	return false
}

// graph_metrics returns graph size, acyclicity, completeness, transitive pairs, and max depth.
pub fn (r &BomReport) graph_metrics() GraphMetrics {
	return r.graph
}

// is_acyclic reports whether the BOM dependency graph is acyclic.
pub fn (r &BomReport) is_acyclic() bool {
	return r.initialized && r.graph.acyclic
}

// is_complete reports whether all referenced dependencies exist in the BOM.
pub fn (r &BomReport) is_complete() bool {
	return r.initialized && r.graph.complete
}

// missing_dependency_count returns the number of unresolved dependency edges.
pub fn (r &BomReport) missing_dependency_count() int {
	return r.missing_deps.len
}

// missing_dependency_at returns a borrowed view of the missing dependency at index.
pub fn (r &BomReport) missing_dependency_at(index int) !MissingDependencyView {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized bom report')
	}
	if index < 0 || index >= r.missing_deps.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'missing dependency index out of bounds')
	}
	x := r.missing_deps[index]
	return MissingDependencyView{
		module_name:        x.module_name
		missing_dependency: x.missing_dependency
		path_text:          x.path_text
	}
}

// shortest_cycle returns a borrowed slice of the lexicographically smallest shortest cycle (empty if acyclic).
pub fn (r &BomReport) shortest_cycle() []string {
	return r.shortest_cycle_nodes
}

// shortest_cycle_text returns a borrowed readable arrow path for the shortest cycle ('' if acyclic).
pub fn (r &BomReport) shortest_cycle_text() string {
	return r.shortest_cycle_str
}

// attestation_summary returns summary metrics for declarative attestation checks.
pub fn (r &BomReport) attestation_summary() AttestationSummary {
	if !r.initialized {
		return AttestationSummary{}
	}
	return AttestationSummary{
		mode:                          r.att_mode
		signature_check:               .not_run
		policy_loaded:                 r.policy_loaded
		declared_attested_count:       r.declared_attested.len
		declared_unattested_count:     r.declared_unattested.len
		has_chain_metrics:             r.has_chain_metrics
		all_positive_chains_count:     r.all_positive.len
		chains_with_unattested_count:  r.chains_unattested
		accepted_historical_count:     r.accepted_excs.len
		unexpected_unattested_count:   r.unexpected_unatt.len
		stale_policy_exceptions_count: r.stale_excs.len
	}
}

// declared_attested_modules returns a borrowed sorted slice of modules declaring slsa_attested=true.
pub fn (r &BomReport) declared_attested_modules() []string {
	return r.declared_attested
}

// declared_unattested_modules returns a borrowed sorted slice of modules declaring slsa_attested=false.
pub fn (r &BomReport) declared_unattested_modules() []string {
	return r.declared_unattested
}

// all_positive_chains returns a borrowed sorted slice of modules whose entire transitive chain has slsa_attested=true.
pub fn (r &BomReport) all_positive_chains() []string {
	return r.all_positive
}

// module_chain_count returns the number of per-module transitive attestation chains (0 if graph invalid).
pub fn (r &BomReport) module_chain_count() int {
	return r.module_chains.len
}

// module_chain_at returns a borrowed view of the per-module transitive attestation chain at index.
pub fn (r &BomReport) module_chain_at(index int) !ModuleAttestationChainView {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized bom report')
	}
	if index < 0 || index >= r.module_chains.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'module chain index out of bounds')
	}
	c := r.module_chains[index]
	return ModuleAttestationChainView{
		module_name:          c.module_name
		transitive_dep_count: c.transitive_dep_count
		self_attested:        c.self_attested
		all_flags:            c.all_flags
		signature_check:      .not_run
		unattested_paths:     c.paths
	}
}

// find_module_chain looks up a module's transitive attestation chain in O(log N).
pub fn (r &BomReport) find_module_chain(module_name string) ?ModuleAttestationChainView {
	if !r.initialized || r.module_chains.len == 0 {
		return none
	}
	mut lo := 0
	mut hi := r.module_chains.len - 1
	for lo <= hi {
		mid := lo + (hi - lo) / 2
		if r.module_chains[mid].module_name == module_name {
			c := r.module_chains[mid]
			return ModuleAttestationChainView{
				module_name:          c.module_name
				transitive_dep_count: c.transitive_dep_count
				self_attested:        c.self_attested
				all_flags:            c.all_flags
				signature_check:      .not_run
				unattested_paths:     c.paths
			}
		}
		if r.module_chains[mid].module_name < module_name {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return none
}

// accepted_exception_count returns the count of accepted historical policy exceptions.
pub fn (r &BomReport) accepted_exception_count() int {
	return r.accepted_excs.len
}

// accepted_exception_at returns a borrowed view of accepted historical exception at index.
pub fn (r &BomReport) accepted_exception_at(index int) !AcceptedExceptionView {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized bom report')
	}
	if index < 0 || index >= r.accepted_excs.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'accepted exception index out of bounds')
	}
	x := r.accepted_excs[index]
	return AcceptedExceptionView{
		module_name: x.module_name
		tag:         x.tag
		provenance:  x.provenance
		reason:      x.reason
	}
}

// unexpected_unattested_count returns the count of unattested modules rejected by policy.
pub fn (r &BomReport) unexpected_unattested_count() int {
	return r.unexpected_unatt.len
}

// unexpected_unattested_at returns a borrowed view of unexpected unattested module at index.
pub fn (r &BomReport) unexpected_unattested_at(index int) !UnexpectedUnattestedView {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized bom report')
	}
	if index < 0 || index >= r.unexpected_unatt.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'unexpected unattested index out of bounds')
	}
	x := r.unexpected_unatt[index]
	return UnexpectedUnattestedView{
		module_name: x.module_name
		tag:         x.tag
		provenance:  x.provenance
		detail:      x.detail
	}
}

// stale_exception_count returns the count of stale policy exceptions.
pub fn (r &BomReport) stale_exception_count() int {
	return r.stale_excs.len
}

// stale_exception_at returns a borrowed view of stale policy exception at index.
pub fn (r &BomReport) stale_exception_at(index int) !StaleExceptionView {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized bom report')
	}
	if index < 0 || index >= r.stale_excs.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'stale exception index out of bounds')
	}
	x := r.stale_excs[index]
	return StaleExceptionView{
		module_name: x.module_name
		tag:         x.tag
		provenance:  x.provenance
		status:      x.status
		current_tag: x.current_tag
	}
}

// smoke_summary returns aggregate clean-room smoke coverage metrics.
pub fn (r &BomReport) smoke_summary() SmokeSummary {
	return r.smoke_summary_val
}

// installed_union returns a borrowed sorted slice of modules installed across smoke scenarios.
pub fn (r &BomReport) installed_union() []string {
	return r.installed_union_mod
}

// missing_installed returns a borrowed sorted slice of BOM modules never installed by smoke scenarios.
pub fn (r &BomReport) missing_installed() []string {
	return r.missing_inst_mod
}

// installed_only_union returns a borrowed sorted slice of modules installed but never exercised.
pub fn (r &BomReport) installed_only_union() []string {
	return r.installed_only_mod
}

// exercised_union returns a borrowed sorted slice of BOM modules exercised across smoke scenarios.
pub fn (r &BomReport) exercised_union() []string {
	return r.exercised_union_mod
}

// missing_exercised returns a borrowed sorted slice of BOM modules never exercised by smoke scenarios.
pub fn (r &BomReport) missing_exercised() []string {
	return r.missing_ex_mod
}

// scenario_coverage_count returns the number of evaluated smoke scenarios.
pub fn (r &BomReport) scenario_coverage_count() int {
	return r.scenario_reports.len
}

// scenario_coverage_at returns a borrowed view of evaluated smoke scenario at index.
pub fn (r &BomReport) scenario_coverage_at(index int) !ScenarioCoverageView {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized bom report')
	}
	if index < 0 || index >= r.scenario_reports.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'scenario coverage index out of bounds')
	}
	x := r.scenario_reports[index]
	return ScenarioCoverageView{
		name:                   x.name
		root_modules:           x.root_modules
		has_installed:          x.has_installed
		installed_modules:      x.installed_modules
		exercised_modules:      x.exercised_modules
		installed_only_modules: x.installed_only_modules
	}
}

// diagnostic_count returns the number of fail-closed gate diagnostics in r.
pub fn (r &BomReport) diagnostic_count() int {
	return r.diagnostics.len
}

// diagnostic_at returns a borrowed view of gate diagnostic at index.
pub fn (r &BomReport) diagnostic_at(index int) !BomDiagnosticView {
	if !r.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized bom report')
	}
	if index < 0 || index >= r.diagnostics.len {
		return errors.new_literal(err_out_of_bounds, .invalid_input, 'diagnostic index out of bounds')
	}
	x := r.diagnostics[index]
	return BomDiagnosticView{
		kind:    x.kind
		subject: x.subject
		detail:  x.detail
	}
}

// destroy releases all owned storage idempotently under -gc none.
pub fn (mut r BomReport) destroy() {
	if !r.initialized {
		return
	}
	r.initialized = false
	free_str(r.input_bom)
	free_str(r.input_workflow)
	free_str(r.input_policy)
	free_str(r.input_smoke_job)
	free_missing_deps(mut r.missing_deps)
	free_string_slice(mut r.shortest_cycle_nodes)
	free_str(r.shortest_cycle_str)
	free_string_slice(mut r.declared_attested)
	free_string_slice(mut r.declared_unattested)
	free_string_slice(mut r.all_positive)
	free_module_chains(mut r.module_chains)
	free_accepted_excs(mut r.accepted_excs)
	free_unexpected_unatt(mut r.unexpected_unatt)
	free_stale_excs(mut r.stale_excs)
	free_string_slice(mut r.installed_union_mod)
	free_string_slice(mut r.missing_inst_mod)
	free_string_slice(mut r.installed_only_mod)
	free_string_slice(mut r.exercised_union_mod)
	free_string_slice(mut r.missing_ex_mod)
	free_scenario_reports(mut r.scenario_reports)
	free_diagnostics(mut r.diagnostics)
	r = BomReport{}
}
