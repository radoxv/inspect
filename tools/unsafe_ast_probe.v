module main

import inspect
import inspect.effects
import os
import v.astjson
import v.parser
import v.pref

fn official_ast(path string) ! {
	mut prefs := pref.new_preferences()
	prefs.enable_globals = true
	prefs.is_fmt = true
	prefs.preserve_comptime_conditionals = true
	mut p := parser.Parser.new(prefs)
	tree := p.parse_file(path)
	for diagnostic in p.diagnostics {
		if diagnostic.severity !in ['notice:', 'warning:'] {
			return error('${diagnostic.line}:${diagnostic.column}: ${diagnostic.message}')
		}
	}
	println(astjson.dump(tree, astjson.Options{
		skip_defaults: true
		hidden:        ['comments']
	}))
}

fn inspect_file(path string, pin inspect.ToolchainPin) ! {
	source := os.read_file(path)!
	inputs := [inspect.SourceInput{
		path:    path
		content: source
	}]
	mut project := inspect.parse_project(pin, inputs, inspect.SourceLimits{
		max_files:      1
		max_file_bytes: u64(source.len)
		max_tokens:     source.len
		max_decls:      source.len
		max_calls:      source.len
		max_imports:    source.len
		max_body_facts: source.len
		max_findings:   source.len
	})!
	defer { project.destroy() }
	for i in 0 .. project.unsafe_site_count() {
		site := project.unsafe_site_at(i)!
		if site.kind == .unsafe_block {
			println('${site.span.start_byte} ${site.span.end_byte} ${site.idiom}')
		}
	}
}

fn ratchet_text(inputs []inspect.SourceInput, pin inspect.ToolchainPin) !string {
	mut bytes := 0
	for input in inputs {
		bytes += input.content.len
	}
	mut project := inspect.parse_project(pin, inputs, inspect.SourceLimits{
		max_files:      inputs.len
		max_file_bytes: u64(bytes)
		max_tokens:     bytes
		max_decls:      bytes
		max_calls:      bytes
		max_imports:    bytes
		max_body_facts: bytes
		max_findings:   bytes
	})!
	defer { project.destroy() }
	mut graph := inspect.build_call_graph(&project)!
	defer { graph.destroy() }
	mut report := effects.project_public_unsafe(&project, &graph, effects.ExposureLimits{
		max_entries:       bytes
		max_witness_steps: bytes
	})!
	defer { report.destroy() }
	mut nontrivial := false
	mut unknown := 0
	for i in 0 .. report.len() {
		entry := report.at(i)!
		if entry.effect == .unknown_fx {
			unknown++
		} else if entry.witness.len > 1 {
			nontrivial = true
		}
	}
	if !nontrivial || unknown == 0 || report.passed() {
		return error('expected a transitive unsafe/FFI witness and unknown exposure')
	}
	baseline := report.baseline_text()!
	same := report.compare_baseline(baseline)!
	smaller := report.compare_baseline(baseline[..baseline.len - 65])!
	if same.added != 0 || same.removed != 0 || smaller.added != 1 || smaller.removed != 0 {
		return error('ratchet did not recognize parity or growth')
	}
	return baseline
}

fn run_ratchet(paths []string, pin inspect.ToolchainPin) ! {
	mut inputs := []inspect.SourceInput{cap: paths.len}
	for path in paths {
		inputs << inspect.SourceInput{ path: path, content: os.read_file(path)! }
	}
	first := ratchet_text(inputs, pin)!
	reversed := inputs.reverse()
	second := ratchet_text(reversed, pin)!
	if first != second {
		return error('baseline is unstable under source input permutation')
	}
	println('ratchet self-test: files=${paths.len} entries=${first.count('\n') - 1}; stable under reversal; synthetic growth=1')
}

fn syntax_pin(version string, commit string) inspect.ToolchainPin {
	return inspect.ToolchainPin{
		v_version:   version
		v_commit:    commit
		c_compiler:  'not used by parser'
		target_os:   'syntax only'
		target_arch: 'syntax only'
	}
}

fn main() {
	if os.args.len == 3 && os.args[1] == 'ast' {
		official_ast(os.args[2]) or {
			eprintln(err)
			exit(1)
		}
		return
	}
	if os.args.len >= 5 && os.args[1] == 'ratchet' {
		run_ratchet(os.args[4..], syntax_pin(os.args[2], os.args[3])) or {
			eprintln(err)
			exit(1)
		}
		return
	}
	if os.args.len != 4 {
		eprintln('usage: unsafe_ast_probe V_VERSION V_COMMIT SOURCE.v')
		exit(2)
	}
	inspect_file(os.args[3], syntax_pin(os.args[1], os.args[2])) or {
		eprintln(err)
		exit(1)
	}
}
