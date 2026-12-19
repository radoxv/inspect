Module {
	name: 'inspect'
	description: 'Explicit-policy static V analysis, dependency/API/effect/lifetime auditing, deterministic codegen, reproducible build/profile/artifact/BOM manifests, bounded model checking, and proof obligations for V'
	version: '0.5.0'
	license: 'MIT'
	author: 'Lukasz Radkiewicz'
	repo_url: 'https://github.com/radoxv/inspect'
	repo_branch: 'main'
	dependencies: [
		'https://github.com/radoxv/base',
		'https://github.com/radoxv/memory',
		'https://github.com/radoxv/kernels',
		'https://github.com/radoxv/codec',
		'https://github.com/radoxv/state',
		'https://github.com/radoxv/bench',
	]
}
