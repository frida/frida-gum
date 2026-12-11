gumjs_sources = [
  'script.c',
  'kscript.c',
]

gumjs_c_args = []

if cc.get_argument_syntax() == 'msvc'
  gumjs_c_args += '/Gy-'
endif

if cc.has_argument('-mno-outline')
  gumjs_c_args += '-mno-outline'
endif

gum_tests_gumjs = static_library('gum-tests-gumjs', gumjs_sources,
  c_args: gumjs_c_args,
  include_directories: test_incdirs,
  dependencies: [gumjs_dep, gumjs_inspector_dep],
)
